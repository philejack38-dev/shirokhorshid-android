/*
 * Copyright (c) 2026, Psiphon Inc.
 * All rights reserved.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

package com.psiphon3.psiphonlibrary;

import android.content.Context;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import androidx.annotation.MainThread;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Concurrent scanner that probes a candidate list of CDN-edge IPs by performing
 * a TCP + TLS handshake against {@code ip:443} and measures the total latency.
 * Results are surfaced sorted by latency ascending with failures at the end.
 * <p>
 * Instances are single-use — create a new scanner for each scan.
 */
public final class CdnEdgeScanner {

    public interface Listener {
        @MainThread void onProgress(int scanned, int total, @Nullable Result currentBest);
        @MainThread void onResult(@NonNull Result result);
        @MainThread void onFinished(@NonNull List<Result> sortedResults, boolean cancelled);
    }

    public static final class Result {
        public final String ipAddress;
        public final long latencyMillis;
        public final boolean ok;
        public final String failureReason;

        public Result(String ipAddress, long latencyMillis, boolean ok, String failureReason) {
            this.ipAddress = ipAddress;
            this.latencyMillis = latencyMillis;
            this.ok = ok;
            this.failureReason = failureReason;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Result)) return false;
            return Objects.equals(ipAddress, ((Result) o).ipAddress);
        }

        @Override
        public int hashCode() {
            return Objects.hashCode(ipAddress);
        }

        @Override
        public String toString() {
            return ok ? (ipAddress + " — " + latencyMillis + "ms") : (ipAddress + " — failed");
        }
    }

    private static final String SCAN_SNI = "a248.e.akamai.net";
    private static final int SCAN_PORT = 443;
    private static final int CONNECT_TIMEOUT_MS = 4000;
    private static final int HANDSHAKE_TIMEOUT_MS = 4000;
    private static final int HARD_TIMEOUT_MS = 6000;
    private static final int THREAD_POOL_SIZE = 32;

    @SuppressWarnings("unused")
    private final Context appContext;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AtomicBoolean started = new AtomicBoolean(false);
    private final AtomicBoolean cancelled = new AtomicBoolean(false);
    private final AtomicBoolean finished = new AtomicBoolean(false);
    private final AtomicInteger scannedCount = new AtomicInteger(0);
    private final AtomicReference<Result> bestSoFar = new AtomicReference<>();

    private final List<Result> collectedResults = Collections.synchronizedList(new ArrayList<>());

    private ExecutorService probeExecutor;
    private ScheduledExecutorService watchdogExecutor;
    private volatile Listener listener;
    private volatile int totalCount;

    public CdnEdgeScanner(Context appContext) {
        this.appContext = appContext != null ? appContext.getApplicationContext() : null;
    }

    public boolean isRunning() {
        return started.get() && !finished.get();
    }

    public void start(@NonNull List<String> candidateIps, @NonNull Listener listener) {
        if (!started.compareAndSet(false, true)) {
            throw new IllegalStateException("CdnEdgeScanner is single-use");
        }
        this.listener = listener;

        // Sanitize and deduplicate input before scheduling probes.
        final LinkedHashSet<String> unique = new LinkedHashSet<>();
        for (String ip : candidateIps) {
            if (ip == null) {
                continue;
            }
            String trimmed = ip.trim();
            if (isValidIPv4Address(trimmed)) {
                unique.add(trimmed);
            }
        }
        final List<String> targets = new ArrayList<>(unique);
        totalCount = targets.size();

        if (totalCount == 0) {
            mainHandler.post(() -> finishOnce(true));
            return;
        }

        probeExecutor = Executors.newFixedThreadPool(THREAD_POOL_SIZE);
        watchdogExecutor = Executors.newSingleThreadScheduledExecutor();

        // Initial 0% progress so the UI can latch on immediately.
        deliverProgress(null);

        for (String ip : targets) {
            submitProbe(ip);
        }
    }

    public void cancel() {
        if (cancelled.compareAndSet(false, true)) {
            ExecutorService p = probeExecutor;
            if (p != null) {
                p.shutdownNow();
            }
            ScheduledExecutorService w = watchdogExecutor;
            if (w != null) {
                w.shutdownNow();
            }
            // Emit a synthetic finished if no probes ever completed (e.g., immediate cancel).
            mainHandler.post(() -> finishOnce(true));
        }
    }

    /**
     * Parses any text and returns the list of unique valid IPv4 addresses contained in it,
     * preserving order of first appearance.
     */
    public static List<String> extractIpv4s(String input) {
        ArrayList<String> result = new ArrayList<>();
        if (input == null || input.isEmpty()) {
            return result;
        }
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        Matcher matcher = IPV4_PATTERN.matcher(input);
        while (matcher.find()) {
            String candidate = matcher.group();
            if (isValidIPv4Address(candidate) && seen.add(candidate)) {
                result.add(candidate);
            }
        }
        return result;
    }

    private static final Pattern IPV4_PATTERN =
            Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");

    static boolean isValidIPv4Address(String ipAddress) {
        if (ipAddress == null || ipAddress.isEmpty()) {
            return false;
        }
        String[] parts = ipAddress.split("\\.", -1);
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                if (!Character.isDigit(part.charAt(i))) {
                    return false;
                }
            }
            try {
                int value = Integer.parseInt(part);
                if (value < 0 || value > 255) {
                    return false;
                }
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    private void submitProbe(final String ipAddress) {
        final AtomicReference<Socket> socketRef = new AtomicReference<>();
        final AtomicBoolean done = new AtomicBoolean(false);
        final AtomicReference<ScheduledFuture<?>> watchdogRef = new AtomicReference<>();

        Runnable probeTask = () -> {
            Result r = probe(ipAddress, socketRef);
            if (done.compareAndSet(false, true)) {
                ScheduledFuture<?> sf = watchdogRef.get();
                if (sf != null) {
                    sf.cancel(false);
                }
                handleResult(r);
            }
        };

        try {
            probeExecutor.execute(probeTask);
        } catch (Throwable t) {
            // Pool rejected (cancel mid-flight). Count as a failure so progress completes.
            if (done.compareAndSet(false, true)) {
                handleResult(new Result(ipAddress, Long.MAX_VALUE, false, "cancelled"));
            }
            return;
        }

        try {
            ScheduledFuture<?> sf = watchdogExecutor.schedule(() -> {
                if (!done.get()) {
                    Socket s = socketRef.get();
                    if (s != null) {
                        try {
                            s.close();
                        } catch (IOException ignored) {
                            // Closing a socket that's still in startHandshake will trigger
                            // an SSLException in the worker which is caught and surfaced
                            // as a timeout result.
                        }
                    }
                }
            }, HARD_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            watchdogRef.set(sf);
        } catch (Throwable ignored) {
            // If scheduling fails (shutdown), the probe still has its internal timeouts.
        }
    }

    private Result probe(String ipAddress, AtomicReference<Socket> socketRef) {
        if (cancelled.get()) {
            return new Result(ipAddress, Long.MAX_VALUE, false, "cancelled");
        }
        long start = System.currentTimeMillis();
        Socket plain = new Socket();
        socketRef.set(plain);
        SSLSocket sslSocket = null;
        try {
            plain.connect(new InetSocketAddress(ipAddress, SCAN_PORT), CONNECT_TIMEOUT_MS);
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            sslSocket = (SSLSocket) factory.createSocket(plain, ipAddress, SCAN_PORT, true);
            socketRef.set(sslSocket);
            sslSocket.setSoTimeout(HANDSHAKE_TIMEOUT_MS);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                applyScanSni(sslSocket);
            }

            sslSocket.startHandshake();
            long latency = System.currentTimeMillis() - start;
            return new Result(ipAddress, latency, true, null);
        } catch (java.net.SocketTimeoutException e) {
            return new Result(ipAddress, Long.MAX_VALUE, false, "timeout");
        } catch (javax.net.ssl.SSLException e) {
            // Includes SSLHandshakeException and the socket-closed case from the watchdog.
            return new Result(ipAddress, Long.MAX_VALUE, false,
                    cancelled.get() ? "cancelled" : "tls-error");
        } catch (java.net.ConnectException e) {
            return new Result(ipAddress, Long.MAX_VALUE, false, "connect-error");
        } catch (java.net.UnknownHostException | java.net.NoRouteToHostException e) {
            return new Result(ipAddress, Long.MAX_VALUE, false, "unreachable");
        } catch (IOException e) {
            return new Result(ipAddress, Long.MAX_VALUE, false,
                    cancelled.get() ? "cancelled" : "connect-error");
        } catch (Throwable t) {
            return new Result(ipAddress, Long.MAX_VALUE, false, "unknown");
        } finally {
            if (sslSocket != null) {
                try { sslSocket.close(); } catch (IOException ignored) { }
            } else {
                try { plain.close(); } catch (IOException ignored) { }
            }
        }
    }

    private static void applyScanSni(SSLSocket sslSocket) {
        try {
            SSLParameters params = sslSocket.getSSLParameters();
            params.setServerNames(Collections.singletonList(new SNIHostName(SCAN_SNI)));
            sslSocket.setSSLParameters(params);
        } catch (Throwable ignored) {
            // Some Android OEM TLS stacks throw if SNI extension isn't supported;
            // proceeding without SNI just means the cert verification will fail
            // and the probe will report tls-error, which is the right outcome.
        }
    }

    private void handleResult(Result r) {
        collectedResults.add(r);
        Result currentBest = bestSoFar.get();
        if (r.ok && (currentBest == null || r.latencyMillis < currentBest.latencyMillis)) {
            bestSoFar.compareAndSet(currentBest, r);
        }
        int scanned = scannedCount.incrementAndGet();
        Result best = bestSoFar.get();

        // Deliver per-result and progress separately so the UI can render incrementally.
        mainHandler.post(() -> {
            Listener l = listener;
            if (l != null) {
                l.onResult(r);
                l.onProgress(scanned, totalCount, best);
            }
            if (scanned >= totalCount) {
                finishOnce(cancelled.get());
            }
        });
    }

    private void deliverProgress(Result best) {
        mainHandler.post(() -> {
            Listener l = listener;
            if (l != null) {
                l.onProgress(scannedCount.get(), totalCount, best);
            }
        });
    }

    private void finishOnce(boolean wasCancelled) {
        if (!finished.compareAndSet(false, true)) {
            return;
        }
        // Snapshot + sort: failures sink to the end via Long.MAX_VALUE latency.
        ArrayList<Result> snapshot;
        synchronized (collectedResults) {
            snapshot = new ArrayList<>(collectedResults);
        }
        Collections.sort(snapshot, (a, b) -> Long.compare(a.latencyMillis, b.latencyMillis));

        ExecutorService p = probeExecutor;
        if (p != null) {
            p.shutdownNow();
        }
        ScheduledExecutorService w = watchdogExecutor;
        if (w != null) {
            w.shutdownNow();
        }

        Listener l = listener;
        listener = null;
        if (l != null) {
            l.onFinished(snapshot, wasCancelled);
        }
    }

    /**
     * The default candidate list embedded in the app: covers Akamai /24s that
     * {@link TunnelManager#makeCdnFrontingDialOverrides} already hardcodes plus
     * a broader anycast sweep.
     */
    public static List<String> getDefaultCandidates() {
        return new ArrayList<>(Arrays.asList(DEFAULT_CANDIDATES));
    }

    /**
     * Larger sweep: the default list plus a programmatic sample across the
     * same Akamai /22-granularity ranges, capped at {@link #AGGRESSIVE_CAP} IPs.
     */
    public static List<String> getAggressiveCandidates() {
        LinkedHashSet<String> merged = new LinkedHashSet<>(Arrays.asList(DEFAULT_CANDIDATES));
        addRangeSample(merged, 23, 0, 16, 1);   // 23.0.0.0/12: 16 /16s, dense sweep
        addRangeSample(merged, 104, 64, 64, 8); // 104.64.0.0/10: 64 /16s, sparser
        addRangeSample(merged, 184, 24, 8, 1);  // 184.24.0.0/13: 8 /16s
        addRangeSample(merged, 2, 16, 8, 1);    // 2.16.0.0/13: 8 /16s
        ArrayList<String> out = new ArrayList<>(merged);
        if (out.size() > AGGRESSIVE_CAP) {
            return new ArrayList<>(out.subList(0, AGGRESSIVE_CAP));
        }
        return out;
    }

    private static final int AGGRESSIVE_CAP = 400;

    private static void addRangeSample(LinkedHashSet<String> target,
                                       int firstOctet, int secondStart,
                                       int secondCount, int secondStep) {
        // Walk the requested /16s within the range and sample one IP per /22 region:
        // third-octet stride of 32 covers ~8 third-octet values per /16, while a fixed
        // host octet keeps results stable across builds.
        for (int i = 0; i < secondCount; i++) {
            int b = secondStart + i * secondStep;
            if (b > 255) {
                break;
            }
            for (int c = 4; c < 256; c += 32) {
                target.add(firstOctet + "." + b + "." + c + ".10");
            }
        }
    }

    private static final String[] DEFAULT_CANDIDATES = new String[] {
            "23.215.0.203", "23.215.0.206", "23.215.0.20", "23.215.0.66",
            "23.215.0.130", "23.215.0.142", "23.215.0.170", "23.215.0.190",
            "23.215.0.220", "23.215.0.245",
            "23.212.250.78", "23.212.250.91", "23.212.250.10", "23.212.250.40",
            "23.212.250.110", "23.212.250.140", "23.212.250.170", "23.212.250.200",
            "23.212.250.230", "23.212.250.250",
            "23.12.147.13", "23.12.147.29", "23.12.147.40", "23.12.147.60",
            "23.12.147.85", "23.12.147.110", "23.12.147.140", "23.12.147.170",
            "23.12.147.200", "23.12.147.230",
            "23.73.207.8", "23.73.207.15", "23.73.207.30", "23.73.207.55",
            "23.73.207.80", "23.73.207.110", "23.73.207.140", "23.73.207.170",
            "23.73.207.200", "23.73.207.230",
            "92.123.102.43", "92.123.102.10", "92.123.102.70", "92.123.102.110",
            "92.123.102.150", "92.123.102.190", "92.123.102.220", "92.123.102.250",
            "23.0.20.10", "23.0.40.20", "23.0.60.30", "23.0.80.40",
            "23.0.100.50", "23.0.140.60", "23.0.180.70", "23.0.220.80",
            "23.32.100.10", "23.32.150.20", "23.32.200.30", "23.32.250.40",
            "23.64.100.10", "23.64.150.20", "23.64.200.30", "23.64.250.40",
            "23.72.50.10", "23.72.100.20", "23.72.150.30", "23.72.200.40",
            "23.192.100.10", "23.192.150.20", "23.192.200.30", "23.192.250.40",
            "23.215.10.10", "23.215.20.20", "23.215.30.30", "23.215.40.40",
            "23.215.50.50", "23.215.60.60", "23.215.80.80", "23.215.100.100",
            "23.215.130.130", "23.215.160.160",
            "95.100.100.10", "95.100.150.20", "95.100.200.30", "95.100.250.40",
            "96.6.50.10", "96.6.100.20", "96.6.150.30", "96.6.200.40",
            "96.16.50.10", "96.16.100.20", "96.16.150.30", "96.16.200.40",
            "104.64.100.10", "104.64.150.20", "104.64.200.30", "104.64.250.40",
            "104.72.100.10", "104.72.150.20", "104.72.200.30", "104.72.250.40",
            "104.80.100.10", "104.80.150.20", "104.80.200.30", "104.80.250.40",
            "104.96.100.10", "104.96.150.20", "104.96.200.30", "104.96.250.40",
            "104.112.100.10", "104.112.150.20", "104.112.200.30", "104.112.250.40",
            "104.117.100.10", "104.117.150.20", "104.117.200.30", "104.117.250.40",
            "184.24.100.10", "184.24.150.20", "184.24.200.30", "184.24.250.40",
            "184.27.100.10", "184.27.150.20", "184.27.200.30", "184.27.250.40",
            "184.30.100.10", "184.30.150.20", "184.30.200.30", "184.30.250.40",
            "184.50.100.10", "184.50.150.20", "184.50.200.30", "184.50.250.40",
            "2.16.100.10", "2.16.150.20", "2.16.200.30", "2.16.250.40",
            "2.20.100.10", "2.20.150.20", "2.20.200.30", "2.20.250.40",
            "2.21.100.10", "2.21.150.20", "2.21.200.30", "2.21.250.40",
            "2.22.100.10", "2.22.150.20", "2.22.200.30", "2.22.250.40",
    };
}
