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

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.psiphon3.R;

import net.grandcentrix.tray.AppPreferences;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

/**
 * Activity hosting the edge-IP scanner UI. Scans a curated list of Akamai edge
 * IPs, displays sorted latency results in a RecyclerView, and lets the user
 * one-tap-apply the fastest results to the existing
 * {@code cdnFrontingCustomIpListPreference} key that {@link TunnelManager} reads.
 */
public class CdnEdgeScannerActivity extends LocalizedActivities.AppCompatActivity {

    // Mirror of TunnelManager.MAX_CUSTOM_CDN_FRONTING_IP_ADDRESSES (private in that class).
    // Keep in sync if upstream ever raises the cap.
    private static final int MAX_CUSTOM_CDN_FRONTING_IP_ADDRESSES = 32;
    private static final int APPLY_TOP_N = 10;

    private static final String SCANNER_PREFS_NAME = "cdnEdgeScannerPrefs";
    private static final String KEY_LAST_RESULTS = "cdnEdgeScannerLastResults";

    private CheckBox aggressiveCheckbox;
    private Button startButton;
    private Button applyButton;
    private Button shareButton;
    private Button importButton;
    private ProgressBar progressBar;
    private TextView progressText;
    private TextView bestText;
    private RecyclerView resultsList;

    private ResultsAdapter adapter;
    private final ArrayList<CdnEdgeScanner.Result> currentResults = new ArrayList<>();

    @Nullable private CdnEdgeScanner scanner;
    @Nullable private ScannerListener activeListener;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_cdn_edge_scanner);
        if (getSupportActionBar() != null) {
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
        }

        aggressiveCheckbox = findViewById(R.id.cdn_edge_scanner_aggressive);
        startButton = findViewById(R.id.cdn_edge_scanner_start_button);
        applyButton = findViewById(R.id.cdn_edge_scanner_apply_button);
        shareButton = findViewById(R.id.cdn_edge_scanner_share_button);
        importButton = findViewById(R.id.cdn_edge_scanner_import_button);
        progressBar = findViewById(R.id.cdn_edge_scanner_progress_bar);
        progressText = findViewById(R.id.cdn_edge_scanner_progress_text);
        bestText = findViewById(R.id.cdn_edge_scanner_best_text);
        resultsList = findViewById(R.id.cdn_edge_scanner_results);

        adapter = new ResultsAdapter(this::copyIpToClipboard);
        if (resultsList != null) {
            resultsList.setLayoutManager(new LinearLayoutManager(this));
            resultsList.setAdapter(adapter);
        }

        loadPersistedResults();
        renderIdleState();

        if (startButton != null) {
            startButton.setOnClickListener(v -> {
                if (scanner != null && scanner.isRunning()) {
                    scanner.cancel();
                } else {
                    startScan();
                }
            });
        }
        if (applyButton != null) {
            applyButton.setOnClickListener(v -> applyTopResults());
        }
        if (shareButton != null) {
            shareButton.setOnClickListener(v -> shareTopResults());
        }
        if (importButton != null) {
            importButton.setOnClickListener(v -> showImportDialog());
        }
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            onBackPressed();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    @Override
    protected void onDestroy() {
        // Cancel any in-flight scan first so its callbacks don't try to touch
        // the activity after we've released its references.
        if (scanner != null) {
            scanner.cancel();
            scanner = null;
        }
        activeListener = null;
        super.onDestroy();
    }

    // --- Scan lifecycle -----------------------------------------------------

    private void startScan() {
        List<String> candidates = aggressiveCheckbox != null && aggressiveCheckbox.isChecked()
                ? CdnEdgeScanner.getAggressiveCandidates()
                : CdnEdgeScanner.getDefaultCandidates();

        currentResults.clear();
        adapter.setResults(Collections.emptyList());

        if (progressBar != null) {
            progressBar.setMax(Math.max(1, candidates.size()));
            progressBar.setProgress(0);
        }
        if (progressText != null) {
            progressText.setText(getString(R.string.cdn_edge_scanner_progress, 0, candidates.size()));
        }
        if (bestText != null) {
            bestText.setText(R.string.cdn_edge_scanner_best_empty);
        }
        if (startButton != null) {
            startButton.setText(R.string.cdn_edge_scanner_stop);
        }
        setControlsEnabledForScanning(true);

        ScannerListener listener = new ScannerListener(this);
        activeListener = listener;
        scanner = new CdnEdgeScanner(getApplicationContext());
        scanner.start(candidates, listener);
    }

    private void setControlsEnabledForScanning(boolean scanning) {
        if (aggressiveCheckbox != null) {
            aggressiveCheckbox.setEnabled(!scanning);
        }
        if (applyButton != null) {
            applyButton.setEnabled(!scanning);
        }
        if (shareButton != null) {
            shareButton.setEnabled(!scanning);
        }
        if (importButton != null) {
            importButton.setEnabled(!scanning);
        }
    }

    private void renderIdleState() {
        if (startButton != null) {
            startButton.setText(R.string.cdn_edge_scanner_start);
        }
        setControlsEnabledForScanning(false);
        if (progressBar != null) {
            progressBar.setProgress(currentResults.size());
            progressBar.setMax(Math.max(1, currentResults.size()));
        }
        if (progressText != null) {
            if (currentResults.isEmpty()) {
                progressText.setText(getString(R.string.cdn_edge_scanner_progress, 0, 0));
            } else {
                progressText.setText(getString(R.string.cdn_edge_scanner_progress,
                        currentResults.size(), currentResults.size()));
            }
        }
        CdnEdgeScanner.Result best = firstOk(currentResults);
        if (bestText != null) {
            if (best != null) {
                bestText.setText(getString(R.string.cdn_edge_scanner_best,
                        best.ipAddress, best.latencyMillis));
            } else {
                bestText.setText("");
            }
        }
        adapter.setResults(currentResults);
    }

    // --- Listener bridge (delivered on the main thread) ---------------------

    private void onScanProgress(int scanned, int total, @Nullable CdnEdgeScanner.Result best) {
        if (progressBar != null) {
            progressBar.setMax(Math.max(1, total));
            progressBar.setProgress(scanned);
        }
        if (progressText != null) {
            progressText.setText(getString(R.string.cdn_edge_scanner_progress, scanned, total));
        }
        if (bestText != null) {
            if (best != null) {
                bestText.setText(getString(R.string.cdn_edge_scanner_best,
                        best.ipAddress, best.latencyMillis));
            } else {
                bestText.setText(R.string.cdn_edge_scanner_best_empty);
            }
        }
    }

    private void onScanResult(@NonNull CdnEdgeScanner.Result result) {
        // Maintain a continuously-sorted view as results stream in.
        currentResults.add(result);
        Collections.sort(currentResults,
                (a, b) -> Long.compare(a.latencyMillis, b.latencyMillis));
        adapter.setResults(currentResults);
    }

    private void onScanFinished(@NonNull List<CdnEdgeScanner.Result> sortedResults, boolean cancelled) {
        currentResults.clear();
        currentResults.addAll(sortedResults);
        adapter.setResults(currentResults);
        persistResults(currentResults);

        int ok = 0, failed = 0;
        for (CdnEdgeScanner.Result r : sortedResults) {
            if (r.ok) ok++; else failed++;
        }
        if (cancelled) {
            Toast.makeText(this, R.string.cdn_edge_scanner_cancelled, Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this,
                    getString(R.string.cdn_edge_scanner_done, ok, failed),
                    Toast.LENGTH_SHORT).show();
        }
        scanner = null;
        activeListener = null;
        renderIdleState();
    }

    // --- Apply / share / import --------------------------------------------

    private List<String> collectTopOkIps() {
        ArrayList<String> ips = new ArrayList<>();
        for (CdnEdgeScanner.Result r : currentResults) {
            if (r.ok && CdnEdgeScanner.isValidIPv4Address(r.ipAddress)) {
                ips.add(r.ipAddress);
                if (ips.size() >= APPLY_TOP_N) {
                    break;
                }
            }
        }
        return ips;
    }

    private void applyTopResults() {
        List<String> newIps = collectTopOkIps();
        if (newIps.isEmpty()) {
            Toast.makeText(this, R.string.cdn_edge_scanner_nothing_to_apply, Toast.LENGTH_SHORT).show();
            return;
        }
        int applied = mergeAndWriteCustomIpList(newIps, true);
        Toast.makeText(this,
                getString(R.string.cdn_edge_scanner_applied, applied),
                Toast.LENGTH_LONG).show();
    }

    private void shareTopResults() {
        List<String> ips = collectTopOkIps();
        if (ips.isEmpty()) {
            Toast.makeText(this, R.string.cdn_edge_scanner_nothing_to_share, Toast.LENGTH_SHORT).show();
            return;
        }
        String date = new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date());
        String body = getString(R.string.cdn_edge_scanner_share_body, date, joinIps(ips));
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("text/plain");
        send.putExtra(Intent.EXTRA_SUBJECT, getString(R.string.cdn_edge_scanner_share_subject));
        send.putExtra(Intent.EXTRA_TEXT, body);
        try {
            startActivity(Intent.createChooser(send, getString(R.string.cdn_edge_scanner_share)));
        } catch (android.content.ActivityNotFoundException ignored) {
            // No share targets available.
        }
    }

    private void showImportDialog() {
        final EditText edit = new EditText(this);
        edit.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        edit.setMinLines(3);
        edit.setHint(R.string.cdn_edge_scanner_import_dialog_hint);

        String clip = readClipboardText();
        if (clip != null && !CdnEdgeScanner.extractIpv4s(clip).isEmpty()) {
            edit.setText(clip);
            edit.setSelection(edit.length());
        }

        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        android.widget.FrameLayout container = new android.widget.FrameLayout(this);
        container.setPadding(pad, 0, pad, 0);
        container.addView(edit, new android.widget.FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        new AlertDialog.Builder(this)
                .setTitle(R.string.cdn_edge_scanner_import_dialog_title)
                .setView(container)
                .setPositiveButton(android.R.string.ok, (dialog, which) -> {
                    List<String> parsed = CdnEdgeScanner.extractIpv4s(edit.getText().toString());
                    if (parsed.isEmpty()) {
                        Toast.makeText(this, R.string.cdn_edge_scanner_no_valid_ips,
                                Toast.LENGTH_SHORT).show();
                        return;
                    }
                    int merged = mergeAndWriteCustomIpList(parsed, true);
                    Toast.makeText(this,
                            getString(R.string.cdn_edge_scanner_imported, merged),
                            Toast.LENGTH_LONG).show();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    @Nullable
    private String readClipboardText() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null || !cm.hasPrimaryClip()) {
                return null;
            }
            ClipData clip = cm.getPrimaryClip();
            if (clip == null || clip.getItemCount() == 0) {
                return null;
            }
            CharSequence text = clip.getItemAt(0).coerceToText(this);
            return text == null ? null : text.toString();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private void copyIpToClipboard(String ip) {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("ip", ip));
            }
        } catch (Throwable ignored) {
            // Clipboard unavailable; the toast still confirms intent succinctly.
        }
        Toast.makeText(this, getString(R.string.cdn_edge_scanner_copied, ip),
                Toast.LENGTH_SHORT).show();
    }

    /**
     * Merges the supplied IPs into the existing custom-IP list preference,
     * applying the same dedupe / IPv4-only / cap-at-{@value #MAX_CUSTOM_CDN_FRONTING_IP_ADDRESSES}
     * rules that {@link TunnelManager} uses when parsing the list.
     *
     * @param newIps    new IPs that should appear FIRST so the tunnel tries
     *                  them with the lowest {@code edge-custom-N} index.
     * @param newFirst  when true, new IPs are prepended; existing entries that
     *                  collide are kept in their new position.
     * @return the size of the merged list actually written back.
     */
    private int mergeAndWriteCustomIpList(List<String> newIps, boolean newFirst) {
        AppPreferences mp = new AppPreferences(getApplicationContext());
        String existing = mp.getString(getString(R.string.cdnFrontingCustomIpListPreference), "");
        List<String> existingParsed = parseCustomIpList(existing);

        LinkedHashSet<String> merged = new LinkedHashSet<>();
        if (newFirst) {
            for (String ip : newIps) {
                if (CdnEdgeScanner.isValidIPv4Address(ip)) {
                    merged.add(ip);
                }
            }
            for (String ip : existingParsed) {
                merged.add(ip);
            }
        } else {
            for (String ip : existingParsed) {
                merged.add(ip);
            }
            for (String ip : newIps) {
                if (CdnEdgeScanner.isValidIPv4Address(ip)) {
                    merged.add(ip);
                }
            }
        }

        ArrayList<String> capped = new ArrayList<>(merged);
        if (capped.size() > MAX_CUSTOM_CDN_FRONTING_IP_ADDRESSES) {
            capped = new ArrayList<>(capped.subList(0, MAX_CUSTOM_CDN_FRONTING_IP_ADDRESSES));
        }

        mp.put(getString(R.string.cdnFrontingCustomIpListPreference), joinIps(capped));
        return capped.size();
    }

    /**
     * Mirror of {@code TunnelManager.parseCdnFrontingCustomIpList} semantics:
     * split on {@code [\s,;]+}, dedupe, IPv4-only, capped at the upstream max.
     */
    private static List<String> parseCustomIpList(String customIpList) {
        ArrayList<String> ipAddresses = new ArrayList<>();
        if (customIpList == null || customIpList.isEmpty()) {
            return ipAddresses;
        }
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        for (String entry : customIpList.split("[\\s,;]+")) {
            String ip = entry.trim();
            if (ip.isEmpty() || !CdnEdgeScanner.isValidIPv4Address(ip)) {
                continue;
            }
            if (seen.add(ip)) {
                ipAddresses.add(ip);
                if (ipAddresses.size() >= MAX_CUSTOM_CDN_FRONTING_IP_ADDRESSES) {
                    break;
                }
            }
        }
        return ipAddresses;
    }

    private static String joinIps(List<String> ips) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ips.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(ips.get(i));
        }
        return sb.toString();
    }

    @Nullable
    private static CdnEdgeScanner.Result firstOk(List<CdnEdgeScanner.Result> results) {
        for (CdnEdgeScanner.Result r : results) {
            if (r.ok) {
                return r;
            }
        }
        return null;
    }

    // --- Persistence --------------------------------------------------------

    private SharedPreferences scannerPrefs() {
        return getSharedPreferences(SCANNER_PREFS_NAME, Context.MODE_PRIVATE);
    }

    private void loadPersistedResults() {
        String raw = scannerPrefs().getString(KEY_LAST_RESULTS, "");
        if (raw == null || raw.isEmpty()) {
            return;
        }
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                String ip = o.optString("ip", "");
                if (!CdnEdgeScanner.isValidIPv4Address(ip)) continue;
                boolean ok = o.optBoolean("ok", false);
                long latency = o.optLong("latency", Long.MAX_VALUE);
                currentResults.add(new CdnEdgeScanner.Result(
                        ip, ok ? latency : Long.MAX_VALUE, ok, ok ? null : "stored"));
            }
        } catch (JSONException ignored) {
            // Corrupt prefs payload — ignore and start fresh.
        }
    }

    private void persistResults(List<CdnEdgeScanner.Result> results) {
        try {
            JSONArray arr = new JSONArray();
            for (CdnEdgeScanner.Result r : results) {
                JSONObject o = new JSONObject();
                o.put("ip", r.ipAddress);
                o.put("ok", r.ok);
                o.put("latency", r.latencyMillis);
                arr.put(o);
            }
            scannerPrefs().edit().putString(KEY_LAST_RESULTS, arr.toString()).apply();
        } catch (JSONException ignored) {
            // If serialization fails the next launch just starts empty.
        }
    }

    // --- Listener that holds only a weak hook to the activity --------------

    private static final class ScannerListener implements CdnEdgeScanner.Listener {
        private final java.lang.ref.WeakReference<CdnEdgeScannerActivity> activityRef;

        ScannerListener(CdnEdgeScannerActivity activity) {
            this.activityRef = new java.lang.ref.WeakReference<>(activity);
        }

        @Nullable
        private CdnEdgeScannerActivity get() {
            CdnEdgeScannerActivity a = activityRef.get();
            if (a == null || a.isFinishing()) {
                return null;
            }
            // Skip late callbacks that arrive after a fresh scan has replaced
            // the listener (or after onDestroy cleared it) — this would
            // otherwise clobber the current state.
            return a.activeListener == this ? a : null;
        }

        @Override
        public void onProgress(int scanned, int total, CdnEdgeScanner.Result best) {
            CdnEdgeScannerActivity a = get();
            if (a != null) {
                a.onScanProgress(scanned, total, best);
            }
        }

        @Override
        public void onResult(@NonNull CdnEdgeScanner.Result result) {
            CdnEdgeScannerActivity a = get();
            if (a != null) {
                a.onScanResult(result);
            }
        }

        @Override
        public void onFinished(@NonNull List<CdnEdgeScanner.Result> sortedResults, boolean cancelled) {
            CdnEdgeScannerActivity a = get();
            if (a != null) {
                a.onScanFinished(sortedResults, cancelled);
            }
        }
    }

    // --- RecyclerView adapter ----------------------------------------------

    private static final class ResultsAdapter extends RecyclerView.Adapter<ResultViewHolder> {
        interface OnIpClick { void onIpClick(String ip); }

        private final OnIpClick clickHandler;
        private final ArrayList<CdnEdgeScanner.Result> items = new ArrayList<>();

        ResultsAdapter(OnIpClick clickHandler) {
            this.clickHandler = clickHandler;
            setHasStableIds(true);
        }

        void setResults(List<CdnEdgeScanner.Result> results) {
            items.clear();
            if (results != null) {
                items.addAll(results);
            }
            notifyDataSetChanged();
        }

        @Override
        public long getItemId(int position) {
            return items.get(position).ipAddress.hashCode();
        }

        @NonNull
        @Override
        public ResultViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext())
                    .inflate(R.layout.item_cdn_edge_result, parent, false);
            return new ResultViewHolder(v);
        }

        @Override
        public void onBindViewHolder(@NonNull ResultViewHolder holder, int position) {
            CdnEdgeScanner.Result r = items.get(position);
            holder.bind(r, clickHandler);
        }

        @Override
        public int getItemCount() {
            return items.size();
        }
    }

    static final class ResultViewHolder extends RecyclerView.ViewHolder {
        private final ImageView icon;
        private final TextView ip;
        private final TextView latency;

        ResultViewHolder(View itemView) {
            super(itemView);
            icon = itemView.findViewById(R.id.cdn_edge_result_icon);
            ip = itemView.findViewById(R.id.cdn_edge_result_ip);
            latency = itemView.findViewById(R.id.cdn_edge_result_latency);
        }

        void bind(final CdnEdgeScanner.Result r, final ResultsAdapter.OnIpClick handler) {
            if (ip != null) {
                ip.setText(r.ipAddress);
            }
            if (latency != null) {
                if (r.ok) {
                    latency.setText(latency.getContext().getString(
                            R.string.cdn_edge_scanner_result_ms, r.latencyMillis));
                } else {
                    latency.setText(R.string.cdn_edge_scanner_result_failed);
                }
            }
            if (icon != null) {
                icon.setImageResource(r.ok
                        ? R.drawable.ic_cdn_edge_ok
                        : R.drawable.ic_cdn_edge_fail);
            }
            itemView.setOnClickListener(v -> {
                if (handler != null) {
                    handler.onIpClick(r.ipAddress);
                }
            });
        }
    }
}
