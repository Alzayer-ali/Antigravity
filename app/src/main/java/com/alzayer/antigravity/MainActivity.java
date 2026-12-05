package com.alzayer.antigravity;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Message;
import android.view.View;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

/**
 * Main activity hosting the hardened WebView bound exclusively to the local 127.0.0.1 engine.
 */
public final class MainActivity extends AppCompatActivity {
    private WebView webView;
    private View statusOverlay;
    private ProgressBar progressBar;
    private TextView statusText;
    private TextView statusDetail;

    private HardenedWebViewClient webViewClient;
    private SecureAndroidBridge bridge;
    private EngineService engineService;
    private boolean serviceBound = false;

    private final ServiceConnection serviceConnection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder service) {
            EngineService.LocalBinder binder = (EngineService.LocalBinder) service;
            engineService = binder.getService();
            serviceBound = true;
            engineService.setCallback(new EngineService.StateCallback() {
                @Override
                public void onStatusChanged(String status, String detail) {
                    runOnUiThread(() -> showOverlay(true, status, detail));
                }

                @Override
                public void onReady(int port, String url) {
                    runOnUiThread(() -> loadEngineUrl(port, url));
                }

                @Override
                public void onError(String error) {
                    runOnUiThread(() -> showOverlay(false, getString(R.string.status_error), error));
                }
            });
            engineService.startEngineIfNeeded();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            serviceBound = false;
            engineService = null;
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        webView = findViewById(R.id.webview);
        statusOverlay = findViewById(R.id.status_overlay);
        progressBar = findViewById(R.id.progress_bar);
        statusText = findViewById(R.id.status_text);
        statusDetail = findViewById(R.id.status_detail);

        Button btnLogs = findViewById(R.id.btn_logs);
        Button btnRestart = findViewById(R.id.btn_restart);
        btnLogs.setOnClickListener(v -> showLogsDialog());
        btnRestart.setOnClickListener(v -> {
            if (engineService != null) {
                showOverlay(true, getString(R.string.status_starting_engine), "Restarting…");
                engineService.restartEngine();
            }
        });

        setupHardenedWebView();
        startAndBindEngineService();
    }

    private void setupHardenedWebView() {
        webView.setBackgroundColor(0xFF0B0F17);
        HardenedWebViewFactory.configure(webView);
        webViewClient = new HardenedWebViewClient(this, -1);
        webView.setWebViewClient(webViewClient);

        // Route window.open() popups (e.g., Google OAuth) strictly to Chrome Custom Tabs.
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onConsoleMessage(android.webkit.ConsoleMessage consoleMessage) {
                if (consoleMessage != null) {
                    LogBuffer.append("WebView", consoleMessage.messageLevel() + ": " + consoleMessage.message());
                }
                return super.onConsoleMessage(consoleMessage);
            }

            @Override
            public boolean onCreateWindow(WebView view, boolean isDialog, boolean isUserGesture, Message resultMsg) {
                WebView transport = new WebView(MainActivity.this);
                transport.setWebViewClient(new WebViewClient() {
                    @Override
                    public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest request) {
                        Uri uri = request != null ? request.getUrl() : null;
                        OAuthRouter.openInExternalBrowser(MainActivity.this, uri);
                        v.destroy();
                        return true;
                    }
                });
                WebView.WebViewTransport webViewTransport = (WebView.WebViewTransport) resultMsg.obj;
                webViewTransport.setWebView(transport);
                resultMsg.sendToTarget();
                return true;
            }
        });

        bridge = new SecureAndroidBridge(this, () ->
                engineService != null ? engineService.getStatusSummary() : "disconnected");
        webView.addJavascriptInterface(bridge, bridge.getInterfaceName());
    }

    private void startAndBindEngineService() {
        Intent serviceIntent = new Intent(this, EngineService.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(serviceIntent);
        } else {
            startService(serviceIntent);
        }
        bindService(serviceIntent, serviceConnection, Context.BIND_AUTO_CREATE);
    }

    private void loadEngineUrl(int port, String url) {
        webViewClient.setEnginePort(port);
        statusOverlay.setVisibility(View.GONE);
        webView.setVisibility(View.VISIBLE);
        webView.loadUrl(url);
    }

    private void showOverlay(boolean loading, String title, String detail) {
        statusOverlay.setVisibility(View.VISIBLE);
        webView.setVisibility(View.GONE);
        progressBar.setVisibility(loading ? View.VISIBLE : View.GONE);
        statusText.setText(title);
        statusDetail.setText(detail != null ? detail : "");
    }

    private void showLogsDialog() {
        String logs = LogBuffer.dump();
        if (logs.isEmpty()) {
            logs = "(no logs yet)";
        }
        final String finalLogs = logs;
        new AlertDialog.Builder(this)
                .setTitle("Sanitized Engine Logs")
                .setMessage(finalLogs)
                .setPositiveButton("Copy", (d, w) -> {
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("Antigravity Logs", finalLogs));
                        Toast.makeText(this, "Logs copied", Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.getVisibility() == View.VISIBLE && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        if (serviceBound) {
            if (engineService != null) {
                engineService.setCallback(null);
            }
            unbindService(serviceConnection);
            serviceBound = false;
        }
        if (webView != null) {
            webView.destroy();
        }
        super.onDestroy();
    }
}
