package com.alzayer.antigravity;

import android.content.Context;
import android.net.Uri;
import android.net.http.SslError;
import android.webkit.SslErrorHandler;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/**
 * Enforces strict loopback origin isolation:
 * - Only allows loading pages from 127.0.0.1 / localhost on the exact active enginePort.
 * - Routes all other URLs (including Google OAuth) to Chrome Custom Tabs via OAuthRouter.
 * - Accepts self-signed TLS ONLY for 127.0.0.1 / localhost on the exact enginePort.
 */
public final class HardenedWebViewClient extends WebViewClient {
    private static final String TAG = "HardenedWebViewClient";

    private final Context context;
    private volatile int enginePort;

    public HardenedWebViewClient(Context context, int enginePort) {
        this.context = context.getApplicationContext();
        this.enginePort = enginePort;
    }

    public void setEnginePort(int enginePort) {
        this.enginePort = enginePort;
    }

    public boolean isLocalEngineUri(Uri uri) {
        if (uri == null || enginePort <= 0) {
            return false;
        }
        String scheme = uri.getScheme();
        if (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) {
            return false;
        }
        String host = uri.getHost();
        boolean isLoopback = "127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host);
        return isLoopback && uri.getPort() == enginePort;
    }

    @Override
    public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
        Uri uri = request != null ? request.getUrl() : null;
        if (isLocalEngineUri(uri)) {
            return false;
        }
        // Route Google OAuth and all external links out of WebView into Chrome Custom Tabs.
        OAuthRouter.openInExternalBrowser(context, uri);
        return true;
    }

    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        if (error != null && error.getUrl() != null) {
            Uri uri = Uri.parse(error.getUrl());
            if (isLocalEngineUri(uri)) {
                handler.proceed();
                return;
            }
        }
        // Never bypass TLS verification for any non-loopback or unexpected port.
        LogBuffer.append(TAG, "Rejected SSL error for non-engine URL");
        handler.cancel();
    }
}
