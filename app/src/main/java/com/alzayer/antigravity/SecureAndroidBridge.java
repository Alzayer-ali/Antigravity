package com.alzayer.antigravity;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.net.Uri;
import android.webkit.JavascriptInterface;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * Minimal, hardened JavascriptInterface bridge:
 * - Registered under a per-launch random JS object name.
 * - Requires a per-launch 24-byte SecureRandom session token verified via constant-time MessageDigest.isEqual.
 * - Exposes ONLY safe native UI helpers. No shell execution, no OTA updater, no plugin installer.
 */
public final class SecureAndroidBridge {
    private static final String TAG = "SecureAndroidBridge";

    private final Context context;
    private final String interfaceName;
    private final byte[] sessionTokenBytes;
    private final EngineStatusProvider statusProvider;

    public interface EngineStatusProvider {
        String getStatusSummary();
    }

    public SecureAndroidBridge(Context context, EngineStatusProvider statusProvider) {
        this.context = context.getApplicationContext();
        this.statusProvider = statusProvider;
        this.interfaceName = "__agy_clean_" + randomHex(12);
        this.sessionTokenBytes = randomHex(24).getBytes(StandardCharsets.UTF_8);
    }

    public String getInterfaceName() {
        return interfaceName;
    }

    private static String randomHex(int byteCount) {
        byte[] bytes = new byte[byteCount];
        new SecureRandom().nextBytes(bytes);
        StringBuilder sb = new StringBuilder(byteCount * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private boolean isAuthorized(String token) {
        if (token == null || token.isEmpty()) {
            return false;
        }
        byte[] provided = token.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(sessionTokenBytes, provided);
    }

    @JavascriptInterface
    public boolean openExternalUrl(String token, String url) {
        if (!isAuthorized(token) || url == null) {
            return false;
        }
        Uri uri = Uri.parse(url);
        if (!OAuthRouter.isAllowedExternalUri(uri)) {
            LogBuffer.append(TAG, "Blocked disallowed URL from bridge");
            return false;
        }
        OAuthRouter.openInExternalBrowser(context, uri);
        return true;
    }

    @JavascriptInterface
    public boolean copyToClipboard(String token, String text) {
        if (!isAuthorized(token) || text == null) {
            return false;
        }
        ClipboardManager clipboard = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) {
            return false;
        }
        clipboard.setPrimaryClip(ClipData.newPlainText("Antigravity", text));
        return true;
    }

    @JavascriptInterface
    public String getEngineStatus(String token) {
        if (!isAuthorized(token)) {
            return "unauthorized";
        }
        return statusProvider != null ? statusProvider.getStatusSummary() : "unknown";
    }
}
