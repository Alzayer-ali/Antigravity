package com.alzayer.antigravity;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.util.Log;

import androidx.browser.customtabs.CustomTabsIntent;

/**
 * Routes Google OAuth and all external URLs strictly to Chrome Custom Tabs
 * (or the user's external browser) so credentials are never entered inside WebView.
 */
public final class OAuthRouter {
    private static final String TAG = "OAuthRouter";

    private OAuthRouter() {}

    public static boolean isAllowedExternalUri(Uri uri) {
        if (uri == null || uri.getScheme() == null) {
            return false;
        }
        String scheme = uri.getScheme().toLowerCase();
        if ("https".equals(scheme)) {
            return true;
        }
        if ("http".equals(scheme)) {
            String host = uri.getHost();
            return "127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host);
        }
        return false;
    }

    public static void openInExternalBrowser(Context context, Uri uri) {
        if (context == null || !isAllowedExternalUri(uri)) {
            LogBuffer.append(TAG, "Blocked disallowed external URI scheme");
            return;
        }
        try {
            CustomTabsIntent customTabsIntent = new CustomTabsIntent.Builder()
                    .setShowTitle(true)
                    .setUrlBarHidingEnabled(false)
                    .build();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                customTabsIntent.intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            }
            customTabsIntent.launchUrl(context, uri);
            LogBuffer.append(TAG, "Opened external URL via Chrome Custom Tab: " + uri.getHost());
        } catch (Exception e) {
            Log.w(TAG, "CustomTabs unavailable, falling back to system browser", e);
            try {
                Intent fallback = new Intent(Intent.ACTION_VIEW, uri);
                fallback.addCategory(Intent.CATEGORY_BROWSABLE);
                fallback.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(fallback);
            } catch (Exception ex) {
                LogBuffer.append(TAG, "Failed to open external browser: " + ex.getMessage());
            }
        }
    }
}
