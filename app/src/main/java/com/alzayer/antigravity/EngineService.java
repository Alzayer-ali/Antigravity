package com.alzayer.antigravity;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.IBinder;

import androidx.core.app.NotificationCompat;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Foreground service hosting the isolated local Antigravity engine on 127.0.0.1.
 */
public final class EngineService extends Service {
    public static final String ACTION_STOP = "com.alzayer.antigravity.ACTION_STOP";
    private static final String CHANNEL_ID = "antigravity_engine_channel";
    private static final int NOTIFICATION_ID = 1001;

    public interface StateCallback {
        void onStatusChanged(String status, String detail);
        void onReady(int port, String url);
        void onError(String error);
    }

    public final class LocalBinder extends Binder {
        public EngineService getService() {
            return EngineService.this;
        }
    }

    private final IBinder binder = new LocalBinder();
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private volatile EngineProcessManager processManager;
    private volatile StateCallback callback;
    private volatile int readyPort = -1;
    private volatile String readyUrl = null;
    private volatile String currentStatus = "Idle";

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
        startForeground(NOTIFICATION_ID, buildNotification());
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopEngine();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        startEngineIfNeeded();
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }

    @Override
    public void onDestroy() {
        stopEngine();
        executor.shutdownNow();
        super.onDestroy();
    }

    public void setCallback(StateCallback callback) {
        this.callback = callback;
        if (callback != null && readyPort > 0 && readyUrl != null
                && processManager != null && processManager.isRunning()) {
            callback.onReady(readyPort, readyUrl);
        }
    }

    public String getStatusSummary() {
        return currentStatus + (readyPort > 0 ? " (127.0.0.1:" + readyPort + ")" : "");
    }

    public void restartEngine() {
        executor.execute(() -> {
            stopEngineInternal();
            startEngineInternal();
        });
    }

    public void startEngineIfNeeded() {
        executor.execute(() -> {
            if (processManager != null && processManager.isRunning()) {
                return;
            }
            startEngineInternal();
        });
    }

    public void stopEngine() {
        executor.execute(this::stopEngineInternal);
    }

    private void stopEngineInternal() {
        readyPort = -1;
        readyUrl = null;
        currentStatus = "Stopped";
        if (processManager != null) {
            processManager.stop();
            processManager = null;
        }
    }

    private void startEngineInternal() {
        try {
            currentStatus = "Installing runtime";
            notifyStatus(getString(R.string.status_initializing), "Verifying official runtime assets…");
            RuntimeInstaller.RuntimePaths paths = RuntimeInstaller.ensureInstalled(this);

            currentStatus = "Starting engine";
            notifyStatus(getString(R.string.status_starting_engine), "Antigravity " + paths.antigravityVersion);

            EngineProcessManager manager = new EngineProcessManager(paths, new EngineProcessManager.Listener() {
                @Override
                public void onEngineReady(int port, String baseUrl) {
                    readyPort = port;
                    readyUrl = baseUrl;
                    currentStatus = "Running";
                    StateCallback cb = callback;
                    if (cb != null) {
                        cb.onReady(port, baseUrl);
                    }
                }

                @Override
                public void onOAuthUrlDetected(Uri oauthUri) {
                    OAuthRouter.openInExternalBrowser(EngineService.this, oauthUri);
                }

                @Override
                public void onEngineStopped(String reason) {
                    readyPort = -1;
                    readyUrl = null;
                    currentStatus = "Error";
                    StateCallback cb = callback;
                    if (cb != null) {
                        cb.onError(reason);
                    }
                }
            });
            processManager = manager;
            manager.start();
        } catch (Exception e) {
            currentStatus = "Error";
            LogBuffer.append("EngineService", "Startup failed: " + e.getMessage());
            StateCallback cb = callback;
            if (cb != null) {
                cb.onError(e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName());
            }
        }
    }

    private void notifyStatus(String status, String detail) {
        StateCallback cb = callback;
        if (cb != null) {
            cb.onStatusChanged(status, detail);
        }
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.notification_channel_name),
                    NotificationManager.IMPORTANCE_LOW
            );
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) {
                nm.createNotificationChannel(channel);
            }
        }
    }

    private Notification buildNotification() {
        Intent openIntent = new Intent(this, MainActivity.class);
        int flags = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M
                ? PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT
                : PendingIntent.FLAG_UPDATE_CURRENT;
        PendingIntent openPending = PendingIntent.getActivity(this, 0, openIntent, flags);

        Intent stopIntent = new Intent(this, EngineService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPending = PendingIntent.getService(this, 1, stopIntent, flags);

        return new NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setContentTitle(getString(R.string.notification_title))
                .setContentText(getString(R.string.notification_text))
                .setOngoing(true)
                .setContentIntent(openPending)
                .addAction(0, getString(R.string.notification_action_stop), stopPending)
                .build();
    }
}
