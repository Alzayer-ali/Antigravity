package com.alzayer.antigravity;

import android.net.Uri;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Manages the local Google Antigravity language_server process strictly on 127.0.0.1.
 * Launches the official ARM64 binary using the official Debian ARM64 glibc loader.
 */
public final class EngineProcessManager {
    private static final String TAG = "EngineProcess";
    private static final Pattern OAUTH_URL_PATTERN = Pattern.compile("(https://accounts\\.google\\.com/[^\\s\"'<>]+)");

    public interface Listener {
        void onEngineReady(int port, String baseUrl);
        void onOAuthUrlDetected(Uri oauthUri);
        void onEngineStopped(String reason);
    }

    private final RuntimeInstaller.RuntimePaths paths;
    private final Listener listener;
    private volatile Process process;
    private volatile int activePort = -1;
    private volatile boolean stopping = false;

    public EngineProcessManager(RuntimeInstaller.RuntimePaths paths, Listener listener) {
        this.paths = paths;
        this.listener = listener;
    }

    public int getActivePort() {
        return activePort;
    }

    public boolean isRunning() {
        Process p = process;
        return p != null && p.isAlive();
    }

    public synchronized void start() throws IOException {
        stop();
        stopping = false;

        int port = allocateLoopbackPort();
        activePort = port;
        String csrfToken = java.util.UUID.randomUUID().toString();

        File tmpDir = new File(paths.rootDir, "tmp");
        if (!tmpDir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            tmpDir.mkdirs();
        }

        List<String> cmd = new ArrayList<>();
        cmd.add(paths.ldLinux.getAbsolutePath());
        cmd.add("--library-path");
        cmd.add(paths.glibcDir.getAbsolutePath());
        cmd.add(paths.languageServer.getAbsolutePath());
        cmd.add("--standalone");
        cmd.add("--override_ide_name");
        cmd.add("antigravity");
        cmd.add("--subclient_type");
        cmd.add("hub");
        cmd.add("--override_ide_version");
        cmd.add(paths.antigravityVersion);
        cmd.add("--http_server_port");
        cmd.add(String.valueOf(port));
        cmd.add("--csrf_token");
        cmd.add(csrfToken);
        cmd.add("--app_data_dir");
        cmd.add("antigravity");

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.directory(paths.homeDir);
        pb.redirectErrorStream(true);

        Map<String, String> env = pb.environment();
        env.remove("LD_PRELOAD");
        env.put("HOME", paths.homeDir.getAbsolutePath());
        env.put("TMPDIR", tmpDir.getAbsolutePath());
        env.put("SSL_CERT_FILE", paths.caCerts.getAbsolutePath());
        env.put("LD_LIBRARY_PATH", paths.glibcDir.getAbsolutePath());
        env.put("GLIBC_TUNABLES", "glibc.pthread.rseq=0");
        env.put("LANG", "C.UTF-8");

        LogBuffer.append(TAG, "Starting language_server on 127.0.0.1:" + port);
        Process p = pb.start();
        process = p;

        // Close stdin immediately: language_server reads optional startup metadata
        // from stdin until EOF before starting its local listener.
        try {
            p.getOutputStream().close();
        } catch (IOException ignored) {
        }

        Thread logReader = new Thread(() -> readProcessOutput(p), "agy-log-reader");
        logReader.setDaemon(true);
        logReader.start();

        Thread readinessProbe = new Thread(() -> waitForPortReady(p, port, csrfToken), "agy-readiness-probe");
        readinessProbe.setDaemon(true);
        readinessProbe.start();
    }

    public synchronized void stop() {
        stopping = true;
        Process p = process;
        process = null;
        activePort = -1;
        if (p != null) {
            p.destroy();
            try {
                if (!p.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) {
                    p.destroyForcibly();
                }
            } catch (InterruptedException ignored) {
                p.destroyForcibly();
                Thread.currentThread().interrupt();
            }
            LogBuffer.append(TAG, "Stopped language_server.");
        }
    }

    private void readProcessOutput(Process p) {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line;
            while ((line = reader.readLine()) != null) {
                LogBuffer.append(TAG, line);
                Matcher m = OAUTH_URL_PATTERN.matcher(line);
                if (m.find() && listener != null) {
                    listener.onOAuthUrlDetected(Uri.parse(m.group(1)));
                }
            }
        } catch (IOException e) {
            if (!stopping) {
                LogBuffer.append(TAG, "Output stream closed: " + e.getMessage());
            }
        } finally {
            int exitCode = -1;
            try {
                exitCode = p.waitFor();
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            if (!stopping) {
                String msg = "Engine exited with code " + exitCode
                        + (exitCode > 128 ? " (signal " + (exitCode - 128) + ")" : "");
                LogBuffer.append(TAG, msg);
                if (listener != null) {
                    listener.onEngineStopped(msg);
                }
            }
        }
    }

    private void waitForPortReady(Process p, int port, String csrfToken) {
        long deadline = System.currentTimeMillis() + 30_000L;
        while (!stopping && p.isAlive() && System.currentTimeMillis() < deadline) {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress("127.0.0.1", port), 300);
                LogBuffer.append(TAG, "Engine listening on http://127.0.0.1:" + port);
                android.util.Log.i(TAG, "Engine listening on http://127.0.0.1:" + port);
                if (listener != null) {
                    listener.onEngineReady(port, "http://127.0.0.1:" + port + "/#t=" + csrfToken);
                }
                return;
            } catch (IOException ignored) {
                try {
                    Thread.sleep(250);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
        // Only report timeout if the process is still alive; if it exited, readProcessOutput reports the real exit code.
        if (!stopping && p.isAlive() && listener != null) {
            String msg = "Timed out waiting for local engine on 127.0.0.1:" + port;
            LogBuffer.append(TAG, msg);
            listener.onEngineStopped(msg);
        }
    }

    private static int allocateLoopbackPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return socket.getLocalPort();
        }
    }
}
