package com.alzayer.antigravity;

import android.content.Context;
import android.content.res.AssetManager;

import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Safely unpacks official runtime assets bundled by GitHub Actions into app-private filesDir.
 * Protects against ZipSlip traversal, oversized archives, and excessive entry counts.
 */
public final class RuntimeInstaller {
    private static final String TAG = "RuntimeInstaller";
    private static final String ASSET_ROOT = "runtime";
    private static final String MANIFEST_NAME = "runtime-manifest.json";
    private static final int MAX_ZIP_ENTRIES = 10_000;
    private static final long MAX_UNCOMPRESSED_BYTES = 512L * 1024L * 1024L; // 512 MB

    public static final class RuntimePaths {
        public final File rootDir;
        public final File homeDir;
        public final File glibcDir;
        public final File ldLinux;
        public final File languageServer;
        public final File caCerts;
        public final String antigravityVersion;

        RuntimePaths(File rootDir, File homeDir, File glibcDir, File ldLinux,
                     File languageServer, File caCerts, String antigravityVersion) {
            this.rootDir = rootDir;
            this.homeDir = homeDir;
            this.glibcDir = glibcDir;
            this.ldLinux = ldLinux;
            this.languageServer = languageServer;
            this.caCerts = caCerts;
            this.antigravityVersion = antigravityVersion;
        }
    }

    private RuntimeInstaller() {}

    public static RuntimePaths ensureInstalled(Context context) throws IOException {
        File rootDir = new File(context.getFilesDir(), "runtime");
        File homeDir = new File(context.getFilesDir(), "home");
        File glibcDir = new File(rootDir, "glibc");
        File binDir = new File(rootDir, "bin");
        File certDir = new File(rootDir, "certs");

        File ldLinux = new File(glibcDir, "ld-linux-aarch64.so.1");
        File languageServer = new File(binDir, "language_server");
        File caCerts = new File(certDir, "ca-certificates.crt");
        File stampFile = new File(rootDir, ".installed_manifest.json");

        AssetManager assets = context.getAssets();
        String assetManifestRaw = readAssetString(assets, ASSET_ROOT + "/" + MANIFEST_NAME);
        String version = parseVersion(assetManifestRaw);

        if (stampFile.isFile() && ldLinux.isFile() && languageServer.isFile() && caCerts.isFile()) {
            String existing = readFileString(stampFile);
            if (assetManifestRaw.equals(existing)) {
                LogBuffer.append(TAG, "Runtime already up to date (Antigravity " + version + ")");
                ensureDir(homeDir);
                return new RuntimePaths(rootDir, homeDir, glibcDir, ldLinux, languageServer, caCerts, version);
            }
        }

        LogBuffer.append(TAG, "Installing official runtime (Antigravity " + version + ")…");
        ensureDir(rootDir);
        ensureDir(homeDir);
        ensureDir(glibcDir);
        ensureDir(binDir);
        ensureDir(certDir);

        // 1. Extract official Termux Android-patched ARM64 glibc shared libraries
        extractZipAsset(assets, ASSET_ROOT + "/glibc-arm64.zip", glibcDir);
        File[] glibcFiles = glibcDir.listFiles();
        if (glibcFiles != null) {
            for (File f : glibcFiles) {
                if (f.isFile()) {
                    //noinspection ResultOfMethodCallIgnored
                    f.setExecutable(true, true);
                }
            }
        }

        // 2. Extract official Google Antigravity ARM64 language_server binary
        extractZipAsset(assets, ASSET_ROOT + "/language_server.zip", binDir);
        if (!languageServer.setExecutable(true, true)) {
            LogBuffer.append(TAG, "Warning: could not chmod language_server");
        }

        // 3. Copy official Debian/Mozilla CA bundle
        copyAsset(assets, ASSET_ROOT + "/ca-certificates.crt", caCerts);

        // 4. Write manifest stamp
        try (FileOutputStream fos = new FileOutputStream(stampFile)) {
            fos.write(assetManifestRaw.getBytes(StandardCharsets.UTF_8));
        }

        LogBuffer.append(TAG, "Runtime installation complete.");
        return new RuntimePaths(rootDir, homeDir, glibcDir, ldLinux, languageServer, caCerts, version);
    }

    private static String parseVersion(String manifestJson) {
        try {
            JSONObject obj = new JSONObject(manifestJson);
            return obj.optString("antigravity_version", "2.38.0");
        } catch (Exception e) {
            return "2.38.0";
        }
    }

    private static void ensureDir(File dir) throws IOException {
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IOException("Failed to create directory: " + dir.getAbsolutePath());
        }
    }

    private static void extractGzipAsset(AssetManager assets, String assetPath, File outFile) throws IOException {
        try (InputStream raw = assets.open(assetPath);
             GZIPInputStream gzip = new GZIPInputStream(new BufferedInputStream(raw));
             FileOutputStream fos = new FileOutputStream(outFile)) {
            byte[] buf = new byte[65536];
            long total = 0;
            int read;
            while ((read = gzip.read(buf)) != -1) {
                total += read;
                if (total > MAX_UNCOMPRESSED_BYTES) {
                    throw new IOException("Asset exceeds maximum allowed uncompressed size");
                }
                fos.write(buf, 0, read);
            }
        }
    }

    private static void copyAsset(AssetManager assets, String assetPath, File outFile) throws IOException {
        try (InputStream in = assets.open(assetPath);
             FileOutputStream fos = new FileOutputStream(outFile)) {
            byte[] buf = new byte[16384];
            int read;
            while ((read = in.read(buf)) != -1) {
                fos.write(buf, 0, read);
            }
        }
    }

    private static void extractZipAsset(AssetManager assets, String assetPath, File destDir) throws IOException {
        String destCanonical = destDir.getCanonicalPath();
        int entryCount = 0;
        long totalBytes = 0;

        try (InputStream raw = assets.open(assetPath);
             ZipInputStream zis = new ZipInputStream(new BufferedInputStream(raw))) {
            ZipEntry entry;
            byte[] buf = new byte[32768];
            while ((entry = zis.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > MAX_ZIP_ENTRIES) {
                    throw new IOException("Archive exceeds maximum entry count");
                }

                File out = new File(destDir, entry.getName());
                String outCanonical = out.getCanonicalPath();
                if (!outCanonical.startsWith(destCanonical + File.separator)) {
                    throw new IOException("Blocked ZipSlip path traversal entry: " + entry.getName());
                }

                if (entry.isDirectory()) {
                    ensureDir(out);
                } else {
                    File parent = out.getParentFile();
                    if (parent != null) {
                        ensureDir(parent);
                    }
                    try (FileOutputStream fos = new FileOutputStream(out)) {
                        int read;
                        while ((read = zis.read(buf)) != -1) {
                            totalBytes += read;
                            if (totalBytes > MAX_UNCOMPRESSED_BYTES) {
                                throw new IOException("Archive exceeds maximum uncompressed size");
                            }
                            fos.write(buf, 0, read);
                        }
                    }
                }
                zis.closeEntry();
            }
        }
    }

    private static String readAssetString(AssetManager assets, String assetPath) throws IOException {
        try (InputStream in = assets.open(assetPath);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int read;
            while ((read = in.read(buf)) != -1) {
                out.write(buf, 0, read);
            }
            return out.toString(StandardCharsets.UTF_8.name());
        }
    }

    private static String readFileString(File file) throws IOException {
        try (InputStream in = new java.io.FileInputStream(file);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int read;
            while ((read = in.read(buf)) != -1) {
                out.write(buf, 0, read);
            }
            return out.toString(StandardCharsets.UTF_8.name());
        }
    }
}
