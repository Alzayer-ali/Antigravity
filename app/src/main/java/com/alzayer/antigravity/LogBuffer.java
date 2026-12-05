package com.alzayer.antigravity;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Thread-safe bounded ring buffer for diagnostic logs with automatic secret redaction.
 */
public final class LogBuffer {
    private static final int MAX_LINES = 250;
    private static final Pattern SECRET_PATTERN = Pattern.compile(
            "(?i)(csrf[_-]?token|token|authorization|bearer|code|access_token|refresh_token)([=:\\s]+)([^\\s&\"']+)"
    );

    private static final ArrayDeque<String> LINES = new ArrayDeque<>(MAX_LINES);
    private static final SimpleDateFormat TIME_FMT = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private LogBuffer() {}

    public static synchronized void append(String tag, String message) {
        if (message == null) {
            return;
        }
        String sanitized = SECRET_PATTERN.matcher(message).replaceAll("$1$2<REDACTED>");
        android.util.Log.i(tag, sanitized);
        String line = TIME_FMT.format(new Date()) + " [" + tag + "] " + sanitized;
        if (LINES.size() >= MAX_LINES) {
            LINES.removeFirst();
        }
        LINES.addLast(line);
    }

    public static synchronized String dump() {
        StringBuilder sb = new StringBuilder();
        for (String line : LINES) {
            sb.append(line).append('\n');
        }
        return sb.toString();
    }

    public static synchronized void clear() {
        LINES.clear();
    }
}
