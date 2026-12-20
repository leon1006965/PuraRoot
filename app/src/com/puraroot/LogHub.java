package com.puraroot;

import android.util.Log;
import java.util.ArrayList;
import java.util.List;

/** In-memory log: feeds android logcat + the on-screen log view. */
public final class LogHub {
    public interface Sink { void onLine(String line); }
    private static final List<String> lines = new ArrayList<>();
    private static Sink sink;

    public static synchronized void setSink(Sink s) { sink = s; }

    public static synchronized void log(String msg) {
        String line = java.text.SimpleDateFormat
            .getInstance().format(new java.util.Date()) + "  " + msg;
        lines.add(line);
        Log.i("PuraRoot", msg);
        if (sink != null) sink.onLine(line);
    }

    public static synchronized String all() {
        StringBuilder b = new StringBuilder();
        for (String l : lines) b.append(l).append('\n');
        return b.toString();
    }
}
