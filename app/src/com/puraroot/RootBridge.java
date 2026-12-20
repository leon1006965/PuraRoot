package com.puraroot;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Client for the payload's root server (abstract socket \\0u466).
 * v10 protocol: first byte 'S' = shell session, 'X' = recovery exit.
 * Works because policy allows untrusted_app -> untrusted_app connectto.
 */
public final class RootBridge {

    private static final int PORT = 39546; /* payload v13 TCP listener */

    private static java.net.Socket connect() throws Exception {
        java.net.Socket s = new java.net.Socket();
        s.connect(new java.net.InetSocketAddress("127.0.0.1", PORT), 4000);
        s.setSoTimeout(4000);
        return s;
    }

    /** Run one command, return combined output ("" if not rooted). */
    public static String run(String cmd) {
        java.net.Socket s = null;
        try {
            s = connect();
            OutputStream o = s.getOutputStream();
            o.write((cmd + "\n").getBytes("UTF-8"));
            o.flush();
            InputStream in = s.getInputStream();
            byte[] buf = new byte[4096];
            StringBuilder out = new StringBuilder();
            long deadline = System.currentTimeMillis() + 4000;
            while (System.currentTimeMillis() < deadline) {
                try {
                    int n = in.read(buf);
                    if (n <= 0) break;
                    out.append(new String(buf, 0, n, "UTF-8"));
                    if (out.toString().contains("__END__")) break;
                } catch (java.net.SocketTimeoutException e) {
                    break;
                }
            }
            return out.toString();
        } catch (Exception e) {
            LogHub.log("bridge ERROR: " + e);
            return "";
        } finally {
            try { if (s != null) s.close(); } catch (Exception ignored) {}
        }
    }

    /** True if the root server answers with uid 0. */
    public static boolean isRooted() {
        String r = run("id; echo __END__");
        LogHub.log("root check: [" + r.replace("\n", " | ").trim() + "]");
        return r.contains("uid=0");
    }

    /* ---------- persistent terminal connection ---------- */
    private static volatile java.net.Socket term;
    private static volatile Thread reader;
    private static volatile Thread writer;
    private static final java.util.concurrent.BlockingQueue<String> txq =
        new java.util.concurrent.LinkedBlockingQueue<String>();

    /** Open a long-lived root shell stream on a WORKER thread (Android
     * forbids socket connects on the main thread). cb receives output
     * chunks; initial (if non-null) is sent right after connect. */
    public static void startTerminal(
            final java.util.function.Consumer<String> cb,
            final String initial) {
        stopTerminal();
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    java.net.Socket s = new java.net.Socket();
                    s.connect(new java.net.InetSocketAddress(
                        "127.0.0.1", PORT), 4000);
                    s.setSoTimeout(0);
                    term = s;
                    LogHub.log("terminal: connected, term set, id="
                        + Thread.currentThread().getId());
                    if (initial != null && initial.length() > 0)
                        s.getOutputStream().write(
                            (initial + "\n").getBytes("UTF-8"));
                    /* dedicated writer: socket writes are also banned on
                     * the main thread (NetworkOnMainThreadException) */
                    writer = new Thread(new Runnable() {
                        @Override public void run() {
                            try {
                                while (true) {
                                    String c = txq.take();
                                    s.getOutputStream().write(
                                        (c + "\n").getBytes("UTF-8"));
                                    s.getOutputStream().flush();
                                }
                            } catch (Exception e) {
                                LogHub.log("term writer exit: " + e);
                            }
                        }
                    }, "term-writer");
                    writer.start();
                    InputStream in = s.getInputStream();
                    byte[] buf = new byte[1024];
                    int n;
                    while ((n = in.read(buf)) > 0)
                        cb.accept(new String(buf, 0, n, "UTF-8"));
                    cb.accept("\n[shell closed]\n");
                } catch (Exception e) {
                    LogHub.log("terminal ERROR: " + e);
                    cb.accept("\n[connection failed: " + e + "]\n");
                }
            }
        }, "term-connect");
        t.start();
    }

    /** null = accepted for send (writer thread does the actual I/O). */
    public static String sendLine(String cmd) {
        if (term == null) {
            LogHub.log("sendLine: term is NULL");
            return "term is null (worker not connected?)";
        }
        txq.offer(cmd);
        return null;
    }

    public static void stopTerminal() {
        txq.clear();
        try { if (term != null) term.close(); } catch (Exception ignored) {}
        term = null;
    }

}
