package com.puraroot;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.MediaStore;
import android.view.View;
import android.widget.Button;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;

public class MainActivity extends Activity {
    static final String DIR_PATH = "Download/puraroot/";
    static final String STOCK_SHA =
        "0ca25e6a42e76c751e1a53b9fa7635ca1fccc3db7779a442282c21902ac8852a";
    static final String CMD = "adb shell sh /sdcard/Download/puraroot/go.sh";

    TextView deviceView, statusView, cmdLabel, cmdView, logView;
    Button actionBtn, copyBtn;
    ScrollView logScroll;
    Button termOpenBtn;
    static boolean sTermLaunched = false;
    volatile boolean prepared = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        deviceView = findViewById(R.id.deviceView);
        statusView = findViewById(R.id.statusView);
        actionBtn = findViewById(R.id.actionBtn);
        cmdLabel = findViewById(R.id.cmdLabel);
        cmdView = findViewById(R.id.cmdView);
        copyBtn = findViewById(R.id.copyBtn);
        logView = findViewById(R.id.logView);
        logScroll = findViewById(R.id.logScroll);
        termOpenBtn = findViewById(R.id.termOpenBtn);

        LogHub.setSink(new LogHub.Sink() {
            @Override public void onLine(final String line) {
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        logView.append(line + "\n");
                        logScroll.post(new Runnable() {
                            @Override public void run() {
                                logScroll.fullScroll(View.FOCUS_DOWN);
                            }
                        });
                    }
                });
            }
        });

        compatCheck();

        actionBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { extractFiles(); }
        });
        copyBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                ClipboardManager cm = (ClipboardManager)
                    getSystemService(Context.CLIPBOARD_SERVICE);
                cm.setPrimaryClip(ClipData.newPlainText("puraroot", CMD));
                LogHub.log("command copied to clipboard");
            }
        });

        termOpenBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(MainActivity.this,
                                         TerminalActivity.class));
            }
        });
    }

    @Override protected void onResume() {
        super.onResume();
        new Thread(new Runnable() { @Override public void run() {
            if (RootBridge.isRooted()) {
                LogHub.log("root session live");
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (!sTermLaunched) {
                            sTermLaunched = true;
                            startActivity(new Intent(
                                MainActivity.this,
                                TerminalActivity.class));
                        } else {
                            statusView.setTextColor(0xFF4caf50);
                            statusView.setText(
                                "ROOTED - tap below for terminal");
                            termOpenBtn.setVisibility(View.VISIBLE);
                        }
                    }
                });
            } else {
                sTermLaunched = false;
            }
            if (!RootBridge.isRooted() && prepared) {
                LogHub.log("not rooted yet - run the adb command");
            }
        }}).start();
    }

    void compatCheck() {
        String model = Build.MODEL;          /* LMR-LX9 on this device */
        String disp = Build.DISPLAY;         /* LMR-L29 15.0.0.192(...) */
        deviceView.setText("Model: " + model + "\nSoftware: " + disp);
        boolean modelOk = model.contains("LMR-LX9") || model.contains("LMR-L29")
                       || disp.contains("LMR-LX9") || disp.contains("LMR-L29");
        boolean verOk = disp.contains("15.0.0.192");
        if (modelOk && verOk) {
            statusView.setTextColor(0xFF4caf50);
            statusView.setText("Compatible - device verified");
            LogHub.log("compat OK: " + model + " / " + disp);
        } else {
            statusView.setTextColor(0xFFe53935);
            statusView.setText("Not compatible - stopping");
            LogHub.log("compat FAIL: model=" + model + " display=" + disp);
            actionBtn.setEnabled(false);
        }
    }

    /* ---------- step 1: extract assets + generate go.sh ---------- */

    byte[] readAsset(String name) throws Exception {
        InputStream in = getAssets().open(name);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] b = new byte[8192];
        int n;
        while ((n = in.read(b)) > 0) o.write(b, 0, n);
        in.close();
        return o.toByteArray();
    }

    static String sha256(byte[] data) throws Exception {
        byte[] h = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder s = new StringBuilder();
        for (byte x : h) s.append(String.format("%02x", x));
        return s.toString();
    }

    static String sha256File(String path) throws Exception {
        FileInputStream in = new FileInputStream(path);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] b = new byte[8192];
        int n;
        while ((n = in.read(b)) > 0) o.write(b, 0, n);
        in.close();
        return sha256(o.toByteArray());
    }

    static void putFile(Context c, String name, byte[] data) throws Exception {
        ContentResolver2.deleteExisting(c, name);
        android.content.ContentValues v = new android.content.ContentValues();
        v.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
        v.put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream");
        v.put(MediaStore.MediaColumns.RELATIVE_PATH, DIR_PATH);
        v.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri out = c.getContentResolver().insert(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
        OutputStream os = c.getContentResolver().openOutputStream(out);
        os.write(data);
        os.close();
        v.clear();
        v.put(MediaStore.MediaColumns.IS_PENDING, 0);
        c.getContentResolver().update(out, v, null, null);
        LogHub.log("wrote /sdcard/" + DIR_PATH + name + " (" + data.length + " B)");
    }

    /* small helper separated to keep Cursor imports tidy */
    static class ContentResolver2 {
        static void deleteExisting(Context c, String name) {
            Cursor cur = c.getContentResolver().query(
                MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                new String[]{MediaStore.MediaColumns._ID},
                MediaStore.MediaColumns.DISPLAY_NAME + "=? AND "
                    + MediaStore.MediaColumns.RELATIVE_PATH + "=?",
                new String[]{name, DIR_PATH}, null);
            if (cur != null) {
                while (cur.moveToNext())
                    c.getContentResolver().delete(
                        MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                        MediaStore.MediaColumns._ID + "=?",
                        new String[]{cur.getString(0)});
                cur.close();
            }
        }
    }

    String buildGoSh(String expSha) {
        return "#!/system/bin/sh\n"
            + "D=/data/local/tmp\n"
            + "P=/sdcard/Download/puraroot\n"
            + "log(){ echo \"puraroot: $1\"; }\n"
            + "log start\n"
            + "cp $P/u466 $D/u466 || { log \"ERR cp u466\"; exit 1; }\n"
            + "chmod 755 $D/u466\n"
            + "cp $P/payload.bin $D/.pl || { log \"ERR cp payload\"; exit 1; }\n"
            + "cp $P/orig_app64.bin $D/.orig || { log \"ERR cp orig\"; exit 1; }\n"
            + "cp $P/orig_app64.bin $D/.a64\n"
            + "EXP=" + expSha + "\n"
            + "STOCK=" + STOCK_SHA + "\n"
            + "n=0; s=\n"
            + "while [ $n -lt 12 ]; do\n"
            + "  n=$((n+1))\n"
            + "  $D/u466 dwrap /system/bin/app_process64 $D/.pl 0 >/dev/null 2>&1\n"
            + "  s=$(sha256sum /system/bin/app_process64 | cut -d\" \" -f1)\n"
            + "  [ \"$s\" = \"$EXP\" ] && { log \"patched on try $n\"; break; }\n"
            + "done\n"
            + "[ \"$s\" = \"$EXP\" ] || { log \"ERR patch failed\"; exit 1; }\n"
            + "log \"notifying app\"\n"
            + "am broadcast -a com.puraroot.START -p com.puraroot >/dev/null 2>&1\n"
            + "log \"waiting for payload\"\n"
            + "i=0\n"
            + "while [ $i -lt 60 ]; do\n"
            + "  ps -A -o NAME 2>/dev/null | grep -q app_process64 && { log \"payload up\"; break; }\n"
            + "  sleep 1; i=$((i+1))\n"
            + "done\n"
            + "ps -A -o NAME 2>/dev/null | grep -q app_process64 || { log \"ERR payload never started\"; exit 1; }\n"
            + "log \"restoring app_process64\"\n"
            + "n=0; s=\n"
            + "while [ $n -lt 12 ]; do\n"
            + "  n=$((n+1))\n"
            + "  $D/u466 dwrap /system/bin/app_process64 $D/.orig 0 >/dev/null 2>&1\n"
            + "  s=$(sha256sum /system/bin/app_process64 | cut -d\" \" -f1)\n"
            + "  [ \"$s\" = \"$STOCK\" ] && { log \"restored on try $n\"; break; }\n"
            + "done\n"
            + "[ \"$s\" = \"$STOCK\" ] || { log \"ERR restore failed\"; exit 1; }\n"
            + "log \"DONE - homescreen returning, root server stays up\"\n";
    }

    void extractFiles() {
        actionBtn.setEnabled(false);
        statusView.setTextColor(0xFF8ec7ff);
        statusView.setText("Preparing files...");
        new Thread(new Runnable() { @Override public void run() {
            try {
                byte[] payload = readAsset("payload.bin");
                byte[] orig = readAsset("orig_app64.bin");
                byte[] tool = readAsset("u466");
                if (payload.length > orig.length)
                    throw new IllegalStateException("payload too big");
                byte[] tail = new byte[orig.length - payload.length];
                System.arraycopy(orig, payload.length, tail, 0, tail.length);
                byte[] patched = new byte[payload.length + tail.length];
                System.arraycopy(payload, 0, patched, 0, payload.length);
                System.arraycopy(tail, 0, patched, payload.length, tail.length);
                String exp = sha256(patched);
                LogHub.log("expected patched sha " + exp.substring(0, 16));

                putFile(MainActivity.this, "u466", tool);
                putFile(MainActivity.this, "payload.bin", payload);
                putFile(MainActivity.this, "orig_app64.bin", orig);
                putFile(MainActivity.this, "go.sh",
                        buildGoSh(exp).getBytes("UTF-8"));

                prepared = true;
                runOnUiThread(new Runnable() { @Override public void run() {
                    cmdLabel.setVisibility(View.VISIBLE);
                    cmdView.setText(CMD);
                    cmdView.setVisibility(View.VISIBLE);
                    copyBtn.setVisibility(View.VISIBLE);
                    statusView.setTextColor(0xFF4caf50);
                    statusView.setText("Files ready - run the command, "
                        + "then keep this app open");
                }});
                LogHub.log("all files staged; waiting for go.sh");
            } catch (final Exception e) {
                LogHub.log("ERR prepare failed: " + e);
                runOnUiThread(new Runnable() { @Override public void run() {
                    statusView.setTextColor(0xFFe53935);
                    statusView.setText("Error - see logs");
                    actionBtn.setEnabled(true);
                }});
            }
        }}).start();
    }


}