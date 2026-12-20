package com.puraroot;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

/**
 * Termux-style root terminal. Connects to the payload's root server
 * (TCP 127.0.0.1:39546) and streams an interactive uid-0 shell.
 */
public class TerminalActivity extends Activity {
    ScrollView scroll;
    TextView out;
    EditText in;
    final List<String> history = new ArrayList<>();
    int histPos = -1;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_terminal);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        scroll = findViewById(R.id.termScroll);
        out = findViewById(R.id.termOut);
        in = findViewById(R.id.termIn);

        append("connecting to root server...\n");
        RootBridge.startTerminal(new java.util.function.Consumer<String>() {
            @Override public void accept(final String chunk) {
                runOnUiThread(new Runnable() {
                    @Override public void run() { append(chunk); }
                });
            }
        }, "id");   /* prove uid 0 immediately after connect */

        Button send = findViewById(R.id.termSendBtn);
        send.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sendLine(); }
        });
        in.setOnEditorActionListener(
            new TextView.OnEditorActionListener() {
            @Override public boolean onEditorAction(TextView v,
                    int actionId, android.view.KeyEvent ev) {
                boolean enter = ev != null
                    && ev.getKeyCode()
                        == android.view.KeyEvent.KEYCODE_ENTER
                    && ev.getAction()
                        == android.view.KeyEvent.ACTION_DOWN;
                if (actionId ==
                        android.view.inputmethod.EditorInfo.IME_ACTION_SEND
                    || actionId ==
                        android.view.inputmethod.EditorInfo.IME_ACTION_DONE
                    || enter) {
                    sendLine();
                    return true;
                }
                return false;
            }
        });
        Button clear = findViewById(R.id.termClearBtn);
        clear.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { out.setText(""); }
        });
        Button hist = findViewById(R.id.termHistBtn);
        hist.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (history.isEmpty()) return;
                if (histPos < 0) histPos = history.size();
                if (histPos > 0) histPos--;
                in.setText(history.get(histPos));
                in.setSelection(in.getText().length());
            }
        });
        Button close = findViewById(R.id.termCloseBtn);
        close.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
    }

    void sendLine() {
        String cmd = in.getText().toString();
        if (cmd.length() == 0) return;
        history.add(cmd);
        histPos = -1;
        in.setText("");
        /* no tty on the socket -> echo locally like a real terminal */
        out.append("\n# " + cmd + "\n");
        scroll.post(new Runnable() {
            @Override public void run() { scroll.fullScroll(View.FOCUS_DOWN); }
        });
        String err = RootBridge.sendLine(cmd);
        if (err != null)
            out.append("[" + err + "]\n");
    }

    void append(String s) {
        out.append(s);
        scroll.post(new Runnable() {
            @Override public void run() { scroll.fullScroll(View.FOCUS_DOWN); }
        });
    }

    @Override
    protected void onDestroy() {
        RootBridge.stopTerminal();
        super.onDestroy();
    }
}
