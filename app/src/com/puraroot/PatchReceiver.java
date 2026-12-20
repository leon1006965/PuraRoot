package com.puraroot;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * go.sh broadcasts com.puraroot.START after the page-cache patch is
 * verified. We then trigger the system_server crash and run the
 * post-root recovery sequence.
 */
public class PatchReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(final Context ctx, Intent intent) {
        if (!"com.puraroot.START".equals(intent.getAction())) return;
        LogHub.log("patch confirmed by go.sh - triggering crash");

        Intent i = new Intent(ctx, CrashActivity.class);
        i.addFlags(0x18000000); /* NEW_TASK | CLEAR_TASK (official) */
        try {
            ctx.startActivity(i);
        } catch (Exception e) {
            LogHub.log("cannot start CrashActivity: " + e);
            return;
        }
    }
}
