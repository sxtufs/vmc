package com.vmp.probe;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

/**
 * Smallest app the smoke pack can still exercise: one activity, a handful of
 * methods with constants, and a launch path the test can watch for.
 */
public class ProbeActivity extends Activity {

    private static final String TAG = "vmp-probe";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String banner = banner("probe", 7);
        TextView view = new TextView(this);
        view.setText(banner);
        setContentView(view);
        Log.i(TAG, "launched with " + banner + " " + checksum(banner));
    }

    private String banner(String name, int count) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < count; i++) {
            sb.append(name).append('-').append(i).append(';');
        }
        return sb.toString();
    }

    private int checksum(String text) {
        int sum = 0;
        for (int i = 0; i < text.length(); i++) {
            sum = sum * 31 + text.charAt(i);
        }
        return sum;
    }
}
