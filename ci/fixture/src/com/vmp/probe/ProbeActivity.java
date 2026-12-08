package com.vmp.probe;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

/**
 * Conformance probe for the smoke pack: one activity whose launch path is graded.
 *
 * It logs "conformance <score> len <banner length>", where the score comes from
 * {@link Conformance} - branch chains, both switch forms, two catch handlers, a
 * finally block, wide arithmetic, arrays, a static field and an interface call.
 * PackLaunchTest runs the same class on ART and requires the packed app's VM to
 * agree, so a wrong branch target, switch case or catch handler shows up as a
 * mismatched number instead of a launch that merely looks healthy.
 */
public class ProbeActivity extends Activity {

    private static final String TAG = "vmp-probe";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String banner = Conformance.bannerFor("probe", 7);
        int score = Conformance.score(11, banner);
        TextView view = new TextView(this);
        view.setText(banner);
        setContentView(view);
        Log.i(TAG, "conformance " + score + " len " + banner.length());
    }
}
