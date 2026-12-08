package com.vmp.probe;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

/**
 * Conformance probe for the smoke pack: one activity whose launch path exercises
 * the constructs a virtualized method has to reproduce exactly - branch chains,
 * a dense and a sparse switch, both catch handlers, a finally block, wide
 * arithmetic, arrays, a static field and an interface call.
 *
 * The activity logs "conformance <score> len <banner length>", where the score is
 * a pure integer function of the arguments. PackLaunchTest recomputes it from the
 * same algorithm, so a wrong branch target, switch case or catch handler shows up
 * as a mismatched number instead of a launch that merely looks healthy.
 */
public class ProbeActivity extends Activity {

    private static final String TAG = "vmp-probe";

    private static int sTicks;

    private interface Shape {
        int area();
    }

    private static final class Box implements Shape {
        private final int side;

        Box(int side) {
            this.side = side;
        }

        @Override
        public int area() {
            return side * side;
        }
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String banner = banner("probe", 7);
        int score = score(11, banner);
        TextView view = new TextView(this);
        view.setText(banner);
        setContentView(view);
        Log.i(TAG, "conformance " + score + " len " + banner.length());
    }

    private String banner(String name, int count) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < count; i++) {
            sb.append(name).append('-').append(i).append(';');
        }
        return sb.toString();
    }

    static int branchChain(int limit) {
        int acc = 0;
        for (int i = 0; i < limit; i++) {
            int m = i % 3;
            if (m == 0) {
                acc += i * 2;
            } else if (m == 1) {
                acc -= i;
            } else {
                acc ^= i;
            }
        }
        return acc;
    }

    static int tableswitch(int key) {
        switch (key) {
            case 0: return 3;
            case 1: return 5;
            case 2: return 7;
            case 3: return 11;
            case 4: return 13;
            default: return -1;
        }
    }

    static int lookupswitch(int key) {
        switch (key) {
            case -1000: return 17;
            case 7: return 19;
            case 42: return 23;
            case 99999: return 29;
            default: return -2;
        }
    }

    static int guarded(int mode) {
        int acc = 0;
        try {
            if (mode == 0) {
                acc += 1 / mode;
            } else {
                String absent = null;
                acc += absent.length();
            }
        } catch (ArithmeticException e) {
            acc += 1;
        } catch (NullPointerException e) {
            acc += 2;
        } finally {
            acc += 4;
        }
        return acc;
    }

    static int wide(int n) {
        long acc = 1L;
        double half = 0.5;
        for (int i = 1; i <= n; i++) {
            acc = acc * i + (long) (i * half);
        }
        return (int) (acc ^ (acc >>> 32));
    }

    static int arrays(int n) {
        int[] values = new int[n];
        for (int i = 0; i < n; i++) {
            values[i] = (i * 7) % 5;
        }
        int sum = 0;
        for (int v : values) {
            sum += v;
        }
        return sum;
    }

    private static int tick() {
        return ++sTicks;
    }

    private static int interfaceCall(int side) {
        Shape shape = new Box(side);
        return shape.area();
    }

    static int score(int seed, String text) {
        int acc = branchChain(seed);
        acc = acc * 31 + tableswitch(seed % 5);
        acc = acc * 31 + lookupswitch(seed * 7);
        acc = acc * 31 + guarded(0) + guarded(1);
        acc = acc * 31 + wide(seed);
        acc = acc * 31 + arrays(seed % 9);
        acc = acc * 31 + tick();
        acc = acc * 31 + interfaceCall(acc & 0xff);
        acc = acc * 31 + text.length();
        return acc;
    }
}
