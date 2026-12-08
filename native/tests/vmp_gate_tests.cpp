#include "vmp_gate.h"

#include <cstdio>
#include <cstring>

static int failed = 0;
static int total = 0;

static const char *tag(VmpGateReason r) { return vmpGateReasonTag(r); }

static void expect(const char *what, VmpGateFacts facts, VmpGateReason want) {
    total++;
    VmpGateVerdict got = vmpGateEvaluate(facts);
    if (got.reason == want) return;
    failed++;
    std::fprintf(stderr, "FAIL %s: want %s, got %s\n", what, tag(want), tag(got.reason));
}

static VmpGateFacts clean() {
    VmpGateFacts f = {};
    f.signatureOk = true;
    return f;
}

int main() {
    expect("clean install starts", clean(), VMP_GATE_OK);

    {
        VmpGateFacts f = clean();
        f.signatureOk = false;
        expect("failed signature refuses even when clean otherwise", f, VMP_GATE_SIGNATURE);
    }
    {
        VmpGateFacts f = clean();
        f.debuggable = true;
        expect("debuggable package refuses", f, VMP_GATE_DEBUGGABLE);
    }
    {
        VmpGateFacts f = clean();
        f.debuggerAttached = true;
        expect("attached tracer refuses", f, VMP_GATE_DEBUGGER);
    }
    {
        VmpGateFacts f = clean();
        f.hookScore = VMP_GATE_HOOK_THRESHOLD - 1;
        expect("one hook indicator alone is tolerated", f, VMP_GATE_OK);
    }
    {
        VmpGateFacts f = clean();
        f.hookScore = VMP_GATE_HOOK_THRESHOLD;
        expect("two hook indicators refuse", f, VMP_GATE_HOOK);
    }
    {
        VmpGateFacts f = clean();
        f.debuggable = true;
        f.debuggerAttached = true;
        f.hookScore = 9;
        f.signatureOk = false;
        expect("signature outranks the other failures", f, VMP_GATE_SIGNATURE);
        f.signatureOk = true;
        expect("debuggable outranks debugger and hook", f, VMP_GATE_DEBUGGABLE);
        f.debuggable = false;
        expect("debugger outranks hook", f, VMP_GATE_DEBUGGER);
    }
    {
        VmpGateFacts f = clean();
        f.hookScore = -3;
        expect("a negative score never refuses", f, VMP_GATE_OK);
    }

    std::printf("\nPassed:  %d\nFailed:  %d\nTotal:   %d\n", total - failed, failed, total);
    return failed == 0 ? 0 : 1;
}
