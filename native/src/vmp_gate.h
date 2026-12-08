#pragma once

#include <stdint.h>

/**
 * Decides whether the runtime starts. Kept free of Android and syscall
 * dependencies so the policy is unit-tested on the host instead of being
 * inferred from the probes that feed it.
 */
enum VmpGateReason {
    VMP_GATE_OK = 0,
    VMP_GATE_SIGNATURE,
    VMP_GATE_DEBUGGABLE,
    VMP_GATE_DEBUGGER,
    VMP_GATE_HOOK,
};

struct VmpGateFacts {
    /** APK signature verified and matched the pack-time certificate. */
    bool signatureOk;
    /** PackageManager reports ApplicationInfo.FLAG_DEBUGGABLE. */
    bool debuggable;
    /** A tracer is attached to this process (TracerPid != 0). */
    bool debuggerAttached;
    /** Independent instrumentation indicators found (map entries, thread names). */
    int hookScore;
};

struct VmpGateVerdict {
    VmpGateReason reason;

    bool allow() const { return reason == VMP_GATE_OK; }
};

/** Two independent indicators: one stray symbol name must not refuse a real device. */
constexpr int VMP_GATE_HOOK_THRESHOLD = 2;

VmpGateVerdict vmpGateEvaluate(const VmpGateFacts &facts);

/** Stable tag for diagnostics; release builds keep it out of logcat. */
const char *vmpGateReasonTag(VmpGateReason reason);
