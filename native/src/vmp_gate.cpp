#include "vmp_gate.h"

VmpGateVerdict vmpGateEvaluate(const VmpGateFacts &facts) {
    if (!facts.signatureOk) return {VMP_GATE_SIGNATURE};
    if (facts.debuggable) return {VMP_GATE_DEBUGGABLE};
    if (facts.debuggerAttached) return {VMP_GATE_DEBUGGER};
    if (facts.hookScore >= VMP_GATE_HOOK_THRESHOLD) return {VMP_GATE_HOOK};
    return {VMP_GATE_OK};
}

const char *vmpGateReasonTag(VmpGateReason reason) {
    switch (reason) {
        case VMP_GATE_OK: return "ok";
        case VMP_GATE_SIGNATURE: return "signature";
        case VMP_GATE_DEBUGGABLE: return "debuggable";
        case VMP_GATE_DEBUGGER: return "debugger";
        case VMP_GATE_HOOK: return "hook";
    }
    return "unknown";
}
