package com.vmp.packer

/**
 * Whether the previous pack can be re-run unchanged. Retry only makes sense
 * when the inputs it was started with are still the ones on screen; if any of
 * them moved, the user has to press PACK so the new values are picked up.
 */
object RetryPolicy {

    sealed interface Verdict {
        data object Allowed : Verdict
        data object InputChanged : Verdict
        data object MappingChanged : Verdict
        data object PasswordMissing : Verdict
    }

    fun check(
        requestInput: String?,
        requestMapping: String?,
        currentInput: String?,
        currentMapping: String?,
        needsPassword: Boolean,
        hasPassword: Boolean
    ): Verdict = when {
        requestInput != currentInput -> Verdict.InputChanged
        requestMapping != currentMapping -> Verdict.MappingChanged
        needsPassword && !hasPassword -> Verdict.PasswordMissing
        else -> Verdict.Allowed
    }
}
