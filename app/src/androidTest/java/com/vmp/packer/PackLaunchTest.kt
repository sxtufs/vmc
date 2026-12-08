package com.vmp.packer

import android.net.Uri
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * The only check that proves a packed APK runs: pack the fixture, install it on the
 * device the test is running on, launch it, and require the process to stay up.
 *
 * Install and launch go through UiAutomation, which executes as the shell user, so
 * neither the packer nor the test needs an install permission.
 *
 * The fixture's launch path is a conformance probe: it logs a score computed from
 * branch chains, both switch forms, two catch handlers, a finally block, wide
 * arithmetic and an interface call. The expected score is recomputed here from the
 * same algorithm, so a mis-executed method shows up as a wrong number rather than
 * an app that merely started.
 */
@RunWith(AndroidJUnit4::class)
class PackLaunchTest {

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val target get() = instrumentation.targetContext
    private val ui get() = instrumentation.uiAutomation

    private val packageName = "com.vmp.probe"
    private val remoteApk = "/data/local/tmp/vmp-smoke.apk"

    private fun shell(command: String): String {
        val fd = ui.executeShellCommand(command)
        return ParcelFileDescriptor.AutoCloseInputStream(fd).use {
            it.readBytes().toString(Charsets.UTF_8)
        }
    }

    private fun push(apk: File) {
        shell("rm -f $remoteApk")
        val fd = ui.executeShellCommand("cat > $remoteApk")
        ParcelFileDescriptor.AutoCloseOutputStream(fd).use { it.write(apk.readBytes()) }
    }

    private fun waitForProbeLine(expected: String, timeoutMs: Long = 30_000): String {
        val deadline = System.currentTimeMillis() + timeoutMs
        var last = ""
        while (System.currentTimeMillis() < deadline) {
            val dump = shell("logcat -d -s vmp-probe:I")
            last = dump
            if (dump.contains(expected)) return dump
            Thread.sleep(500)
        }
        error("the packed app never logged \"$expected\"; logcat:\n$last\n" +
            shell("logcat -d -t 200"))
    }

    @Test
    fun packedFixtureInstallsAndStarts() {
        val fixture = File(target.cacheDir, "sample.apk")
        instrumentation.context.assets.open("sample.apk").use { input ->
            fixture.outputStream().use { input.copyTo(it) }
        }
        val log = StringBuilder()
        val out = runBlocking {
            Packer.pack(
                ctx = target,
                inputUri = Uri.fromFile(fixture),
                outName = "smoke-packed.apk",
                identityTag = "smoke",
                onLog = { line ->
                    Log.i("PackLaunchTest", line)
                    synchronized(log) { log.append(line).append('\n') }
                }
            )
        }
        assertTrue("pack produced no file\n$log", out.isFile)

        // The probe is the fixture's only code, so this count says the conformance
        // methods went to the VM: anything less and ART would be graded, not the VM.
        val virtualized = Regex("(\\d+) methods virtualized")
            .findAll(log.toString())
            .sumOf { it.groupValues[1].toInt() }
        assertTrue("only $virtualized methods were virtualized, so the smoke ran on ART\n$log",
            virtualized >= 8)

        val expected = expectedLine()
        shell("logcat -c")
        push(out)
        val installed = shell("pm install -r -g $remoteApk")
        assertTrue("install refused: $installed\n$log", installed.contains("Success"))

        val started = shell("am start -W -n $packageName/.ProbeActivity")
        assertTrue("launch failed: $started\n$log", started.contains("Status: ok"))

        val dump = waitForProbeLine(expected)
        assertEquals("probe ran more than once", 1,
            Regex("conformance ").findAll(dump).count())
        val pid = shell("pidof $packageName").trim()
        assertTrue("process not running after launch\n$dump", pid.isNotEmpty())
    }

    /** The probe's own algorithm, evaluated with plain Dalvik semantics. */
    private fun expectedLine(): String {
        val text = banner("probe", 7)
        return "conformance ${score(11, text)} len ${text.length}"
    }

    companion object {
        private fun banner(name: String, count: Int): String {
            val sb = StringBuilder()
            for (i in 0 until count) sb.append(name).append('-').append(i).append(';')
            return sb.toString()
        }

        private fun branchChain(limit: Int): Int {
            var acc = 0
            for (i in 0 until limit) {
                acc = when (i % 3) {
                    0 -> acc + i * 2
                    1 -> acc - i
                    else -> acc xor i
                }
            }
            return acc
        }

        private fun tableswitch(key: Int): Int {
            val weight = when (key) {
                0 -> 2
                1 -> 3
                2 -> 5
                3 -> 7
                4 -> 11
                else -> 1
            }
            return key * weight + weight
        }

        private fun lookupswitch(key: Int): Int {
            val weight = when (key) {
                -1000 -> 13
                7 -> 17
                42 -> 19
                99999 -> 23
                else -> 1
            }
            return key % 97 + weight
        }

        // guarded(0) takes the arithmetic catch, guarded(1) the null catch; both add the finally.
        private fun guarded(mode: Int): Int = if (mode == 0) 5 else 6

        private fun wide(n: Int): Int {
            var acc = 1L
            for (i in 1..n) acc = acc * i + (i * 0.5).toLong()
            return (acc xor (acc ushr 32)).toInt()
        }

        private fun arrays(n: Int): Int {
            var sum = 0
            for (i in 0 until n) sum += (i * 7) % 5
            return sum
        }

        private fun score(seed: Int, text: String): Int {
            var acc = branchChain(seed)
            acc = acc * 31 + tableswitch(seed % 5)
            acc = acc * 31 + lookupswitch(seed * 7)
            acc = acc * 31 + guarded(0) + guarded(1)
            acc = acc * 31 + wide(seed)
            acc = acc * 31 + arrays(seed % 9)
            acc = acc * 31 + 1
            acc = acc * 31 + (acc and 0xff) * (acc and 0xff)
            acc = acc * 31 + text.length
            return acc
        }
    }
}
