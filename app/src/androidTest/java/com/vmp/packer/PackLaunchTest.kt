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

    private fun waitForProbeLine(timeoutMs: Long = 30_000): String {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val dump = shell("logcat -d -s vmp-probe:I")
            if (dump.contains("launched with")) return dump
            Thread.sleep(500)
        }
        error("the packed app never reached ProbeActivity.onCreate; logcat:\n" +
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

        shell("logcat -c")
        push(out)
        val installed = shell("pm install -r -g $remoteApk")
        assertTrue("install refused: $installed\n$log", installed.contains("Success"))

        val started = shell("am start -W -n $packageName/.ProbeActivity")
        assertTrue("launch failed: $started\n$log", started.contains("Status: ok"))

        val dump = waitForProbeLine()
        assertEquals("probe ran more than once", 1, Regex("launched with").findAll(dump).count())
        val pid = shell("pidof $packageName").trim()
        assertTrue("process not running after launch\n$dump", pid.isNotEmpty())
    }
}
