package com.vmp.packer

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

/**
 * Keeps the process in the foreground while a scan or pack runs, so a long
 * pack is not killed when the user leaves the app. The work itself lives in
 * [PackViewModel]; this service only mirrors its state into a notification and
 * stops as soon as the work reaches [PackViewModel.Op.IDLE].
 */
class PackService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var observing = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        PackViewModel.init(applicationContext)
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val current = PackViewModel.op.value
        startForeground(PackNotification.NOTIFICATION_ID, build(current))
        if (current == PackViewModel.Op.IDLE) {
            // Work finished before the service came up: satisfy the
            // startForeground contract, then leave immediately.
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        if (!observing) {
            observing = true
            scope.launch {
                PackViewModel.op.collectLatest { op ->
                    val content = PackNotification.content(op)
                    if (content == null) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    } else {
                        manager().notify(PackNotification.NOTIFICATION_ID, build(op))
                    }
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun build(op: PackViewModel.Op): Notification {
        val content = PackNotification.content(op)
            ?: PackNotification.Content("Packing APK", "")
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, PackNotification.CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_box)
            .setContentTitle(content.title)
            .setContentText(content.text)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    private fun createChannel() {
        val channel = NotificationChannel(
            PackNotification.CHANNEL_ID,
            PackNotification.CHANNEL_NAME,
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Progress while an APK is scanned or packed"
            setShowBadge(false)
        }
        manager().createNotificationChannel(channel)
    }

    private fun manager(): NotificationManager =
        getSystemService(NOTIFICATION_SERVICE) as NotificationManager

    companion object {
        /** Starts the foreground service; safe to call when work is already running. */
        fun start(context: Context) {
            try {
                ContextCompat.startForegroundService(
                    context,
                    Intent(context, PackService::class.java)
                )
            } catch (_: Exception) {
                // Background-start restrictions: the work still runs, just
                // without the foreground guarantee.
            }
        }
    }
}
