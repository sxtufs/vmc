package com.vmp.packer

/** Notification copy for the foreground pack service. Pure, so it is unit-tested. */
object PackNotification {

    const val CHANNEL_ID = "packing"
    const val CHANNEL_NAME = "Packing"
    const val NOTIFICATION_ID = 1001

    data class Content(val title: String, val text: String)

    fun content(op: PackViewModel.Op): Content? = when (op) {
        PackViewModel.Op.IDLE -> null
        PackViewModel.Op.SCANNING -> Content(
            title = "Scanning APK",
            text = "Counting classes and building the package list"
        )
        PackViewModel.Op.PACKING -> Content(
            title = "Packing APK",
            text = "Packing continues if you leave the app"
        )
    }
}
