package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PackNotificationTest {

    @Test
    fun idleHasNoNotification() {
        assertNull(PackNotification.content(PackViewModel.Op.IDLE))
    }

    @Test
    fun everyRunningOpExplainsWhatIsHappening() {
        val scanning = PackNotification.content(PackViewModel.Op.SCANNING)
        val packing = PackNotification.content(PackViewModel.Op.PACKING)
        assertTrue(scanning!!.title.isNotBlank() && scanning.text.isNotBlank())
        assertTrue(packing!!.title.isNotBlank() && packing.text.isNotBlank())
        assertTrue("titles must differ so the user can tell the phases apart",
            scanning.title != packing.title)
    }

    @Test
    fun channelIdentityIsStable() {
        assertEquals("packing", PackNotification.CHANNEL_ID)
        assertEquals(1001, PackNotification.NOTIFICATION_ID)
    }
}
