package com.adkiller.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor

class AdBlockVpnService : VpnService() {
    private var tunnel: ParcelFileDescriptor? = null
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val channelId = "ad_killer_protection"
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(NotificationChannel(channelId, "AD KILLER", NotificationManager.IMPORTANCE_LOW))
        }
        val notification = if (Build.VERSION.SDK_INT >= 26)
            Notification.Builder(this, channelId).setContentTitle("AD KILLER").setContentText("DNS-защита активна").setSmallIcon(android.R.drawable.ic_lock_lock).build()
        else Notification.Builder(this).setContentTitle("AD KILLER").setContentText("DNS-защита активна").setSmallIcon(android.R.drawable.ic_lock_lock).build()
        startForeground(1, notification)
        tunnel = Builder().setSession("AD KILLER")
            .addAddress("10.111.0.2", 32)
            .addDnsServer("10.111.0.1")
            .addRoute("10.111.0.1", 32)
            .setMtu(1500)
            .establish()
        return START_STICKY
    }
    override fun onDestroy() {
        tunnel?.close()
        tunnel = null
        super.onDestroy()
    }
}
