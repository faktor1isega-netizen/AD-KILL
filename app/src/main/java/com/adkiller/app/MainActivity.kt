package com.adkiller.app

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var status: TextView
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(36, 64, 36, 36)
            setBackgroundColor(0xFF101722.toInt())
        }
        val title = TextView(this).apply {
            text = "AD KILLER"
            textSize = 30f
            setTextColor(0xFF64D8FF.toInt())
        }
        status = TextView(this).apply {
            text = "DNS-защита блокирует известные рекламные домены."
            textSize = 16f
            setTextColor(0xFFFFFFFF.toInt())
            setPadding(0, 32, 0, 32)
        }
        val start = Button(this).apply {
            text = "Включить защиту"
            setOnClickListener {
                val permission = VpnService.prepare(this@MainActivity)
                if (permission != null) startActivityForResult(permission, 100)
                else startProtection()
            }
        }
        val stop = Button(this).apply {
            text = "Выключить защиту"
            setOnClickListener {
                startService(Intent(this@MainActivity, AdBlockVpnService::class.java).setAction(AdBlockVpnService.ACTION_STOP))
                status.text = "Защита выключена"
            }
        }
        root.addView(title); root.addView(status); root.addView(start); root.addView(stop)
        setContentView(root)
    }
    private fun startProtection() {
        startForegroundService(Intent(this, AdBlockVpnService::class.java))
        status.text = "Защита включена — DNS-фильтрация активна"
    }
    @Deprecated("Deprecated in Android API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100 && resultCode == RESULT_OK) startProtection()
    }
}
