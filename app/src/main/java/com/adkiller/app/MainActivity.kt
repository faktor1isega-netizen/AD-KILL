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
            text = "Защита выключена"
            textSize = 18f
            setTextColor(0xFFFFFFFF.toInt())
            setPadding(0, 32, 0, 32)
        }
        val toggle = Button(this).apply {
            text = "Включить защиту"
            setOnClickListener {
                val intent = VpnService.prepare(this@MainActivity)
                if (intent != null) startActivityForResult(intent, 100)
                else onActivityResult(100, RESULT_OK, null)
            }
        }
        root.addView(title); root.addView(status); root.addView(toggle)
        setContentView(root)
    }
    @Deprecated("Deprecated in Android API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100 && resultCode == RESULT_OK) {
            startForegroundService(Intent(this, AdBlockVpnService::class.java))
            status.text = "VPN-служба запускается"
        }
    }
}
