package com.adkiller.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.URL
import java.net.HttpURLConnection
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

class AdBlockVpnService : VpnService() {
    @Volatile private var running = false
    private var tunnel: ParcelFileDescriptor? = null
    private val blocked = ConcurrentHashMap.newKeySet<String>()
    private val blocklistFile by lazy { File(filesDir, "blocklist_hosts.txt") }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopSelf(); return START_NOT_STICKY }
        startForegroundNotification()
        if (!running) {
            running = true
            thread(name = "adkiller-dns") { runTunnel() }
            thread(name = "adkiller-lists") { refreshBlocklist() }
        }
        return START_STICKY
    }

    private fun startForegroundNotification() {
        val id = "ad_killer_protection"
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) nm.createNotificationChannel(
            NotificationChannel(id, "AD KILLER", NotificationManager.IMPORTANCE_LOW)
        )
        val notification = if (Build.VERSION.SDK_INT >= 26)
            Notification.Builder(this, id).setContentTitle("AD KILLER")
                .setContentText("DNS-фильтрация активна")
                .setSmallIcon(android.R.drawable.ic_lock_lock).build()
        else Notification.Builder(this).setContentTitle("AD KILLER")
            .setContentText("DNS-фильтрация активна")
            .setSmallIcon(android.R.drawable.ic_lock_lock).build()
        startForeground(1, notification)
    }

    private fun runTunnel() {
        try {
            tunnel = Builder().setSession("AD KILLER")
                .addAddress("10.111.0.2", 32)
                .addDnsServer("10.111.0.1")
                .addRoute("10.111.0.1", 32)
                .setMtu(1500)
                .establish()
            val fd = tunnel ?: return
            val input = FileInputStream(fd.fileDescriptor)
            val output = FileOutputStream(fd.fileDescriptor)
            val packet = ByteArray(32767)
            while (running) {
                val length = input.read(packet)
                if (length <= 0) continue
                val response = handleIpv4UdpDns(packet, length) ?: continue
                output.write(response)
            }
        } catch (_: Exception) {
            // The service will be stopped cleanly; Android may recreate it.
        } finally {
            running = false
            tunnel?.close()
            tunnel = null
            stopSelf()
        }
    }

    private fun handleIpv4UdpDns(packet: ByteArray, length: Int): ByteArray? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0xF
        val ihl = (packet[0].toInt() and 0xF) * 4
        // This minimal tunnel intentionally accepts only plain IPv4 headers.
        // Reject fragments and IP options rather than constructing a malformed reply.
        if (version != 4 || ihl != 20 || length < 28) return null
        if ((packet[9].toInt() and 0xFF) != 17) return null // UDP only
        val fragmentField = u16(packet, 6)
        if ((fragmentField and 0x3FFF) != 0) return null
        val udp = 20
        val udpLength = u16(packet, udp + 4)
        if (udpLength < 20 || length < udp + udpLength) return null
        if (u16(packet, udp + 2) != 53) return null
        val dnsLen = udpLength - 8
        val query = packet.copyOfRange(udp + 8, udp + 8 + dnsLen)
        if (query.size < 12 || u16(query, 4) != 1) return null
        if ((query[2].toInt() and 0x80) != 0) return null // Ignore DNS responses
        val domain = readQuestionName(query) ?: return null
        val answer = if (isBlocked(domain)) makeBlockedResponse(query) else resolve(query) ?: makeServFail(query)
        return buildIpv4UdpResponse(packet, ihl, answer)
    }

    private fun readQuestionName(msg: ByteArray): String? {
        if (msg.size < 17) return null
        var p = 12
        val labels = mutableListOf<String>()
        while (p < msg.size) {
            val n = msg[p++].toInt() and 0xFF
            if (n == 0) break
            if (n > 63 || p + n > msg.size) return null
            labels.add(String(msg, p, n, Charsets.US_ASCII).lowercase())
            p += n
        }
        if (labels.isEmpty() || p + 4 > msg.size) return null
        return labels.joinToString(".")
    }

    private fun isBlocked(domain: String): Boolean {
        var candidate = domain
        while (candidate.isNotEmpty()) {
            if (candidate in blocked) return true
            val dot = candidate.indexOf('.')
            if (dot < 0) break
            candidate = candidate.substring(dot + 1)
        }
        return false
    }

    private fun makeBlockedResponse(q: ByteArray): ByteArray {
        val out = q.copyOf()
        out[2] = 0x81.toByte(); out[3] = 0x83.toByte() // response, recursion available, NXDOMAIN
        out[6] = 0; out[7] = 0; out[8] = 0; out[9] = 0; out[10] = 0; out[11] = 0
        return out
    }

    private fun makeServFail(q: ByteArray): ByteArray {
        val out = q.copyOf()
        out[2] = 0x81.toByte(); out[3] = 0x82.toByte()
        out[6] = 0; out[7] = 0; out[8] = 0; out[9] = 0; out[10] = 0; out[11] = 0
        return out
    }

    private fun resolve(query: ByteArray): ByteArray? {
        // Send upstream DNS directly to a numeric IP to avoid recursive DNS lookups
        // through this VPN's own virtual DNS address.
        return try {
            DatagramSocket().use { socket ->
                protect(socket) // Keep upstream DNS outside this VPN tunnel.
                socket.soTimeout = 4000
                val server = InetAddress.getByName("1.1.1.1")
                val request = DatagramPacket(query, query.size, server, 53)
                socket.send(request)
                val buffer = ByteArray(4096)
                val response = DatagramPacket(buffer, buffer.size)
                socket.receive(response)
                buffer.copyOf(response.length)
            }
        } catch (_: Exception) { null }
    }

    private fun buildIpv4UdpResponse(request: ByteArray, ihl: Int, dns: ByteArray): ByteArray {
        val total = ihl + 8 + dns.size
        val out = ByteArray(total)
        // Reverse IPv4 addresses.
        System.arraycopy(request, 16, out, 12, 4)
        System.arraycopy(request, 12, out, 16, 4)
        out[0] = 0x45; out[1] = 0
        put16(out, 2, total); put16(out, 4, 0)
        out[6] = 0x40; out[7] = 0; out[8] = 64; out[9] = 17
        // Reverse UDP ports: DNS source port 53, original ephemeral destination.
        put16(out, 20, 53); put16(out, 22, u16(request, ihl))
        put16(out, 24, 8 + dns.size); put16(out, 26, 0)
        System.arraycopy(dns, 0, out, 28, dns.size)
        put16(out, 10, checksum(out, 0, 20))
        put16(out, 26, udpChecksum(out))
        return out
    }

    private fun udpChecksum(p: ByteArray): Int {
        var sum = 0L
        for (i in 12..19 step 2) sum += u16(p, i).toLong()
        sum += 17
        val len = u16(p, 24)
        sum += len
        var i = 20
        while (i + 1 < 20 + len) { sum += u16(p, i); i += 2 }
        if (i < 20 + len) sum += (p[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        val result = sum.inv().toInt() and 0xFFFF
        return if (result == 0) 0xFFFF else result
    }

    private fun checksum(p: ByteArray, start: Int, len: Int): Int {
        var sum = 0L
        var i = start
        while (i + 1 < start + len) { sum += u16(p, i); i += 2 }
        if (i < start + len) sum += (p[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    private fun refreshBlocklist() {
        // Load the last known-good list first so protection works without internet.
        try {
            if (blocklistFile.isFile && blocklistFile.length() in 1..MAX_BLOCKLIST_BYTES.toLong()) {
                val cached = parseHosts(blocklistFile.readText(Charsets.UTF_8))
                if (cached.isNotEmpty()) blocked.addAll(cached)
            }
        } catch (_: Exception) { }

        val connection = try {
            (URL(BLOCKLIST_URL).openConnection() as HttpURLConnection).apply {
                connectTimeout = 8000
                readTimeout = 12000
                requestMethod = "GET"
                setRequestProperty("User-Agent", "AD-KILLER/1.0")
                instanceFollowRedirects = true
            }
        } catch (_: Exception) { null } ?: run {
            blocked.addAll(FALLBACK_BLOCKED)
            return
        }

        try {
            connection.connect()
            if (connection.responseCode !in 200..299) return
            val bytes = connection.inputStream.use { input ->
                val output = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > MAX_BLOCKLIST_BYTES) throw IllegalStateException("Blocklist too large")
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
            val content = bytes.toString(Charsets.UTF_8)
            val parsed = parseHosts(content)
            // Preserve the old list if the server returns an empty or incomplete response.
            if (parsed.size >= MIN_VALID_HOSTS) {
                val temp = File(filesDir, "blocklist_hosts.tmp")
                temp.writeText(content, Charsets.UTF_8)
                if (temp.renameTo(blocklistFile)) {
                    blocked.clear()
                    blocked.addAll(parsed)
                } else {
                    temp.delete()
                }
            }
        } catch (_: Exception) {
            // Keep the cached list and fallback entries if the network is unavailable.
        } finally {
            connection.disconnect()
            blocked.addAll(FALLBACK_BLOCKED)
        }
    }

    private fun parseHosts(content: String): Set<String> {
        val result = HashSet<String>()
        content.lineSequence().forEach { line ->
            val clean = line.substringBefore('#').trim()
            if (clean.isEmpty()) return@forEach
            val parts = clean.split(Regex("\\s+"))
            if (parts.size < 2) return@forEach
            if (parts[0] != "0.0.0.0" && parts[0] != "127.0.0.1") return@forEach
            val host = parts[1].lowercase().trimEnd('.')
            if (isValidHostname(host)) result.add(host)
        }
        return result
    }

    private fun isValidHostname(host: String): Boolean {
        if (host.length !in 3..253 || '.' !in host) return false
        if (host == "localhost" || host.endsWith(".localhost") ||
            host == "local" || host.endsWith(".local")) return false
        return host.split('.').all { label ->
            label.isNotEmpty() && label.length <= 63 &&
                label.first().isLetterOrDigit() && label.last().isLetterOrDigit() &&
                label.all { it.isLetterOrDigit() || it == '-' }
        }
    }

    private fun u16(b: ByteArray, p: Int): Int = ((b[p].toInt() and 255) shl 8) or (b[p + 1].toInt() and 255)
    private fun put16(b: ByteArray, p: Int, v: Int) { b[p] = (v shr 8).toByte(); b[p + 1] = v.toByte() }

    override fun onDestroy() {
        running = false
        tunnel?.close()
        tunnel = null
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "com.adkiller.app.STOP"
        private const val BLOCKLIST_URL =
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
        private const val MAX_BLOCKLIST_BYTES = 8 * 1024 * 1024
        private const val MIN_VALID_HOSTS = 100
        private val FALLBACK_BLOCKED = setOf(
            "doubleclick.net", "googlesyndication.com", "adservice.google.com",
            "adnxs.com"
        )
    }
}
