package io.github.dovecoteescapee.byedpi.bridge

import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection

fun interface ConnectionMonitor {
    fun onResult(success: Boolean)
}

// ======================================================================
// DNS-over-HTTPS çözümleyici
// ======================================================================
class DohResolver(
    private val dohUrl: () -> String,
    private val log: (String) -> Unit,
) {
    private companion object {
        const val FALLBACK = "https://1.1.1.1/dns-query"
        const val CACHE_TTL_MS = 60_000L
        val BOOTSTRAP = mapOf(
            "cloudflare-dns.com" to "1.1.1.1",
            "one.one.one.one" to "1.1.1.1",
            "dns.google" to "8.8.8.8",
            "dns.quad9.net" to "9.9.9.9",
            "dns.adguard-dns.com" to "94.140.14.14",
        )
    }

    private class Cached(val data: ByteArray, val expires: Long)

    private val cache = object : LinkedHashMap<String, Cached>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Cached>?): Boolean =
            size > 512
    }

    fun resolve(query: ByteArray): ByteArray? {
        if (query.size < 12) return null
        val key = String(query, 2, query.size - 2, Charsets.ISO_8859_1)
        val now = System.currentTimeMillis()
        synchronized(cache) {
            val hit = cache[key]
            if (hit != null && hit.expires > now) return withId(hit.data, query)
        }
        val resp = fetch(dohUrl(), query) ?: fetch(FALLBACK, query) ?: return null
        if (resp.size >= 12 && (resp[3].toInt() and 0x0f) == 0) {
            synchronized(cache) { cache[key] = Cached(resp, now + CACHE_TTL_MS) }
        }
        return withId(resp, query)
    }

    private fun withId(resp: ByteArray, query: ByteArray): ByteArray {
        val copy = resp.copyOf()
        copy[0] = query[0]
        copy[1] = query[1]
        return copy
    }

    @Suppress("DEPRECATION")
    private fun fetch(url: String, query: ByteArray): ByteArray? = try {
        val u = URL(url)
        val ip = BOOTSTRAP[u.host]
        val target = if (ip != null) URL(u.protocol, ip, u.port, u.file) else u
        val c = target.openConnection() as HttpsURLConnection
        c.requestMethod = "POST"
        c.doOutput = true
        c.connectTimeout = 4000
        c.readTimeout = 4000
        c.setRequestProperty("Content-Type", "application/dns-message")
        c.setRequestProperty("Accept", "application/dns-message")
        if (ip != null && !u.host.isNullOrBlank()) {
            c.setRequestProperty("Host", u.host)
        }
        c.outputStream.use { it.write(query) }
        if (c.responseCode == 200) c.inputStream.use { it.readBytes() } else null
    } catch (e: Exception) {
        log("DoH hatası (${e.javaClass.simpleName}): ${e.message}")
        null
    }
}

// ======================================================================
// Otomatik strateji geçişi
// ======================================================================
class StrategySwitcher(
    private val strategyCount: Int,
    private val enabled: Boolean,
    private val log: (String) -> Unit,
    private val switchTo: (Int) -> Unit,
) : ConnectionMonitor {

    private companion object {
        const val WINDOW = 12
        const val FAIL_LIMIT = 6
        const val COOLDOWN_MS = 20_000L
        const val LONG_COOLDOWN_MS = 60_000L
        const val SETTLE_MS = 2_000L
    }

    private val window = ArrayDeque<Boolean>()
    private var current = 0
    private var lastSwitch = 0L
    private var switchesInRow = 0

    @Synchronized
    override fun onResult(success: Boolean) {
        val now = System.currentTimeMillis()
        if (now - lastSwitch < SETTLE_MS) return
        window.addLast(success)
        if (window.size > WINDOW) window.removeFirst()
        if (!enabled || strategyCount < 2 || window.size < WINDOW) return

        val fails = window.count { ok -> !ok }
        if (fails < FAIL_LIMIT) {
            if (fails <= 2) switchesInRow = 0
            return
        }
        val wait = if (switchesInRow >= strategyCount) LONG_COOLDOWN_MS else COOLDOWN_MS
        if (now - lastSwitch < wait) return

        if (switchesInRow >= strategyCount) {
            log("Hiçbir strateji tam çalışmadı. IP engeli olabilir; yurt dışı proxy/VPN gerekebilir.")
            switchesInRow = 0
        }
        lastSwitch = now
        window.clear()
        current = (current + 1) % strategyCount
        switchesInRow++
        log("Bağlantılar takılıyor, sıradaki stratejiye geçiliyor (${current + 1}/$strategyCount)")
        switchTo(current)
    }
}

// ======================================================================
// Yerel SOCKS5 ön proxy: hev-socks5-tunnel -> FrontProxy -> ByeDPI
//  - TCP: ByeDPI'ye zincirlenir, 443 bağlantılarının sağlığı izlenir
//  - UDP: port 53 DoH'a çevrilir, geri kalanı doğrudan aktarılır
// ======================================================================
class FrontProxy(
    private val upstreamPort: Int,
    private val doh: DohResolver,
    private val monitor: ConnectionMonitor,
    private val log: (String) -> Unit,
) {
    private companion object {
        const val STALL_TIMEOUT_MS = 8000
        const val HEALTHY_BYTES = 64 * 1024L
    }

    private val pool = Executors.newCachedThreadPool()
    @Volatile private var server: ServerSocket? = null

    fun start(port: Int) {
        stop()
        val s = ServerSocket(port, 256, InetAddress.getByName("127.0.0.1"))
        server = s
        pool.execute {
            while (!s.isClosed) {
                val c = try { s.accept() } catch (_: IOException) { break }
                pool.execute { handle(c) }
            }
        }
    }

    fun stop() {
        try { server?.close() } catch (_: IOException) {}
        server = null
    }

    private class Addr(val raw: ByteArray, val port: Int)

    private fun readAddr(inp: DataInputStream, atyp: Int): Addr {
        val len = when (atyp) {
            1 -> 4
            4 -> 16
            3 -> inp.readUnsignedByte()
            else -> throw IOException("atyp=$atyp")
        }
        val body = ByteArray(len); inp.readFully(body)
        val port = ByteArray(2); inp.readFully(port)
        val prefix = if (atyp == 3) byteArrayOf(len.toByte()) else byteArrayOf()
        val p = ((port[0].toInt() and 0xff) shl 8) or (port[1].toInt() and 0xff)
        return Addr(prefix + body + port, p)
    }

    private fun handle(c: Socket) {
        c.use {
            try {
                c.tcpNoDelay = true
                val inp = DataInputStream(c.getInputStream())
                val out = c.getOutputStream()
                if (inp.readUnsignedByte() != 5) return
                val n = inp.readUnsignedByte(); inp.readFully(ByteArray(n))
                out.write(byteArrayOf(5, 0)); out.flush()
                val head = ByteArray(4); inp.readFully(head)
                val cmd = head[1].toInt() and 0xff
                val atyp = head[3].toInt() and 0xff
                val addr = readAddr(inp, atyp)
                when (cmd) {
                    1 -> connect(inp, out, head + addr.raw, addr.port)
                    3 -> udpAssociate(c, out)
                    else -> { out.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)); out.flush() }
                }
            } catch (_: IOException) {
            }
        }
    }

    // ---------------- TCP ----------------

    private fun connect(cin: DataInputStream, out: OutputStream, request: ByteArray, port: Int) {
        val up = Socket()
        var established = false
        try {
            up.tcpNoDelay = true
            up.connect(InetSocketAddress("127.0.0.1", upstreamPort), 3000)
            up.soTimeout = 8000
            val uo = up.getOutputStream()
            val ui = DataInputStream(up.getInputStream())
            uo.write(byteArrayOf(5, 1, 0)); uo.flush()
            ui.readFully(ByteArray(2))
            uo.write(request); uo.flush()
            val rh = ByteArray(4); ui.readFully(rh)
            val rep = rh[1].toInt() and 0xff
            val rAtyp = rh[3].toInt() and 0xff
            val ra = readAddr(ui, rAtyp)
            out.write(rh + ra.raw); out.flush()
            if (rep != 0) {
                if (port == 443) monitor.onResult(false)
                return
            }
            established = true
            relay(cin, out, up, port)
        } catch (_: IOException) {
            if (!established) {
                try { out.write(byteArrayOf(5, 1, 0, 1, 0, 0, 0, 0, 0, 0)); out.flush() } catch (_: IOException) {}
                if (port == 443) monitor.onResult(false)
            }
        } finally {
            try { up.close() } catch (_: IOException) {}
        }
    }

    private fun relay(cin: InputStream, co: OutputStream, up: Socket, port: Int) {
        val track = port == 443
        val sent = AtomicLong(0)
        val received = AtomicLong(0)
        up.soTimeout = STALL_TIMEOUT_MS

        pool.execute {
            try {
                val buf = ByteArray(16384)
                val uo = up.getOutputStream()
                while (true) {
                    val n = cin.read(buf)
                    if (n < 0) break
                    uo.write(buf, 0, n); uo.flush()
                    sent.addAndGet(n.toLong())
                }
            } catch (_: IOException) {
            }
            try { up.shutdownOutput() } catch (_: IOException) {}
        }

        var failed = false
        try {
            val buf = ByteArray(16384)
            val ui = up.getInputStream()
            while (true) {
                val n = ui.read(buf)
                if (n < 0) break
                co.write(buf, 0, n)
                if (received.addAndGet(n.toLong()) >= HEALTHY_BYTES) up.soTimeout = 0
            }
            if (track && received.get() == 0L && sent.get() > 0) failed = true
        } catch (_: SocketTimeoutException) {
            if (track && sent.get() > 0) failed = true
        } catch (_: IOException) {
            if (track && sent.get() > 0 && received.get() < HEALTHY_BYTES) failed = true
        }
        if (track && sent.get() > 0) monitor.onResult(!failed)
    }

    // ---------------- UDP ----------------

    private fun udpAssociate(c: Socket, out: OutputStream) {
        val local = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val direct = DatagramSocket()
        try {
            val p = local.localPort
            out.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, (p shr 8).toByte(), p.toByte()))
            out.flush()
            val clientAddr = AtomicReference<SocketAddress?>()

            pool.execute {
                val buf = ByteArray(65535)
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    while (true) {
                        pkt.length = buf.size
                        local.receive(pkt)
                        clientAddr.set(pkt.socketAddress)
                        handleDatagram(buf, pkt.length, local, direct, pkt.socketAddress)
                    }
                } catch (_: IOException) {
                }
            }

            pool.execute {
                val buf = ByteArray(65535)
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    while (true) {
                        pkt.length = buf.size
                        direct.receive(pkt)
                        val ca = clientAddr.get() ?: continue
                        val ab = pkt.address.address
                        val hdr = byteArrayOf(0, 0, 0, if (ab.size == 4) 1 else 4) + ab +
                            byteArrayOf((pkt.port shr 8).toByte(), pkt.port.toByte())
                        val data = hdr + buf.copyOf(pkt.length)
                        local.send(DatagramPacket(data, data.size, ca))
                    }
                } catch (_: IOException) {
                }
            }

            val ins = c.getInputStream()
            while (ins.read() >= 0) { /* kontrol bağlantısı kapanana kadar bekle */ }
        } catch (_: IOException) {
        } finally {
            local.close()
            direct.close()
        }
    }

    private fun handleDatagram(
        buf: ByteArray, len: Int,
        local: DatagramSocket, direct: DatagramSocket, from: SocketAddress,
    ) {
        if (len < 10 || buf[2].toInt() != 0) return
        val atyp = buf[3].toInt() and 0xff
        val addrLen = when (atyp) {
            1 -> 4
            4 -> 16
            3 -> 1 + (buf[4].toInt() and 0xff)
            else -> return
        }
        val portOff = 4 + addrLen
        val dataOff = portOff + 2
        if (len < dataOff) return
        val port = ((buf[portOff].toInt() and 0xff) shl 8) or (buf[portOff + 1].toInt() and 0xff)
        val payload = buf.copyOfRange(dataOff, len)

        if (port == 53) {
            val header = buf.copyOfRange(0, dataOff)
            pool.execute {
                val resp = doh.resolve(payload) ?: return@execute
                val data = header + resp
                try { local.send(DatagramPacket(data, data.size, from)) } catch (_: IOException) {}
            }
        } else if (atyp != 3) {
            try {
                val dst = InetAddress.getByAddress(buf.copyOfRange(4, 4 + addrLen))
                direct.send(DatagramPacket(payload, payload.size, dst, port))
            } catch (_: IOException) {
            }
        }
    }
}
