package io.github.dovecoteescapee.byedpi.services

import android.app.Notification
import android.app.PendingIntent
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.lifecycle.lifecycleScope
import io.github.dovecoteescapee.byedpi.R
import io.github.dovecoteescapee.byedpi.activities.MainActivity
import io.github.dovecoteescapee.byedpi.core.ByeDpiProxy
import io.github.dovecoteescapee.byedpi.bridge.DohResolver
import io.github.dovecoteescapee.byedpi.bridge.FrontProxy
import io.github.dovecoteescapee.byedpi.bridge.StrategySwitcher
import io.github.dovecoteescapee.byedpi.core.ByeDpiProxyCmdPreferences
import io.github.dovecoteescapee.byedpi.core.ByeDpiProxyPreferences
import io.github.dovecoteescapee.byedpi.core.TProxyService
import io.github.dovecoteescapee.byedpi.data.*
import io.github.dovecoteescapee.byedpi.utility.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File

class ByeDpiVpnService : LifecycleVpnService() {
    private val byeDpiProxy = ByeDpiProxy()
    private var proxyJob: Job? = null
    private var tunFd: ParcelFileDescriptor? = null
    private val mutex = Mutex()
    private var stopping: Boolean = false
    private var switching: Boolean = false
    private var front: FrontProxy? = null
    private var frontPort: Int = 1081
    private var strategies: List<String> = emptyList()

    companion object {
        private val TAG: String = ByeDpiVpnService::class.java.simpleName
        private const val FOREGROUND_SERVICE_ID: Int = 1
        private const val NOTIFICATION_CHANNEL_ID: String = "ByeDPIVpn"

        private var status: ServiceStatus = ServiceStatus.Disconnected

        private const val DEFAULT_DOH = "https://1.1.1.1/dns-query"
        private const val DEFAULT_APPS = "com.roblox.client"
        private val DEFAULT_STRATEGIES = listOf(
            "-s1+s -r1+s",
            "-d1+s -r1+s",
            "-o1 -r1+s",
            "-f-1 -t6 -r1+s",
            "-s1 -d3+s -s6+s -d9+s -r1+s",
        )
    }

    override fun onCreate() {
        super.onCreate()
        registerNotificationChannel(
            this,
            NOTIFICATION_CHANNEL_ID,
            R.string.vpn_channel_name,
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        return when (val action = intent?.action) {
            START_ACTION -> {
                lifecycleScope.launch { start() }
                START_STICKY
            }

            STOP_ACTION -> {
                lifecycleScope.launch { stop() }
                START_NOT_STICKY
            }

            else -> {
                Log.w(TAG, "Unknown action: $action")
                START_NOT_STICKY
            }
        }
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN revoked")
        lifecycleScope.launch { stop() }
    }

    private suspend fun start() {
        Log.i(TAG, "Starting")

        if (status == ServiceStatus.Connected) {
            Log.w(TAG, "VPN already connected")
            return
        }

        try {
            mutex.withLock {
                strategies = loadStrategies(getPreferences())
                startProxy()
                startFront()
                startTun2Socks()
            }
            updateStatus(ServiceStatus.Connected)
            startForeground()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start VPN", e)
            updateStatus(ServiceStatus.Failed)
            stop()
        }
    }

    private fun startForeground() {
        val notification: Notification = createNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                FOREGROUND_SERVICE_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(FOREGROUND_SERVICE_ID, notification)
        }
    }

    private suspend fun stop() {
        Log.i(TAG, "Stopping")

        mutex.withLock {
            stopping = true
            try {
                try { front?.stop() } catch (e: Exception) {}
                front = null
                stopTun2Socks()
                stopProxy()
            } catch (e: Exception) {
                Log.e(TAG, "Failed to stop VPN", e)
            } finally {
                stopping = false
            }
        }

        updateStatus(ServiceStatus.Disconnected)
        stopSelf()
    }

    private suspend fun startProxy() {
        Log.i(TAG, "Starting proxy")

        if (proxyJob != null) {
            Log.w(TAG, "Proxy fields not null")
            throw IllegalStateException("Proxy fields not null")
        }

        launchProxy(buildPreferences(0))

        Log.i(TAG, "Proxy started")
    }

    private fun launchProxy(preferences: ByeDpiProxyPreferences) {
        proxyJob = lifecycleScope.launch(Dispatchers.IO) {
            val code = byeDpiProxy.startProxy(preferences)

            withContext(Dispatchers.Main) {
                if (switching) return@withContext // strateji değişirken kapanma normal
                if (code != 0) {
                    Log.e(TAG, "Proxy stopped with code $code")
                    updateStatus(ServiceStatus.Failed)
                } else {
                    if (!stopping) {
                        stop()
                        updateStatus(ServiceStatus.Disconnected)
                    }
                }
            }
        }
    }

    private fun proxyPort(): Int =
        getPreferences().getString("byedpi_proxy_port", null)?.toIntOrNull() ?: 1080

    private fun loadStrategies(sp: SharedPreferences): List<String> {
        if (!sp.getBoolean("auto_switch", true)) return emptyList()
        val list = sp.getStringNotNull("auto_strategies", "")
            .split(";")
            .map { line -> line.trim() }
            .filter { line -> line.isNotEmpty() }
        return if (list.isEmpty()) DEFAULT_STRATEGIES else list
    }

    private fun buildPreferences(index: Int): ByeDpiProxyPreferences {
        if (strategies.isEmpty()) return getByeDpiPreferences()
        val args = arrayOf("ciadpi", "-i", "127.0.0.1", "-p", proxyPort().toString()) +
                shellSplit(strategies[index])
        return ByeDpiProxyCmdPreferences(args)
    }

    private fun currentDohUrl(): String {
        val sp = getPreferences()
        val v = sp.getStringNotNull("doh_url", DEFAULT_DOH)
        if (v != "custom") return v
        val custom = sp.getStringNotNull("doh_custom_url", "").trim()
        return if (custom.startsWith("https://")) custom else DEFAULT_DOH
    }

    private suspend fun startFront() {
        val upstream = proxyPort()
        frontPort = upstream + 1
        val doh = DohResolver({ currentDohUrl() }) { msg -> Log.w(TAG, msg) }
        val switcher = StrategySwitcher(
            strategies.size,
            strategies.size >= 2,
            { msg -> Log.i(TAG, msg) },
        ) { idx -> lifecycleScope.launch { switchStrategy(idx) } }
        val proxy = FrontProxy(upstream, doh, switcher) { msg -> Log.d(TAG, msg) }
        withContext(Dispatchers.IO) { proxy.start(frontPort) }
        front = proxy
        Log.i(TAG, "Front proxy on $frontPort -> $upstream, strategies: ${strategies.size}")
    }

    private suspend fun switchStrategy(index: Int) {
        mutex.withLock {
            if (status != ServiceStatus.Connected || stopping || strategies.isEmpty()) return
            switching = true
            try {
                Log.i(TAG, "Switching strategy -> ${strategies[index]}")
                try {
                    byeDpiProxy.stopProxy()
                } catch (e: Exception) {
                    Log.w(TAG, "stopProxy while switching failed", e)
                }
                proxyJob?.join()
                proxyJob = null
                launchProxy(buildPreferences(index))
                delay(300)
            } finally {
                switching = false
            }
        }
    }

    private suspend fun stopProxy() {
        Log.i(TAG, "Stopping proxy")

        if (status == ServiceStatus.Disconnected) {
            Log.w(TAG, "Proxy already disconnected")
            return
        }

        byeDpiProxy.stopProxy()
        proxyJob?.join() ?: throw IllegalStateException("ProxyJob field null")
        proxyJob = null

        Log.i(TAG, "Proxy stopped")
    }

    private fun startTun2Socks() {
        Log.i(TAG, "Starting tun2socks")

        if (tunFd != null) {
            throw IllegalStateException("VPN field not null")
        }

        val sharedPreferences = getPreferences()
        val dns = sharedPreferences.getStringNotNull("dns_ip", "1.1.1.1").ifBlank { "1.1.1.1" }
        val ipv6 = sharedPreferences.getBoolean("ipv6_enable", false)

        val tun2socksConfig = """
        | misc:
        |   task-stack-size: 81920
        | socks5:
        |   mtu: 8500
        |   address: 127.0.0.1
        |   port: $frontPort
        |   udp: udp
        """.trimMargin("| ")

        val configPath = try {
            File.createTempFile("config", "tmp", cacheDir).apply {
                writeText(tun2socksConfig)
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to create config file", e)
            throw e
        }

        val fd = createBuilder(dns, ipv6).establish()
            ?: throw IllegalStateException("VPN connection failed")

        this.tunFd = fd

        TProxyService.TProxyStartService(configPath.absolutePath, fd.fd)

        Log.i(TAG, "Tun2Socks started")
    }

    private fun stopTun2Socks() {
        Log.i(TAG, "Stopping tun2socks")

        TProxyService.TProxyStopService()

        try {
            File(cacheDir, "config.tmp").delete()
        } catch (e: SecurityException) {
            Log.e(TAG, "Failed to delete config file", e)
        }

        tunFd?.close() ?: Log.w(TAG, "VPN not running")
        tunFd = null

        Log.i(TAG, "Tun2socks stopped")
    }

    private fun getByeDpiPreferences(): ByeDpiProxyPreferences =
        ByeDpiProxyPreferences.fromSharedPreferences(getPreferences())

    private fun updateStatus(newStatus: ServiceStatus) {
        Log.d(TAG, "VPN status changed from $status to $newStatus")

        status = newStatus

        setStatus(
            when (newStatus) {
                ServiceStatus.Connected -> AppStatus.Running

                ServiceStatus.Disconnected,
                ServiceStatus.Failed -> {
                    proxyJob = null
                    AppStatus.Halted
                }
            },
            Mode.VPN
        )

        val intent = Intent(
            when (newStatus) {
                ServiceStatus.Connected -> STARTED_BROADCAST
                ServiceStatus.Disconnected -> STOPPED_BROADCAST
                ServiceStatus.Failed -> FAILED_BROADCAST
            }
        )
        intent.putExtra(SENDER, Sender.VPN.ordinal)
        sendBroadcast(intent)
    }

    private fun createNotification(): Notification =
        createConnectionNotification(
            this,
            NOTIFICATION_CHANNEL_ID,
            R.string.notification_title,
            R.string.vpn_notification_content,
            ByeDpiVpnService::class.java,
        )

    private fun createBuilder(dns: String, ipv6: Boolean): Builder {
        Log.d(TAG, "DNS: $dns")
        val builder = Builder()
        builder.setSession("ByeDPI")
        builder.setConfigureIntent(
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE,
            )
        )

        builder.addAddress("10.10.10.10", 32)
            .addRoute("0.0.0.0", 0)

        if (ipv6) {
            builder.addAddress("fd00::1", 128)
                .addRoute("::", 0)
        }

        if (dns.isNotBlank()) {
            builder.addDnsServer(dns)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val apps = getPreferences().getStringNotNull("tunnel_apps", DEFAULT_APPS)
            .split(",", ";", " ", "\n")
            .map { p -> p.trim() }
            .filter { p -> p.isNotEmpty() }
        if (apps.isEmpty()) {
            builder.addDisallowedApplication(applicationContext.packageName)
        } else {
            var added = 0
            for (pkg in apps) {
                try {
                    builder.addAllowedApplication(pkg)
                    added++
                } catch (e: PackageManager.NameNotFoundException) {
                    Log.w(TAG, "App not installed: $pkg")
                }
            }
            if (added == 0) throw IllegalStateException("Selected apps are not installed")
        }

        return builder
    }
}
