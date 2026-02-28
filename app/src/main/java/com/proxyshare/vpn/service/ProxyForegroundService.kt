package com.proxyshare.vpn.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.localbroadcastmanager.content.LocalBroadcastManager
import com.proxyshare.vpn.R
import com.proxyshare.vpn.proxy.HttpConnectServer
import com.proxyshare.vpn.proxy.Socks5Server
import com.proxyshare.vpn.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Foreground service that hosts both a SOCKS5 proxy and an HTTP CONNECT proxy.
 *
 * Configuration is received through [Intent] extras in [onStartCommand].
 * Status and log messages are broadcast locally so that [MainActivity] can
 * reflect them in the UI without binding to this service.
 */
class ProxyForegroundService : Service() {

    companion object {
        const val CHANNEL_ID = "proxy_service"
        const val NOTIFICATION_ID = 1
        const val ACTION_LOG = "PROXY_LOG"
        const val ACTION_STATUS = "PROXY_STATUS"
        const val EXTRA_MESSAGE = "message"
        const val EXTRA_RUNNING = "running"

        // Intent extra keys for proxy configuration.
        const val EXTRA_AUTH_ENABLED = "authEnabled"
        const val EXTRA_AUTH_USER = "authUser"
        const val EXTRA_AUTH_PASS = "authPass"
        const val EXTRA_UPSTREAM_HOST = "upstreamHost"
        const val EXTRA_UPSTREAM_PORT = "upstreamPort"
        const val EXTRA_UPSTREAM_USER = "upstreamUser"
        const val EXTRA_UPSTREAM_PASS = "upstreamPass"

        @Volatile
        var isServiceRunning: Boolean = false
            private set
    }

    private var socks5Server: Socks5Server? = null
    private var httpServer: HttpConnectServer? = null

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private var wakeLock: PowerManager.WakeLock? = null

    private lateinit var broadcaster: LocalBroadcastManager

    // --------------------------------------------------------------------------------------------
    // Service lifecycle
    // --------------------------------------------------------------------------------------------

    override fun onCreate() {
        super.onCreate()
        broadcaster = LocalBroadcastManager.getInstance(this)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Promote to foreground immediately to avoid ANR on Android 12+.
        val notification = buildNotification("Starting proxy servers...")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        // Acquire WakeLock to keep CPU active while proxying
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ProxyShareVPN::ProxyService").apply {
            acquire()
        }

        isServiceRunning = true

        // Extract configuration from Intent extras.
        val authEnabled = intent?.getBooleanExtra(EXTRA_AUTH_ENABLED, false) ?: false
        val authUser = intent?.getStringExtra(EXTRA_AUTH_USER) ?: ""
        val authPass = intent?.getStringExtra(EXTRA_AUTH_PASS) ?: ""
        val upstreamHost = intent?.getStringExtra(EXTRA_UPSTREAM_HOST) ?: ""
        val upstreamPort = intent?.getIntExtra(EXTRA_UPSTREAM_PORT, 0) ?: 0
        val upstreamUser = intent?.getStringExtra(EXTRA_UPSTREAM_USER) ?: ""
        val upstreamPass = intent?.getStringExtra(EXTRA_UPSTREAM_PASS) ?: ""

        startProxyServers(
            authEnabled = authEnabled,
            authUser = authUser,
            authPass = authPass,
            upstreamHost = upstreamHost,
            upstreamPort = upstreamPort,
            upstreamUser = upstreamUser,
            upstreamPass = upstreamPass
        )

        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        isServiceRunning = false
        wakeLock?.let {
            if (it.isHeld) it.release()
        }
        wakeLock = null
        stopProxyServers()
        serviceScope.cancel()
        broadcastStatus(running = false)
        super.onDestroy()
    }

    // --------------------------------------------------------------------------------------------
    // Proxy management
    // --------------------------------------------------------------------------------------------

    private fun startProxyServers(
        authEnabled: Boolean,
        authUser: String,
        authPass: String,
        upstreamHost: String,
        upstreamPort: Int,
        upstreamUser: String,
        upstreamPass: String,
    ) {
        // Build the logger callback that the proxy servers can use to emit messages.
        val logCallback: (String) -> Unit = { message -> broadcastLog(message) }

        socks5Server = Socks5Server(
            authEnabled = authEnabled,
            authUser = authUser,
            authPass = authPass,
            upstreamHost = upstreamHost,
            upstreamPort = upstreamPort,
            upstreamUser = upstreamUser,
            upstreamPass = upstreamPass,
            onLog = logCallback
        )

        httpServer = HttpConnectServer(
            authEnabled = authEnabled,
            authUser = authUser,
            authPass = authPass,
            upstreamHost = upstreamHost,
            upstreamPort = upstreamPort,
            upstreamUser = upstreamUser,
            upstreamPass = upstreamPass,
            onLog = logCallback
        )

        serviceScope.launch {
            try {
                broadcastLog("Starting SOCKS5 server on port 1080...")
                socks5Server?.start(serviceScope)
                broadcastLog("SOCKS5 server started.")
            } catch (e: Exception) {
                broadcastLog("SOCKS5 server error: ${e.message}")
            }
        }

        serviceScope.launch {
            try {
                broadcastLog("Starting HTTP CONNECT server on port 8080...")
                httpServer?.start(serviceScope)
                broadcastLog("HTTP CONNECT server started.")
            } catch (e: Exception) {
                broadcastLog("HTTP server error: ${e.message}")
            }
        }

        // Update the persistent notification and broadcast running state.
        updateNotification("Proxy running -- SOCKS5 :1080 | HTTP :8080")
        broadcastStatus(running = true)
        broadcastLog("Proxy service started.")
    }

    private fun stopProxyServers() {
        try {
            socks5Server?.stop()
            broadcastLog("SOCKS5 server stopped.")
        } catch (e: Exception) {
            broadcastLog("Error stopping SOCKS5: ${e.message}")
        }

        try {
            httpServer?.stop()
            broadcastLog("HTTP CONNECT server stopped.")
        } catch (e: Exception) {
            broadcastLog("Error stopping HTTP: ${e.message}")
        }

        socks5Server = null
        httpServer = null
        broadcastLog("Proxy service stopped.")
    }

    // --------------------------------------------------------------------------------------------
    // Notification helpers
    // --------------------------------------------------------------------------------------------

    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Proxy Service",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Shows proxy server status"
            setShowBadge(false)
        }
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(contentText: String): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Proxy Share VPN")
            .setContentText(contentText)
            .setSmallIcon(R.drawable.ic_notification)
            .setOngoing(true)
            .setContentIntent(pendingIntent)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    private fun updateNotification(contentText: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(NOTIFICATION_ID, buildNotification(contentText))
    }

    // --------------------------------------------------------------------------------------------
    // Local broadcast helpers
    // --------------------------------------------------------------------------------------------

    private fun broadcastLog(message: String) {
        val intent = Intent(ACTION_LOG).apply {
            putExtra(EXTRA_MESSAGE, message)
        }
        broadcaster.sendBroadcast(intent)
    }

    private fun broadcastStatus(running: Boolean) {
        val intent = Intent(ACTION_STATUS).apply {
            putExtra(EXTRA_RUNNING, running)
        }
        broadcaster.sendBroadcast(intent)
    }
}
