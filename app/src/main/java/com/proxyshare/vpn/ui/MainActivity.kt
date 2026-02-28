package com.proxyshare.vpn.ui

import android.Manifest
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.localbroadcastmanager.content.LocalBroadcastManager
import com.proxyshare.vpn.R
import com.proxyshare.vpn.databinding.ActivityMainBinding
import com.proxyshare.vpn.service.ProxyForegroundService
import com.proxyshare.vpn.util.NetworkUtil

/**
 * Main activity for configuring and controlling the proxy servers.
 *
 * The UI reflects live status and log output from [ProxyForegroundService] via
 * [LocalBroadcastManager] receivers.  Configuration is persisted in [SharedPreferences]
 * so that the user does not have to re-enter upstream and auth settings across launches.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var prefs: SharedPreferences
    private var isRunning = false

    // Maximum number of log lines kept in the on-screen log view.
    private val maxLogLines = 50
    private val logLines = mutableListOf<String>()

    // --------------------------------------------------------------------------------------------
    // Permission launcher
    // --------------------------------------------------------------------------------------------

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (!granted) {
                appendLog("Notification permission denied -- service may not show a notification.")
            }
        }

    // --------------------------------------------------------------------------------------------
    // Broadcast receivers
    // --------------------------------------------------------------------------------------------

    private val logReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val message = intent.getStringExtra(ProxyForegroundService.EXTRA_MESSAGE) ?: return
            appendLog(message)
        }
    }

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val running = intent.getBooleanExtra(ProxyForegroundService.EXTRA_RUNNING, false)
            updateUiState(running)
        }
    }

    // --------------------------------------------------------------------------------------------
    // Lifecycle
    // --------------------------------------------------------------------------------------------

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        prefs = try {
            val masterKey = MasterKey.Builder(this)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            EncryptedSharedPreferences.create(
                this,
                "proxy_config_encrypted",
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        } catch (e: Exception) {
            // Fall back to plain SharedPreferences if encryption fails
            getSharedPreferences("proxy_config", Context.MODE_PRIVATE)
        }

        requestNotificationPermissionIfNeeded()
        restorePreferences()
        setupListeners()
        detectGatewayIp()
        requestBatteryOptimizationExemption()
        updateUiState(isRunning)
    }

    override fun onResume() {
        super.onResume()
        val broadcaster = LocalBroadcastManager.getInstance(this)
        broadcaster.registerReceiver(logReceiver, IntentFilter(ProxyForegroundService.ACTION_LOG))
        broadcaster.registerReceiver(statusReceiver, IntentFilter(ProxyForegroundService.ACTION_STATUS))
        detectGatewayIp()
        // Query actual service state instead of relying on isRunning variable
        updateUiState(ProxyForegroundService.isServiceRunning)
    }

    override fun onPause() {
        super.onPause()
        val broadcaster = LocalBroadcastManager.getInstance(this)
        broadcaster.unregisterReceiver(logReceiver)
        broadcaster.unregisterReceiver(statusReceiver)
    }

    override fun onStop() {
        super.onStop()
        savePreferences()
    }

    // --------------------------------------------------------------------------------------------
    // UI setup
    // --------------------------------------------------------------------------------------------

    private fun setupListeners() {
        binding.btnToggle.setOnClickListener {
            if (isRunning) {
                stopProxyService()
            } else {
                startProxyService()
            }
        }

        binding.switchAuth.setOnCheckedChangeListener { _, isChecked ->
            val visibility = if (isChecked) View.VISIBLE else View.GONE
            binding.tilAuthUser.visibility = visibility
            binding.tilAuthPass.visibility = visibility
        }
    }

    // --------------------------------------------------------------------------------------------
    // Service control
    // --------------------------------------------------------------------------------------------

    private fun startProxyService() {
        val authEnabled = binding.switchAuth.isChecked
        val upstreamHost = binding.etUpstreamHost.text.toString().trim()
        val upstreamPortStr = binding.etUpstreamPort.text.toString().trim()

        // Validate: if auth enabled, credentials must not be empty
        if (authEnabled) {
            val authUser = binding.etAuthUser.text.toString().trim()
            val authPass = binding.etAuthPass.text.toString().trim()
            if (authUser.isEmpty()) {
                binding.etAuthUser.error = "Username required when auth is enabled"
                return
            }
            if (authPass.isEmpty()) {
                binding.etAuthPass.error = "Password required when auth is enabled"
                return
            }
        }

        // Validate: if upstream is configured, host must not be empty and port must be valid
        if (upstreamHost.isNotEmpty() || upstreamPortStr.isNotEmpty()) {
            if (upstreamHost.isEmpty()) {
                binding.etUpstreamHost.error = "Upstream host required"
                return
            }
            val upstreamPort = upstreamPortStr.toIntOrNull()
            if (upstreamPort == null || upstreamPort !in 1..65535) {
                binding.etUpstreamPort.error = "Port must be 1-65535"
                return
            }
        }

        savePreferences()

        val upstreamPort = upstreamPortStr.toIntOrNull() ?: 0

        val intent = Intent(this, ProxyForegroundService::class.java).apply {
            putExtra(ProxyForegroundService.EXTRA_AUTH_ENABLED, authEnabled)
            putExtra(ProxyForegroundService.EXTRA_AUTH_USER, binding.etAuthUser.text.toString())
            putExtra(ProxyForegroundService.EXTRA_AUTH_PASS, binding.etAuthPass.text.toString())
            putExtra(ProxyForegroundService.EXTRA_UPSTREAM_HOST, binding.etUpstreamHost.text.toString())
            putExtra(ProxyForegroundService.EXTRA_UPSTREAM_PORT, upstreamPort)
            putExtra(ProxyForegroundService.EXTRA_UPSTREAM_USER, binding.etUpstreamUser.text.toString())
            putExtra(ProxyForegroundService.EXTRA_UPSTREAM_PASS, binding.etUpstreamPass.text.toString())
        }

        ContextCompat.startForegroundService(this, intent)
        updateUiState(running = true)
    }

    private fun stopProxyService() {
        val intent = Intent(this, ProxyForegroundService::class.java)
        stopService(intent)
        updateUiState(running = false)
    }

    // --------------------------------------------------------------------------------------------
    // UI updates
    // --------------------------------------------------------------------------------------------

    private fun updateUiState(running: Boolean) {
        isRunning = running

        if (running) {
            binding.tvStatus.text = "Running"
            binding.tvStatus.setTextColor(ContextCompat.getColor(this, R.color.status_running))
            binding.btnToggle.text = "Stop Proxy"
        } else {
            binding.tvStatus.text = "Stopped"
            binding.tvStatus.setTextColor(ContextCompat.getColor(this, R.color.status_stopped))
            binding.btnToggle.text = "Start Proxy"
        }

        // Disable config editing while running to avoid confusion.
        setConfigFieldsEnabled(!running)
    }

    private fun setConfigFieldsEnabled(enabled: Boolean) {
        binding.etUpstreamHost.isEnabled = enabled
        binding.etUpstreamPort.isEnabled = enabled
        binding.etUpstreamUser.isEnabled = enabled
        binding.etUpstreamPass.isEnabled = enabled
        binding.switchAuth.isEnabled = enabled
        binding.etAuthUser.isEnabled = enabled
        binding.etAuthPass.isEnabled = enabled
    }

    private fun detectGatewayIp() {
        val ip = NetworkUtil.getHotspotGatewayIp(this)
        if (ip != null) {
            binding.tvGateway.text = "Hotspot IP: $ip"
            binding.tvSocksAddr.text = "SOCKS5: $ip:1080"
            binding.tvHttpAddr.text = "HTTP: $ip:8080"
        } else {
            // Fall back to any device IP.
            val deviceIp = NetworkUtil.getDeviceIp()
            if (deviceIp != null) {
                binding.tvGateway.text = "Device IP: $deviceIp (hotspot not detected)"
                binding.tvSocksAddr.text = "SOCKS5: $deviceIp:1080"
                binding.tvHttpAddr.text = "HTTP: $deviceIp:8080"
            } else {
                binding.tvGateway.text = "No network detected"
                binding.tvSocksAddr.text = "SOCKS5: --"
                binding.tvHttpAddr.text = "HTTP: --"
            }
        }
    }

    private fun appendLog(message: String) {
        logLines.add(message)
        // Trim to the most recent maxLogLines entries.
        while (logLines.size > maxLogLines) {
            logLines.removeAt(0)
        }
        binding.tvLog.text = logLines.joinToString("\n")
    }

    // --------------------------------------------------------------------------------------------
    // Permissions
    // --------------------------------------------------------------------------------------------

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun requestBatteryOptimizationExemption() {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        if (!pm.isIgnoringBatteryOptimizations(packageName)) {
            try {
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:$packageName")
                }
                startActivity(intent)
            } catch (_: Exception) {
                // Not all devices support this intent
            }
        }
    }

    // --------------------------------------------------------------------------------------------
    // SharedPreferences persistence
    // --------------------------------------------------------------------------------------------

    private fun savePreferences() {
        prefs.edit().apply {
            putString("upstream_host", binding.etUpstreamHost.text.toString())
            putString("upstream_port", binding.etUpstreamPort.text.toString())
            putString("upstream_user", binding.etUpstreamUser.text.toString())
            putString("upstream_pass", binding.etUpstreamPass.text.toString())
            putBoolean("auth_enabled", binding.switchAuth.isChecked)
            putString("auth_user", binding.etAuthUser.text.toString())
            putString("auth_pass", binding.etAuthPass.text.toString())
            apply()
        }
    }

    private fun restorePreferences() {
        binding.etUpstreamHost.setText(prefs.getString("upstream_host", ""))
        binding.etUpstreamPort.setText(prefs.getString("upstream_port", ""))
        binding.etUpstreamUser.setText(prefs.getString("upstream_user", ""))
        binding.etUpstreamPass.setText(prefs.getString("upstream_pass", ""))

        val authEnabled = prefs.getBoolean("auth_enabled", false)
        binding.switchAuth.isChecked = authEnabled
        val authVisibility = if (authEnabled) View.VISIBLE else View.GONE
        binding.tilAuthUser.visibility = authVisibility
        binding.tilAuthPass.visibility = authVisibility

        binding.etAuthUser.setText(prefs.getString("auth_user", ""))
        binding.etAuthPass.setText(prefs.getString("auth_pass", ""))
    }
}
