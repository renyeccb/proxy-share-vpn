package com.proxyshare.vpn.util

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * Utility object for detecting network addresses relevant to hotspot/proxy operation.
 * All methods return synchronously -- do not call from the main thread if latency is a concern.
 */
object NetworkUtil {

    /** Interface name prefixes commonly used for Wi-Fi hotspot / tethering. */
    private val HOTSPOT_PREFIXES = listOf("wlan", "ap", "swlan", "rndis")

    /**
     * Attempts to detect the IP address assigned to this device on the hotspot / tethering
     * interface.  This is the address clients connected to the hotspot should use to reach
     * the proxy servers.
     *
     * Strategy:
     *  1. Walk every [NetworkInterface] and look for one whose name starts with a known
     *     hotspot prefix that has an IPv4 address assigned.
     *  2. Fall back to [WifiManager.getDhcpInfo] and extract the gateway address (which,
     *     when this device *is* the hotspot, equals its own address on that network).
     *
     * @return a dotted-quad IPv4 string such as "192.168.43.1", or `null` when detection fails.
     */
    fun getHotspotGatewayIp(context: Context): String? {
        // -- Strategy 1: enumerate network interfaces ----------------------------------------
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return tryDhcpFallback(context)
            for (networkInterface in interfaces.asSequence()) {
                val name = networkInterface.name?.lowercase() ?: continue
                if (!networkInterface.isUp) continue
                val matchesPrefix = HOTSPOT_PREFIXES.any { name.startsWith(it) }
                if (!matchesPrefix) continue

                for (address in networkInterface.inetAddresses) {
                    if (address is Inet4Address && !address.isLoopbackAddress) {
                        return address.hostAddress
                    }
                }
            }
        } catch (_: Exception) {
            // SocketException or SecurityException -- fall through to DHCP fallback.
        }

        // -- Strategy 2: DHCP info fallback --------------------------------------------------
        return tryDhcpFallback(context)
    }

    /**
     * Returns the first non-loopback IPv4 address found on a wireless interface (wlan0 etc.).
     * Useful for displaying the device IP even when not in hotspot mode.
     *
     * @return dotted-quad string or `null`.
     */
    fun getDeviceIp(): String? {
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
            for (networkInterface in interfaces.asSequence()) {
                val name = networkInterface.name?.lowercase() ?: continue
                if (!networkInterface.isUp) continue

                // Prefer wireless interfaces but accept anything non-loopback.
                val isWireless = name.startsWith("wlan") || name.startsWith("ap") ||
                    name.startsWith("swlan")
                if (!isWireless && name != "eth0" && name != "rndis0") continue

                for (address in networkInterface.inetAddresses) {
                    if (address is Inet4Address && !address.isLoopbackAddress) {
                        return address.hostAddress
                    }
                }
            }
        } catch (_: Exception) {
            // Ignored -- return null.
        }
        return null
    }

    // --------------------------------------------------------------------------------------------
    // Private helpers
    // --------------------------------------------------------------------------------------------

    /**
     * Reads the gateway IP from [WifiManager.getDhcpInfo].  When this device *is* the
     * hotspot the server address and gateway address are typically the same.
     */
    @Suppress("DEPRECATION") // WifiManager.getDhcpInfo is the simplest non-root approach.
    private fun tryDhcpFallback(context: Context): String? {
        return try {
            val wifiManager = context.applicationContext
                .getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return null
            val dhcp = wifiManager.dhcpInfo ?: return null

            // dhcpInfo.serverAddress is an int in little-endian byte order.
            val serverIp = dhcp.serverAddress
            if (serverIp == 0) {
                // Try gateway instead.
                val gatewayIp = dhcp.gateway
                if (gatewayIp == 0) null else intToIp(gatewayIp)
            } else {
                intToIp(serverIp)
            }
        } catch (_: Exception) {
            null
        }
    }

    /** Converts a little-endian int (as returned by DhcpInfo) to a dotted-quad string. */
    private fun intToIp(ip: Int): String {
        return "${ip and 0xFF}.${(ip shr 8) and 0xFF}.${(ip shr 16) and 0xFF}.${(ip shr 24) and 0xFF}"
    }
}
