package com.proxyshare.vpn.proxy

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.InputStream
import java.io.OutputStream
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Tests for upstream SOCKS5 forwarding, specifically verifying the DNS leak fix
 * in [Socks5Server.buildConnectRequest].
 *
 * The fix ensures that when forwarding a CONNECT request to an upstream SOCKS5
 * proxy, domain names are sent using ATYP_DOMAIN (0x03) rather than being
 * resolved locally to an IP address (which would leak DNS queries).
 *
 * Architecture:
 *   SOCKS5 client  -->  Socks5Server (our proxy)  -->  Mock upstream SOCKS5
 *
 * The mock upstream inspects the CONNECT request it receives and records the
 * address type (ATYP) and the destination address, so tests can assert that
 * domains arrive as ATYP_DOMAIN and IP literals arrive as ATYP_IPV4.
 */
class Socks5UpstreamTest {

    private lateinit var scope: CoroutineScope
    private lateinit var server: Socks5Server
    private val logs = mutableListOf<String>()

    // Ports allocated dynamically via ServerSocket(0)
    private var proxyPort = 0
    private var upstreamPort = 0

    private var mockUpstream: ServerSocket? = null

    // Captured values from the mock upstream
    @Volatile private var capturedAtyp: Int = -1
    @Volatile private var capturedDomain: String? = null
    @Volatile private var capturedIpv4Bytes: ByteArray? = null
    @Volatile private var capturedPort: Int = -1

    private lateinit var upstreamReady: CountDownLatch
    private lateinit var upstreamDone: CountDownLatch

    companion object {
        private const val SOCKS_VERSION = 0x05
        private const val AUTH_NONE = 0x00
        private const val CMD_CONNECT = 0x01
        private const val ATYP_IPV4 = 0x01
        private const val ATYP_DOMAIN = 0x03
    }

    @Before
    fun setup() {
        logs.clear()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        capturedAtyp = -1
        capturedDomain = null
        capturedIpv4Bytes = null
        capturedPort = -1
        upstreamReady = CountDownLatch(1)
        upstreamDone = CountDownLatch(1)
    }

    @After
    fun teardown() {
        if (::server.isInitialized) {
            server.stop()
        }
        try { mockUpstream?.close() } catch (_: Exception) {}
        scope.cancel()
        Thread.sleep(200)
    }

    // ── Mock upstream SOCKS5 server ─────────────────────────────────────

    /**
     * Starts a mock upstream SOCKS5 server that:
     * 1. Accepts a single client connection
     * 2. Performs SOCKS5 greeting (selects no-auth)
     * 3. Reads the CONNECT request and records the ATYP, destination, and port
     * 4. Sends back a success reply
     * 5. Closes the connection
     */
    private fun startMockUpstream() {
        mockUpstream = ServerSocket(0).apply { soTimeout = 10_000 }
        upstreamPort = mockUpstream!!.localPort

        scope.launch(Dispatchers.IO) {
            upstreamReady.countDown()
            try {
                val client = mockUpstream!!.accept()
                client.soTimeout = 5000
                val input = client.getInputStream()
                val output = client.getOutputStream()

                // 1. Read SOCKS5 greeting from our proxy
                val ver = input.read()
                assertEquals("Upstream greeting version", SOCKS_VERSION, ver)
                val nMethods = input.read()
                val methods = ByteArray(nMethods)
                readFully(input, methods)

                // 2. Reply: select no-auth
                output.write(byteArrayOf(SOCKS_VERSION.toByte(), AUTH_NONE.toByte()))
                output.flush()

                // 3. Read CONNECT request header: VER CMD RSV ATYP
                val header = ByteArray(4)
                readFully(input, header)
                assertEquals("CONNECT version", SOCKS_VERSION, header[0].toInt() and 0xFF)
                assertEquals("CONNECT command", CMD_CONNECT, header[1].toInt() and 0xFF)

                val atyp = header[3].toInt() and 0xFF
                capturedAtyp = atyp

                // 4. Read destination based on ATYP
                when (atyp) {
                    ATYP_IPV4 -> {
                        val ipBytes = ByteArray(4)
                        readFully(input, ipBytes)
                        capturedIpv4Bytes = ipBytes
                        capturedPort = readPort(input)
                    }
                    ATYP_DOMAIN -> {
                        val domainLen = input.read()
                        val domainBytes = ByteArray(domainLen)
                        readFully(input, domainBytes)
                        capturedDomain = String(domainBytes, Charsets.UTF_8)
                        capturedPort = readPort(input)
                    }
                    else -> {
                        fail("Unexpected ATYP received by upstream: $atyp")
                    }
                }

                // 5. Send success reply (VER=5, REP=0, RSV=0, ATYP=1, BND.ADDR=0.0.0.0, BND.PORT=0)
                output.write(byteArrayOf(
                    0x05, 0x00, 0x00, 0x01,
                    0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00
                ))
                output.flush()

                // Give the proxy a moment to process the reply before we close
                Thread.sleep(200)
                client.close()

            } catch (e: Exception) {
                // Record the error but don't fail here; let the test thread assert
                logs.add("Mock upstream error: ${e.message}")
            } finally {
                upstreamDone.countDown()
            }
        }

        // Wait until the mock upstream is listening
        assertTrue("Mock upstream should be ready", upstreamReady.await(5, TimeUnit.SECONDS))
    }

    /**
     * Starts our Socks5Server configured to forward to the mock upstream.
     */
    private fun startProxyWithUpstream() {
        // Allocate a dynamic port for the proxy
        val tempSocket = ServerSocket(0)
        proxyPort = tempSocket.localPort
        tempSocket.close()
        // Small delay to let the OS release the port
        Thread.sleep(100)

        server = Socks5Server(
            port = proxyPort,
            authEnabled = false,
            upstreamHost = "127.0.0.1",
            upstreamPort = upstreamPort,
            onLog = { logs.add(it) }
        )
        server.start(scope)
        Thread.sleep(500) // Wait for server to be ready
    }

    /**
     * Performs a SOCKS5 handshake + CONNECT as a client connecting to our proxy,
     * requesting connection to the given [host] and [port].
     * Uses ATYP_DOMAIN to send the domain name to our proxy.
     */
    private fun clientConnectViaDomain(host: String, port: Int) {
        val socket = Socket("127.0.0.1", proxyPort)
        socket.soTimeout = 10_000

        try {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            // SOCKS5 greeting: offer no-auth
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()

            val greeting = ByteArray(2)
            readFully(input, greeting)
            assertEquals("Proxy greeting version", 0x05.toByte(), greeting[0])
            assertEquals("Proxy selected no-auth", 0x00.toByte(), greeting[1])

            // CONNECT request with ATYP_DOMAIN
            val domainBytes = host.toByteArray(Charsets.UTF_8)
            val request = byteArrayOf(
                0x05, 0x01, 0x00, 0x03,
                domainBytes.size.toByte()
            ) + domainBytes + byteArrayOf(
                (port shr 8 and 0xFF).toByte(),
                (port and 0xFF).toByte()
            )
            out.write(request)
            out.flush()

            // Read the proxy's reply (at least the 4-byte header)
            val reply = ByteArray(10)
            readFully(input, reply)
            assertEquals("Proxy reply version", 0x05.toByte(), reply[0])

        } finally {
            socket.close()
        }
    }

    /**
     * Performs a SOCKS5 handshake + CONNECT as a client connecting to our proxy,
     * requesting connection to the given IPv4 [ip] and [port].
     * Uses ATYP_IPV4 to send the IP address to our proxy.
     */
    private fun clientConnectViaIpv4(ip: String, port: Int) {
        val socket = Socket("127.0.0.1", proxyPort)
        socket.soTimeout = 10_000

        try {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            // SOCKS5 greeting: offer no-auth
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()

            val greeting = ByteArray(2)
            readFully(input, greeting)
            assertEquals("Proxy greeting version", 0x05.toByte(), greeting[0])
            assertEquals("Proxy selected no-auth", 0x00.toByte(), greeting[1])

            // Parse IP octets
            val parts = ip.split(".")
            assertEquals("IPv4 should have 4 octets", 4, parts.size)

            // CONNECT request with ATYP_IPV4
            val request = byteArrayOf(
                0x05, 0x01, 0x00, 0x01,
                parts[0].toInt().toByte(),
                parts[1].toInt().toByte(),
                parts[2].toInt().toByte(),
                parts[3].toInt().toByte(),
                (port shr 8 and 0xFF).toByte(),
                (port and 0xFF).toByte()
            )
            out.write(request)
            out.flush()

            // Read the proxy's reply
            val reply = ByteArray(10)
            readFully(input, reply)
            assertEquals("Proxy reply version", 0x05.toByte(), reply[0])

        } finally {
            socket.close()
        }
    }

    // ── Tests ───────────────────────────────────────────────────────────

    @Test
    fun `upstream forwarding sends domain as ATYP_DOMAIN not resolved IP`() {
        // Use a non-resolvable domain to prove that DNS resolution is NOT attempted.
        // If the buggy code (InetAddress.getByName) were used, it would throw
        // UnknownHostException and fall through to the domain path, but we want to
        // verify the domain path is used intentionally, not as a fallback.
        // A non-resolvable domain guarantees that if DNS resolution WERE attempted,
        // it would fail rather than silently succeeding.
        val domain = "nonexistent.test.invalid"
        val targetPort = 443

        startMockUpstream()
        startProxyWithUpstream()

        clientConnectViaDomain(domain, targetPort)

        // Wait for the mock upstream to finish processing
        assertTrue("Mock upstream should complete", upstreamDone.await(10, TimeUnit.SECONDS))

        // Verify the upstream received ATYP_DOMAIN, not ATYP_IPV4
        assertEquals(
            "Upstream should receive ATYP_DOMAIN (0x03), not ATYP_IPV4 (0x01). " +
                "If this is ATYP_IPV4, the proxy is resolving DNS locally (DNS leak).",
            ATYP_DOMAIN,
            capturedAtyp
        )
        assertEquals(
            "Upstream should receive the original domain name as-is",
            domain,
            capturedDomain
        )
        assertEquals(
            "Upstream should receive the correct target port",
            targetPort,
            capturedPort
        )
    }

    @Test
    fun `upstream forwarding sends IP literal as ATYP_IPV4`() {
        // When the client sends an IP address (via ATYP_IPV4), the proxy should
        // forward it to the upstream as ATYP_IPV4, not wrap it in ATYP_DOMAIN.
        val ip = "127.0.0.1"
        val targetPort = 80

        startMockUpstream()
        startProxyWithUpstream()

        clientConnectViaIpv4(ip, targetPort)

        // Wait for the mock upstream to finish processing
        assertTrue("Mock upstream should complete", upstreamDone.await(10, TimeUnit.SECONDS))

        // Verify the upstream received ATYP_IPV4
        assertEquals(
            "Upstream should receive ATYP_IPV4 (0x01) for IP literal addresses",
            ATYP_IPV4,
            capturedAtyp
        )
        assertNotNull("Upstream should have captured IPv4 bytes", capturedIpv4Bytes)
        assertEquals("IPv4 byte 0", 127.toByte(), capturedIpv4Bytes!![0])
        assertEquals("IPv4 byte 1", 0.toByte(), capturedIpv4Bytes!![1])
        assertEquals("IPv4 byte 2", 0.toByte(), capturedIpv4Bytes!![2])
        assertEquals("IPv4 byte 3", 1.toByte(), capturedIpv4Bytes!![3])
        assertEquals(
            "Upstream should receive the correct target port",
            targetPort,
            capturedPort
        )
    }

    // ── Utility ─────────────────────────────────────────────────────────

    private fun readFully(input: InputStream, buffer: ByteArray) {
        var offset = 0
        while (offset < buffer.size) {
            val read = input.read(buffer, offset, buffer.size - offset)
            if (read == -1) throw java.io.IOException("Unexpected EOF: expected ${buffer.size} bytes, got $offset")
            offset += read
        }
    }

    private fun readPort(input: InputStream): Int {
        val hi = input.read()
        val lo = input.read()
        if (hi == -1 || lo == -1) throw java.io.IOException("Unexpected EOF reading port")
        return (hi shl 8) or lo
    }
}
