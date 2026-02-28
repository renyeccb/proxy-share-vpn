package com.proxyshare.vpn.proxy

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket

/**
 * Unit tests for the SOCKS5 server handshake and protocol parsing.
 * Tests run locally against a real SOCKS5 server instance on localhost.
 */
class Socks5HandshakeTest {

    private lateinit var scope: CoroutineScope
    private lateinit var server: Socks5Server
    private val logs = mutableListOf<String>()
    private val testPort = 19080 // Use non-standard port to avoid conflicts

    @Before
    fun setup() {
        logs.clear()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }

    @After
    fun teardown() {
        server.stop()
        scope.cancel()
        Thread.sleep(200) // Let cleanup finish
    }

    // ── Helper methods ──────────────────────────────────────────────────

    private fun startServer(
        auth: Boolean = false,
        user: String = "testuser",
        pass: String = "testpass"
    ) {
        server = Socks5Server(
            port = testPort,
            authEnabled = auth,
            authUser = user,
            authPass = pass,
            onLog = { logs.add(it) }
        )
        server.start(scope)
        // Wait for server to be ready
        Thread.sleep(500)
    }

    private fun connectToServer(): Socket {
        return Socket("127.0.0.1", testPort).apply {
            soTimeout = 5000
        }
    }

    // ── Tests ───────────────────────────────────────────────────────────

    @Test
    fun `server starts and stops cleanly`() {
        startServer()
        assertTrue("Server should be running", server.isRunning)
        server.stop()
        Thread.sleep(200)
        assertFalse("Server should be stopped", server.isRunning)
    }

    @Test
    fun `SOCKS5 greeting with no-auth method succeeds`() {
        startServer(auth = false)
        val socket = connectToServer()

        try {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            // Send greeting: version=5, 1 method (no-auth=0x00)
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()

            // Read server response: version + selected method
            val response = ByteArray(2)
            val read = input.read(response)

            assertEquals("Should read 2 bytes", 2, read)
            assertEquals("Version should be 5", 0x05.toByte(), response[0])
            assertEquals("Selected method should be no-auth (0x00)", 0x00.toByte(), response[1])
        } finally {
            socket.close()
        }
    }

    @Test
    fun `SOCKS5 greeting with auth enabled selects user-pass method`() {
        startServer(auth = true)
        val socket = connectToServer()

        try {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            // Offer two methods: no-auth(0x00) and user/pass(0x02)
            out.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
            out.flush()

            val response = ByteArray(2)
            val read = input.read(response)

            assertEquals("Should read 2 bytes", 2, read)
            assertEquals("Version should be 5", 0x05.toByte(), response[0])
            assertEquals("Selected method should be user/pass (0x02)", 0x02.toByte(), response[1])
        } finally {
            socket.close()
        }
    }

    @Test
    fun `SOCKS5 auth with correct credentials succeeds`() {
        startServer(auth = true, user = "admin", pass = "secret")
        val socket = connectToServer()

        try {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            // Greeting with user/pass method
            out.write(byteArrayOf(0x05, 0x01, 0x02))
            out.flush()

            val greeting = ByteArray(2)
            input.read(greeting)
            assertEquals("Should select user/pass", 0x02.toByte(), greeting[1])

            // Send credentials: VER=0x01, ULEN=5, "admin", PLEN=6, "secret"
            val user = "admin".toByteArray()
            val pass = "secret".toByteArray()
            val authRequest = byteArrayOf(0x01, user.size.toByte()) + user +
                    byteArrayOf(pass.size.toByte()) + pass
            out.write(authRequest)
            out.flush()

            // Read auth response: VER=0x01, STATUS=0x00 (success)
            val authResponse = ByteArray(2)
            input.read(authResponse)

            assertEquals("Auth version should be 1", 0x01.toByte(), authResponse[0])
            assertEquals("Auth status should be success (0x00)", 0x00.toByte(), authResponse[1])
        } finally {
            socket.close()
        }
    }

    @Test
    fun `SOCKS5 auth with wrong credentials fails`() {
        startServer(auth = true, user = "admin", pass = "secret")
        val socket = connectToServer()

        try {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            // Greeting
            out.write(byteArrayOf(0x05, 0x01, 0x02))
            out.flush()
            val greeting = ByteArray(2)
            input.read(greeting)

            // Send wrong credentials
            val user = "admin".toByteArray()
            val pass = "wrong".toByteArray()
            val authRequest = byteArrayOf(0x01, user.size.toByte()) + user +
                    byteArrayOf(pass.size.toByte()) + pass
            out.write(authRequest)
            out.flush()

            // Read auth response: VER=0x01, STATUS=0x01 (failure)
            val authResponse = ByteArray(2)
            input.read(authResponse)

            assertEquals("Auth version should be 1", 0x01.toByte(), authResponse[0])
            assertNotEquals("Auth status should NOT be success", 0x00.toByte(), authResponse[1])
        } finally {
            socket.close()
        }
    }

    @Test
    fun `SOCKS5 CONNECT to IPv4 address sends valid reply`() {
        startServer(auth = false)

        // Start a local TCP server to be the CONNECT target
        val targetServer = java.net.ServerSocket(0) // random port
        val targetPort = targetServer.localPort
        targetServer.soTimeout = 5000

        val socket = connectToServer()

        try {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            // Greeting
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greeting = ByteArray(2)
            input.read(greeting)

            // CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP=1 (IPv4)
            // Target: 127.0.0.1:targetPort (local server)
            val portHigh = (targetPort shr 8).toByte()
            val portLow = (targetPort and 0xFF).toByte()
            out.write(byteArrayOf(
                0x05, 0x01, 0x00, 0x01, // VER, CMD, RSV, ATYP
                127, 0, 0, 1,           // 127.0.0.1
                portHigh, portLow       // port
            ))
            out.flush()

            // Accept connection on target server
            val targetClient = targetServer.accept()

            // Read SOCKS5 reply: should be at least 10 bytes for IPv4
            val reply = ByteArray(10)
            val read = readFully(input, reply)

            assertTrue("Should read at least 4 bytes of reply, got $read", read >= 4)
            assertEquals("Reply version should be 5", 0x05.toByte(), reply[0])
            assertEquals("Reply should be success (0x00)", 0x00.toByte(), reply[1])
            assertEquals("RSV should be 0", 0x00.toByte(), reply[2])

            targetClient.close()
        } finally {
            socket.close()
            targetServer.close()
        }
    }

    @Test
    fun `SOCKS5 CONNECT with domain name format is valid`() {
        startServer(auth = false)
        val socket = connectToServer()

        try {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            // Greeting
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greeting = ByteArray(2)
            input.read(greeting)

            // CONNECT with domain: ATYP=3, domain="example.com" (11 bytes), port 80
            val domain = "example.com".toByteArray()
            val request = byteArrayOf(
                0x05, 0x01, 0x00, 0x03,         // VER, CMD, RSV, ATYP_DOMAIN
                domain.size.toByte()             // domain length
            ) + domain + byteArrayOf(0x00, 0x50) // port 80

            out.write(request)
            out.flush()

            // Read reply
            val reply = ByteArray(10)
            val read = readFully(input, reply)

            assertTrue("Should read reply", read >= 4)
            assertEquals("Reply version should be 5", 0x05.toByte(), reply[0])
            assertEquals("RSV should be 0", 0x00.toByte(), reply[2])
        } finally {
            socket.close()
        }
    }

    @Test
    fun `client offering no acceptable auth methods gets rejected`() {
        startServer(auth = true)
        val socket = connectToServer()

        try {
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            // Only offer no-auth (0x00) when server requires user/pass
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()

            val response = ByteArray(2)
            val read = input.read(response)

            assertEquals("Should read 2 bytes", 2, read)
            assertEquals("Version should be 5", 0x05.toByte(), response[0])
            // Server should select 0xFF (no acceptable method) since we didn't offer 0x02
            assertEquals("Should reject with 0xFF", 0xFF.toByte(), response[1])
        } finally {
            socket.close()
        }
    }

    // Helper to read exactly n bytes
    private fun readFully(input: InputStream, buffer: ByteArray): Int {
        var offset = 0
        var attempts = 0
        while (offset < buffer.size && attempts < 10) {
            val read = try {
                input.read(buffer, offset, buffer.size - offset)
            } catch (e: Exception) {
                return offset
            }
            if (read <= 0) return offset
            offset += read
            attempts++
        }
        return offset
    }
}
