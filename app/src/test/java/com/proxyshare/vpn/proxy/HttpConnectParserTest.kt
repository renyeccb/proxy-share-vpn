package com.proxyshare.vpn.proxy

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.PrintWriter
import java.net.Socket
import java.util.Base64

/**
 * Unit tests for the HTTP CONNECT proxy server.
 * Tests protocol parsing, authentication, and request handling.
 */
class HttpConnectParserTest {

    private lateinit var scope: CoroutineScope
    private lateinit var server: HttpConnectServer
    private val logs = mutableListOf<String>()
    private val testPort = 19081

    @Before
    fun setup() {
        logs.clear()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }

    @After
    fun teardown() {
        server.stop()
        scope.cancel()
        Thread.sleep(200)
    }

    private fun startServer(
        auth: Boolean = false,
        user: String = "proxyuser",
        pass: String = "proxypass"
    ) {
        server = HttpConnectServer(
            port = testPort,
            authEnabled = auth,
            authUser = user,
            authPass = pass,
            onLog = { logs.add(it) }
        )
        server.start(scope)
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
    fun `CONNECT request receives 200 response`() {
        startServer(auth = false)
        val socket = connectToServer()

        try {
            val writer = PrintWriter(socket.getOutputStream(), true)
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))

            // Send CONNECT request
            writer.print("CONNECT example.com:443 HTTP/1.1\r\n")
            writer.print("Host: example.com:443\r\n")
            writer.print("\r\n")
            writer.flush()

            // Read response line
            val responseLine = reader.readLine()
            assertNotNull("Should receive a response", responseLine)

            // Response should indicate success or connection error (depends on DNS)
            assertTrue(
                "Response should be HTTP",
                responseLine!!.startsWith("HTTP/1.1")
            )

            // Either 200 (connected) or 502 (gateway error if can't reach example.com)
            assertTrue(
                "Response should be 200 or 502",
                responseLine.contains("200") || responseLine.contains("502")
            )
        } finally {
            socket.close()
        }
    }

    @Test
    fun `auth required - missing credentials returns 407`() {
        startServer(auth = true, user = "admin", pass = "secret")
        val socket = connectToServer()

        try {
            val writer = PrintWriter(socket.getOutputStream(), true)
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))

            // Send CONNECT without auth
            writer.print("CONNECT example.com:443 HTTP/1.1\r\n")
            writer.print("Host: example.com:443\r\n")
            writer.print("\r\n")
            writer.flush()

            val responseLine = reader.readLine()
            assertNotNull("Should receive a response", responseLine)
            assertTrue(
                "Should return 407 Proxy Authentication Required",
                responseLine!!.contains("407")
            )
        } finally {
            socket.close()
        }
    }

    @Test
    fun `auth required - correct credentials accepted`() {
        startServer(auth = true, user = "admin", pass = "secret")
        val socket = connectToServer()

        try {
            val writer = PrintWriter(socket.getOutputStream(), true)
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))

            // Encode credentials
            val credentials = Base64.getEncoder().encodeToString("admin:secret".toByteArray())

            // Send CONNECT with valid auth
            writer.print("CONNECT example.com:443 HTTP/1.1\r\n")
            writer.print("Host: example.com:443\r\n")
            writer.print("Proxy-Authorization: Basic $credentials\r\n")
            writer.print("\r\n")
            writer.flush()

            val responseLine = reader.readLine()
            assertNotNull("Should receive a response", responseLine)
            // With valid auth, should get 200 or 502 (network), NOT 407
            assertFalse(
                "Should NOT return 407 with valid credentials",
                responseLine!!.contains("407")
            )
        } finally {
            socket.close()
        }
    }

    @Test
    fun `auth required - wrong credentials returns 407`() {
        startServer(auth = true, user = "admin", pass = "secret")
        val socket = connectToServer()

        try {
            val writer = PrintWriter(socket.getOutputStream(), true)
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))

            // Send wrong credentials
            val wrongCreds = Base64.getEncoder().encodeToString("admin:wrongpass".toByteArray())

            writer.print("CONNECT example.com:443 HTTP/1.1\r\n")
            writer.print("Host: example.com:443\r\n")
            writer.print("Proxy-Authorization: Basic $wrongCreds\r\n")
            writer.print("\r\n")
            writer.flush()

            val responseLine = reader.readLine()
            assertNotNull("Should receive a response", responseLine)
            assertTrue(
                "Should return 407 for wrong credentials",
                responseLine!!.contains("407")
            )
        } finally {
            socket.close()
        }
    }

    @Test
    fun `CONNECT with port parsing works correctly`() {
        startServer(auth = false)
        val socket = connectToServer()

        try {
            val writer = PrintWriter(socket.getOutputStream(), true)
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))

            // CONNECT with explicit port
            writer.print("CONNECT httpbin.org:80 HTTP/1.1\r\n")
            writer.print("Host: httpbin.org:80\r\n")
            writer.print("\r\n")
            writer.flush()

            val responseLine = reader.readLine()
            assertNotNull("Should receive a response", responseLine)
            assertTrue(
                "Response should be HTTP",
                responseLine!!.startsWith("HTTP/1.1")
            )
        } finally {
            socket.close()
        }
    }

    @Test
    fun `multiple connections handled concurrently`() {
        startServer(auth = false)

        val sockets = (1..3).map {
            val socket = connectToServer()
            val writer = PrintWriter(socket.getOutputStream(), true)
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))

            writer.print("CONNECT example.com:443 HTTP/1.1\r\n")
            writer.print("Host: example.com:443\r\n")
            writer.print("\r\n")
            writer.flush()

            Triple(socket, writer, reader)
        }

        try {
            // All should get responses
            sockets.forEach { (_, _, reader) ->
                val responseLine = reader.readLine()
                assertNotNull("Each connection should get a response", responseLine)
                assertTrue(
                    "Each response should be HTTP",
                    responseLine!!.startsWith("HTTP/1.1")
                )
            }
        } finally {
            sockets.forEach { (socket, _, _) ->
                try { socket.close() } catch (_: Exception) {}
            }
        }
    }
}
