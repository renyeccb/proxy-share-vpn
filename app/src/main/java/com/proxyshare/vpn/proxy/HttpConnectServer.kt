package com.proxyshare.vpn.proxy

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URI
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean

/**
 * HTTP CONNECT proxy server implementing RFC 7231 Section 4.3.6.
 *
 * Supports:
 * - CONNECT tunneling for HTTPS
 * - Plain HTTP request forwarding (GET, POST, etc.)
 * - Optional Basic proxy authentication
 * - Optional upstream SOCKS5 proxy chaining
 * - Bidirectional data relay via Kotlin coroutines
 */
class HttpConnectServer(
    private val port: Int = 8080,
    private val authEnabled: Boolean = false,
    private val authUser: String = "",
    private val authPass: String = "",
    private val upstreamHost: String? = null,
    private val upstreamPort: Int = 0,
    private val upstreamUser: String? = null,
    private val upstreamPass: String? = null,
    private val onLog: (String) -> Unit = {}
) {
    private var serverJob: Job? = null
    private var serverSocket: ServerSocket? = null
    private val running = AtomicBoolean(false)

    companion object {
        private const val BUFFER_SIZE = 8192
        private const val CONNECT_TIMEOUT_MS = 30_000
        private const val READ_TIMEOUT_MS = 60_000
        private const val CRLF = "\r\n"

        // SOCKS5 constants
        private const val SOCKS5_VERSION: Byte = 0x05
        private const val SOCKS5_AUTH_NONE: Byte = 0x00
        private const val SOCKS5_AUTH_PASSWORD: Byte = 0x02
        private const val SOCKS5_AUTH_NO_ACCEPTABLE: Byte = 0xFF.toByte()
        private const val SOCKS5_CMD_CONNECT: Byte = 0x01
        private const val SOCKS5_ATYP_DOMAIN: Byte = 0x03
        private const val SOCKS5_REPLY_SUCCESS: Byte = 0x00
        private const val SOCKS5_PASSWORD_VERSION: Byte = 0x01
    }

    val isRunning: Boolean get() = running.get()

    /**
     * Start the proxy server, accepting connections in the given coroutine scope.
     */
    fun start(scope: CoroutineScope) {
        if (running.getAndSet(true)) {
            onLog("Server already running")
            return
        }

        serverJob = scope.launch(Dispatchers.IO) {
            try {
                val ss = ServerSocket()
                serverSocket = ss
                ss.reuseAddress = true
                ss.bind(InetSocketAddress("0.0.0.0", port))
                ss.soTimeout = 1000 // poll interval for shutdown checks

                onLog("HTTP CONNECT proxy listening on 0.0.0.0:$port")

                while (isActive && running.get()) {
                    val clientSocket = try {
                        ss.accept()
                    } catch (_: SocketTimeoutException) {
                        continue
                    } catch (e: SocketException) {
                        if (running.get()) onLog("Accept error: ${e.message}")
                        break
                    }

                    launch(Dispatchers.IO) {
                        handleClient(clientSocket)
                    }
                }
            } catch (e: IOException) {
                onLog("Server error: ${e.message}")
            } finally {
                onLog("Server stopped")
                running.set(false)
                closeQuietly(serverSocket)
                serverSocket = null
            }
        }
    }

    /**
     * Stop the proxy server and cancel all active connections.
     */
    fun stop() {
        if (!running.getAndSet(false)) return
        onLog("Stopping server...")
        closeQuietly(serverSocket)
        serverSocket = null
        serverJob?.cancel()
        serverJob = null
    }

    // -------------------------------------------------------------------------
    // Client handling
    // -------------------------------------------------------------------------

    private suspend fun handleClient(clientSocket: Socket) {
        val clientAddr = clientSocket.remoteSocketAddress?.toString() ?: "unknown"
        try {
            clientSocket.soTimeout = READ_TIMEOUT_MS
            val input = BufferedInputStream(clientSocket.getInputStream(), BUFFER_SIZE)
            val output = clientSocket.getOutputStream()

            // Read the request line
            val requestLine = readLine(input) ?: run {
                onLog("[$clientAddr] Empty request")
                return
            }

            onLog("[$clientAddr] $requestLine")

            // Read all headers
            val headers = readHeaders(input)

            // Check proxy authentication
            if (authEnabled && !checkAuth(headers)) {
                val response = "HTTP/1.1 407 Proxy Authentication Required${CRLF}" +
                    "Proxy-Authenticate: Basic realm=\"Proxy\"${CRLF}" +
                    "Content-Length: 0${CRLF}" +
                    CRLF
                withContext(Dispatchers.IO) {
                    output.write(response.toByteArray())
                    output.flush()
                }
                onLog("[$clientAddr] Authentication failed")
                return
            }

            val parts = requestLine.split(" ", limit = 3)
            if (parts.size < 3) {
                sendError(output, 400, "Bad Request")
                onLog("[$clientAddr] Malformed request line")
                return
            }

            val method = parts[0].uppercase()

            if (method == "CONNECT") {
                handleConnect(clientSocket, input, output, parts[1], clientAddr)
            } else {
                handlePlainHttp(clientSocket, input, output, requestLine, headers, clientAddr)
            }
        } catch (e: SocketTimeoutException) {
            onLog("[$clientAddr] Timeout: ${e.message}")
        } catch (e: IOException) {
            onLog("[$clientAddr] I/O error: ${e.message}")
        } catch (e: Exception) {
            onLog("[$clientAddr] Error: ${e.message}")
        } finally {
            closeQuietly(clientSocket)
        }
    }

    // -------------------------------------------------------------------------
    // CONNECT tunnel
    // -------------------------------------------------------------------------

    private suspend fun handleConnect(
        clientSocket: Socket,
        clientInput: InputStream,
        clientOutput: OutputStream,
        target: String,
        clientAddr: String
    ) {
        val (host, port) = parseHostPort(target, 443)

        onLog("[$clientAddr] CONNECT -> $host:$port")

        val remoteSocket: Socket
        try {
            remoteSocket = connectToTarget(host, port)
        } catch (e: Exception) {
            sendError(clientOutput, 502, "Bad Gateway")
            onLog("[$clientAddr] Failed to connect to $host:$port: ${e.message}")
            return
        }

        try {
            // Signal tunnel established
            val established = "HTTP/1.1 200 Connection established${CRLF}${CRLF}"
            withContext(Dispatchers.IO) {
                clientOutput.write(established.toByteArray())
                clientOutput.flush()
            }

            onLog("[$clientAddr] Tunnel established to $host:$port")

            // Bidirectional relay — use the buffered client streams so no
            // pre-read bytes (e.g. a pipelined TLS ClientHello) are lost.
            relay(clientInput, clientOutput, clientSocket, remoteSocket, clientAddr)
        } finally {
            closeQuietly(remoteSocket)
        }
    }

    // -------------------------------------------------------------------------
    // Plain HTTP forwarding
    // -------------------------------------------------------------------------

    private suspend fun handlePlainHttp(
        clientSocket: Socket,
        clientInput: InputStream,
        clientOutput: OutputStream,
        requestLine: String,
        headers: List<Pair<String, String>>,
        clientAddr: String
    ) {
        val parts = requestLine.split(" ", limit = 3)
        val method = parts[0]
        val rawUrl = parts[1]
        val httpVersion = parts[2]

        // Parse absolute URL
        val uri = try {
            URI(rawUrl)
        } catch (e: Exception) {
            sendError(clientOutput, 400, "Bad Request")
            onLog("[$clientAddr] Invalid URL: $rawUrl")
            return
        }

        val host = uri.host ?: run {
            // Not an absolute URL; try Host header
            headers.firstOrNull { it.first.equals("Host", ignoreCase = true) }?.second
                ?: run {
                    sendError(clientOutput, 400, "Bad Request")
                    onLog("[$clientAddr] Cannot determine target host")
                    return
                }
        }
        val port = if (uri.port > 0) uri.port else 80

        // Rewrite to relative path
        val path = if (uri.rawPath.isNullOrEmpty()) "/" else uri.rawPath
        val query = if (uri.rawQuery != null) "?${uri.rawQuery}" else ""
        val relativePath = "$path$query"

        onLog("[$clientAddr] $method -> $host:$port$relativePath")

        val remoteSocket: Socket
        try {
            remoteSocket = connectToTarget(host, port)
        } catch (e: Exception) {
            sendError(clientOutput, 502, "Bad Gateway")
            onLog("[$clientAddr] Failed to connect to $host:$port: ${e.message}")
            return
        }

        try {
            val remoteOutput = remoteSocket.getOutputStream()

            // Build the modified request
            val rewrittenRequestLine = "$method $relativePath $httpVersion$CRLF"

            withContext(Dispatchers.IO) {
                remoteOutput.write(rewrittenRequestLine.toByteArray())

                // Forward headers, stripping proxy-specific ones
                var hasHost = false
                for ((name, value) in headers) {
                    val lowerName = name.lowercase()
                    if (lowerName == "proxy-authorization" || lowerName == "proxy-connection") {
                        continue
                    }
                    if (lowerName == "host") hasHost = true
                    remoteOutput.write("$name: $value$CRLF".toByteArray())
                }
                if (!hasHost) {
                    val hostHeader = if (port == 80) host else "$host:$port"
                    remoteOutput.write("Host: $hostHeader$CRLF".toByteArray())
                }
                remoteOutput.write(CRLF.toByteArray())
                remoteOutput.flush()
            }

            // If there is a Content-Length, forward the body
            val contentLength = headers
                .firstOrNull { it.first.equals("Content-Length", ignoreCase = true) }
                ?.second?.toLongOrNull() ?: 0L

            if (contentLength > 0) {
                withContext(Dispatchers.IO) {
                    transferBytes(clientInput, remoteOutput, contentLength)
                }
            }

            // Relay response back to client — pass the buffered client
            // streams so any remaining data in the buffer is not lost.
            relay(clientInput, clientOutput, clientSocket, remoteSocket, clientAddr)
        } finally {
            closeQuietly(remoteSocket)
        }
    }

    // -------------------------------------------------------------------------
    // Target connection (direct or upstream SOCKS5)
    // -------------------------------------------------------------------------

    private suspend fun connectToTarget(targetHost: String, targetPort: Int): Socket {
        return if (upstreamHost != null && upstreamHost.isNotEmpty() && upstreamPort > 0) {
            connectViaSocks5(targetHost, targetPort)
        } else {
            connectDirect(targetHost, targetPort)
        }
    }

    private suspend fun connectDirect(host: String, port: Int): Socket {
        return withContext(Dispatchers.IO) {
            val socket = Socket()
            socket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
            socket.soTimeout = READ_TIMEOUT_MS
            socket
        }
    }

    /**
     * Connect to the target through an upstream SOCKS5 proxy.
     *
     * SOCKS5 handshake:
     * 1. Client greeting: version + auth methods
     * 2. Server choice: version + chosen method
     * 3. (If auth) Username/password sub-negotiation
     * 4. Connect request: version + cmd + rsv + atyp + addr + port
     * 5. Connect reply: version + rep + rsv + atyp + addr + port
     */
    private suspend fun connectViaSocks5(targetHost: String, targetPort: Int): Socket {
        return withContext(Dispatchers.IO) {
            val socket = Socket()
            socket.connect(InetSocketAddress(upstreamHost!!, upstreamPort), CONNECT_TIMEOUT_MS)
            socket.soTimeout = READ_TIMEOUT_MS

            val input = socket.getInputStream()
            val output = socket.getOutputStream()

            val needsAuth = !upstreamUser.isNullOrEmpty() && !upstreamPass.isNullOrEmpty()

            // Step 1: Client greeting
            if (needsAuth) {
                output.write(byteArrayOf(SOCKS5_VERSION, 2, SOCKS5_AUTH_NONE, SOCKS5_AUTH_PASSWORD))
            } else {
                output.write(byteArrayOf(SOCKS5_VERSION, 1, SOCKS5_AUTH_NONE))
            }
            output.flush()

            // Step 2: Server choice
            val greetingReply = ByteArray(2)
            readFully(input, greetingReply)
            if (greetingReply[0] != SOCKS5_VERSION) {
                socket.close()
                throw IOException("Upstream SOCKS5: invalid version ${greetingReply[0]}")
            }

            val chosenAuth = greetingReply[1]
            if (chosenAuth == SOCKS5_AUTH_NO_ACCEPTABLE) {
                socket.close()
                throw IOException("Upstream SOCKS5: no acceptable auth method")
            }

            // Step 3: Username/password auth if required
            if (chosenAuth == SOCKS5_AUTH_PASSWORD) {
                if (!needsAuth) {
                    socket.close()
                    throw IOException("Upstream SOCKS5: server requires auth but no credentials provided")
                }
                val userBytes = upstreamUser!!.toByteArray()
                val passBytes = upstreamPass!!.toByteArray()
                val authRequest = ByteArray(3 + userBytes.size + passBytes.size)
                authRequest[0] = SOCKS5_PASSWORD_VERSION
                authRequest[1] = userBytes.size.toByte()
                System.arraycopy(userBytes, 0, authRequest, 2, userBytes.size)
                authRequest[2 + userBytes.size] = passBytes.size.toByte()
                System.arraycopy(passBytes, 0, authRequest, 3 + userBytes.size, passBytes.size)
                output.write(authRequest)
                output.flush()

                val authReply = ByteArray(2)
                readFully(input, authReply)
                if (authReply[1] != 0x00.toByte()) {
                    socket.close()
                    throw IOException("Upstream SOCKS5: authentication failed")
                }
            } else if (chosenAuth != SOCKS5_AUTH_NONE) {
                socket.close()
                throw IOException("Upstream SOCKS5: unsupported auth method $chosenAuth")
            }

            // Step 4: CONNECT request with domain name
            val hostBytes = targetHost.toByteArray()
            val connectRequest = ByteArray(7 + hostBytes.size)
            connectRequest[0] = SOCKS5_VERSION
            connectRequest[1] = SOCKS5_CMD_CONNECT
            connectRequest[2] = 0x00 // reserved
            connectRequest[3] = SOCKS5_ATYP_DOMAIN
            connectRequest[4] = hostBytes.size.toByte()
            System.arraycopy(hostBytes, 0, connectRequest, 5, hostBytes.size)
            connectRequest[5 + hostBytes.size] = (targetPort shr 8 and 0xFF).toByte()
            connectRequest[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
            output.write(connectRequest)
            output.flush()

            // Step 5: Read CONNECT reply
            val replyHeader = ByteArray(4)
            readFully(input, replyHeader)
            if (replyHeader[0] != SOCKS5_VERSION) {
                socket.close()
                throw IOException("Upstream SOCKS5: invalid reply version")
            }
            if (replyHeader[1] != SOCKS5_REPLY_SUCCESS) {
                socket.close()
                throw IOException("Upstream SOCKS5: connect failed with code ${replyHeader[1]}")
            }

            // Skip the bound address in the reply
            when (replyHeader[3]) {
                0x01.toByte() -> {
                    // IPv4: 4 bytes addr + 2 bytes port
                    val skip = ByteArray(6)
                    readFully(input, skip)
                }
                0x03.toByte() -> {
                    // Domain: 1 byte len + domain + 2 bytes port
                    val domainLen = input.read()
                    if (domainLen < 0) throw IOException("Upstream SOCKS5: unexpected EOF")
                    val skip = ByteArray(domainLen + 2)
                    readFully(input, skip)
                }
                0x04.toByte() -> {
                    // IPv6: 16 bytes addr + 2 bytes port
                    val skip = ByteArray(18)
                    readFully(input, skip)
                }
                else -> {
                    socket.close()
                    throw IOException("Upstream SOCKS5: unknown address type ${replyHeader[3]}")
                }
            }

            socket
        }
    }

    // -------------------------------------------------------------------------
    // Bidirectional relay
    // -------------------------------------------------------------------------

    /**
     * Relay data bidirectionally between the client and the remote socket.
     *
     * Accepts the client's [InputStream] and [OutputStream] explicitly so that
     * the caller can pass the [BufferedInputStream] that was used for HTTP
     * header parsing.  Previously, this method obtained a **new** raw stream
     * via [Socket.getInputStream], which silently skipped any bytes that the
     * [BufferedInputStream] had already consumed from the underlying socket
     * (e.g. a pipelined TLS ClientHello), causing an immediate connection
     * reset on the peer side.
     */
    private suspend fun relay(
        clientIn: InputStream,
        clientOut: OutputStream,
        clientSocket: Socket,
        remoteSocket: Socket,
        tag: String
    ) {
        withContext(Dispatchers.IO) {
            val remoteIn = remoteSocket.getInputStream()
            val remoteOut = remoteSocket.getOutputStream()

            val job1 = launch {
                try {
                    pipeStream(clientIn, remoteOut, "$tag client->remote")
                } catch (e: IOException) {
                    onLog("[$tag] client->remote error: ${e.message}")
                } finally {
                    // Signal EOF to remote
                    try { remoteSocket.shutdownOutput() } catch (_: Exception) {}
                }
            }

            val job2 = launch {
                try {
                    pipeStream(remoteIn, clientOut, "$tag remote->client")
                } catch (e: IOException) {
                    onLog("[$tag] remote->client error: ${e.message}")
                } finally {
                    // Signal EOF to client
                    try { clientSocket.shutdownOutput() } catch (_: Exception) {}
                }
            }

            // Wait for both directions to finish
            job1.join()
            job2.join()

            onLog("[$tag] Relay completed")
        }
    }

    /**
     * Pipe bytes from [input] to [output] until EOF or a socket error.
     * Matches the proven implementation used by [Socks5Server].
     */
    private fun pipeStream(input: InputStream, output: OutputStream, tag: String) {
        val buffer = ByteArray(BUFFER_SIZE)
        var totalBytes = 0L
        try {
            while (true) {
                val bytesRead = input.read(buffer)
                if (bytesRead == -1) break
                output.write(buffer, 0, bytesRead)
                output.flush()
                totalBytes += bytesRead
            }
        } catch (_: SocketException) {
            // Socket closed — normal during shutdown
        } catch (_: SocketTimeoutException) {
            onLog("[$tag] Read timeout after relaying $totalBytes bytes")
        }
        onLog("[$tag] Relay finished, $totalBytes bytes transferred")
    }

    // -------------------------------------------------------------------------
    // Header parsing and authentication
    // -------------------------------------------------------------------------

    /**
     * Read a single line terminated by \r\n from the input stream.
     * Returns null on EOF. Does not include the trailing \r\n.
     */
    private fun readLine(input: InputStream): String? {
        val sb = StringBuilder()
        var prevCr = false
        while (true) {
            val b = input.read()
            if (b < 0) {
                return if (sb.isEmpty()) null else sb.toString()
            }
            val c = b.toChar()
            if (c == '\n' && prevCr) {
                // Remove trailing \r
                sb.deleteCharAt(sb.length - 1)
                return sb.toString()
            }
            prevCr = (c == '\r')
            sb.append(c)
        }
    }

    /**
     * Read HTTP headers until an empty line. Returns a list of (name, value) pairs.
     */
    private fun readHeaders(input: InputStream): List<Pair<String, String>> {
        val headers = mutableListOf<Pair<String, String>>()
        while (true) {
            val line = readLine(input) ?: break
            if (line.isEmpty()) break
            val colonIndex = line.indexOf(':')
            if (colonIndex > 0) {
                val name = line.substring(0, colonIndex).trim()
                val value = line.substring(colonIndex + 1).trim()
                headers.add(name to value)
            }
        }
        return headers
    }

    /**
     * Validate Proxy-Authorization header against configured credentials.
     */
    private fun checkAuth(headers: List<Pair<String, String>>): Boolean {
        val authHeader = headers
            .firstOrNull { it.first.equals("Proxy-Authorization", ignoreCase = true) }
            ?.second ?: return false

        if (!authHeader.startsWith("Basic ", ignoreCase = true)) return false

        val encoded = authHeader.substring(6).trim()
        val decoded = try {
            String(Base64.getDecoder().decode(encoded))
        } catch (_: Exception) {
            return false
        }

        val expected = "$authUser:$authPass"
        return decoded == expected
    }

    // -------------------------------------------------------------------------
    // Utility methods
    // -------------------------------------------------------------------------

    /**
     * Parse "host:port" string, using the given default port if none specified.
     */
    private fun parseHostPort(target: String, defaultPort: Int): Pair<String, Int> {
        // Handle IPv6: [::1]:port
        if (target.startsWith("[")) {
            val closeBracket = target.indexOf(']')
            if (closeBracket < 0) return target to defaultPort
            val host = target.substring(1, closeBracket)
            val port = if (closeBracket + 1 < target.length && target[closeBracket + 1] == ':') {
                target.substring(closeBracket + 2).toIntOrNull() ?: defaultPort
            } else {
                defaultPort
            }
            return host to port
        }

        val colonIndex = target.lastIndexOf(':')
        return if (colonIndex > 0) {
            val host = target.substring(0, colonIndex)
            val port = target.substring(colonIndex + 1).toIntOrNull() ?: defaultPort
            host to port
        } else {
            target to defaultPort
        }
    }

    private suspend fun sendError(output: OutputStream, code: Int, reason: String) {
        val body = "<html><body><h1>$code $reason</h1></body></html>"
        val response = "HTTP/1.1 $code $reason${CRLF}" +
            "Content-Type: text/html${CRLF}" +
            "Content-Length: ${body.length}${CRLF}" +
            "Connection: close${CRLF}" +
            CRLF +
            body
        withContext(Dispatchers.IO) {
            try {
                output.write(response.toByteArray())
                output.flush()
            } catch (_: IOException) {
                // Client may have disconnected
            }
        }
    }

    /**
     * Read exactly [buf.size] bytes from the input stream, or throw IOException.
     */
    private fun readFully(input: InputStream, buf: ByteArray) {
        var offset = 0
        while (offset < buf.size) {
            val n = input.read(buf, offset, buf.size - offset)
            if (n < 0) throw IOException("Unexpected end of stream (read $offset of ${buf.size})")
            offset += n
        }
    }

    /**
     * Transfer exactly [length] bytes from input to output.
     */
    private fun transferBytes(input: InputStream, output: OutputStream, length: Long) {
        val buffer = ByteArray(BUFFER_SIZE)
        var remaining = length
        while (remaining > 0) {
            val toRead = minOf(remaining, buffer.size.toLong()).toInt()
            val n = input.read(buffer, 0, toRead)
            if (n < 0) break
            output.write(buffer, 0, n)
            remaining -= n
        }
        output.flush()
    }

    private fun closeQuietly(closeable: java.io.Closeable?) {
        try {
            closeable?.close()
        } catch (_: Exception) {
            // Ignored
        }
    }
}
