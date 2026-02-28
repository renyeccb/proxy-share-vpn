package com.proxyshare.vpn.proxy

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer

/**
 * Full SOCKS5 proxy server implementing RFC 1928 (SOCKS5) and RFC 1929 (username/password auth).
 *
 * Supports:
 * - CONNECT command (0x01) with IPv4, domain, and IPv6 address types
 * - Optional username/password authentication
 * - Optional upstream SOCKS5 forwarding
 * - Direct connections when no upstream is configured
 * - Bidirectional coroutine-based data relay
 * - Clean shutdown via Job cancellation
 */
class Socks5Server(
    private val port: Int = 1080,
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

    companion object {
        private const val SOCKS_VERSION: Byte = 0x05
        private const val AUTH_VERSION: Byte = 0x01

        // Authentication methods
        private const val AUTH_NONE: Byte = 0x00
        private const val AUTH_USERNAME_PASSWORD: Byte = 0x02
        private const val AUTH_NO_ACCEPTABLE: Byte = 0xFF.toByte()

        // Commands
        private const val CMD_CONNECT: Byte = 0x01

        // Address types
        private const val ATYP_IPV4: Byte = 0x01
        private const val ATYP_DOMAIN: Byte = 0x03
        private const val ATYP_IPV6: Byte = 0x04

        // Reply codes
        private const val REP_SUCCESS: Byte = 0x00
        private const val REP_GENERAL_FAILURE: Byte = 0x01
        private const val REP_NOT_ALLOWED: Byte = 0x02
        private const val REP_NETWORK_UNREACHABLE: Byte = 0x03
        private const val REP_HOST_UNREACHABLE: Byte = 0x04
        private const val REP_CONNECTION_REFUSED: Byte = 0x05
        private const val REP_CMD_NOT_SUPPORTED: Byte = 0x07
        private const val REP_ATYP_NOT_SUPPORTED: Byte = 0x08

        private const val CONNECT_TIMEOUT_MS = 30_000
        private const val READ_TIMEOUT_MS = 60_000
        private const val BUFFER_SIZE = 8192
    }

    val isRunning: Boolean
        get() = serverJob?.isActive == true

    /**
     * Start the SOCKS5 server. Accepts connections in a loop on [Dispatchers.IO].
     */
    fun start(scope: CoroutineScope) {
        if (isRunning) {
            onLog("Server already running on port $port")
            return
        }

        serverJob = scope.launch(Dispatchers.IO) {
            try {
                serverSocket = ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress("0.0.0.0", port))
                    soTimeout = 1000 // 1s accept timeout so we can check isActive
                }
                onLog("SOCKS5 server started on 0.0.0.0:$port (auth=${if (authEnabled) "user/pass" else "none"})")

                while (isActive) {
                    val clientSocket = try {
                        serverSocket?.accept()
                    } catch (_: SocketTimeoutException) {
                        continue
                    } catch (_: SocketException) {
                        // ServerSocket was closed during accept
                        break
                    }

                    clientSocket?.let { socket ->
                        launch(Dispatchers.IO) {
                            handleClient(socket)
                        }
                    }
                }
            } catch (e: Exception) {
                onLog("Server error: ${e.message}")
            } finally {
                closeServerSocket()
                onLog("SOCKS5 server stopped")
            }
        }
    }

    /**
     * Stop the SOCKS5 server and cancel all client handling coroutines.
     */
    fun stop() {
        onLog("Stopping SOCKS5 server...")
        closeServerSocket()
        serverJob?.cancel()
        serverJob = null
    }

    private fun closeServerSocket() {
        try {
            serverSocket?.close()
        } catch (_: IOException) {
        }
        serverSocket = null
    }

    // ── Client handling ──────────────────────────────────────────────────

    private suspend fun handleClient(clientSocket: Socket) {
        val clientAddr = clientSocket.remoteSocketAddress.toString()
        onLog("New connection from $clientAddr")

        try {
            clientSocket.soTimeout = READ_TIMEOUT_MS

            val input = clientSocket.getInputStream()
            val output = clientSocket.getOutputStream()

            // Step 1: Method negotiation
            if (!handleMethodNegotiation(input, output)) {
                onLog("[$clientAddr] Method negotiation failed")
                return
            }

            // Step 2: Authentication (if enabled)
            if (authEnabled) {
                if (!handleAuthentication(input, output, clientAddr)) {
                    onLog("[$clientAddr] Authentication failed")
                    return
                }
            }

            // Step 3: Handle the CONNECT request
            handleRequest(clientSocket, input, output, clientAddr)

        } catch (e: SocketTimeoutException) {
            onLog("[$clientAddr] Timeout: ${e.message}")
        } catch (e: IOException) {
            onLog("[$clientAddr] I/O error: ${e.message}")
        } catch (e: Exception) {
            onLog("[$clientAddr] Error: ${e.message}")
        } finally {
            closeQuietly(clientSocket)
            onLog("[$clientAddr] Connection closed")
        }
    }

    // ── SOCKS5 Method Negotiation (RFC 1928 Section 3) ───────────────────

    /**
     * Reads the client's method selection message and responds with the chosen method.
     * Returns true if negotiation succeeded.
     */
    private suspend fun handleMethodNegotiation(
        input: InputStream,
        output: OutputStream
    ): Boolean = withContext(Dispatchers.IO) {
        val ver = input.read()
        if (ver != SOCKS_VERSION.toInt() and 0xFF) {
            onLog("Invalid SOCKS version: $ver")
            return@withContext false
        }

        val nMethods = input.read()
        if (nMethods <= 0) {
            onLog("No methods offered")
            return@withContext false
        }

        val methods = ByteArray(nMethods)
        readFully(input, methods)

        val requiredMethod = if (authEnabled) AUTH_USERNAME_PASSWORD else AUTH_NONE

        val methodAvailable = methods.any { it == requiredMethod }
        if (!methodAvailable) {
            // No acceptable method
            output.write(byteArrayOf(SOCKS_VERSION, AUTH_NO_ACCEPTABLE))
            output.flush()
            onLog("No acceptable auth method (required: ${requiredMethod.toInt() and 0xFF})")
            return@withContext false
        }

        output.write(byteArrayOf(SOCKS_VERSION, requiredMethod))
        output.flush()
        true
    }

    // ── Username/Password Authentication (RFC 1929) ──────────────────────

    /**
     * Handles username/password sub-negotiation.
     * Returns true if authentication succeeded.
     */
    private suspend fun handleAuthentication(
        input: InputStream,
        output: OutputStream,
        clientAddr: String
    ): Boolean = withContext(Dispatchers.IO) {
        val ver = input.read()
        if (ver != AUTH_VERSION.toInt() and 0xFF) {
            onLog("[$clientAddr] Invalid auth sub-negotiation version: $ver")
            output.write(byteArrayOf(AUTH_VERSION, 0x01)) // failure
            output.flush()
            return@withContext false
        }

        // Read username
        val uLen = input.read()
        if (uLen <= 0) {
            output.write(byteArrayOf(AUTH_VERSION, 0x01))
            output.flush()
            return@withContext false
        }
        val userBytes = ByteArray(uLen)
        readFully(input, userBytes)
        val user = String(userBytes, Charsets.UTF_8)

        // Read password
        val pLen = input.read()
        if (pLen < 0) {
            output.write(byteArrayOf(AUTH_VERSION, 0x01))
            output.flush()
            return@withContext false
        }
        val passBytes = ByteArray(pLen)
        readFully(input, passBytes)
        val pass = String(passBytes, Charsets.UTF_8)

        val success = user == authUser && pass == authPass
        val status: Byte = if (success) 0x00 else 0x01
        output.write(byteArrayOf(AUTH_VERSION, status))
        output.flush()

        if (!success) {
            onLog("[$clientAddr] Auth failed for user '$user'")
        } else {
            onLog("[$clientAddr] Auth succeeded for user '$user'")
        }

        success
    }

    // ── SOCKS5 Request Handling (RFC 1928 Section 4) ─────────────────────

    /**
     * Parses the CONNECT request, establishes the target connection
     * (directly or through upstream), and starts bidirectional relay.
     */
    private suspend fun handleRequest(
        clientSocket: Socket,
        input: InputStream,
        output: OutputStream,
        clientAddr: String
    ) = withContext(Dispatchers.IO) {
        // Read request header: VER CMD RSV ATYP
        val header = ByteArray(4)
        readFully(input, header)

        val ver = header[0].toInt() and 0xFF
        val cmd = header[1]
        // header[2] is reserved
        val atyp = header[3]

        if (ver != SOCKS_VERSION.toInt() and 0xFF) {
            onLog("[$clientAddr] Invalid version in request: $ver")
            sendReply(output, REP_GENERAL_FAILURE, ATYP_IPV4)
            return@withContext
        }

        if (cmd != CMD_CONNECT) {
            onLog("[$clientAddr] Unsupported command: ${cmd.toInt() and 0xFF}")
            sendReply(output, REP_CMD_NOT_SUPPORTED, ATYP_IPV4)
            return@withContext
        }

        // Parse destination address
        val target = parseAddress(input, atyp, clientAddr) ?: run {
            sendReply(output, REP_ATYP_NOT_SUPPORTED, ATYP_IPV4)
            return@withContext
        }

        val targetHost = target.first
        val targetPort = target.second

        onLog("[$clientAddr] CONNECT $targetHost:$targetPort")

        // Establish connection to target (direct or via upstream)
        var targetSocket: Socket? = null
        try {
            targetSocket = if (upstreamHost != null && upstreamHost.isNotEmpty() && upstreamPort > 0) {
                connectViaUpstream(targetHost, targetPort, clientAddr)
            } else {
                connectDirect(targetHost, targetPort, clientAddr)
            }

            if (targetSocket == null) {
                sendReply(output, REP_HOST_UNREACHABLE, ATYP_IPV4)
                return@withContext
            }

            // Send success reply with bound address/port
            val boundAddr = targetSocket.localAddress
            val boundPort = targetSocket.localPort
            sendSuccessReply(output, boundAddr, boundPort)

            onLog("[$clientAddr] Connected to $targetHost:$targetPort, relaying data")

            // Bidirectional relay
            relay(clientSocket, targetSocket, clientAddr)

        } catch (e: Exception) {
            onLog("[$clientAddr] Connection error: ${e.message}")
            val rep = when (e) {
                is SocketTimeoutException -> REP_HOST_UNREACHABLE
                is java.net.ConnectException -> REP_CONNECTION_REFUSED
                is java.net.NoRouteToHostException -> REP_NETWORK_UNREACHABLE
                is java.net.UnknownHostException -> REP_HOST_UNREACHABLE
                else -> REP_GENERAL_FAILURE
            }
            try {
                sendReply(output, rep, ATYP_IPV4)
            } catch (_: IOException) {
            }
        } finally {
            closeQuietly(targetSocket)
        }
    }

    /**
     * Parses the destination address from the SOCKS5 request based on the address type.
     * Returns a pair of (host, port) or null if the address type is unsupported.
     */
    private suspend fun parseAddress(
        input: InputStream,
        atyp: Byte,
        clientAddr: String
    ): Pair<String, Int>? = withContext(Dispatchers.IO) {
        when (atyp) {
            ATYP_IPV4 -> {
                val addr = ByteArray(4)
                readFully(input, addr)
                val port = readPort(input)
                val host = InetAddress.getByAddress(addr).hostAddress
                    ?: "${addr[0].toInt() and 0xFF}.${addr[1].toInt() and 0xFF}.${addr[2].toInt() and 0xFF}.${addr[3].toInt() and 0xFF}"
                Pair(host, port)
            }
            ATYP_DOMAIN -> {
                val domainLen = input.read()
                if (domainLen <= 0) {
                    onLog("[$clientAddr] Invalid domain length")
                    return@withContext null
                }
                val domainBytes = ByteArray(domainLen)
                readFully(input, domainBytes)
                val domain = String(domainBytes, Charsets.UTF_8)
                val port = readPort(input)
                Pair(domain, port)
            }
            ATYP_IPV6 -> {
                val addr = ByteArray(16)
                readFully(input, addr)
                val port = readPort(input)
                val host = InetAddress.getByAddress(addr).hostAddress
                    ?: addr.joinToString(":") { String.format("%02x", it) }
                Pair(host, port)
            }
            else -> {
                onLog("[$clientAddr] Unsupported address type: ${atyp.toInt() and 0xFF}")
                null
            }
        }
    }

    // ── Connection Strategies ────────────────────────────────────────────

    /**
     * Connect directly to the target host/port.
     */
    private suspend fun connectDirect(
        host: String,
        port: Int,
        clientAddr: String
    ): Socket = withContext(Dispatchers.IO) {
        onLog("[$clientAddr] Direct connect to $host:$port")
        val socket = Socket()
        socket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
        socket.soTimeout = READ_TIMEOUT_MS
        socket
    }

    /**
     * Connect to the target via an upstream SOCKS5 proxy.
     * Performs a full SOCKS5 handshake with the upstream, including optional auth.
     */
    private suspend fun connectViaUpstream(
        targetHost: String,
        targetPort: Int,
        clientAddr: String
    ): Socket = withContext(Dispatchers.IO) {
        onLog("[$clientAddr] Connecting via upstream $upstreamHost:$upstreamPort -> $targetHost:$targetPort")

        val socket = Socket()
        try {
            socket.connect(InetSocketAddress(upstreamHost!!, upstreamPort), CONNECT_TIMEOUT_MS)
            socket.soTimeout = READ_TIMEOUT_MS

            val upIn = socket.getInputStream()
            val upOut = socket.getOutputStream()

            // ── Upstream SOCKS5 handshake ──

            // Method negotiation
            val hasUpstreamAuth = !upstreamUser.isNullOrEmpty() && !upstreamPass.isNullOrEmpty()
            if (hasUpstreamAuth) {
                // Offer both no-auth and user/pass
                upOut.write(byteArrayOf(SOCKS_VERSION, 0x02, AUTH_NONE, AUTH_USERNAME_PASSWORD))
            } else {
                upOut.write(byteArrayOf(SOCKS_VERSION, 0x01, AUTH_NONE))
            }
            upOut.flush()

            // Read method selection
            val methodReply = ByteArray(2)
            readFully(upIn, methodReply)

            if (methodReply[0].toInt() and 0xFF != SOCKS_VERSION.toInt() and 0xFF) {
                throw IOException("Upstream returned invalid SOCKS version: ${methodReply[0].toInt() and 0xFF}")
            }

            val selectedMethod = methodReply[1]
            when {
                selectedMethod == AUTH_USERNAME_PASSWORD && hasUpstreamAuth -> {
                    // Perform username/password auth with upstream
                    val userBytes = upstreamUser!!.toByteArray(Charsets.UTF_8)
                    val passBytes = upstreamPass!!.toByteArray(Charsets.UTF_8)
                    val authRequest = ByteArray(3 + userBytes.size + passBytes.size)
                    authRequest[0] = AUTH_VERSION
                    authRequest[1] = userBytes.size.toByte()
                    System.arraycopy(userBytes, 0, authRequest, 2, userBytes.size)
                    authRequest[2 + userBytes.size] = passBytes.size.toByte()
                    System.arraycopy(passBytes, 0, authRequest, 3 + userBytes.size, passBytes.size)
                    upOut.write(authRequest)
                    upOut.flush()

                    val authReply = ByteArray(2)
                    readFully(upIn, authReply)
                    if (authReply[1].toInt() and 0xFF != 0x00) {
                        throw IOException("Upstream auth failed (status: ${authReply[1].toInt() and 0xFF})")
                    }
                    onLog("[$clientAddr] Upstream auth succeeded")
                }
                selectedMethod == AUTH_NONE -> {
                    // No auth needed
                }
                selectedMethod == AUTH_NO_ACCEPTABLE -> {
                    throw IOException("Upstream: no acceptable auth method")
                }
                else -> {
                    throw IOException("Upstream selected unsupported method: ${selectedMethod.toInt() and 0xFF}")
                }
            }

            // ── Send CONNECT request to upstream ──
            val connectRequest = buildConnectRequest(targetHost, targetPort)
            upOut.write(connectRequest)
            upOut.flush()

            // ── Read CONNECT reply from upstream ──
            val replyHeader = ByteArray(4)
            readFully(upIn, replyHeader)

            if (replyHeader[0].toInt() and 0xFF != SOCKS_VERSION.toInt() and 0xFF) {
                throw IOException("Upstream reply: invalid version ${replyHeader[0].toInt() and 0xFF}")
            }

            val rep = replyHeader[1].toInt() and 0xFF
            if (rep != 0x00) {
                throw IOException("Upstream CONNECT failed with reply code: $rep")
            }

            // Skip bound address in reply
            val replyAtyp = replyHeader[3]
            skipBoundAddress(upIn, replyAtyp)

            onLog("[$clientAddr] Upstream tunnel established to $targetHost:$targetPort")
            socket

        } catch (e: Exception) {
            closeQuietly(socket)
            throw e
        }
    }

    /**
     * Builds a SOCKS5 CONNECT request for the given target.
     * Only uses IP ATYP when the host is already an IP literal.
     * Otherwise uses ATYP_DOMAIN to avoid leaking DNS queries locally.
     */
    private fun buildConnectRequest(host: String, port: Int): ByteArray {
        return try {
            val addr = InetAddress.getByName(host)
            if (host == addr.hostAddress) { // Already an IP literal
                when (addr) {
                    is Inet4Address -> {
                        val ipBytes = addr.address
                        val buf = ByteArray(10)
                        buf[0] = SOCKS_VERSION
                        buf[1] = CMD_CONNECT
                        buf[2] = 0x00
                        buf[3] = ATYP_IPV4
                        System.arraycopy(ipBytes, 0, buf, 4, 4)
                        buf[8] = (port shr 8 and 0xFF).toByte()
                        buf[9] = (port and 0xFF).toByte()
                        buf
                    }
                    is Inet6Address -> {
                        val ipBytes = addr.address
                        val buf = ByteArray(22)
                        buf[0] = SOCKS_VERSION
                        buf[1] = CMD_CONNECT
                        buf[2] = 0x00
                        buf[3] = ATYP_IPV6
                        System.arraycopy(ipBytes, 0, buf, 4, 16)
                        buf[20] = (port shr 8 and 0xFF).toByte()
                        buf[21] = (port and 0xFF).toByte()
                        buf
                    }
                    else -> buildDomainConnectRequest(host, port)
                }
            } else {
                buildDomainConnectRequest(host, port) // Forward domain as-is
            }
        } catch (_: Exception) {
            buildDomainConnectRequest(host, port)
        }
    }

    private fun buildDomainConnectRequest(host: String, port: Int): ByteArray {
        val domainBytes = host.toByteArray(Charsets.UTF_8)
        val buf = ByteArray(7 + domainBytes.size) // VER CMD RSV ATYP LEN DOMAIN PORT(2)
        buf[0] = SOCKS_VERSION
        buf[1] = CMD_CONNECT
        buf[2] = 0x00
        buf[3] = ATYP_DOMAIN
        buf[4] = domainBytes.size.toByte()
        System.arraycopy(domainBytes, 0, buf, 5, domainBytes.size)
        buf[5 + domainBytes.size] = (port shr 8 and 0xFF).toByte()
        buf[6 + domainBytes.size] = (port and 0xFF).toByte()
        return buf
    }

    /**
     * Skips the BND.ADDR and BND.PORT fields in a SOCKS5 reply,
     * based on the address type.
     */
    private fun skipBoundAddress(input: InputStream, atyp: Byte) {
        when (atyp) {
            ATYP_IPV4 -> {
                // 4 bytes IPv4 + 2 bytes port
                val skip = ByteArray(6)
                readFully(input, skip)
            }
            ATYP_DOMAIN -> {
                val len = input.read()
                if (len > 0) {
                    val skip = ByteArray(len + 2) // domain + 2 bytes port
                    readFully(input, skip)
                }
            }
            ATYP_IPV6 -> {
                // 16 bytes IPv6 + 2 bytes port
                val skip = ByteArray(18)
                readFully(input, skip)
            }
            else -> {
                // Unknown type; try to skip a reasonable amount
                val skip = ByteArray(6)
                readFully(input, skip)
            }
        }
    }

    // ── SOCKS5 Reply ─────────────────────────────────────────────────────

    /**
     * Sends a SOCKS5 reply with a success status, including the bound address/port.
     */
    private fun sendSuccessReply(output: OutputStream, boundAddr: InetAddress, boundPort: Int) {
        when (boundAddr) {
            is Inet4Address -> {
                val reply = ByteArray(10)
                reply[0] = SOCKS_VERSION
                reply[1] = REP_SUCCESS
                reply[2] = 0x00
                reply[3] = ATYP_IPV4
                System.arraycopy(boundAddr.address, 0, reply, 4, 4)
                reply[8] = (boundPort shr 8 and 0xFF).toByte()
                reply[9] = (boundPort and 0xFF).toByte()
                output.write(reply)
                output.flush()
            }
            is Inet6Address -> {
                val reply = ByteArray(22)
                reply[0] = SOCKS_VERSION
                reply[1] = REP_SUCCESS
                reply[2] = 0x00
                reply[3] = ATYP_IPV6
                System.arraycopy(boundAddr.address, 0, reply, 4, 16)
                reply[20] = (boundPort shr 8 and 0xFF).toByte()
                reply[21] = (boundPort and 0xFF).toByte()
                output.write(reply)
                output.flush()
            }
            else -> {
                // Fallback: send as IPv4 zeroed
                sendReply(output, REP_SUCCESS, ATYP_IPV4)
            }
        }
    }

    /**
     * Sends a SOCKS5 reply with the given reply code and a zeroed bound address.
     */
    private fun sendReply(output: OutputStream, rep: Byte, atyp: Byte) {
        val reply = when (atyp) {
            ATYP_IPV6 -> ByteArray(22) // VER REP RSV ATYP ADDR(16) PORT(2)
            else -> ByteArray(10) // VER REP RSV ATYP ADDR(4) PORT(2)
        }
        reply[0] = SOCKS_VERSION
        reply[1] = rep
        reply[2] = 0x00
        reply[3] = atyp
        // Remaining bytes are already 0x00 (zeroed address and port)
        output.write(reply)
        output.flush()
    }

    // ── Bidirectional Relay ──────────────────────────────────────────────

    /**
     * Relays data bidirectionally between [client] and [target] using two coroutines.
     * Returns when either direction encounters an error or EOF.
     */
    private suspend fun relay(client: Socket, target: Socket, tag: String) {
        withContext(Dispatchers.IO) {
            val clientToTarget = launch {
                try {
                    pipeStream(
                        client.getInputStream(),
                        target.getOutputStream(),
                        "$tag client->target"
                    )
                } catch (_: IOException) {
                } finally {
                    // Shutdown target output to signal EOF
                    try {
                        target.shutdownOutput()
                    } catch (_: Exception) {
                    }
                }
            }

            val targetToClient = launch {
                try {
                    pipeStream(
                        target.getInputStream(),
                        client.getOutputStream(),
                        "$tag target->client"
                    )
                } catch (_: IOException) {
                } finally {
                    // Shutdown client output to signal EOF
                    try {
                        client.shutdownOutput()
                    } catch (_: Exception) {
                    }
                }
            }

            // Wait for both directions to complete
            clientToTarget.join()
            targetToClient.join()
        }
    }

    /**
     * Pipes data from [input] to [output] until EOF or error.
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

    // ── Utility Functions ────────────────────────────────────────────────

    /**
     * Reads exactly [buffer.size] bytes from [input].
     * Throws [IOException] if EOF is reached before the buffer is filled.
     */
    private fun readFully(input: InputStream, buffer: ByteArray) {
        var offset = 0
        while (offset < buffer.size) {
            val bytesRead = input.read(buffer, offset, buffer.size - offset)
            if (bytesRead == -1) {
                throw IOException("Unexpected EOF: expected ${buffer.size} bytes, got $offset")
            }
            offset += bytesRead
        }
    }

    /**
     * Reads a 2-byte big-endian port number from the input stream.
     */
    private fun readPort(input: InputStream): Int {
        val hi = input.read()
        val lo = input.read()
        if (hi == -1 || lo == -1) {
            throw IOException("Unexpected EOF reading port")
        }
        return (hi shl 8) or lo
    }

    /**
     * Closes a socket without throwing.
     */
    private fun closeQuietly(socket: Socket?) {
        try {
            socket?.close()
        } catch (_: IOException) {
        }
    }
}
