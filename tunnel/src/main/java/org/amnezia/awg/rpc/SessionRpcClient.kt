package org.amnezia.awg.rpc

import com.connectrpc.ProtocolClientConfig
import com.connectrpc.getOrThrow
import com.connectrpc.extensions.GoogleJavaLiteProtobufStrategy
import com.connectrpc.impl.ProtocolClient
import com.connectrpc.okhttp.ConnectOkHttpClient
import com.connectrpc.protocols.NetworkProtocol
import kotlinx.coroutines.Dispatchers
import okhttp3.Dns
import okhttp3.OkHttpClient
import org.amnezia.awg.rpc.session.v1.GetSessionMetadataRequest
import org.amnezia.awg.rpc.session.v1.SessionServiceClient
import org.amnezia.awg.rpc.session.v1.SessionMetadata as SessionMetadataMessage
import java.io.Closeable
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.TimeUnit

/** Typed, application-level view of the active tunnel session metadata. */
data class SessionMetadata(
    val sessionId: UUID,
    val createdAtUnixMs: Long,
    val peerCount: Long,
)

/** Connect-Kotlin client for the Rust engine's loopback-only session service. */
class SessionRpcClient(port: Int) : Closeable {
    private val httpClient = OkHttpClient.Builder()
        .dns(Dns { hostname ->
            if (hostname != LOOPBACK_HOST) {
                throw UnknownHostException("Session RPC only resolves $LOOPBACK_HOST")
            }
            listOf(InetAddress.getByAddress(LOOPBACK_HOST, LOOPBACK_ADDRESS))
        })
        .proxy(Proxy.NO_PROXY)
        .connectTimeout(1, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .callTimeout(5, TimeUnit.SECONDS)
        .build()

    private val sessionService: SessionServiceClient

    init {
        require(port in 1..65535) { "Session RPC port is invalid" }
        val protocolClient = ProtocolClient(
            httpClient = ConnectOkHttpClient(httpClient),
            config = ProtocolClientConfig(
                host = "http://$LOOPBACK_HOST:$port",
                serializationStrategy = GoogleJavaLiteProtobufStrategy(),
                networkProtocol = NetworkProtocol.CONNECT,
                ioCoroutineContext = Dispatchers.IO,
            ),
        )
        sessionService = SessionServiceClient(protocolClient)
    }

    /** Fetch metadata using the generated ConnectRPC client and Protobuf message. */
    suspend fun getSessionMetadata(): SessionMetadata {
        val message: SessionMetadataMessage = sessionService.getSessionMetadata(
            GetSessionMetadataRequest.getDefaultInstance(),
        ).getOrThrow()
        val sessionIdBytes = message.sessionId.toByteArray()
        check(sessionIdBytes.size == UUID_BYTES) { "ConnectRPC returned an invalid session UUID" }
        val sessionId = ByteBuffer.wrap(sessionIdBytes).let { UUID(it.long, it.long) }
        check(sessionId.version() == 4 && sessionId.variant() == 2) {
            "ConnectRPC returned a non-UUIDv4 session ID"
        }

        return SessionMetadata(
            sessionId = sessionId,
            createdAtUnixMs = message.createdAtUnixMs,
            peerCount = Integer.toUnsignedLong(message.peerCount),
        )
    }

    override fun close() {
        httpClient.dispatcher.cancelAll()
        httpClient.dispatcher.executorService.shutdown()
        httpClient.connectionPool.evictAll()
    }

    private companion object {
        const val LOOPBACK_HOST = "localhost"
        const val UUID_BYTES = 16
        val LOOPBACK_ADDRESS = byteArrayOf(127, 0, 0, 1)
    }
}
