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
import org.amnezia.awg.rpc.session.v1.GetPeerPacingStatsRequest
import org.amnezia.awg.rpc.session.v1.GetSessionMetadataRequest
import org.amnezia.awg.rpc.session.v1.PeerPacingStats as PeerPacingStatsMessage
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
    /** Lowercase hex of the SHA3-256 fingerprint of the exact userspace config the session runs. */
    val configSha3_256Hex: String,
)

/**
 * Application-level view of one peer's pacing feedback, as served by
 * `SessionService.GetPeerPacingStats` and consumed by the Rust Titanium
 * pacer. [deliveredBytes] and [elapsedMs] are measured since the previous
 * RPC call for this peer (the in-engine Titanium poller is the intended
 * periodic consumer; see the schema comments).
 */
data class PeerPacingStats(
    val endpointIp: String,
    val endpointPort: Long,
    /** Lowercase hex of the 32-byte peer public key, or empty if absent. */
    val publicKeyHex: String,
    val rxBytes: Long,
    val deliveredBytes: Long,
    val elapsedMs: Long,
    val rttMs: Long?,
    val loss: Float,
)

private fun ByteArray.toLowerHex(): String =
    joinToString(separator = "") { byte -> "%02x".format(byte.toInt() and 0xff) }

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

        // protoc drops the underscore before the digit segment, hence
        // configSha3256 for the config_sha3_256 field.
        val configHashBytes = message.configSha3256.toByteArray()
        check(configHashBytes.size == CONFIG_HASH_BYTES) {
            "ConnectRPC returned an invalid config SHA3-256 digest"
        }

        return SessionMetadata(
            sessionId = sessionId,
            createdAtUnixMs = message.createdAtUnixMs,
            peerCount = Integer.toUnsignedLong(message.peerCount),
            configSha3_256Hex = configHashBytes.toLowerHex(),
        )
    }

    /** Fetch per-peer pacing feedback using the generated ConnectRPC client. */
    suspend fun getPeerPacingStats(): List<PeerPacingStats> {
        val message = sessionService.getPeerPacingStats(
            GetPeerPacingStatsRequest.getDefaultInstance(),
        ).getOrThrow()
        return message.peersList.map { peer: PeerPacingStatsMessage ->
            val publicKeyBytes = peer.publicKey.toByteArray()
            PeerPacingStats(
                endpointIp = peer.endpointIp,
                endpointPort = Integer.toUnsignedLong(peer.endpointPort),
                publicKeyHex = if (publicKeyBytes.size == PUBLIC_KEY_BYTES) {
                    publicKeyBytes.toLowerHex()
                } else {
                    ""
                },
                rxBytes = peer.rxBytes,
                deliveredBytes = peer.deliveredBytes,
                elapsedMs = peer.elapsedMs,
                rttMs = if (peer.hasRttMs()) Integer.toUnsignedLong(peer.rttMs) else null,
                loss = peer.loss,
            )
        }
    }

    override fun close() {
        httpClient.dispatcher.cancelAll()
        httpClient.dispatcher.executorService.shutdown()
        httpClient.connectionPool.evictAll()
    }

    private companion object {
        const val LOOPBACK_HOST = "localhost"
        const val UUID_BYTES = 16
        const val CONFIG_HASH_BYTES = 32
        const val PUBLIC_KEY_BYTES = 32
        val LOOPBACK_ADDRESS = byteArrayOf(127, 0, 0, 1)
    }
}
