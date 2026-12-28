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
import org.amnezia.awg.rpc.session.v1.GetTitaniumStateRequest
import org.amnezia.awg.rpc.session.v1.ReportPacingSampleRequest
import org.amnezia.awg.rpc.session.v1.SessionServiceClient
import org.amnezia.awg.rpc.session.v1.SessionMetadata as SessionMetadataMessage
import org.amnezia.awg.rpc.session.v1.TitaniumPeerState as TitaniumPeerStateMessage
import java.io.Closeable
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.TimeUnit

/** Titanium controller state, mirroring `TitaniumPeerState.state` in the schema. */
enum class TitaniumState(val code: Int) {
    UNKNOWN(0),
    STARTUP(1),
    DRAIN(2),
    PROBE_BW(3),
    PROBE_RTT(4),
    ;

    companion object {
        fun fromCode(code: Int): TitaniumState =
            TitaniumState.entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

/** Typed view of one Titanium endpoint controller snapshot. */
data class TitaniumPeerState(
    val endpoint: String,
    val state: TitaniumState,
    /** Current pacing rate in bits per second. */
    val pacingBps: Long,
    /** Bottleneck bandwidth estimate in bits per second. */
    val bottleneckBps: Long,
    /** Current congestion window in bytes. */
    val cwndBytes: Long,
    /** Minimum observed RTT in milliseconds; 0 means no RTT sample yet. */
    val minRttMs: Long,
    /** Most recent RTT sample in milliseconds; 0 means no RTT sample yet. */
    val lastRttMs: Long,
    /** Downstream loss estimate in parts per million (1_000_000 = 100%). */
    val lossPpm: Int,
    /** Index into the ProbeBW pacing-gain cycle. */
    val probeCycle: Int,
)

/** Typed, application-level view of the active tunnel session metadata. */
data class SessionMetadata(
    val sessionId: UUID,
    val createdAtUnixMs: Long,
    val peerCount: Long,
    /** Lowercase hex SHA3-256 (64 characters) of the exact configuration
     * text the engine was started with. */
    val configSha3_256: String,
    /** Per-endpoint Titanium pacing snapshots, sorted by endpoint. */
    val titaniumPeers: List<TitaniumPeerState>,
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
        val configHash = message.configHash.toByteArray()
        check(configHash.size == CONFIG_HASH_BYTES) {
            "ConnectRPC returned an invalid config SHA3-256 hash"
        }

        return SessionMetadata(
            sessionId = sessionId,
            createdAtUnixMs = message.createdAtUnixMs,
            peerCount = Integer.toUnsignedLong(message.peerCount),
            configSha3_256 = configHash.toHexString(),
            titaniumPeers = message.getTitaniumPeersList().map { it.toTitaniumPeerState() },
        )
    }

    /** Fetch a snapshot of the Titanium pacing state for every known peer endpoint. */
    suspend fun getTitaniumState(): List<TitaniumPeerState> {
        val message = sessionService.getTitaniumState(
            GetTitaniumStateRequest.getDefaultInstance(),
        ).getOrThrow()
        return message.getPeersList().map { it.toTitaniumPeerState() }
    }

    /**
     * Report one pacing feedback sample to Titanium: [deliveredBytes] bytes
     * delivered over [elapsedMs] milliseconds, with the latest RTT [rttMs]
     * (0 for none) and downstream loss [lossPpm] in parts per million.
     * Returns the updated snapshot of that endpoint's controller.
     */
    suspend fun reportPacingSample(
        endpoint: String,
        deliveredBytes: Long,
        elapsedMs: Long,
        rttMs: Long,
        lossPpm: Int,
    ): TitaniumPeerState {
        require(deliveredBytes >= 0 && elapsedMs >= 0 && rttMs >= 0) {
            "Pacing sample values must not be negative"
        }
        require(lossPpm in 0..MAX_LOSS_PPM) { "lossPpm must be within 0..$MAX_LOSS_PPM" }
        require(deliveredBytes == 0L || elapsedMs > 0) {
            "elapsedMs must be positive when deliveredBytes is positive"
        }
        val request = ReportPacingSampleRequest.newBuilder()
            .setEndpoint(endpoint)
            .setDeliveredBytes(deliveredBytes)
            .setElapsedMs(elapsedMs)
            .setRttMs(rttMs)
            .setLossPpm(lossPpm)
            .build()
        return sessionService.reportPacingSample(request).getOrThrow().toTitaniumPeerState()
    }

    override fun close() {
        httpClient.dispatcher.cancelAll()
        httpClient.dispatcher.executorService.shutdown()
        httpClient.connectionPool.evictAll()
    }

    private fun TitaniumPeerStateMessage.toTitaniumPeerState(): TitaniumPeerState =
        TitaniumPeerState(
            endpoint = endpoint,
            state = TitaniumState.fromCode(state),
            pacingBps = pacingBps,
            bottleneckBps = bottleneckBps,
            cwndBytes = cwndBytes,
            minRttMs = minRttMs,
            lastRttMs = lastRttMs,
            lossPpm = lossPpm,
            probeCycle = probeCycle,
        )

    private companion object {
        const val LOOPBACK_HOST = "localhost"
        const val UUID_BYTES = 16
        const val CONFIG_HASH_BYTES = 32
        const val MAX_LOSS_PPM = 1_000_000
        val LOOPBACK_ADDRESS = byteArrayOf(127, 0, 0, 1)
    }
}

private fun ByteArray.toHexString(): String =
    joinToString("") { byte -> (byte.toInt() and 0xff).toString(16).padStart(2, '0') }
