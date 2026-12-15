package net.lapisphilosophorum.lapisnet.networking

import io.libp2p.core.Connection
import io.libp2p.core.ConnectionHandler
import io.libp2p.core.P2PChannel
import io.libp2p.core.Stream
import io.libp2p.core.multistream.ProtocolBinding
import io.libp2p.core.multistream.ProtocolDescriptor
import io.libp2p.pubsub.PubsubProtocol
import java.util.concurrent.CompletableFuture

/** The protocol ids announced for a router's protocol level (same mapping as jvm-libp2p 1.4.0's `Gossip`). */
private fun descriptorFor(protocol: PubsubProtocol): ProtocolDescriptor =
    when (protocol) {
        PubsubProtocol.Gossip_V_1_3 ->
            ProtocolDescriptor(
                PubsubProtocol.Gossip_V_1_3.announceStr,
                PubsubProtocol.Gossip_V_1_2.announceStr,
                PubsubProtocol.Gossip_V_1_1.announceStr,
                PubsubProtocol.Gossip_V_1_0.announceStr,
            )
        PubsubProtocol.Gossip_V_1_2 ->
            ProtocolDescriptor(
                PubsubProtocol.Gossip_V_1_2.announceStr,
                PubsubProtocol.Gossip_V_1_1.announceStr,
                PubsubProtocol.Gossip_V_1_0.announceStr,
            )
        PubsubProtocol.Gossip_V_1_1 ->
            ProtocolDescriptor(PubsubProtocol.Gossip_V_1_1.announceStr, PubsubProtocol.Gossip_V_1_0.announceStr)
        else -> ProtocolDescriptor(PubsubProtocol.Gossip_V_1_0.announceStr)
    }

/**
 * Replaces jvm-libp2p's `Gossip` binding (interim workaround, see [GossipPubSub]): registered as the protocol handler
 * for inbound streams and as the connection handler that hands every connection to [GossipOutboundStreams].
 */
internal class LapisGossipBinding(
    private val router: LapisGossipRouter,
    private val streams: GossipOutboundStreams,
) : ProtocolBinding<Unit>,
    ConnectionHandler {
    override val protocolDescriptor: ProtocolDescriptor = descriptorFor(router.protocol)

    override fun handleConnection(conn: Connection) = streams.handleConnection(conn)

    override fun initChannel(
        ch: P2PChannel,
        selectedProtocol: String,
    ): CompletableFuture<out Unit> {
        router.addPeer(ch as Stream)
        return CompletableFuture.completedFuture(Unit)
    }

    /** Binding for one outbound attempt: records the negotiated stream on the [attempt] before the router sees it. */
    fun forAttempt(attempt: Attempt): ProtocolBinding<Unit> =
        object : ProtocolBinding<Unit> {
            override val protocolDescriptor: ProtocolDescriptor = this@LapisGossipBinding.protocolDescriptor

            override fun initChannel(
                ch: P2PChannel,
                selectedProtocol: String,
            ): CompletableFuture<out Unit> {
                val stream = ch as Stream
                streams.attemptNegotiated(attempt, stream)
                router.addPeer(stream)
                return CompletableFuture.completedFuture(Unit)
            }
        }
}
