package net.lapisphilosophorum.lapisnet.networking

import io.github.oshai.kotlinlogging.KotlinLogging
import io.libp2p.core.BadPeerException
import io.libp2p.core.pubsub.ValidationResult
import io.libp2p.etc.util.P2PService
import io.libp2p.etc.util.P2PServiceSemiDuplex
import io.libp2p.pubsub.PubsubMessageFactory
import io.libp2p.pubsub.PubsubProtocol
import io.libp2p.pubsub.PubsubRouterMessageValidator
import io.libp2p.pubsub.SeenCache
import io.libp2p.pubsub.TopicSubscriptionFilter
import io.libp2p.pubsub.gossip.CurrentTimeSupplier
import io.libp2p.pubsub.gossip.GossipExtensionsConfig
import io.libp2p.pubsub.gossip.GossipParams
import io.libp2p.pubsub.gossip.GossipRouter
import io.libp2p.pubsub.gossip.GossipScore
import io.libp2p.pubsub.gossip.GossipScoreParams
import io.libp2p.pubsub.gossip.MCache
import java.util.Optional
import java.util.Random
import java.util.concurrent.ScheduledExecutorService

private val logger = KotlinLogging.logger {}

/**
 * [GossipRouter] that reports the outbound-stream life cycle to [outboundEvents] (see [GossipOutboundStreams]) and
 * tears a peer down completely. Part of the interim workaround for jvm-libp2p 1.4.x (libp2p/jvm-libp2p#572) described
 * on [GossipPubSub]; it duplicates parts of the library's `P2PServiceSemiDuplex` handling.
 *
 * All hooks run on the router's event thread.
 */
@Suppress("LongParameterList")
internal class LapisGossipRouter(
    params: GossipParams,
    scoreParams: GossipScoreParams,
    currentTimeSupplier: CurrentTimeSupplier,
    random: Random,
    name: String,
    mCache: MCache,
    score: GossipScore,
    gossipExtensionsConfig: GossipExtensionsConfig,
    subscriptionTopicSubscriptionFilter: TopicSubscriptionFilter,
    protocol: PubsubProtocol,
    executor: ScheduledExecutorService,
    messageFactory: PubsubMessageFactory,
    seenMessages: SeenCache<Optional<ValidationResult>>,
    messageValidator: PubsubRouterMessageValidator,
) : GossipRouter(
        params = params,
        scoreParams = scoreParams,
        currentTimeSupplier = currentTimeSupplier,
        random = random,
        name = name,
        mCache = mCache,
        score = score,
        gossipExtensionsConfig = gossipExtensionsConfig,
        subscriptionTopicSubscriptionFilter = subscriptionTopicSubscriptionFilter,
        protocol = protocol,
        executor = executor,
        messageFactory = messageFactory,
        seenMessages = seenMessages,
        messageValidator = messageValidator,
    ) {
    @Volatile var outboundEvents: OutboundStreamEvents? = null

    override fun onPeerDisconnected(peer: P2PService.PeerHandler) {
        try {
            super.onPeerDisconnected(peer)
        } finally {
            // jvm-libp2p 1.4.0 only closes the stream contexts; a stream without an active context would stay open
            // (1.4.1 closes them explicitly). Close what is left, then tell the manager - our reset must go out
            // before the manager opens a new stream (same order as go-libp2p-pubsub).
            val sd = peer as? P2PServiceSemiDuplex.SDPeerHandler
            closeQuietly(peer.streamHandler)
            closeQuietly(sd?.otherStreamHandler)
            runCatching {
                outboundEvents?.outboundDropped(
                    peer.peerId,
                    peer.getOutboundHandler()?.stream,
                    peer.getInboundHandler()?.stream?.connection,
                )
            }.onFailure { logger.debug(it) { "reporting a dropped gossip peer failed" } }
        }
    }

    override fun streamAdded(streamHandler: P2PService.StreamHandler) {
        val stream = streamHandler.stream
        val peerId = stream.remotePeerId()
        val existing = peers.find { it.peerId == peerId } as? P2PServiceSemiDuplex.SDPeerHandler
        if (existing != null) dropStale(existing)
        // after dropStale the existing peer may be gone; look again for the outbound stream the router would keep
        val kept =
            (peers.find { it.peerId == peerId } as? P2PServiceSemiDuplex.SDPeerHandler)
                ?.getOutboundHandler()
                ?.stream
        try {
            super.streamAdded(streamHandler)
        } catch (e: BadPeerException) {
            if (stream.isInitiator) report { outboundRejected(peerId, stream, kept) }
            throw e
        }
        if (stream.isInitiator) {
            report { outboundAdopted(peerId, stream) }
        } else {
            report { inboundGossipStream(peerId, stream.connection) }
        }
    }

    /**
     * The router's removal of a closed peer is still queued behind us on the event thread; without this a new stream
     * would be paired with the dead peer (or refused as "third stream"). Note: the later, real `streamDisconnected` of
     * the old handler removes the new handler's entry from `peerIdToPeerHandlerMap` (`-= peerId` in 1.4.0); nothing in
     * the router or in Lapis reads that map.
     */
    private fun dropStale(existing: P2PServiceSemiDuplex.SDPeerHandler) {
        listOfNotNull(existing.streamHandler, existing.otherStreamHandler)
            .firstOrNull { it.closed || it.stream.closeFuture().isDone }
            ?.let { dead ->
                runCatching { streamDisconnected(dead) }
                    .onFailure { logger.debug(it) { "dropping a stale gossip peer failed" } }
            }
    }

    private fun closeQuietly(handler: P2PService.StreamHandler?) {
        if (handler == null) return
        runCatching {
            if (!handler.closed && !handler.stream.closeFuture().isDone) handler.stream.close()
        }
    }

    private inline fun report(call: OutboundStreamEvents.() -> Unit) {
        val events = outboundEvents ?: return
        runCatching { events.call() }.onFailure { logger.debug(it) { "reporting a gossip stream event failed" } }
    }
}
