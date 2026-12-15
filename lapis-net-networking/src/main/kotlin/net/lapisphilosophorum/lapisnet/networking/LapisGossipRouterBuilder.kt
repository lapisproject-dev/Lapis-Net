package net.lapisphilosophorum.lapisnet.networking

import io.libp2p.pubsub.gossip.GossipExtensionsConfig
import io.libp2p.pubsub.gossip.GossipRouter
import io.libp2p.pubsub.gossip.builders.GossipRouterBuilder

/**
 * Builds a [LapisGossipRouter]. Duplicates the body of jvm-libp2p 1.4.0's `GossipRouterBuilder.createGossipRouter()`
 * (interim workaround, see [GossipPubSub]); remove it with the workaround once libp2p/jvm-libp2p#572 ships.
 */
internal class LapisGossipRouterBuilder : GossipRouterBuilder() {
    override fun createGossipRouter(): GossipRouter {
        // The library's buildGossipExtensionsConfig() is private; the default config equals "no extension enabled".
        check(enabledGossipExtensions.isEmpty()) { "Lapis does not enable any GossipSub extension" }
        val gossipScore =
            scoreFactory(scoreParams, scheduledAsyncExecutor, currentTimeSupplier) {
                gossipRouterEventListeners +=
                    it
            }
        val router =
            LapisGossipRouter(
                params = params,
                scoreParams = scoreParams,
                currentTimeSupplier = currentTimeSupplier,
                random = random,
                name = name,
                mCache = mCache,
                score = gossipScore,
                gossipExtensionsConfig = GossipExtensionsConfig(),
                subscriptionTopicSubscriptionFilter = subscriptionTopicSubscriptionFilter,
                protocol = protocol,
                executor = scheduledAsyncExecutor,
                messageFactory = messageFactory,
                seenMessages = seenCache,
                messageValidator = messageValidator,
            )
        router.eventBroadcaster.listeners += gossipRouterEventListeners
        return router
    }
}
