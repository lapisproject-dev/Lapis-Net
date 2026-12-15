package net.lapisphilosophorum.lapisnet.networking

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

/**
 * Tripwire for the interim GossipSub workaround ([GossipPubSub]): jvm-libp2p PR 572 reworks `SingleOutboundStreamPerPeer`
 * (it becomes Kotlin `internal`, which compiles to a JVM `public` class, so visibility cannot be tested via bytecode
 * modifiers) and adds a `FIRST_RETRY_DELAY` constant. This test therefore checks what the bytecode does show: the 1.4.x
 * public constructor taking a `Function1` stream opener, and the absence of `FIRST_RETRY_DELAY`. When it fails after a
 * jvm-libp2p bump, the fix has probably shipped: remove [GossipOutboundStreams], [LapisGossipRouter],
 * [LapisGossipRouterBuilder] and [LapisGossipBinding], go back to `Gossip(router)`, and delete this test. Also re-verify
 * the workaround's assumptions (1.4.1 moved the stream teardown into `closePeerStreams`) before any bump.
 */
class JvmLibp2pGossipWorkaroundTripwireTest :
    FunSpec({
        test("jvm-libp2p still has the 1.4.x SingleOutboundStreamPerPeer without the PR 572 retry delay") {
            val type = Class.forName("io.libp2p.pubsub.gossip.SingleOutboundStreamPerPeer")
            val hasOpenerConstructor =
                type.constructors.any { c ->
                    c.parameterTypes.contentEquals(arrayOf(Function1::class.java))
                }
            hasOpenerConstructor shouldBe true

            val fieldNames =
                (type.declaredFields + type.declaredClasses.flatMap { it.declaredFields.toList() })
                    .map { it.name }
            fieldNames.contains("FIRST_RETRY_DELAY") shouldBe false
        }
    })
