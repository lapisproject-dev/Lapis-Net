package net.lapisphilosophorum.lapisnet.networking

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.longs.shouldBeInRange
import io.kotest.matchers.shouldBe
import io.libp2p.core.P2PChannel
import io.libp2p.core.PeerInfo
import io.libp2p.core.multiformats.Protocol
import io.libp2p.core.multistream.ProtocolBinding
import io.libp2p.core.multistream.ProtocolDescriptor
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.relay.RelayConfig
import java.time.Duration
import java.time.Instant
import java.util.Collections
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

private const val TOPIC = "lapis-net-test:gossip-outbound:v1"

/**
 * Real nodes on loopback against the interim outbound-stream manager ([GossipOutboundStreams]): no open/refuse loop
 * against a peer without meshsub, bounded backoff against a peer that keeps resetting, and no reset storm after the
 * relayed connection is closed while a direct one exists. Time limits are generous; only the upper bounds of the
 * counters are strict.
 */
class GossipOutboundStreamTest :
    FunSpec({
        test("a peer without gossip is asked once and then left alone") {
            val nodeA = LapisNode.create(DualKeyIdentity.generate())
            val nodeB = LapisNode.create(DualKeyIdentity.generate()) // no GossipPubSub
            try {
                nodeA.start(bootstrapPeers = emptyList())
                nodeB.start(bootstrapPeers = emptyList())
                val gossipA = GossipPubSub.attach(nodeA)
                nodeA.connect(PeerInfo(nodeB.peerId, nodeB.listenAddresses()))
                Thread.sleep(3000)
                gossipA.outboundStreamStats.attemptsStarted
                    .get()
                    .shouldBeInRange(1L..2L)
                gossipA.outboundStreamStats.refusals.get() shouldBe 1L
                gossipA.stop()
            } finally {
                runCatching { nodeA.stop() }
                runCatching { nodeB.stop() }
            }
        }

        test("a relay without gossip is asked once and then left alone") {
            val relay = LapisNode.create(DualKeyIdentity.generate(), relayConfig = RelayConfig.relayServer())
            val nodeA = LapisNode.create(DualKeyIdentity.generate())
            try {
                relay.start()
                nodeA.start()
                val gossipA = GossipPubSub.attach(nodeA)
                nodeA.relayClient.reserve(PeerInfo(relay.peerId, relay.directListenAddresses()))
                Thread.sleep(3000)
                gossipA.outboundStreamStats.attemptsStarted
                    .get()
                    .shouldBeInRange(1L..2L)
                gossipA.stop()
            } finally {
                runCatching { nodeA.stop() }
                runCatching { relay.stop() }
            }
        }

        test("a peer that resets every gossip stream is retried with a growing delay, not in a burst") {
            val nodeA = LapisNode.create(DualKeyIdentity.generate())
            val nodeB = LapisNode.create(DualKeyIdentity.generate())
            val arrivals = Collections.synchronizedList(mutableListOf<Long>())
            try {
                nodeA.start(bootstrapPeers = emptyList())
                nodeB.start(bootstrapPeers = emptyList())
                // B speaks the meshsub ids but closes every stream at once
                nodeB.host.addProtocolHandler(
                    object : ProtocolBinding<Unit> {
                        override val protocolDescriptor =
                            ProtocolDescriptor("/meshsub/1.2.0", "/meshsub/1.1.0", "/meshsub/1.0.0")

                        override fun initChannel(
                            ch: P2PChannel,
                            selectedProtocol: String,
                        ): CompletableFuture<out Unit> {
                            arrivals.add(System.currentTimeMillis())
                            ch.close()
                            return CompletableFuture.completedFuture(Unit)
                        }
                    },
                )
                val gossipA = GossipPubSub.attach(nodeA)
                nodeA.connect(PeerInfo(nodeB.peerId, nodeB.listenAddresses()))
                Thread.sleep(8000)
                val times = arrivals.toList()
                (times.size in 2..5) shouldBe true
                times.zipWithNext { a, b -> b - a }.all { it >= 900 } shouldBe true
                (times.size < 3 || times[2] - times[0] >= 500) shouldBe true
                gossipA.stop()
            } finally {
                runCatching { nodeA.stop() }
                runCatching { nodeB.stop() }
            }
        }

        test("gossip survives closing the relayed connection while a direct one exists, without a reset storm") {
            val relay = LapisNode.create(DualKeyIdentity.generate(), relayConfig = RelayConfig.relayServer())
            val nodeA = LapisNode.create(DualKeyIdentity.generate())
            val nodeB = LapisNode.create(DualKeyIdentity.generate())
            try {
                relay.start()
                nodeA.start()
                nodeB.start()
                val gossipA = GossipPubSub.attach(nodeA)
                val gossipB = GossipPubSub.attach(nodeB)
                val received = Collections.synchronizedList(mutableListOf<String>())
                gossipA.subscribe(TOPIC) { bytes, _ ->
                    received.add(String(bytes))
                    ValidationResult.Valid
                }
                gossipB.subscribe(TOPIC) { _, _ -> ValidationResult.Valid }
                nodeB.relayClient.reserve(PeerInfo(relay.peerId, relay.directListenAddresses()))
                val circuit = nodeB.listenAddresses().first { it.has(Protocol.P2PCIRCUIT) }
                val relayed = connectDiagnosed(nodeA, PeerInfo(nodeB.peerId, listOf(circuit)), relay = relay)
                awaitTrue(Duration.ofSeconds(30)) {
                    gossipA.remotePeerTopics().containsKey(nodeB.peerId) &&
                        gossipB.remotePeerTopics().containsKey(nodeA.peerId)
                } shouldBe true

                // a second, direct connection (B dials: B's network table has no entry for the accepted relayed one)
                val direct =
                    nodeB.host.network
                        .connect(nodeA.peerId, *nodeA.directListenAddresses().toTypedArray())
                        .get(30, TimeUnit.SECONDS)
                direct.remoteAddress().has(Protocol.P2PCIRCUIT) shouldBe false

                relayed.close().get(10, TimeUnit.SECONDS)

                val deadline = Instant.now().plusSeconds(60)
                var n = 0
                while (received.isEmpty() && Instant.now().isBefore(deadline)) {
                    runCatching { gossipB.publish(TOPIC, "after-close-${n++}".toByteArray()) }
                    Thread.sleep(500)
                }
                received.isNotEmpty() shouldBe true
                Thread.sleep(2000)
                received
                    .groupingBy { it }
                    .eachCount()
                    .values
                    .all { it == 1 } shouldBe true
                (gossipA.outboundStreamStats.attemptsStarted.get() <= 10L) shouldBe true
                (gossipB.outboundStreamStats.attemptsStarted.get() <= 10L) shouldBe true
                gossipA.stop()
                gossipB.stop()
            } finally {
                runCatching { nodeA.stop() }
                runCatching { nodeB.stop() }
                runCatching { relay.stop() }
            }
        }
    })
