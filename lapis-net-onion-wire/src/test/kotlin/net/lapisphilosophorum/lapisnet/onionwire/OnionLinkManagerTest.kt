package net.lapisphilosophorum.lapisnet.onionwire

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.libp2p.core.multiformats.Multiaddr
import net.lapisphilosophorum.lapisnet.onion.OnionConstants
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

class OnionLinkManagerTest :
    FunSpec({
        val nodes = ArrayList<WireTestNode>()

        afterSpec { nodes.forEach { it.close() } }

        test("concurrent dials to one peer share one link and a later request reuses it") {
            val r = WireTestNode(relay = true).also { nodes += it }
            val a = WireTestNode(relay = false).also { nodes += it }
            val links = a.wire.linksForTest()
            val futures = List(8) { links.linkTo(r.peerId, r.node.listenAddresses()) }
            val ids = futures.map { it.get(15, TimeUnit.SECONDS) }.toSet()
            ids.size shouldBe 1
            links.linkTo(r.peerId, r.node.listenAddresses()).get(5, TimeUnit.SECONDS) shouldBe ids.single()
            awaitTrue { r.wire.linkCount() == 1 } shouldBe true
            a.wire.linkCount() shouldBe 1
            links.pendingDialCount() shouldBe 0
        }

        test("a link is reused in the opposite direction as well") {
            val r = WireTestNode(relay = true).also { nodes += it }
            val a = WireTestNode(relay = true).also { nodes += it }
            a.wire
                .linksForTest()
                .linkTo(r.peerId, r.node.listenAddresses())
                .get(15, TimeUnit.SECONDS)
            awaitTrue { r.wire.linkCount() == 1 } shouldBe true
            // r reaches a over the link a opened
            r.wire
                .linksForTest()
                .linkTo(a.peerId, emptyList())
                .get(5, TimeUnit.SECONDS)
            r.wire.linkCount() shouldBe 1
        }

        test("a link that ends or is retired before it is handed out fails the request instead of reporting success") {
            val r = WireTestNode(relay = true).also { nodes += it }
            val a = WireTestNode(relay = false).also { nodes += it }
            val links = a.wire.linksForTest()
            links.linkTo(r.peerId, r.node.listenAddresses()).get(15, TimeUnit.SECONDS)
            // picked for the caller, then gone before it is handed out
            links.beforeHandOutForTest = { links.close(it.id) }
            shouldThrow<ExecutionException> { links.linkTo(r.peerId, emptyList()).get(5, TimeUnit.SECONDS) }
            links.beforeHandOutForTest = null
            links.linkCount() shouldBe 0
        }

        test("a link retired by the tie-break is never handed out") {
            val r = WireTestNode(relay = true).also { nodes += it }
            val a = WireTestNode(relay = true).also { nodes += it }
            a.wire
                .linksForTest()
                .linkTo(r.peerId, r.node.listenAddresses())
                .get(15, TimeUnit.SECONDS)
            awaitTrue { r.wire.linkCount() == 1 } shouldBe true
            // r never handed its inbound side of this link out, so the tie-break could still retire it
            r.wire.linksForTest().beforeHandOutForTest = { it.retire() shouldBe true }
            shouldThrow<ExecutionException> {
                r.wire
                    .linksForTest()
                    .linkTo(a.peerId, emptyList())
                    .get(5, TimeUnit.SECONDS)
            }
        }

        test("every way a link ends is counted with its cause") {
            val quick =
                fastWireConfig(true).copy(
                    linkHandshakeTimeout = 1.seconds,
                    inboundIdleWithoutCircuitTimeout = 60.seconds,
                )
            val r = WireTestNode(relay = true, config = quick).also { nodes += it }
            val rLinks = r.wire.linksForTest()

            fun count(
                m: OnionLinkManager,
                cause: LinkCloseCause,
            ) = m.closeCountsForTest()[cause] ?: 0

            // no cell within the handshake window; the opener sees the remote end
            val silent = WireTestNode(relay = false).also { nodes += it }
            val silentLinks = silent.wire.linksForTest()
            silentLinks.linkTo(r.peerId, r.node.listenAddresses()).get(15, TimeUnit.SECONDS)
            awaitTrue { count(rLinks, LinkCloseCause.HANDSHAKE_TIMEOUT) == 1 } shouldBe true
            awaitTrue { count(silentLinks, LinkCloseCause.REMOTE_END) == 1 } shouldBe true

            val bad = WireTestNode(relay = false).also { nodes += it }
            val badLinks = bad.wire.linksForTest()
            val id = badLinks.linkTo(r.peerId, r.node.listenAddresses()).get(15, TimeUnit.SECONDS)
            badLinks.writeRawForTest(id, ByteArray(OnionConstants.CELL_SIZE).also { it[4] = 77 })
            awaitTrue { count(rLinks, LinkCloseCause.MALFORMED_CELL) == 1 } shouldBe true

            val idle =
                WireTestNode(
                    relay = true,
                    config =
                        fastWireConfig(true).copy(
                            linkHandshakeTimeout = 60.seconds,
                            inboundIdleWithoutCircuitTimeout = 1.seconds,
                        ),
                ).also { nodes += it }
            val opener = WireTestNode(relay = false).also { nodes += it }
            val openerLinks = opener.wire.linksForTest()
            openerLinks.linkTo(idle.peerId, idle.node.listenAddresses()).get(15, TimeUnit.SECONDS)
            awaitTrue { count(idle.wire.linksForTest(), LinkCloseCause.IDLE_WITHOUT_CIRCUIT) == 1 } shouldBe true

            openerLinks.linkTo(r.peerId, r.node.listenAddresses()).get(15, TimeUnit.SECONDS)
            openerLinks.close()
            count(openerLinks, LinkCloseCause.MANAGER_CLOSED) shouldBe 1
        }

        test("a dial without any usable address fails fast and leaves no pending dial") {
            val a = WireTestNode(relay = false).also { nodes += it }
            val ghost = WireTestNode(relay = false).also { nodes += it }
            val links = a.wire.linksForTest()
            shouldThrow<ExecutionException> {
                links.linkTo(ghost.peerId, emptyList()).get(10, TimeUnit.SECONDS)
            }
            shouldThrow<ExecutionException> {
                links.linkTo(ghost.peerId, listOf(Multiaddr("/ip4/0.0.0.0/tcp/1"))).get(10, TimeUnit.SECONDS)
            }
            links.pendingDialCount() shouldBe 0
            links.reservedSlots() shouldBe 0
        }

        test("an unreachable address times out or is refused and the bookkeeping is clean") {
            val a = WireTestNode(relay = false).also { nodes += it }
            val ghost = WireTestNode(relay = false).also { nodes += it }
            val links = a.wire.linksForTest()
            shouldThrow<ExecutionException> {
                links.linkTo(ghost.peerId, listOf(Multiaddr("/ip4/127.0.0.1/tcp/1"))).get(20, TimeUnit.SECONDS)
            }
            links.pendingDialCount() shouldBe 0
        }
    })
