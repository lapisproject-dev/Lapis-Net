package net.lapisphilosophorum.lapisnet.onionwire

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.onion.CellCommand
import net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi
import net.lapisphilosophorum.lapisnet.onion.LinkId
import java.time.Duration
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

private val WAIT: Duration = Duration.ofSeconds(60)

/**
 * Fix wave F7, end to end: the first relay of a circuit must not send the CREATE of an extend on a link the second relay
 * is about to reap as idle. Before the fix the tap below held the CREATE on the old link until the reap, and the build
 * ended in INTERNAL.
 */
@OptIn(ExperimentalOnionApi::class)
class WarmCircuitStaleLinkRegressionTest :
    FunSpec({
        val nodes = ArrayList<WireTestNode>()
        afterSpec { nodes.forEach { it.close() } }

        fun config(relay: Boolean) = fastWireConfig(relay).copy(linkHandshakeTimeout = 60.seconds)

        test("a circuit built after the extend link went stale uses a fresh link").config(timeout = 180.seconds) {
            val clock = WireTestClock()
            val first = WireTestNode(relay = true, config = config(true), clock = clock).also { nodes += it }
            val second =
                WireTestNode(relay = true, config = config(true).copy(inboundIdleWithoutCircuitTimeout = 2.seconds))
                    .also { nodes += it }
            val sender = WireTestNode(relay = false, config = config(false)).also { nodes += it }
            first.connectTo(second)
            sender.connectTo(first)
            sender.connectTo(second)
            val relays = listOf(first, second)
            awaitTrue(WAIT) {
                val now = System.currentTimeMillis() / 1000
                (relays + sender).all { n ->
                    relays.all { n === it || n.wire.descriptors.current(it.key, now) != null }
                }
            } shouldBe true
            val links = first.wire.linksForTest()
            val creates = CopyOnWriteArrayList<LinkId>()
            links.egressTapForTest = { link, cell -> if (cell.command == CellCommand.CREATE) creates += link }

            fun build() =
                runCatching {
                    sender.wire
                        .circuitFactory()
                        .build(relays.map { it.wire.currentDescriptor()!! }, 20.seconds)
                        .get(60, TimeUnit.SECONDS)
                }
            val warm = build().getOrThrow()
            val old = creates.single()
            warm.close()
            awaitTrue(WAIT) { !links.hasCircuits(old) } shouldBe true

            clock.advanceSeconds(30)
            val afterJump = CopyOnWriteArrayList<LinkId>()
            links.egressTapForTest = { link, cell ->
                if (cell.command == CellCommand.CREATE) {
                    afterJump += link
                    if (link == old) {
                        // hold it until the second relay has reaped the circuit-less link
                        awaitTrue(Duration.ofSeconds(15)) {
                            (
                                second.wire.linksForTest().closeCountsForTest()[LinkCloseCause.IDLE_WITHOUT_CIRCUIT]
                                    ?: 0
                            ) > 0
                        }
                    }
                }
            }
            val result = build()
            links.egressTapForTest = null
            result.exceptionOrNull()?.message.shouldBeNull()
            afterJump shouldNotContain old
            result.getOrThrow().close()
        }
    })
