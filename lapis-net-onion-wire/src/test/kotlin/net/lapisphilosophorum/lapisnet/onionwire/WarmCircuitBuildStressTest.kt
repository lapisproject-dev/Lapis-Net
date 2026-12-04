package net.lapisphilosophorum.lapisnet.onionwire

import io.kotest.core.annotation.EnabledIf
import io.kotest.core.spec.Spec
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.onion.CellCommand
import net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi
import java.security.SecureRandom
import java.time.Duration
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.reflect.KClass
import kotlin.time.Duration.Companion.seconds

class WarmStressEnabled : io.kotest.core.annotation.Condition {
    override fun evaluate(kclass: KClass<out Spec>): Boolean = System.getProperty("lapis.warm.stress") == "true"
}

/**
 * Investigation of circuit builds torn down with INTERNAL; only with `-PlapisWarmStress=true`, never in `check`.
 * It reports, it does not guard behaviour. Since fix wave F7 a link that is stale by the reuse cut-off is not reused
 * (guarded in `check` by [WarmCircuitStaleLinkRegressionTest]); the first test pins down the remaining residual: a
 * CREATE sent on a link still young enough to be reused but held back past the remote's idle timeout still ends in
 * INTERNAL. The second counts failures of many builds around the idle timeout.
 */
@EnabledIf(WarmStressEnabled::class)
@OptIn(ExperimentalOnionApi::class)
class WarmCircuitBuildStressTest :
    FunSpec({
        val nodes = ArrayList<WireTestNode>()
        afterSpec { nodes.forEach { it.close() } }

        fun config(
            relay: Boolean,
            idleSeconds: Int,
            handshakeSeconds: Int,
        ) = fastWireConfig(relay).copy(
            inboundIdleWithoutCircuitTimeout = idleSeconds.seconds,
            linkHandshakeTimeout = handshakeSeconds.seconds,
            extendTimeout = 10.seconds,
        )

        fun mesh(
            count: Int,
            idleSeconds: Int,
            handshakeSeconds: Int,
        ): Pair<WireTestNode, List<WireTestNode>> {
            val relays =
                List(count) {
                    WireTestNode(relay = true, config = config(true, idleSeconds, handshakeSeconds))
                        .also { nodes += it }
                }
            val sender =
                WireTestNode(relay = false, config = config(false, idleSeconds, handshakeSeconds))
                    .also { nodes += it }
            for (i in relays.indices) for (j in i + 1 until relays.size) relays[i].connectTo(relays[j])
            relays.forEach { sender.connectTo(it) }
            awaitTrue(Duration.ofSeconds(90)) {
                val now = System.currentTimeMillis() / 1000
                (relays + sender).all { n ->
                    relays.all { n === it || n.wire.descriptors.current(it.key, now) != null }
                }
            } shouldBe true
            return sender to relays
        }

        fun build(
            sender: WireTestNode,
            path: List<WireTestNode>,
        ) = runCatching {
            sender.wire
                .circuitFactory()
                .build(path.map { it.wire.currentDescriptor()!! }, 20.seconds)
                .get(60, TimeUnit.SECONDS)
        }

        fun report(relays: List<WireTestNode>) =
            relays.forEachIndexed { i, r ->
                println(
                    "relay $i: close=${r.wire.linksForTest().closeCountsForTest()} " +
                        "extend=${r.wire.relayService!!.extendOutcomesForTest()} " +
                        "internal=${r.wire.relayService!!.internalTeardownsByLinkCauseForTest()}",
                )
            }

        test("a CREATE on a reused link that the other relay reaps as idle ends in INTERNAL").config(
            timeout = 180.seconds,
        ) {
            val (sender, relays) = mesh(2, idleSeconds = 2, handshakeSeconds = 10)
            val (first, second) = relays
            build(sender, relays).getOrThrow().close()
            val reaped = AtomicBoolean(false)
            // hold the CREATE of the next build until the second relay has reaped the circuit-less link
            first.wire.linksForTest().egressTapForTest = { _, cell ->
                if (cell.command == CellCommand.CREATE && reaped.compareAndSet(false, true)) {
                    awaitTrue(Duration.ofSeconds(15)) {
                        (second.wire.linksForTest().closeCountsForTest()[LinkCloseCause.IDLE_WITHOUT_CIRCUIT] ?: 0) > 0
                    }
                }
            }
            val result = build(sender, relays)
            first.wire.linksForTest().egressTapForTest = null
            println("reaped link: ${result.exceptionOrNull()?.message}")
            report(relays)
            (result.exceptionOrNull()?.message?.contains("INTERNAL") == true) shouldBe true
        }

        listOf(1 to 10, 60 to 1).forEach { (idle, handshake) ->
            test("200 builds with idle timeout $idle s and handshake timeout $handshake s").config(
                timeout = 900.seconds,
            ) {
                val (sender, relays) = mesh(4, idle, handshake)
                val random = SecureRandom()
                val failures = sortedMapOf<String, Int>()
                repeat(200) {
                    build(sender, relays.shuffled(random).take(3)).fold(
                        { c -> c.close() },
                        { e -> failures.merge(e.message ?: e.javaClass.simpleName, 1, Int::plus) },
                    )
                    // around one or two idle periods: that is when the periodic idle check reaps a link
                    Thread.sleep(800L + random.nextInt(1300))
                }
                println("idle=$idle handshake=$handshake: ${failures.values.sum()} of 200 builds failed: $failures")
                report(relays)
            }
        }
    })
