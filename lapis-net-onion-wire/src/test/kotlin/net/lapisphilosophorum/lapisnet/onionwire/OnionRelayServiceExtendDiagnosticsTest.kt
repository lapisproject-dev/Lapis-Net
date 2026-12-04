package net.lapisphilosophorum.lapisnet.onionwire

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

/** The coarse counters that tell why a relay answered an EXTEND with DESTROY(INTERNAL). */
@OptIn(ExperimentalOnionApi::class)
class OnionRelayServiceExtendDiagnosticsTest :
    FunSpec({
        val nodes = ArrayList<WireTestNode>()
        afterSpec { nodes.forEach { it.close() } }

        fun node(
            relay: Boolean,
            config: OnionWireConfig = fastWireConfig(relay),
        ) = WireTestNode(relay = relay, config = config).also { nodes += it }

        test("an extend to a relay without a descriptor is counted as NO_DESCRIPTOR") {
            val c = node(false)
            val r1 = node(true)
            val stranger = node(true)
            c.connectTo(r1)
            val result =
                runCatching {
                    c.wire
                        .diagnosticClient()
                        .build(listOf(r1.wire.currentDescriptor()!!, stranger.wire.currentDescriptor()!!), 20.seconds)
                        .get(30, TimeUnit.SECONDS)
                }
            (result.exceptionOrNull()!!.message!!.contains("INTERNAL")) shouldBe true
            r1.wire.relayService!!.extendOutcomesForTest() shouldBe mapOf(ExtendOutcome.NO_DESCRIPTOR to 1)
        }

        test("an extend whose dial outlasts the extend timeout is counted as LINK_TIMEOUT") {
            val c = node(false)
            val r1 = node(true, fastWireConfig(true).copy(extendTimeout = 1.seconds))
            val r2 = node(true)
            c.connectTo(r1)
            r1.connectTo(r2)
            awaitTrue(Duration.ofSeconds(60)) {
                r1.wire.descriptors.current(r2.key, System.currentTimeMillis() / 1000) != null
            } shouldBe true
            val release = CountDownLatch(1)
            r1.wire.linksForTest().beforeDialForTest = { release.await(30, TimeUnit.SECONDS) }
            try {
                val result =
                    runCatching {
                        c.wire
                            .diagnosticClient()
                            .build(listOf(r1.wire.currentDescriptor()!!, r2.wire.currentDescriptor()!!), 20.seconds)
                            .get(30, TimeUnit.SECONDS)
                    }
                (result.exceptionOrNull()!!.message!!.contains("INTERNAL")) shouldBe true
                r1.wire.relayService!!.extendOutcomesForTest() shouldBe mapOf(ExtendOutcome.LINK_TIMEOUT to 1)
            } finally {
                release.countDown()
            }
        }
    })
