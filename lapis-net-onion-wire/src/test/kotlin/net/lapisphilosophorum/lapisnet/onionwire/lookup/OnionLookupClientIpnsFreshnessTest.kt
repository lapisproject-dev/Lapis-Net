@file:OptIn(ExperimentalOnionApi::class)

package net.lapisphilosophorum.lapisnet.onionwire.lookup

import ch.qos.logback.classic.Level
import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import net.lapisphilosophorum.lapisnet.directory.OnionRelayDescriptor
import net.lapisphilosophorum.lapisnet.onion.CircuitPurpose
import net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi
import net.lapisphilosophorum.lapisnet.onion.LookupResponseBody
import net.lapisphilosophorum.lapisnet.onion.LookupStatus
import net.lapisphilosophorum.lapisnet.onion.RelayAction
import net.lapisphilosophorum.lapisnet.onionwire.CircuitPolicy
import net.lapisphilosophorum.lapisnet.onionwire.OnionPathProvider
import net.lapisphilosophorum.lapisnet.onionwire.WireTestNode
import net.lapisphilosophorum.lapisnet.onionwire.awaitTrue
import net.lapisphilosophorum.lapisnet.onionwire.fastWireConfig
import net.lapisphilosophorum.lapisnet.onionwire.key
import net.lapisphilosophorum.lapisnet.onionwire.path.CircuitBuildGovernor
import org.slf4j.LoggerFactory
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Wave Q18: freshness of IPNS records through lookup circuits, against real loopback relays. An answer older than the
 * sequence the caller holds is stale: no penalty for the relay, another relay is asked, and when nobody has a fresh
 * record the newest stale one is returned.
 */
class OnionLookupClientIpnsFreshnessTest :
    FunSpec({
        val all = ArrayList<WireTestNode>()
        afterSpec { all.forEach { it.close() } }
        val random = SecureRandom()

        val sinks = List(3) { MapLookupSink() }
        val relayConfig =
            fastWireConfig(true).copy(
                lookupService =
                    OnionLookupServiceConfig(minAnswerDelay = 100.milliseconds, answerDelayJitter = 0.milliseconds),
            )
        val relays =
            sinks.map { s -> WireTestNode(relay = true, config = relayConfig, lookupSink = { s }).also { all += it } }
        val sender = WireTestNode(relay = false).also { all += it }
        for (i in relays.indices) for (j in i + 1 until relays.size) relays[i].connectTo(relays[j])
        relays.forEach { sender.connectTo(it) }
        val governor = CircuitBuildGovernor(ratePerMinute = 600, burst = 100, lookupBuildsPerMinute = 600)
        sender.wire.installCircuitPolicy(CircuitPolicy(governor))
        lateinit var descriptors: List<OnionRelayDescriptor>
        val provider =
            OnionPathProvider { last: OnionRelayDescriptor, _: CircuitPurpose ->
                descriptors.filter { it.identity != last.identity }.take(2) + last
            }
        val fast = OnionLookupClientConfig(buildTimeout = 15.seconds, answerTimeout = 10.seconds, maxAttempts = 2)

        fun client(
            relaysOf: () -> List<OnionRelayDescriptor>,
            config: OnionLookupClientConfig = fast,
        ) = sender.wire.lookupClient(provider, relaysOf, config)

        fun reset() {
            sinks.forEach {
                it.blocks.clear()
                it.records.clear()
            }
            relays.forEach { it.wire.relayService!!.lookupAnswerOverrideForTest = null }
        }

        fun override(
            index: Int,
            answer: (RelayAction.DeliverLookupRequest) -> List<ByteArray>?,
        ) {
            relays[index].wire.relayService!!.lookupAnswerOverrideForTest = answer
        }

        fun wait(f: java.util.concurrent.CompletableFuture<LookupResult>) = f.get(60, TimeUnit.SECONDS)

        fun serve(
            sink: MapLookupSink,
            publisher: TestIpnsPublisher,
            record: ByteArray,
        ) {
            sink.records[publisher.routingKey.toHexString()] = record
        }

        test("descriptors converge") {
            descriptors = relays.map { it.wire.currentDescriptor()!! }
            awaitTrue(Duration.ofSeconds(90)) {
                descriptors.all { d ->
                    sender.wire.descriptors.current(d.identity, Clock.systemUTC().millis() / 1000) !=
                        null
                }
            } shouldBe true
        }

        test("a record at or above the minimum sequence arrives on one circuit, nothing is stale")
            .config(timeout = 120.seconds) {
                reset()
                val publisher = TestIpnsPublisher()
                val record = publisher.record(sequence = 5)
                sinks.forEach { serve(it, publisher, record) }
                val c = client({ descriptors })
                try {
                    // equal to the minimum is fresh, not stale
                    wait(c.resolveIpnsRecord(publisher.routingKey, 60.seconds, 5L))
                        .shouldBeInstanceOf<LookupResult.Found>()
                        .bytes shouldBe record
                    wait(c.resolveIpnsRecord(publisher.routingKey, 60.seconds, 2L))
                        .shouldBeInstanceOf<LookupResult.Found>()
                    c.statsForTest().circuitsBuilt shouldBe 2
                    c.statsForTest().ipnsStale shouldBe 0
                    c.statsForTest().ipnsStaleCrossChecks shouldBe 0
                    c.openCircuits() shouldBe 0
                } finally {
                    c.close()
                }
            }

        test(
            "an older record at one relay is passed over: no backoff, a different exit and a new circuit deliver the newer",
        ).config(timeout = 240.seconds) {
            reset()
            val publisher = TestIpnsPublisher()
            val old = publisher.record(sequence = 1)
            val fresh = publisher.record(sequence = 2)
            serve(sinks[0], publisher, old)
            serve(sinks[1], publisher, fresh)
            val staleAsked = AtomicInteger()
            override(0) { req ->
                staleAsked.incrementAndGet()
                LookupResponseBody.encodeAnswer(req.requestId, LookupStatus.FOUND, old, random)
            }
            var rounds = 0
            // the relay order is random: repeat until the stale relay was asked first at least once
            while (staleAsked.get() == 0 && rounds++ < 25) {
                val c = client({ listOf(descriptors[0], descriptors[1]) })
                try {
                    val before = staleAsked.get()
                    wait(c.resolveIpnsRecord(publisher.routingKey, 60.seconds, 2L))
                        .shouldBeInstanceOf<LookupResult.Found>()
                        .bytes shouldBe fresh
                    val asked = staleAsked.get() - before
                    c.statsForTest().ipnsStale shouldBe asked.toLong()
                    c.statsForTest().ipnsStaleCrossChecks shouldBe asked.toLong()
                    c.statsForTest().circuitsBuilt shouldBe 1L + asked
                    c.statsForTest().manipulated shouldBe 0
                    c.inBackoff(relays[0].key) shouldBe false
                    c.inBackoff(relays[1].key) shouldBe false
                    c.openCircuits() shouldBe 0
                } finally {
                    c.close()
                }
            }
            (staleAsked.get() > 0) shouldBe true
        }

        test("two stale relays: the newest stale record is returned, nothing is cached negatively, nobody is penalised")
            .config(timeout = 120.seconds) {
                reset()
                val publisher = TestIpnsPublisher()
                serve(sinks[0], publisher, publisher.record(sequence = 1))
                val middle = publisher.record(sequence = 3)
                serve(sinks[1], publisher, middle)
                val c = client({ listOf(descriptors[0], descriptors[1]) })
                try {
                    wait(c.resolveIpnsRecord(publisher.routingKey, 60.seconds, 9L))
                        .shouldBeInstanceOf<LookupResult.Found>()
                        .bytes shouldBe middle
                    c.statsForTest().ipnsStale shouldBe 2
                    c.statsForTest().negativeHits shouldBe 0
                    c.inBackoff(relays[0].key) shouldBe false
                    c.inBackoff(relays[1].key) shouldBe false
                    // a second call asks again (no cache of any kind)
                    wait(c.resolveIpnsRecord(publisher.routingKey, 60.seconds, 9L))
                        .shouldBeInstanceOf<LookupResult.Found>()
                    c.statsForTest().circuitsBuilt shouldBe 4
                    c.statsForTest().negativeHits shouldBe 0
                } finally {
                    c.close()
                }
            }

        test("only one relay and its answer is stale: the stale record is returned, no third attempt")
            .config(timeout = 120.seconds) {
                reset()
                val publisher = TestIpnsPublisher()
                val old = publisher.record(sequence = 1)
                serve(sinks[0], publisher, old)
                val c = client({ listOf(descriptors[0]) })
                try {
                    wait(c.resolveIpnsRecord(publisher.routingKey, 60.seconds, 4L))
                        .shouldBeInstanceOf<LookupResult.Found>()
                        .bytes shouldBe old
                    c.statsForTest().circuitsBuilt shouldBe 1
                    c.statsForTest().ipnsStale shouldBe 1
                    c.inBackoff(relays[0].key) shouldBe false
                } finally {
                    c.close()
                }
            }

        test(
            "a tampered answer (wrong signature, expired, foreign name) is a manipulation with a backoff; the next relay answers",
        ).config(timeout = 300.seconds) {
            reset()
            val publisher = TestIpnsPublisher()
            val fresh = publisher.record(sequence = 2)
            serve(sinks[1], publisher, fresh)
            val forged =
                publisher.record(sequence = 9).also {
                    it[it.size - 1] =
                        (it[it.size - 1].toInt() xor 1).toByte()
                }
            val expired =
                publisher.record(
                    sequence = 9,
                    notValidAfter =
                        java.time.Instant
                            .now()
                            .minusSeconds(86_400),
                )
            val foreign = TestIpnsPublisher().record(sequence = 9)
            for (bad in listOf(forged, expired, foreign)) {
                override(
                    0,
                ) { req -> LookupResponseBody.encodeAnswer(req.requestId, LookupStatus.FOUND, bad, random) }
                val only0 = client({ listOf(descriptors[0]) })
                try {
                    wait(only0.resolveIpnsRecord(publisher.routingKey, 60.seconds, 1L)) shouldBe
                        LookupResult.Unavailable(LookupFailure.MANIPULATED)
                    only0.inBackoff(relays[0].key) shouldBe true
                    only0.statsForTest().rejected shouldBe 1
                    only0.statsForTest().ipnsStale shouldBe 0
                } finally {
                    only0.close()
                }
                val two = client({ listOf(descriptors[0], descriptors[1]) })
                try {
                    wait(two.resolveIpnsRecord(publisher.routingKey, 90.seconds, 1L))
                        .shouldBeInstanceOf<LookupResult.Found>()
                        .bytes shouldBe fresh
                } finally {
                    two.close()
                }
            }
        }

        test("an IPNS NOT_FOUND is cross-checked at a second relay; with one relay it stays unconfirmed")
            .config(timeout = 120.seconds) {
                reset()
                val publisher = TestIpnsPublisher()
                val two = client({ listOf(descriptors[0], descriptors[1]) })
                try {
                    wait(two.resolveIpnsRecord(publisher.routingKey, 60.seconds, 3L)) shouldBe
                        LookupResult.NotFound(confirmed = true)
                    two.statsForTest().crossChecks shouldBe 1
                } finally {
                    two.close()
                }
                val one = client({ listOf(descriptors[0]) })
                try {
                    wait(one.resolveIpnsRecord(publisher.routingKey, 60.seconds, 3L)) shouldBe
                        LookupResult.NotFound(confirmed = false)
                } finally {
                    one.close()
                }
            }

        test("stale mixed with NOT_FOUND, either order: stale record returned, no negative cache")
            .config(timeout = 300.seconds) {
                reset()
                val publisher = TestIpnsPublisher()
                val stale = publisher.record(sequence = 3)
                serve(sinks[0], publisher, stale)
                // relay 1 knows nothing (NOT_FOUND); the relay order is random, so repeat to meet both orders
                repeat(4) {
                    val c = client({ listOf(descriptors[0], descriptors[1]) })
                    try {
                        wait(c.resolveIpnsRecord(publisher.routingKey, 60.seconds, 5L))
                            .shouldBeInstanceOf<LookupResult.Found>()
                            .bytes shouldBe stale
                        // a following lookup is not answered from a negative cache
                        wait(c.resolveIpnsRecord(publisher.routingKey, 60.seconds, 5L))
                            .shouldBeInstanceOf<LookupResult.Found>()
                        c.statsForTest().negativeHits shouldBe 0
                    } finally {
                        c.close()
                    }
                }
            }

        test("a relay that refuses (DISABLED, RATE_LIMITED) is penalised as before and the next relay is asked")
            .config(timeout = 240.seconds) {
                reset()
                val publisher = TestIpnsPublisher()
                val fresh = publisher.record(sequence = 2)
                serve(sinks[1], publisher, fresh)
                for (status in listOf(LookupStatus.DISABLED, LookupStatus.RATE_LIMITED)) {
                    override(0) { req -> LookupResponseBody.encodeAnswer(req.requestId, status, ByteArray(0), random) }
                    val c = client({ listOf(descriptors[0], descriptors[1]) })
                    try {
                        wait(c.resolveIpnsRecord(publisher.routingKey, 90.seconds, 1L))
                            .shouldBeInstanceOf<LookupResult.Found>()
                            .bytes shouldBe fresh
                        c.statsForTest().ipnsStale shouldBe 0
                    } finally {
                        c.close()
                    }
                }
            }

        test("merged requests for one name keep the highest minimum sequence").config(timeout = 120.seconds) {
            reset()
            val publisher = TestIpnsPublisher()
            val record = publisher.record(sequence = 2)
            override(0) { req ->
                Thread.sleep(1500)
                LookupResponseBody.encodeAnswer(req.requestId, LookupStatus.FOUND, record, random)
            }
            val c = client({ listOf(descriptors[0]) })
            try {
                val low = c.resolveIpnsRecord(publisher.routingKey, 40.seconds, 1L)
                val high = c.resolveIpnsRecord(publisher.routingKey, 40.seconds, 3L)
                c.statsForTest().deduplicated shouldBe 1
                wait(low).shouldBeInstanceOf<LookupResult.Found>()
                wait(high).shouldBeInstanceOf<LookupResult.Found>()
                // sequence 2 is below the merged minimum 3
                c.statsForTest().ipnsStale shouldBe 1
                c.statsForTest().circuitsBuilt shouldBe 1
            } finally {
                c.close()
            }
        }

        test("IPNS lookups are never batched: one circuit per request").config(timeout = 120.seconds) {
            reset()
            val a = TestIpnsPublisher()
            val b = TestIpnsPublisher()
            serve(sinks[0], a, a.record(sequence = 1))
            serve(sinks[0], b, b.record(sequence = 1))
            val c = client({ listOf(descriptors[0]) })
            try {
                val fa = c.resolveIpnsRecord(a.routingKey, 60.seconds, 1L)
                val fb = c.resolveIpnsRecord(b.routingKey, 60.seconds, 1L)
                wait(fa).shouldBeInstanceOf<LookupResult.Found>()
                wait(fb).shouldBeInstanceOf<LookupResult.Found>()
                c.statsForTest().circuitsBuilt shouldBe 2
                c.statsForTest().batchesSent shouldBe 0
                c.statsForTest().circuitsReused shouldBe 0
            } finally {
                c.close()
            }
        }

        test("nothing is logged that names an IPNS key or its publisher").config(timeout = 120.seconds) {
            reset()
            val root = LoggerFactory.getLogger("net.lapisphilosophorum") as Logger
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val oldLevel = root.level
            root.level = Level.DEBUG
            root.addAppender(appender)
            try {
                val publisher = TestIpnsPublisher()
                serve(sinks[0], publisher, publisher.record(sequence = 1))
                val c = client({ listOf(descriptors[0]) })
                try {
                    wait(
                        c.resolveIpnsRecord(publisher.routingKey, 60.seconds, 5L),
                    ).shouldBeInstanceOf<LookupResult.Found>()
                } finally {
                    c.close()
                }
                val lines = appender.list.map { it.formattedMessage }
                lines.none { it.contains(publisher.peerId.toBase58()) } shouldBe true
                lines.none { it.contains(publisher.routingKey.toHexString()) } shouldBe true
                lines.none { it.contains(descriptors[0].identity.toString()) } shouldBe true
            } finally {
                root.detachAppender(appender)
                root.level = oldLevel
            }
        }
    })
