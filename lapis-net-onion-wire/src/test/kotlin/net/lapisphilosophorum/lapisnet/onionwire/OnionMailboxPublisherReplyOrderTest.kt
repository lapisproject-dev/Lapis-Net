package net.lapisphilosophorum.lapisnet.onionwire

import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.directory.OnionRelayDescriptor
import net.lapisphilosophorum.lapisnet.onion.CircuitPurpose
import net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi
import net.lapisphilosophorum.lapisnet.onion.MailboxPublishBody
import net.lapisphilosophorum.lapisnet.onion.MailboxPublishStatus
import net.lapisphilosophorum.lapisnet.onion.OnionRelayLimits
import java.security.SecureRandom
import java.time.Clock
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds

private class CountingMailboxSink : MailboxPublishSink {
    val calls = AtomicInteger()
    val items = ConcurrentLinkedQueue<ByteArray>()

    override fun publish(itemBytes: ByteArray): Byte {
        calls.incrementAndGet()
        items += itemBytes
        return MailboxPublishStatus.ACCEPTED
    }
}

/**
 * Regression test: the four acknowledgements of a four-item publication are produced concurrently on pool threads
 * ([OnionRelayService] hands every item to the sink on its own task). They used to be wrapped and written in different
 * orders, so the client failed the integrity check of a reordered cell, destroyed the circuit and announced the same
 * items through a second relay (sporadic `receivedBy.size shouldBe 1` failure of [OnionMailboxPublisherTest]). The
 * relay rate limits are raised so that many publications fit into one test run; the first attempt must always succeed.
 */
@OptIn(ExperimentalOnionApi::class)
class OnionMailboxPublisherReplyOrderTest :
    FunSpec({
        val all = ArrayList<WireTestNode>()
        afterSpec { all.forEach { it.close() } }

        fun now() = Clock.systemUTC().millis() / 1000

        val limits =
            OnionRelayLimits(
                maxCircuitsTotal = 1024,
                maxCircuitsPerLink = 128,
                createsPerSecondPerLink = 1000,
                createsPerSecondTotal = 5000,
                mailboxPublishPerLinkPerMinute = 100_000,
                mailboxPublishGlobalPerMinute = 100_000,
            )
        val sinks = List(4) { CountingMailboxSink() }
        val relays =
            sinks.map { s ->
                WireTestNode(
                    relay = true,
                    config = fastWireConfig(true, OnionWireConfig(relayLimits = limits)),
                    mailboxSink = s,
                ).also { all += it }
            }
        val sender = WireTestNode(relay = false).also { all += it }
        for (i in relays.indices) for (j in i + 1 until relays.size) relays[i].connectTo(relays[j])
        relays.forEach { sender.connectTo(it) }
        lateinit var descriptors: List<OnionRelayDescriptor>
        val provider =
            OnionPathProvider { last: OnionRelayDescriptor, _: CircuitPurpose ->
                descriptors.filter { it.identity != last.identity }.take(2) + last
            }
        val random = SecureRandom()

        test("descriptors converge") {
            descriptors = relays.map { it.wire.currentDescriptor()!! }
            awaitTrue(java.time.Duration.ofSeconds(90)) {
                descriptors.all { d -> sender.wire.descriptors.current(d.identity, now()) != null }
            } shouldBe true
        }

        test(
            "every four-item publication succeeds on its first circuit, however the acknowledgements are ordered",
        ).config(timeout = 300.seconds) {
            val publisher =
                sender.wire.mailboxPublisher(
                    { l, p -> provider.pathEndingAt(l, p) },
                    { descriptors },
                    ackTimeout = 60.seconds,
                    maxAttempts = 1,
                )
            try {
                repeat(ROUNDS) { round ->
                    sinks.forEach {
                        it.calls.set(0)
                        it.items.clear()
                    }
                    val items = List(4) { ByteArray(MailboxPublishBody.ITEM_SIZE).also(random::nextBytes) }
                    // maxAttempts = 1: a destroyed circuit shows up as `false` instead of a silent second relay
                    publisher.publishItems(items).get(120, TimeUnit.SECONDS) shouldBe true
                    val receivedBy = sinks.filter { it.calls.get() > 0 }
                    withClue("round $round") {
                        receivedBy.size shouldBe 1
                        receivedBy.single().calls.get() shouldBe 4
                    }
                    // the relays accept the next circuit only after the previous one is gone
                    awaitTrue(java.time.Duration.ofSeconds(30)) {
                        relays.all { it.wire.relayService!!.circuitCount() == 0 }
                    } shouldBe true
                }
                publisher.publicationCount() shouldBe ROUNDS
                publisher.openCircuits() shouldBe 0
            } finally {
                publisher.close()
            }
        }
    }) {
    private companion object {
        const val ROUNDS = 60
    }
}
