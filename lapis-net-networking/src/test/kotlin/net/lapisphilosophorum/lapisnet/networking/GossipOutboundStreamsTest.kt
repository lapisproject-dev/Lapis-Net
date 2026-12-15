package net.lapisphilosophorum.lapisnet.networking

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.libp2p.core.NoSuchRemoteProtocolException
import io.libp2p.core.PeerId
import java.time.Duration
import java.util.concurrent.CompletableFuture

/** Fake clock + scheduler: tasks run when [advance] reaches their time. */
private class FakeTime : RetryScheduler {
    var now = 0L

    private class Task(
        val at: Long,
        val run: Runnable,
    ) {
        var cancelled = false
    }

    private val tasks = mutableListOf<Task>()

    override fun schedule(
        delayMs: Long,
        task: Runnable,
    ): Cancellable {
        val t = Task(now + delayMs, task)
        tasks += t
        return Cancellable { t.cancelled = true }
    }

    fun advance(ms: Long) {
        val target = now + ms
        while (true) {
            val next = tasks.filter { !it.cancelled && it.at <= target }.minByOrNull { it.at } ?: break
            tasks.remove(next)
            now = maxOf(now, next.at)
            next.run.run()
        }
        now = target
    }

    fun pending(): Int = tasks.count { !it.cancelled }
}

private class FakeLink(
    override val peerId: PeerId,
    override val isRelayed: Boolean = false,
) : OutboundLink {
    @Volatile override var isAlive: Boolean = true
    override val key: Any = this
}

private class Harness {
    val time = FakeTime()
    val peer: PeerId = PeerId.random()
    val opened = mutableListOf<Pair<OutboundLink, Attempt>>()
    var nextResult: () -> CompletableFuture<Unit> = { CompletableFuture.completedFuture(Unit) }
    val streams =
        GossipOutboundStreams(
            scheduler = time,
            clock = { time.now },
            opener = { link, attempt ->
                opened += link to attempt
                nextResult()
            },
        )

    fun link(relayed: Boolean = false): FakeLink = FakeLink(peer, relayed).also { streams.addLink(it) }

    /** Simulates a successful negotiation + router adoption of the latest attempt; returns the stream identity. */
    fun adopt(): Any {
        val attempt = opened.last().second
        val stream = Any()
        streams.attemptNegotiated(attempt, stream)
        streams.outboundAdopted(peer, stream)
        return stream
    }

    fun drop(stream: Any?) = streams.outboundDropped(peer, stream, null)

    fun failWith(t: Throwable) {
        nextResult = { CompletableFuture.failedFuture(t) }
    }
}

class GossipOutboundStreamsTest :
    FunSpec({
        test("short-lived drops back off 1, 2, 4, 8, 16, 30, 30 seconds") {
            val h = Harness()
            h.link()
            h.opened.size shouldBe 1
            val expectedDelays = listOf(1000L, 2000L, 4000L, 8000L, 16000L, 30000L, 30000L)
            for ((i, delay) in expectedDelays.withIndex()) {
                val s = h.adopt()
                h.time.advance(100) // lived 100 ms: short
                h.drop(s)
                h.time.advance(delay - 1)
                h.opened.size shouldBe i + 1
                h.time.advance(1)
                h.opened.size shouldBe i + 2
            }
        }

        test("a stream that lived 10 s resets the backoff and is reopened immediately") {
            val h = Harness()
            h.link()
            val s1 = h.adopt()
            h.time.advance(100)
            h.drop(s1)
            h.time.advance(1000)
            val s2 = h.adopt()
            h.time.advance(10_000)
            h.drop(s2)
            h.opened.size shouldBe 3 // reopened at once, no delay
            val s3 = h.adopt()
            h.time.advance(100)
            h.drop(s3)
            h.time.advance(999)
            h.opened.size shouldBe 3
            h.time.advance(1)
            h.opened.size shouldBe 4 // failures was reset: delay is 1 s again, not 2 s
        }

        test(
            "NoSuchRemoteProtocolException is terminal, also across new connections; an inbound gossip stream re-arms",
        ) {
            val h = Harness()
            h.failWith(NoSuchRemoteProtocolException("no meshsub"))
            h.link()
            h.opened.size shouldBe 1
            h.streams.stats.refusals
                .get() shouldBe 1
            h.time.advance(120_000)
            h.opened.size shouldBe 1
            h.link() // another connection to the same peer
            h.opened.size shouldBe 1
            h.nextResult = { CompletableFuture.completedFuture(Unit) }
            h.streams.inboundGossipStream(h.peer, null)
            h.opened.size shouldBe 2
        }

        test("a refusal after an inbound gossip stream was seen is an ordinary failure with a retry") {
            val h = Harness()
            h.link()
            val s = h.adopt()
            h.streams.inboundGossipStream(h.peer, null)
            h.time.advance(1)
            h.failWith(NoSuchRemoteProtocolException("no meshsub"))
            h.drop(s) // short-lived -> retry in 1 s -> opening fails with a refusal
            h.time.advance(1000)
            h.streams.stats.refusals
                .get() shouldBe 0
            h.streams.stats.retriesScheduled
                .get() shouldBe 2
        }

        test("a new connection while a retry waits cancels it and opens at once") {
            val h = Harness()
            h.link()
            val s = h.adopt()
            h.time.advance(10)
            h.drop(s)
            h.opened.size shouldBe 1
            h.link()
            h.opened.size shouldBe 2
            h.adopt()
            h.time.advance(60_000)
            h.opened.size shouldBe 2 // the cancelled retry did not fire
        }

        test("closing the last connection removes the state and cancels the retry") {
            val h = Harness()
            val l = h.link()
            val s = h.adopt()
            h.time.advance(10)
            h.drop(s)
            l.isAlive = false
            h.streams.linkClosed(l)
            h.time.advance(60_000)
            h.opened.size shouldBe 1
            // a later connection starts afresh
            h.link()
            h.opened.size shouldBe 2
        }

        test("an attempt the router never adopts is given up after the adoption timeout and retried") {
            val h = Harness()
            h.link()
            h.opened.size shouldBe 1
            h.time.advance(14_999)
            h.opened.size shouldBe 1
            h.time.advance(1 + 1000)
            h.opened.size shouldBe 2
        }

        test("only one attempt runs at a time") {
            val h = Harness()
            h.nextResult = { CompletableFuture() } // never completes
            h.link()
            h.link()
            h.link()
            h.opened.size shouldBe 1
            h.streams.stats.attemptsStarted
                .get() shouldBe 1
        }

        test("the drop of a stream that is not the current one is ignored") {
            val h = Harness()
            h.link()
            h.adopt()
            h.drop(Any())
            h.drop(null)
            h.time.advance(60_000)
            h.opened.size shouldBe 1
        }

        test(
            "a kept stream after a rejection becomes current; its drop reopens at once without counting as short-lived",
        ) {
            val h = Harness()
            h.link()
            val attempt = h.opened.last().second
            val ours = Any()
            val kept = Any()
            h.streams.attemptNegotiated(attempt, ours)
            h.streams.outboundRejected(h.peer, ours, kept)
            h.time.advance(5) // would be short-lived if counted
            h.drop(kept)
            h.opened.size shouldBe 2
            val s = h.adopt()
            h.time.advance(5)
            h.drop(s)
            h.time.advance(999)
            h.opened.size shouldBe 2
            h.time.advance(1)
            h.opened.size shouldBe 3 // 1 s: the kept drop left failures at 0
        }

        test("a stale retry does not fire after a reconnect") {
            val h = Harness()
            val l1 = h.link()
            val s = h.adopt()
            h.time.advance(10)
            h.drop(s) // retry in 1 s
            l1.isAlive = false
            h.streams.linkClosed(l1)
            h.time.advance(500)
            h.link() // new state, opens at once (opened = 2)
            h.adopt()
            h.time.advance(5000)
            h.opened.size shouldBe 2
        }

        test("nothing is opened after stop()") {
            val h = Harness()
            h.link()
            val s = h.adopt()
            h.time.advance(10)
            h.drop(s)
            h.streams.stop()
            h.time.advance(60_000)
            h.link()
            h.opened.size shouldBe 1
            h.streams.stop() // idempotent
        }

        test("link choice: direct before relayed; the inbound connection is preferred") {
            val h = Harness()
            val relayed = h.link(relayed = true)
            h.opened.last().first shouldBe relayed
            val s = h.adopt()
            val direct1 = h.link()
            val direct2 = h.link()
            h.time.advance(10_000) // lived long enough: not short-lived, reopened at once
            h.streams.outboundDropped(h.peer, s, direct2.key) // inbound stream lives on direct2
            h.opened.last().first shouldBe direct2
            val s2 = h.adopt()
            direct2.isAlive = false
            h.streams.linkClosed(direct2)
            h.drop(s2)
            h.time.advance(Duration.ofSeconds(60).toMillis())
            h.opened.last().first shouldBe direct1
        }

        test("a failed open of an unrelated kind retries with backoff") {
            val h = Harness()
            h.failWith(IllegalStateException("boom"))
            h.link()
            h.opened.size shouldBe 1
            h.time.advance(1000)
            h.opened.size shouldBe 2
            h.time.advance(2000)
            h.opened.size shouldBe 3
        }
    })
