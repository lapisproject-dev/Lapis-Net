package net.lapisphilosophorum.lapisnet.networking

import io.github.oshai.kotlinlogging.KotlinLogging
import io.libp2p.core.Connection
import io.libp2p.core.NoSuchRemoteProtocolException
import io.libp2p.core.PeerId
import io.libp2p.core.multiformats.Protocol
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionException
import java.util.concurrent.ExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

private val logger = KotlinLogging.logger {}

/** A handle to a scheduled task. */
internal fun interface Cancellable {
    fun cancel()
}

/** Schedules a task after a delay; backed by the router's single event thread in production, by a fake clock in tests. */
internal fun interface RetryScheduler {
    fun schedule(
        delayMs: Long,
        task: Runnable,
    ): Cancellable
}

internal class ExecutorRetryScheduler(
    private val executor: ScheduledExecutorService,
) : RetryScheduler {
    override fun schedule(
        delayMs: Long,
        task: Runnable,
    ): Cancellable {
        val future = executor.schedule(task, delayMs, TimeUnit.MILLISECONDS)
        return Cancellable { future.cancel(false) }
    }
}

/** One live connection to a peer, as far as the outbound-stream manager is concerned (an abstraction so it can be tested without libp2p). */
internal interface OutboundLink {
    val peerId: PeerId
    val isAlive: Boolean
    val isRelayed: Boolean

    /** Identity of the underlying connection; compared by reference with the inbound-connection hint of the router. */
    val key: Any
}

internal class ConnectionLink(
    val connection: Connection,
) : OutboundLink {
    override val peerId: PeerId = connection.secureSession().remoteId
    override val isAlive: Boolean get() = !connection.closeFuture().isDone
    override val isRelayed: Boolean = connection.remoteAddress().has(Protocol.P2PCIRCUIT)
    override val key: Any get() = connection
}

/** One attempt to open the outbound GossipSub stream. It ends when the router adopts or rejects the stream, or the opening fails. */
internal class Attempt(
    val peerId: PeerId,
    val id: Long,
) {
    @Volatile var stream: Any? = null

    @Volatile var negotiatedAt: Long = 0
}

/** Events the [LapisGossipRouter] reports (all on the router's event thread). Streams are opaque identities here. */
internal interface OutboundStreamEvents {
    /** Our stream became the router's outbound stream of [peerId]. */
    fun outboundAdopted(
        peerId: PeerId,
        stream: Any,
    )

    /** The router refused our stream (duplicate/third stream); [kept] is the outbound stream it already has. */
    fun outboundRejected(
        peerId: PeerId,
        stream: Any,
        kept: Any?,
    )

    /** The router dropped the peer; [outbound] was its outbound stream, [inboundKey] the connection carrying its inbound stream. */
    fun outboundDropped(
        peerId: PeerId,
        outbound: Any?,
        inboundKey: Any?,
    )

    /** The remote peer opened a gossip stream to us (so it speaks gossip). */
    fun inboundGossipStream(
        peerId: PeerId,
        connectionKey: Any?,
    )
}

/**
 * Owns the one outbound GossipSub stream per remote peer (interim workaround for jvm-libp2p 1.4.x
 * `SingleOutboundStreamPerPeer`, see [GossipPubSub]; remove once libp2p/jvm-libp2p#572 ships).
 *
 * What it replaces: the library reopens the stream from `stream.closeFuture()` with no delay and counts it as opened
 * before the protocol is negotiated. That yields a reset storm after a relay -> direct switch and an endless
 * open/refuse loop against a peer without meshsub. Here a stream is reopened only when the router drops the peer
 * ([OutboundStreamEvents.outboundDropped]), only for the current stream, with exponential backoff (1 s up to 30 s) for
 * short-lived streams and failures, never concurrently, and never again against a peer that refused the protocol
 * (until it opens a gossip stream itself or all connections to it are gone).
 *
 * Concurrency: all state is guarded by one lock; libp2p, the scheduler and the opener are never called under it.
 * Per-peer state exists only while at least one live connection to the peer exists, so it is bounded by the number of
 * connections.
 */
internal class GossipOutboundStreams(
    private val scheduler: RetryScheduler,
    private val clock: () -> Long,
    private val opener: (link: OutboundLink, attempt: Attempt) -> CompletableFuture<*>,
    minBackoff: Duration = Duration.ofSeconds(1),
    maxBackoff: Duration = Duration.ofSeconds(30),
    shortLived: Duration = Duration.ofSeconds(10),
    private val adoptTimeoutMs: Long = 15_000,
) : OutboundStreamEvents {
    class Stats {
        val attemptsStarted = AtomicLong()
        val openFailures = AtomicLong()
        val refusals = AtomicLong()
        val retriesScheduled = AtomicLong()
    }

    val stats = Stats()

    private val minBackoffMs = minBackoff.toMillis()
    private val maxBackoffMs = maxBackoff.toMillis()
    private val shortLivedMs = shortLived.toMillis()

    private class PeerState {
        val links = mutableListOf<OutboundLink>()
        var attempt: Attempt? = null
        var current: Any? = null
        var currentSince = 0L
        var currentKept = false
        var refused = false
        var failures = 0
        var retry: Cancellable? = null
        var retryGeneration = 0L
        var lastLinkIdx = -1
        var inboundSeen = false
        var inboundKey: Any? = null
    }

    /** Work to do after the lock is released. */
    private class Actions {
        var open: Pair<OutboundLink, Attempt>? = null
        var cancel: Cancellable? = null
        var schedule: Triple<PeerId, Long, Long>? = null // peer, generation, delay
        var scheduleAdoptCheck: Attempt? = null
    }

    private val lock = Any()
    private val states = HashMap<PeerId, PeerState>()
    private val generations = AtomicLong()
    private val attemptIds = AtomicLong()
    private var stopped = false

    fun handleConnection(conn: Connection) {
        val link = ConnectionLink(conn)
        addLink(link)
        conn.closeFuture().thenRun { linkClosed(link) }
    }

    fun addLink(link: OutboundLink) {
        val a = Actions()
        synchronized(lock) {
            if (stopped) return
            val s = states.getOrPut(link.peerId) { PeerState() }
            s.links += link
            if (s.attempt == null && s.current == null && !s.refused) {
                a.cancel = cancelRetry(s)
                beginAttempt(link.peerId, s, a)
            }
        }
        run(a)
    }

    fun linkClosed(link: OutboundLink) {
        var cancel: Cancellable? = null
        synchronized(lock) {
            val s = states[link.peerId] ?: return
            s.links -= link
            if (s.links.none { it.isAlive }) {
                cancel = cancelRetry(s)
                states.remove(link.peerId)
            }
        }
        cancel?.cancel()
    }

    /** Cancels all retries; nothing is opened afterwards. Idempotent. */
    fun stop() {
        val toCancel = mutableListOf<Cancellable>()
        synchronized(lock) {
            stopped = true
            states.values.forEach { s -> cancelRetry(s)?.let { toCancel += it } }
        }
        toCancel.forEach { it.cancel() }
    }

    /** Called from the attempt binding once the protocol is negotiated and the stream exists. */
    fun attemptNegotiated(
        attempt: Attempt,
        stream: Any,
    ) {
        attempt.stream = stream
        attempt.negotiatedAt = clock()
    }

    override fun outboundAdopted(
        peerId: PeerId,
        stream: Any,
    ) {
        synchronized(lock) {
            val s = states[peerId] ?: return
            val att = s.attempt ?: return
            if (att.stream !== stream) return
            s.attempt = null
            s.current = stream
            s.currentSince = att.negotiatedAt
            s.currentKept = false
            logger.debug { "gossip outbound stream adopted" }
        }
    }

    override fun outboundRejected(
        peerId: PeerId,
        stream: Any,
        kept: Any?,
    ) {
        synchronized(lock) {
            val s = states[peerId] ?: return
            val att = s.attempt ?: return
            if (att.stream !== stream) return
            s.attempt = null
            if (kept != null) {
                s.current = kept
                s.currentSince = clock()
                s.currentKept = true
            }
            logger.debug { "gossip outbound stream rejected by the router, keeping the existing one" }
        }
    }

    override fun outboundDropped(
        peerId: PeerId,
        outbound: Any?,
        inboundKey: Any?,
    ) {
        val a = Actions()
        synchronized(lock) {
            val s = states[peerId] ?: return
            if (inboundKey != null) s.inboundKey = inboundKey
            // a late drop of an old stream, or of one we did not open, is ignored
            if (outbound == null || outbound !== s.current) return
            val lived = clock() - s.currentSince
            val short = !s.currentKept && lived < shortLivedMs
            s.current = null
            if (short) {
                s.failures++
                scheduleRetry(peerId, s, a)
            } else {
                if (!s.currentKept) s.failures = 0
                if (s.attempt == null) {
                    a.cancel = cancelRetry(s)
                    beginAttempt(peerId, s, a)
                }
            }
        }
        run(a)
    }

    override fun inboundGossipStream(
        peerId: PeerId,
        connectionKey: Any?,
    ) {
        val a = Actions()
        synchronized(lock) {
            val s = states[peerId] ?: return
            s.inboundSeen = true
            if (connectionKey != null) s.inboundKey = connectionKey
            if (s.refused) {
                s.refused = false
                s.failures = 0
                if (s.attempt == null && s.current == null) {
                    a.cancel = cancelRetry(s)
                    beginAttempt(peerId, s, a)
                }
            }
        }
        run(a)
    }

    private fun cancelRetry(s: PeerState): Cancellable? {
        val c = s.retry
        s.retry = null
        s.retryGeneration = 0
        return c
    }

    /** Under the lock: picks a link and registers an attempt; the actual opening happens in [run]. */
    private fun beginAttempt(
        peerId: PeerId,
        s: PeerState,
        a: Actions,
    ) {
        if (stopped) return
        val link = chooseLink(s) ?: return // no live connection: the next connection opens it
        val attempt = Attempt(peerId, attemptIds.incrementAndGet())
        s.attempt = attempt
        a.open = link to attempt
    }

    private fun scheduleRetry(
        peerId: PeerId,
        s: PeerState,
        a: Actions,
    ) {
        if (stopped) return
        a.cancel = cancelRetry(s)
        val delay = minOf(minBackoffMs shl (s.failures - 1).coerceIn(0, 20), maxBackoffMs)
        val generation = generations.incrementAndGet()
        s.retryGeneration = generation
        a.schedule = Triple(peerId, generation, delay)
    }

    private fun chooseLink(s: PeerState): OutboundLink? {
        val alive = s.links.filter { it.isAlive }
        if (alive.isEmpty()) return null
        val direct = alive.filter { !it.isRelayed }
        val pool = direct.ifEmpty { alive }
        if (s.failures == 0) {
            val inbound = s.inboundKey
            if (inbound != null) pool.firstOrNull { it.key === inbound }?.let { return it }
        }
        val n = s.links.size
        for (offset in 1..n) {
            val idx = (s.lastLinkIdx + offset) % n
            val candidate = s.links[idx]
            if (candidate in pool) {
                s.lastLinkIdx = idx
                return candidate
            }
        }
        return pool.first()
    }

    private fun run(a: Actions) {
        a.cancel?.cancel()
        a.schedule?.let { (peerId, generation, delay) ->
            stats.retriesScheduled.incrementAndGet()
            val handle =
                try {
                    scheduler.schedule(delay) { onRetry(peerId, generation) }
                } catch (e: RuntimeException) {
                    logger.debug(e) { "could not schedule the gossip outbound retry" }
                    null
                }
            if (handle != null) {
                val keep =
                    synchronized(lock) {
                        val s = states[peerId]
                        if (s != null && s.retryGeneration == generation && !stopped) {
                            s.retry = handle
                            true
                        } else {
                            false
                        }
                    }
                if (!keep) handle.cancel()
            }
        }
        a.open?.let { (link, attempt) -> launch(link, attempt) }
    }

    private fun launch(
        link: OutboundLink,
        attempt: Attempt,
    ) {
        stats.attemptsStarted.incrementAndGet()
        try {
            opener(link, attempt).whenComplete { _, err -> onOpenDone(attempt, err) }
        } catch (e: RuntimeException) {
            onOpenDone(attempt, e)
        }
    }

    private fun onOpenDone(
        attempt: Attempt,
        error: Throwable?,
    ) {
        if (error == null) {
            // Success only means "negotiated". The attempt ends when the router adopts or rejects the stream;
            // guard against it never doing so.
            try {
                scheduler.schedule(adoptTimeoutMs) { onAdoptTimeout(attempt) }
            } catch (e: RuntimeException) {
                logger.debug(e) { "could not schedule the adoption check" }
            }
            return
        }
        val cause = unwrap(error)
        val a = Actions()
        synchronized(lock) {
            val s = states[attempt.peerId] ?: return
            if (s.attempt !== attempt) return
            s.attempt = null
            stats.openFailures.incrementAndGet()
            if (cause is NoSuchRemoteProtocolException && !s.inboundSeen) {
                s.refused = true
                stats.refusals.incrementAndGet()
                logger.debug { "peer does not speak gossip, not opening again until it does" }
            } else {
                logger.debug { "opening the gossip outbound stream failed: ${cause::class.simpleName}" }
                s.failures++
                scheduleRetry(attempt.peerId, s, a)
            }
        }
        run(a)
    }

    private fun onAdoptTimeout(attempt: Attempt) {
        val a = Actions()
        synchronized(lock) {
            val s = states[attempt.peerId] ?: return
            if (s.attempt !== attempt) return
            s.attempt = null
            s.failures++
            scheduleRetry(attempt.peerId, s, a)
        }
        run(a)
    }

    private fun onRetry(
        peerId: PeerId,
        generation: Long,
    ) {
        val a = Actions()
        synchronized(lock) {
            val s = states[peerId] ?: return
            if (s.retryGeneration != generation || stopped) return
            s.retry = null
            s.retryGeneration = 0
            if (s.attempt == null && s.current == null && !s.refused) beginAttempt(peerId, s, a)
        }
        run(a)
    }

    private fun unwrap(t: Throwable): Throwable {
        var cur = t
        while ((cur is CompletionException || cur is ExecutionException) && cur.cause != null) cur = cur.cause!!
        return cur
    }
}
