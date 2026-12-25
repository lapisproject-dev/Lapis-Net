@file:OptIn(ExperimentalOnionApi::class)

package net.lapisphilosophorum.lapisnet.onionwire

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.directory.OnionRelayDescriptor
import net.lapisphilosophorum.lapisnet.directory.PeerDirectoryGossip
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.onion.BuilderStep
import net.lapisphilosophorum.lapisnet.onion.Cell
import net.lapisphilosophorum.lapisnet.onion.CellCommand
import net.lapisphilosophorum.lapisnet.onion.CircuitPurpose
import net.lapisphilosophorum.lapisnet.onion.ClientCircuit
import net.lapisphilosophorum.lapisnet.onion.ClientCircuitBuilder
import net.lapisphilosophorum.lapisnet.onion.DestroyBody
import net.lapisphilosophorum.lapisnet.onion.DestroyReason
import net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi
import net.lapisphilosophorum.lapisnet.onion.LinkId
import net.lapisphilosophorum.lapisnet.onion.OnionIntegrityException
import net.lapisphilosophorum.lapisnet.onion.RelayCommand
import net.lapisphilosophorum.lapisnet.onion.RelayMessage
import net.lapisphilosophorum.lapisnet.onionwire.path.CircuitBuildGovernor
import net.lapisphilosophorum.lapisnet.onionwire.path.PathPolicy
import java.security.SecureRandom
import java.time.Clock
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

private val logger = KotlinLogging.logger {}

/** What cover traffic needs of a circuit (a seam so the schedule can be tested without real circuits). */
internal interface CoverCircuit {
    val isClosed: Boolean
    val linkId: LinkId

    fun hopCount(): Int

    fun sendDrop(targetHop: Int): Boolean
}

/**
 * One client-side circuit that can carry ANY relay message in both directions (hidden-service wave V0.10.0-C);
 * the diagnostic [ClientRoute] only knows DATA. Lock discipline: the internal lock is NEVER held while a callback
 * runs (callbacks are collected and executed after it is released), so a callback that takes another lock (the
 * session lock of a host or client) can never deadlock against a thread that holds that lock and calls [send].
 */
internal class OnionClientCircuit(
    private val links: OnionLinkManager,
    private val link: LinkId,
    private val builder: ClientCircuitBuilder,
    private val random: SecureRandom,
    private val onDone: (OnionClientCircuit) -> Unit,
) : CoverCircuit {
    private enum class State { BUILDING, BUILT, CLOSED }

    private val lock = Any()
    private var state = State.BUILDING
    private var circuit: ClientCircuit? = null
    private var timeout: ScheduledFuture<*>? = null

    /** Completes when the circuit is built; fails if it could not be. */
    val built = CompletableFuture<OnionClientCircuit>()

    /** Messages from the LAST hop. */
    @Volatile var onInbound: (RelayMessage) -> Unit = {}

    /**
     * Invoked once when a BUILT circuit goes away (destroyed, link lost, closed locally), AFTER the circuit was taken out
     * of the factory and the governor: a rebuild started from this callback is never counted against this circuit.
     */
    @Volatile var onClosed: () -> Unit = {}

    /** Why the circuit went away (set before [onClosed] runs); `null` while it is open. */
    enum class CloseCause {
        /** A DESTROY cell arrived (from any hop: the reason is not passed up). */
        NETWORK_DESTROY,

        /** The link to the first hop is gone, or refused a cell. */
        LINK_LOST,

        /** Closed, timed out or destroyed by this side. */
        LOCAL,
    }

    @Volatile var closeCause: CloseCause? = null
        private set

    /** `true` once the first hop answered the CREATE validly (a failure from then on is not a first-hop failure). */
    @Volatile var progressed: Boolean = false
        private set

    val circuitId: Int get() = builder.firstLinkCircuitId
    override val linkId: LinkId get() = link
    override val isClosed: Boolean get() = synchronized(lock) { state == State.CLOSED }

    fun armTimeout(handle: ScheduledFuture<*>?) = synchronized(lock) { timeout = handle }

    override fun hopCount(): Int = synchronized(lock) { circuit?.hopCount ?: 0 }

    fun onCell(cell: Cell) {
        val post = ArrayList<() -> Unit>(2)
        synchronized(lock) {
            when (state) {
                State.CLOSED -> Unit
                State.BUILDING -> building(cell, post)
                State.BUILT -> builtCell(cell, post)
            }
        }
        post.forEach { it() }
    }

    private fun building(
        cell: Cell,
        post: MutableList<() -> Unit>,
    ) {
        when (val step = builder.onCell(cell)) {
            is BuilderStep.Send -> {
                progressed = true
                links.send(link, step.cell)
            }
            is BuilderStep.Built -> {
                progressed = true
                circuit = step.circuit
                state = State.BUILT
                timeout?.cancel(false)
                post += { built.complete(this) }
            }
            is BuilderStep.Failed -> {
                step.destroyCell?.let { links.send(link, it) }
                finish(IllegalStateException("circuit build failed: ${step.reason}"), post, CloseCause.LOCAL)
            }
            BuilderStep.Ignored -> Unit
        }
    }

    private fun builtCell(
        cell: Cell,
        post: MutableList<() -> Unit>,
    ) {
        val c = checkNotNull(circuit)
        when (cell.command) {
            CellCommand.DESTROY -> {
                DestroyBody.decode(cell.body)
                finish(IllegalStateException("circuit destroyed by the network"), post, CloseCause.NETWORK_DESTROY)
            }
            CellCommand.RELAY ->
                try {
                    val (origin, msg) = c.unwrapBackward(cell.body)
                    if (origin == c.hopCount) post += { onInbound(msg) }
                } catch (e: OnionIntegrityException) {
                    destroy(DestroyReason.AUTH_FAILED, post)
                }
            else -> Unit
        }
    }

    /** Sends [msg] to the last hop. `false` if the circuit is not usable or the link refused. */
    fun send(msg: RelayMessage): Boolean {
        val post = ArrayList<() -> Unit>(1)
        val ok =
            synchronized(lock) {
                val c = circuit
                if (state != State.BUILT || c == null) return@synchronized false
                val body =
                    try {
                        c.wrapForward(msg, c.hopCount)
                    } catch (e: RuntimeException) {
                        destroy(DestroyReason.INTERNAL, post)
                        return@synchronized false
                    }
                if (!links.send(link, Cell(circuitId, CellCommand.RELAY, body))) {
                    finish(IllegalStateException("link lost"), post, CloseCause.LINK_LOST)
                    return@synchronized false
                }
                true
            }
        post.forEach { it() }
        return ok
    }

    /**
     * Sends a cover cell (wave V0.10.0-H): a relay DROP addressed to [targetHop], which discards it without any answer.
     * Under the same lock as [send], so the order of the layer counters is kept. Logs nothing per cell. `false` if the
     * circuit is not usable, shorter than [targetHop], or the link refused.
     */
    override fun sendDrop(targetHop: Int): Boolean {
        val post = ArrayList<() -> Unit>(1)
        val ok =
            synchronized(lock) {
                val c = circuit
                if (state != State.BUILT || c == null || targetHop !in 1..c.hopCount) return@synchronized false
                val body =
                    try {
                        c.wrapForward(RelayMessage(RelayCommand.DROP, 0, ByteArray(0)), targetHop)
                    } catch (e: RuntimeException) {
                        destroy(DestroyReason.INTERNAL, post)
                        return@synchronized false
                    }
                if (!links.send(link, Cell(circuitId, CellCommand.RELAY, body))) {
                    finish(IllegalStateException("link lost"), post, CloseCause.LINK_LOST)
                    return@synchronized false
                }
                true
            }
        post.forEach { it() }
        return ok
    }

    fun timedOut() {
        val post = ArrayList<() -> Unit>(1)
        synchronized(lock) {
            if (state != State.BUILDING) return
            builder.abort()?.let { links.send(link, it) }
            finish(IllegalStateException("circuit build timed out"), post, CloseCause.LOCAL)
        }
        post.forEach { it() }
    }

    private fun destroy(
        reason: DestroyReason,
        post: MutableList<() -> Unit>,
    ) {
        links.send(link, Cell(circuitId, CellCommand.DESTROY, DestroyBody.encode(reason, random)))
        finish(IllegalStateException("circuit destroyed locally"), post, CloseCause.LOCAL)
    }

    fun close() {
        val post = ArrayList<() -> Unit>(1)
        synchronized(lock) {
            when (state) {
                State.CLOSED -> Unit
                State.BUILDING -> {
                    builder.abort()?.let { links.send(link, it) }
                    finish(IllegalStateException("circuit closed"), post, CloseCause.LOCAL)
                }
                State.BUILT -> destroy(DestroyReason.FINISHED, post)
            }
        }
        post.forEach { it() }
    }

    /** The link below the circuit is gone. */
    fun linkLost() {
        val post = ArrayList<() -> Unit>(1)
        synchronized(lock) {
            if (state != State.CLOSED) finish(IllegalStateException("link lost"), post, CloseCause.LINK_LOST)
        }
        post.forEach { it() }
    }

    private fun finish(
        cause: Throwable,
        post: MutableList<() -> Unit>,
        closeCause: CloseCause,
    ) {
        if (state == State.CLOSED) return
        val wasBuilding = state == State.BUILDING
        state = State.CLOSED
        this.closeCause = closeCause
        timeout?.cancel(false)
        circuit?.close()
        if (wasBuilding) builder.close()
        post.add {
            if (wasBuilding) {
                try {
                    built.completeExceptionally(cause)
                } finally {
                    onDone(this)
                }
            } else {
                // deregister first (factory routes, governor slot): an onClosed that starts the next build on another
                // thread must find the slot of this circuit already free
                try {
                    onDone(this)
                } finally {
                    onClosed()
                }
            }
        }
    }
}

/** Why the client circuit policy refused to build a circuit. The message never carries a target. */
internal class CircuitAdmissionException(
    val kind: Kind,
) : IllegalStateException("circuit not admitted: $kind") {
    enum class Kind { RATE_LIMITED, POOL_FULL, LOCKED, PATH_TOO_SHORT }
}

/**
 * The client circuit policy of anonymity mode (wave V0.10.0-E), installed into the [OnionCircuitFactory]. Without it the
 * factory builds whatever path it is given (tests, normal mode: nothing uses it then).
 */
internal class CircuitPolicy(
    val governor: CircuitBuildGovernor,
    /** Outcome of the FIRST hop of a build: `true` = it answered the CREATE, `false` = link or CREATE failure. */
    val firstHopResult: (Secp256k1PublicKey, Boolean) -> Unit = { _, _ -> },
    val onError: (Throwable) -> Unit = {},
    /**
     * Closes one idle warm circuit to free a pool slot (wave V0.10.0-H); `true` if one was closed. A real build that finds
     * the pool full asks once, so the speculative warm pool never makes a real build fail.
     */
    val evictIdle: () -> Boolean = { false },
    /** A rate-limit delay longer than this fails the build instead of waiting. */
    val maxDefer: Duration = 30.seconds,
    /**
     * A path that was selected but refused before any link was tried (no first-hop result follows): lets the guard
     * manager take back a primary probe the path may carry, so a refusal never counts as a failed probe.
     */
    val unbuiltPath: (List<OnionRelayDescriptor>) -> Unit = {},
)

/** The one answer a granted build owes its [governor]: exactly one of [built], [failed] or [abandoned] has an effect. */
private class GrantSettlement(
    private val governor: CircuitBuildGovernor,
    private val purpose: CircuitPurpose?,
    private val target: String,
) {
    private val done = AtomicBoolean(false)

    fun built(circuit: OnionClientCircuit): Boolean {
        if (!done.compareAndSet(false, true)) return false
        governor.onBuilt(circuit, purpose, target, circuit.isClosed)
        // closed between the read above and the registration: take the handle out again
        if (circuit.isClosed) governor.onClosed(circuit)
        return true
    }

    fun failed(): Boolean {
        if (!done.compareAndSet(false, true)) return false
        governor.onFailed(purpose)
        return true
    }

    fun abandoned(): Boolean {
        if (!done.compareAndSet(false, true)) return false
        governor.onAbandoned(purpose)
        return true
    }
}

/** Runs a callback that must never keep a build future from completing. Logs the exception class only. */
private inline fun safely(
    what: String,
    block: () -> Unit,
) {
    try {
        block()
    } catch (e: Exception) {
        logger.debug { "$what failed: ${e.javaClass.simpleName}" }
    }
}

/**
 * Builds [OnionClientCircuit]s over a path of relay descriptors. Without a [CircuitPolicy] it performs no path
 * selection and no policy (the paths come from an injected [OnionPathProvider]); with one, every build is admitted by
 * the [CircuitBuildGovernor] and a path of fewer than [PathPolicy.PRODUCTION_PATH_LENGTH] relays is refused.
 */
internal class OnionCircuitFactory(
    private val links: OnionLinkManager,
    private val peerDirectory: PeerDirectoryGossip?,
    private val clock: Clock = Clock.systemUTC(),
    private val random: SecureRandom = SecureRandom(),
) : AutoCloseable {
    private val routes = ConcurrentHashMap<Pair<Long, Int>, OnionClientCircuit>()

    @Volatile private var closed = false

    @Volatile internal var policy: CircuitPolicy? = null

    init {
        links.addSink({ link, cell ->
            routes[link.value to cell.circuitId]?.let {
                it.onCell(cell)
                true
            } ?: false
        }, priority = true)
        links.addClosedSink { link -> routes.values.filter { it.linkId == link }.forEach { it.linkLost() } }
        links.addCircuitView(
            object : LinkCircuitView {
                override fun hasCircuits(link: LinkId): Boolean = routes.keys.any { it.first == link.value }

                override fun knows(
                    link: LinkId,
                    circuitId: Int,
                ): Boolean = routes.containsKey(link.value to circuitId)
            },
        )
    }

    fun openRoutes(): Int = routes.size

    fun build(
        path: List<OnionRelayDescriptor>,
        timeout: Duration,
        purpose: CircuitPurpose? = null,
    ): CompletableFuture<OnionClientCircuit> {
        require(path.isNotEmpty()) { "path must not be empty" }
        if (closed) return CompletableFuture.failedFuture(IllegalStateException("closed"))
        val p = policy ?: return buildNow(path, timeout, null, purpose, "")
        if (path.size < PathPolicy.PRODUCTION_PATH_LENGTH) {
            val e = CircuitAdmissionException(CircuitAdmissionException.Kind.PATH_TOO_SHORT)
            safely("unbuiltPath") { p.unbuiltPath(path) }
            safely("onError") { p.onError(e) }
            return CompletableFuture.failedFuture(e)
        }
        return admitted(p, path, timeout, purpose, 0L)
    }

    private fun admitted(
        p: CircuitPolicy,
        path: List<OnionRelayDescriptor>,
        timeout: Duration,
        purpose: CircuitPurpose?,
        waitedMillis: Long,
        evicted: Boolean = false,
    ): CompletableFuture<OnionClientCircuit> {
        if (closed) return CompletableFuture.failedFuture(IllegalStateException("closed"))
        // the target key only separates circuits inside the governor; it is never logged
        val target =
            path
                .last()
                .identity.bytes
                .joinToString("") { "%02x".format(it) }

        fun refuse(kind: CircuitAdmissionException.Kind): CompletableFuture<OnionClientCircuit> {
            val e = CircuitAdmissionException(kind)
            safely("unbuiltPath") { p.unbuiltPath(path) }
            safely("onError") { p.onError(e) }
            return CompletableFuture.failedFuture(e)
        }
        return when (val a = p.governor.admit(purpose, target)) {
            CircuitBuildGovernor.Admission.Granted -> buildNow(path, timeout, p, purpose, target)
            CircuitBuildGovernor.Admission.PoolFull ->
                if (!evicted && p.evictIdle()) {
                    admitted(p, path, timeout, purpose, waitedMillis, evicted = true)
                } else {
                    refuse(CircuitAdmissionException.Kind.POOL_FULL)
                }
            CircuitBuildGovernor.Admission.Locked -> refuse(CircuitAdmissionException.Kind.LOCKED)
            CircuitBuildGovernor.Admission.Dropped -> refuse(CircuitAdmissionException.Kind.RATE_LIMITED)
            is CircuitBuildGovernor.Admission.Delayed -> {
                val wait = a.retryAfter.inWholeMilliseconds.coerceAtLeast(1)
                if (waitedMillis + wait >
                    p.maxDefer.inWholeMilliseconds
                ) {
                    return refuse(CircuitAdmissionException.Kind.RATE_LIMITED)
                }
                val result = CompletableFuture<OnionClientCircuit>()
                val handle =
                    links.schedule(wait) {
                        try {
                            if (result.isDone) return@schedule
                            if (closed) {
                                result.completeExceptionally(IllegalStateException("closed"))
                            } else {
                                val next = admitted(p, path, timeout, purpose, waitedMillis + wait)
                                result.whenComplete { _, _ -> if (result.isCancelled) next.cancel(false) }
                                next.whenComplete { c, e ->
                                    if (e != null) result.completeExceptionally(e) else result.complete(c)
                                }
                            }
                        } catch (t: Throwable) {
                            // an exception would vanish in the timer and leave the future open forever
                            result.completeExceptionally(t)
                            if (t is VirtualMachineError) throw t
                        }
                    }
                // no timer (shutting down): no slot is held yet, so refuse instead of never completing
                if (handle == null) return refuse(CircuitAdmissionException.Kind.RATE_LIMITED)
                result
            }
        }
    }

    /**
     * Builds a circuit whose admission was already granted by [grantedBy] ([CircuitBuildGovernor.tryAdmitNow], the warm
     * pool). This method takes over the granted slot on every path: it is answered by exactly one of `onBuilt`,
     * `onFailed` or `onAbandoned` of [grantedBy].
     */
    fun buildGranted(
        path: List<OnionRelayDescriptor>,
        timeout: Duration,
        grantedBy: CircuitBuildGovernor,
    ): CompletableFuture<OnionClientCircuit> {
        if (closed) {
            grantedBy.onAbandoned(null)
            return CompletableFuture.failedFuture(IllegalStateException("closed"))
        }
        val p = policy
        if (p == null || p.governor !== grantedBy || path.isEmpty()) {
            grantedBy.onFailed(null)
            if (p != null) safely("unbuiltPath") { p.unbuiltPath(path) }
            return CompletableFuture.failedFuture(IllegalStateException("granted build refused"))
        }
        val target =
            path
                .last()
                .identity.bytes
                .joinToString("") { "%02x".format(it) }
        return buildNow(path, timeout, p, null, target)
    }

    /**
     * Never throws for an [Exception]: every failure completes the returned future. With a policy the granted slot is
     * answered exactly once. Cancelling the future abandons the build (no failure count, no backoff) and closes the
     * circuit.
     */
    private fun buildNow(
        path: List<OnionRelayDescriptor>,
        timeout: Duration,
        p: CircuitPolicy?,
        purpose: CircuitPurpose?,
        target: String,
    ): CompletableFuture<OnionClientCircuit> {
        val settlement = p?.let { GrantSettlement(it.governor, purpose, target) }
        val result = CompletableFuture<OnionClientCircuit>()
        val routeRef = AtomicReference<OnionClientCircuit?>(null)
        result.whenComplete { _, _ ->
            if (result.isCancelled) {
                settlement?.abandoned()
                routeRef.get()?.let { safely("circuit close") { it.close() } }
            }
        }
        var builder: ClientCircuitBuilder? = null
        try {
            val b = ClientCircuitBuilder(path.map { it.onionKeyBinding }, random, clock)
            builder = b
            val first = path[0]
            val addresses = peerDirectory?.lookup(first.identity, clock.millis() / 1000)?.addresses.orEmpty()
            links.linkTo(first.peerId, addresses).whenComplete { linkId, error ->
                try {
                    if (result.isDone) {
                        // abandoned while dialling: no CREATE goes out
                        b.close()
                    } else if (error != null || linkId == null || closed) {
                        b.close()
                        val cause = error ?: IllegalStateException("no link")
                        if (closed) {
                            // a build ended by the shutdown of this factory says nothing about the guard
                            settlement?.abandoned()
                        } else if (p != null && settlement?.failed() == true) {
                            safely("firstHopResult") { p.firstHopResult(first.identity, false) }
                            safely("onError") { p.onError(cause) }
                        }
                        result.completeExceptionally(cause)
                    } else {
                        startRoute(path, timeout, p, settlement, linkId, b, routeRef, result)
                    }
                } catch (t: Throwable) {
                    failLocally(path, p, settlement, b, routeRef.get(), result, t)
                }
            }
        } catch (t: Throwable) {
            failLocally(path, p, settlement, builder, routeRef.get(), result, t)
        }
        return result
    }

    /** The link to the first hop is there: registers the route and sends the CREATE. */
    private fun startRoute(
        path: List<OnionRelayDescriptor>,
        timeout: Duration,
        p: CircuitPolicy?,
        settlement: GrantSettlement?,
        linkId: LinkId,
        builder: ClientCircuitBuilder,
        routeRef: AtomicReference<OnionClientCircuit?>,
        result: CompletableFuture<OnionClientCircuit>,
    ) {
        val first = path[0]
        val route =
            OnionClientCircuit(links, linkId, builder, random) {
                routes.remove(it.linkId.value to it.circuitId, it)
                p?.governor?.onClosed(it)
            }
        val firstCell = builder.start()
        routes[linkId.value to builder.firstLinkCircuitId] = route
        // published before anything else can fail: a local failure or a cancellation must take the route out again
        routeRef.set(route)
        route.built.whenComplete { c, e ->
            try {
                if (closed) {
                    // a build ended by the shutdown of this factory says nothing about the guard
                    settlement?.abandoned()
                } else if (p != null && settlement != null) {
                    if (e != null) {
                        if (settlement.failed()) {
                            safely("firstHopResult") { p.firstHopResult(first.identity, route.progressed) }
                            safely("onError") { p.onError(e) }
                        }
                    } else if (settlement.built(c)) {
                        safely("firstHopResult") { p.firstHopResult(first.identity, true) }
                    }
                }
            } finally {
                if (e != null) {
                    result.completeExceptionally(e)
                } else if (closed) {
                    c.close()
                    result.completeExceptionally(IllegalStateException("closed"))
                } else if (!result.complete(c)) {
                    // cancelled meanwhile: nobody owns this circuit
                    c.close()
                }
            }
        }
        if (result.isCancelled) {
            route.close()
            return
        }
        // without a timer the build could hang for ever; fail before anything is sent
        val handle = checkNotNull(links.schedule(timeout.inWholeMilliseconds) { route.timedOut() }) { "no timer" }
        route.armTimeout(handle)
        if (!links.send(linkId, firstCell)) route.linkLost()
    }

    /**
     * A failure of this side before the first hop could answer: no first-hop result, the path counts as not built (a
     * primary probe on it goes back), the governor backs off so a broken path cannot cause a hot loop.
     */
    private fun failLocally(
        path: List<OnionRelayDescriptor>,
        p: CircuitPolicy?,
        settlement: GrantSettlement?,
        builder: ClientCircuitBuilder?,
        route: OnionClientCircuit?,
        result: CompletableFuture<OnionClientCircuit>,
        cause: Throwable,
    ) {
        logger.debug { "circuit build failed locally: ${cause.javaClass.simpleName}" }
        if (closed) {
            settlement?.abandoned()
        } else if (p != null && settlement?.failed() == true) {
            safely("unbuiltPath") { p.unbuiltPath(path) }
            safely("onError") { p.onError(cause) }
        }
        // completed before the route is closed, so that the caller sees the real cause
        result.completeExceptionally(cause)
        if (route != null) {
            safely("circuit close") { route.close() }
        } else {
            safely("builder close") { builder?.close() }
        }
        if (cause is VirtualMachineError) throw cause
    }

    override fun close() {
        closed = true
        routes.values.toList().forEach { it.close() }
        logger.debug { "circuit factory closed" }
    }
}
