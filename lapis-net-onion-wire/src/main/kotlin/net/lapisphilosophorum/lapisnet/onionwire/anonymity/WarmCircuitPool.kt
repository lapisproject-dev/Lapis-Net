@file:OptIn(ExperimentalOnionApi::class)

package net.lapisphilosophorum.lapisnet.onionwire.anonymity

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.directory.OnionRelayDescriptor
import net.lapisphilosophorum.lapisnet.onion.CircuitPurpose
import net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi
import net.lapisphilosophorum.lapisnet.onionwire.OnionCircuitFactory
import net.lapisphilosophorum.lapisnet.onionwire.OnionClientCircuit
import net.lapisphilosophorum.lapisnet.onionwire.path.CircuitBuildGovernor
import net.lapisphilosophorum.lapisnet.onionwire.path.OnionPathSelector
import net.lapisphilosophorum.lapisnet.onionwire.path.PathConflictException
import net.lapisphilosophorum.lapisnet.onionwire.path.PathSelectionResult
import java.time.Clock
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicReference
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

private val logger = KotlinLogging.logger {}

/**
 * Pre-built circuits (wave V0.10.0-H), so that the first send does not show a circuit build to an observer of the guard
 * link at the moment of the send. A warm circuit serves EXACTLY ONE use ([take]); there is no reuse. At most [target]
 * circuits are kept (the governor pool is 4: warm circuits never take more than half of it), and a real build that
 * finds the pool full evicts one ([evictOne]) before it would fail.
 *
 * No dial storm: [maintain] starts at most one build, only when the governor admits it at once (the rate limit and the
 * backoff of failed builds apply), and never waits. An idle warm circuit older than [maxIdleAge] is closed (relays drop
 * idle circuits at 10 minutes; a taken circuit keeps at least `lifetime - maxIdleAge`).
 */
internal class WarmCircuitPool(
    private val governor: CircuitBuildGovernor,
    private val factory: OnionCircuitFactory,
    private val selector: OnionPathSelector,
    private val clock: Clock,
    val target: Int = WARM_TARGET,
    private val maxIdleAge: Duration = 6.minutes,
    private val buildTimeout: Duration = 15.seconds,
) : AutoCloseable {
    class Prebuilt(
        val circuit: OnionClientCircuit,
        val lastHop: OnionRelayDescriptor,
        val builtAtMillis: Long,
    )

    init {
        require(target in 0..governor.maxOpenClientCircuits / 2) { "the warm target is at most half of the pool" }
    }

    /** The one build slot of the pool; released by identity, so an old build never frees the slot of a newer one. */
    private class Reservation {
        @Volatile var future: CompletableFuture<OnionClientCircuit>? = null
    }

    private val lock = Any()
    private val idle = ArrayList<Prebuilt>()
    private val inFlight = AtomicReference<Reservation?>(null)

    @Volatile private var closed = false
    private var buildsStarted = 0L

    fun size(): Int = synchronized(lock) { idle.count { !it.circuit.isClosed } }

    /** `true` while a started build has not completed yet (test seam: lets a test wait for quiescence). */
    internal fun buildInFlight(): Boolean = inFlight.get() != null

    /** Builds started so far (tests, rate checks). */
    fun buildsStarted(): Long = synchronized(lock) { buildsStarted }

    /** One maintenance step: drop stale circuits, start at most one build if below target and the governor grants now. */
    fun maintain() {
        if (closed) return
        val stale = ArrayList<Prebuilt>()
        synchronized(lock) {
            val limit = clock.millis() - maxIdleAge.inWholeMilliseconds
            idle.removeAll { p ->
                val drop = p.circuit.isClosed || p.builtAtMillis <= limit
                if (drop && !p.circuit.isClosed) stale += p
                drop
            }
        }
        stale.forEach { runCatching { it.circuit.close() } }
        if (target == 0 || governor.isLocked()) return
        if (synchronized(lock) { idle.size } >= target) return
        val reservation = Reservation()
        if (!inFlight.compareAndSet(null, reservation)) return
        var handedOff = false
        try {
            val endpoint = selector.selectEndpoint(emptySet()) ?: return
            val selected =
                try {
                    selector.select(endpoint, lastHopChosenRemotely = false) as? PathSelectionResult.Selected
                } catch (e: PathConflictException) {
                    null
                } ?: return
            val path = selected.hops
            val key =
                endpoint.identity.bytes
                    .joinToString("") { "%02x".format(it) }
            // answered inside the factory (built, failed or abandoned); a refused build hands a primary probe back unused
            if (!governor.tryAdmitNow(null, key)) {
                selector.releaseUnusedPath(selected)
                return
            }
            synchronized(lock) { buildsStarted++ }
            val future =
                try {
                    factory.buildGranted(path, buildTimeout, governor)
                } catch (t: Throwable) {
                    // contract violation (the factory reports failures through the future): free the slot and back off
                    governor.onFailed(null)
                    selector.releaseUnusedPath(selected)
                    throw t
                }
            reservation.future = future
            handedOff = true
            future.whenComplete { circuit, error ->
                try {
                    onWarmBuild(circuit, error, endpoint)
                } finally {
                    release(reservation)
                }
            }
            // close() ran before the future was visible to it
            if (closed) future.cancel(false)
        } catch (e: RuntimeException) {
            logger.debug { "warm circuit preparation failed: ${e.javaClass.simpleName}" }
        } finally {
            if (!handedOff) release(reservation)
        }
    }

    private fun release(reservation: Reservation) {
        inFlight.compareAndSet(reservation, null)
    }

    private fun onWarmBuild(
        circuit: OnionClientCircuit?,
        error: Throwable?,
        lastHop: OnionRelayDescriptor,
    ) {
        if (error != null || circuit == null) {
            logger.debug { "warm circuit build failed" }
            return
        }
        val keep =
            synchronized(lock) {
                if (closed || circuit.isClosed || idle.size >= target) {
                    false
                } else {
                    idle += Prebuilt(circuit, lastHop, clock.millis())
                    true
                }
            }
        if (!keep) runCatching { circuit.close() }
    }

    /**
     * Hands out the youngest usable warm circuit for [purpose] (the governor slot moves to it) or `null`. Triggers no build.
     */
    fun take(purpose: CircuitPurpose): Prebuilt? {
        val taken =
            synchronized(lock) {
                if (closed) return null
                val limit = clock.millis() - maxIdleAge.inWholeMilliseconds
                idle.removeAll { it.circuit.isClosed }
                val best = idle.filter { it.builtAtMillis > limit }.maxByOrNull { it.builtAtMillis } ?: return null
                idle.remove(best)
                best
            }
        val key =
            taken.lastHop.identity.bytes
                .joinToString("") { "%02x".format(it) }
        if (!governor.retag(taken.circuit, purpose, key)) {
            // the purpose has no free slot (at most one lookup circuit, wave V0.10.0-J2): the circuit stays warm
            val kept =
                synchronized(lock) {
                    if (!closed) idle += taken
                    !closed
                }
            if (!kept) runCatching { taken.circuit.close() }
            return null
        }
        return taken
    }

    /** Closes the oldest idle warm circuit to free a pool slot for a real build; `false` if there is none. */
    fun evictOne(): Boolean {
        val victim =
            synchronized(lock) {
                idle.removeAll { it.circuit.isClosed }
                idle.minByOrNull { it.builtAtMillis }?.also { idle.remove(it) }
            } ?: return false
        runCatching { victim.circuit.close() }
        return true
    }

    override fun close() {
        val all =
            synchronized(lock) {
                closed = true
                idle.toList().also { idle.clear() }
            }
        all.forEach { runCatching { it.circuit.close() } }
        // outside the lock: cancelling abandons the build (no backoff) and closes its circuit
        inFlight.getAndSet(null)?.future?.cancel(false)
    }

    companion object {
        /** Half of the governor pool of 4. */
        const val WARM_TARGET = 2
    }
}
