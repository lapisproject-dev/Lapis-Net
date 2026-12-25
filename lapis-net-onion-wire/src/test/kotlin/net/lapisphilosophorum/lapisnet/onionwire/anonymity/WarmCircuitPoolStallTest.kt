@file:OptIn(ExperimentalOnionApi::class)

package net.lapisphilosophorum.lapisnet.onionwire.anonymity

import io.kotest.assertions.nondeterministic.eventually
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import net.lapisphilosophorum.lapisnet.onion.CircuitPurpose
import net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi
import net.lapisphilosophorum.lapisnet.onionwire.CircuitPolicy
import net.lapisphilosophorum.lapisnet.onionwire.WireTestNode
import net.lapisphilosophorum.lapisnet.onionwire.path.CircuitBuildGovernor
import net.lapisphilosophorum.lapisnet.onionwire.path.GuardManager
import net.lapisphilosophorum.lapisnet.onionwire.path.PathSelectionResult
import net.lapisphilosophorum.lapisnet.onionwire.path.SelectorFixture
import net.lapisphilosophorum.lapisnet.onionwire.path.expiredBindingClock
import net.lapisphilosophorum.lapisnet.onionwire.path.syntheticDescriptor
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

/**
 * Network finding W3 (2026-12-24 review): a build that fails synchronously (here: an onion key binding that the circuit
 * builder rejects, while the selector still accepts the descriptor) must not stall the warm pool, keep the governor
 * slot or escape as an exception.
 */
class WarmCircuitPoolStallTest :
    FunSpec({
        val node = WireTestNode(relay = false)
        afterSpec { node.close() }

        fun fixture(seed: Long): SelectorFixture {
            val f = SelectorFixture(seed = seed, clock = expiredBindingClock())
            repeat(8) { f.addAtClock(it + 1, 1) }
            return f
        }

        // unbuiltPath is wired to the selector as in AnonymityRuntime
        fun installed(
            governor: CircuitBuildGovernor,
            f: SelectorFixture? = null,
        ) {
            node.wire.installCircuitPolicy(
                CircuitPolicy(governor, unbuiltPath = { f?.selector?.releaseUnbuiltPath(it) }),
            )
        }

        test("a synchronous build failure does not stall the pool") {
            val f = fixture(1)
            val governor = CircuitBuildGovernor(clock = f.clock, burst = 3)
            installed(governor)
            val pool = WarmCircuitPool(governor, node.wire.circuitFactory(), f.selector, f.clock, target = 1)
            try {
                pool.maintain()
                pool.buildsStarted() shouldBe 1L
                pool.buildInFlight() shouldBe false
                governor.pendingPoolForTest() shouldBe 0
                governor.admissionStats()[null]!!.failed shouldBe 1L
                // the backoff is active: no hot loop
                pool.maintain()
                pool.buildsStarted() shouldBe 1L
                f.clock.advanceSeconds(6)
                pool.maintain()
                pool.buildsStarted() shouldBe 2L
                pool.buildInFlight() shouldBe false
                governor.pendingPoolForTest() shouldBe 0
                pool.size() shouldBe 0
            } finally {
                pool.close()
            }
        }

        test("a synchronous failure on the real build path frees the slot and fails the future") {
            val clock = expiredBindingClock()
            val path = List(3) { syntheticDescriptor(nowEpochSecond = clock.millis() / 1000) }
            val governor = CircuitBuildGovernor()
            installed(governor)
            val future = node.wire.circuitFactory().build(path, 5.seconds, CircuitPurpose.DIRECTORY_PUBLISH)
            val failure = runCatching { future.get(30, TimeUnit.SECONDS) }.exceptionOrNull()
            failure.shouldBeInstanceOf<ExecutionException>().cause.shouldBeInstanceOf<IllegalArgumentException>()
            governor.pendingPoolForTest() shouldBe 0
            governor.admissionStats()[CircuitPurpose.DIRECTORY_PUBLISH]!!.failed shouldBe 1L
        }

        test("the probe goes back after a synchronous failure") {
            repeat(3) { seed ->
                val f = fixture(seed.toLong())
                f.selector.select(null)
                val p =
                    f.guards
                        .snapshot()
                        .primary!!
                        .identity
                f.guards.recordFirstHopFailure(p)
                f.clock.advanceSeconds(GuardManager.PRIMARY_RETRY_MAX_SECONDS + 1)
                val governor = CircuitBuildGovernor(clock = f.clock, burst = 3)
                installed(governor, f)
                val pool = WarmCircuitPool(governor, node.wire.circuitFactory(), f.selector, f.clock, target = 1)
                try {
                    pool.maintain()
                    pool.buildsStarted() shouldBe 1L
                    val next = f.selector.select(null) as PathSelectionResult.Selected
                    next.hops.first().identity shouldBe p
                    next.probe shouldBe true
                } finally {
                    pool.close()
                }
            }
        }

        test("closing the pool abandons the build in flight without backoff") {
            val f = SelectorFixture(seed = 4)
            repeat(8) { f.add(it + 1, 1) }
            val governor = CircuitBuildGovernor(clock = f.clock, burst = 3)
            installed(governor, f)
            val factory = node.wire.circuitFactory()
            val release = CountDownLatch(1)
            node.wire.linksForTest().beforeDialForTest = { release.await(30, TimeUnit.SECONDS) }
            val pool = WarmCircuitPool(governor, factory, f.selector, f.clock, target = 1)
            try {
                pool.maintain()
                pool.buildsStarted() shouldBe 1L
                pool.buildInFlight() shouldBe true
                // a second step does not start a second build
                pool.maintain()
                pool.buildsStarted() shouldBe 1L
                pool.close()
                pool.buildInFlight() shouldBe false
                governor.pendingPoolForTest() shouldBe 0
                governor.maxConsecutiveFailuresSeen() shouldBe 0
                governor.admissionStats()[null]!!.failed shouldBe 0L
            } finally {
                release.countDown()
                node.wire.linksForTest().beforeDialForTest = null
                pool.close()
            }
            eventually(30.seconds) { factory.openRoutes() shouldBe 0 }
            pool.size() shouldBe 0
        }

        test("repeated failing builds stay bounded: one build per step, only after the backoff") {
            val f = fixture(5)
            val governor = CircuitBuildGovernor(clock = f.clock, burst = 3)
            installed(governor, f)
            val pool = WarmCircuitPool(governor, node.wire.circuitFactory(), f.selector, f.clock, target = 2)
            try {
                repeat(6) { round ->
                    pool.maintain()
                    pool.maintain()
                    pool.buildsStarted() shouldBe round + 1L
                    pool.buildInFlight() shouldBe false
                    pool.size() shouldBe 0
                    governor.pendingPoolForTest() shouldBe 0
                    // the largest backoff
                    f.clock.advanceSeconds(300)
                }
            } finally {
                pool.close()
            }
        }
    })
