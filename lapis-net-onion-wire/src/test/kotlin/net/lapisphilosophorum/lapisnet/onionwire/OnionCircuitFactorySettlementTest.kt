@file:OptIn(ExperimentalOnionApi::class)

package net.lapisphilosophorum.lapisnet.onionwire

import io.kotest.assertions.nondeterministic.eventually
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import net.lapisphilosophorum.lapisnet.directory.OnionRelayDescriptor
import net.lapisphilosophorum.lapisnet.identity.X25519KeyPair
import net.lapisphilosophorum.lapisnet.onion.CircuitPurpose
import net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi
import net.lapisphilosophorum.lapisnet.onion.OnionKeyBinding
import net.lapisphilosophorum.lapisnet.onionwire.path.CircuitBuildGovernor
import net.lapisphilosophorum.lapisnet.onionwire.path.expiredBindingClock
import net.lapisphilosophorum.lapisnet.onionwire.path.syntheticDescriptor
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** A validly signed relay descriptor for [node] with an onion key nobody holds. */
private fun descriptorOf(node: WireTestNode): OnionRelayDescriptor {
    val now = System.currentTimeMillis() / 1000
    val binding =
        OnionKeyBinding.create(node.identity.secp256k1KeyPair, X25519KeyPair.generate().publicKey, now + 3600)
    return OnionRelayDescriptor.create(node.identity, binding, 0, now + 3600, now)
}

/** Every granted build is answered exactly once and its future always completes (network finding W3). */
class OnionCircuitFactorySettlementTest :
    FunSpec({
        val node = WireTestNode(relay = false)
        val silent = WireTestNode(relay = true)
        afterSpec {
            node.close()
            silent.close()
        }
        val factory = node.wire.circuitFactory()

        fun threeHops() = List(3) { syntheticDescriptor() }

        fun expiredHops(): List<OnionRelayDescriptor> {
            val now = expiredBindingClock().millis() / 1000
            return List(3) { syntheticDescriptor(nowEpochSecond = now) }
        }

        fun failureOf(f: CompletableFuture<*>): Throwable =
            try {
                f.get(30, TimeUnit.SECONDS)
                throw AssertionError("expected a failure")
            } catch (e: ExecutionException) {
                e.cause!!
            }

        /** Runs [block] while every dial of the client is held before it opens anything. */
        suspend fun withHeldDials(block: suspend () -> Unit) {
            val release = CountDownLatch(1)
            node.wire.linksForTest().beforeDialForTest = { release.await(30, TimeUnit.SECONDS) }
            try {
                block()
            } finally {
                release.countDown()
                node.wire.linksForTest().beforeDialForTest = null
            }
        }

        test("cancelling a build frees the slot at once, without failure, backoff or first-hop result") {
            val governor = CircuitBuildGovernor()
            val firstHops = AtomicInteger()
            val errors = AtomicInteger()
            node.wire.installCircuitPolicy(
                CircuitPolicy(
                    governor,
                    firstHopResult = { _, _ -> firstHops.incrementAndGet() },
                    onError = { errors.incrementAndGet() },
                ),
            )
            withHeldDials {
                val future = factory.build(threeHops(), 20.seconds, CircuitPurpose.LOOKUP)
                governor.pendingPoolForTest() shouldBe 1
                governor.pendingLookupForTest() shouldBe 1
                future.cancel(false) shouldBe true
                governor.pendingPoolForTest() shouldBe 0
                governor.pendingLookupForTest() shouldBe 0
            }
            eventually(30.seconds) { factory.openRoutes() shouldBe 0 }
            governor.admissionStats()[CircuitPurpose.LOOKUP]!!.failed shouldBe 0L
            governor.maxConsecutiveFailuresSeen() shouldBe 0
            firstHops.get() shouldBe 0
            errors.get() shouldBe 0
        }

        test("cancelling a build whose CREATE is unanswered removes the route and frees the slot") {
            // the link exists, but every cell is swallowed: the circuit is never built
            silent.wire.linksForTest().addSink({ _, _ -> true }, priority = true)
            node.connectTo(silent)
            val governor = CircuitBuildGovernor()
            node.wire.installCircuitPolicy(CircuitPolicy(governor))
            val path = listOf(descriptorOf(silent)) + List(2) { syntheticDescriptor() }
            val future = factory.build(path, 30.seconds, CircuitPurpose.DIRECTORY_PUBLISH)
            eventually(30.seconds) { factory.openRoutes() shouldBe 1 }
            future.cancel(false) shouldBe true
            eventually(30.seconds) { factory.openRoutes() shouldBe 0 }
            governor.pendingPoolForTest() shouldBe 0
            governor.maxConsecutiveFailuresSeen() shouldBe 0
        }

        test("a cancelled delayed build never takes a slot") {
            val governor = CircuitBuildGovernor(burst = 1, ratePerMinute = 60)
            governor.admit(null, "other") shouldBe CircuitBuildGovernor.Admission.Granted
            governor.onAbandoned(null)
            node.wire.installCircuitPolicy(CircuitPolicy(governor))
            val future = factory.build(threeHops(), 20.seconds, CircuitPurpose.DIRECTORY_PUBLISH)
            future.cancel(false) shouldBe true
            // past the retry delay: the timer must not have asked for a slot
            kotlinx.coroutines.delay(1500.milliseconds)
            governor.admissionStats()[CircuitPurpose.DIRECTORY_PUBLISH]!!.granted shouldBe 0L
            governor.pendingPoolForTest() shouldBe 0
        }

        test("an asynchronous failure is counted exactly once") {
            repeat(20) {
                val governor = CircuitBuildGovernor()
                val errors = AtomicInteger()
                node.wire.installCircuitPolicy(CircuitPolicy(governor, onError = { errors.incrementAndGet() }))
                failureOf(factory.build(threeHops(), 5.seconds, CircuitPurpose.DIRECTORY_PUBLISH))
                governor.admissionStats()[CircuitPurpose.DIRECTORY_PUBLISH]!!.failed shouldBe 1L
                governor.pendingPoolForTest() shouldBe 0
                errors.get() shouldBe 1
            }
        }

        test("a throwing callback cannot keep the future open or the slot taken") {
            for (path in listOf(expiredHops(), threeHops())) {
                val governor = CircuitBuildGovernor()
                node.wire.installCircuitPolicy(
                    CircuitPolicy(
                        governor,
                        firstHopResult = { _, _ -> throw IllegalStateException("first hop") },
                        onError = { throw IllegalStateException("error") },
                        unbuiltPath = { throw IllegalStateException("unbuilt") },
                    ),
                )
                failureOf(factory.build(path, 5.seconds, CircuitPurpose.DIRECTORY_PUBLISH))
                governor.pendingPoolForTest() shouldBe 0
                governor.admissionStats()[CircuitPurpose.DIRECTORY_PUBLISH]!!.failed shouldBe 1L
                factory.openRoutes() shouldBe 0
            }
        }

        test("a refused granted build settles with the granting governor") {
            val granting = CircuitBuildGovernor()
            node.wire.installCircuitPolicy(CircuitPolicy(CircuitBuildGovernor()))
            granting.tryAdmitNow(null, "t") shouldBe true
            val failure = failureOf(factory.buildGranted(threeHops(), 5.seconds, granting))
            failure.shouldBeInstanceOf<IllegalStateException>()
            granting.pendingPoolForTest() shouldBe 0
            granting.admissionStats()[null]!!.failed shouldBe 1L
        }
    })
