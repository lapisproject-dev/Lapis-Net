package net.lapisphilosophorum.lapisnet.directory

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.storage.NabuStorageBusyException
import net.lapisphilosophorum.lapisnet.storage.NabuStorageException
import java.lang.management.ManagementFactory
import java.nio.file.Files
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Publications of one [DirectoryDht] against a DHT that does not answer (finding W2, 2026-12-24). */
class DirectoryDhtPublishConcurrencyTest :
    FunSpec({
        val node = LapisNode.create(DualKeyIdentity.generate())
        node.start(bootstrapPeers = emptyList())
        val storage = NabuStorage.attach(node, Files.createTempDirectory("directory-dht-concurrency-test"))
        val pubsub = GossipPubSub.attach(node)

        afterSpec {
            pubsub.stop()
            runCatching { node.stop() }
        }

        class Rig(
            val store: BlockingIpnsValueStore,
            limits: DirectoryDhtLimits,
            localIdentity: Secp256k1PublicKey? = null,
        ) {
            val nanos = AtomicLong(1_000_000_000_000L)
            val wall = arrayOf(Instant.now())
            val gossip = PeerDirectoryGossip.attach(pubsub, storage)
            val prekeys = PrekeyBundleGossip.attach(pubsub, storage)
            val rendezvous = FakeRendezvousStore()
            val outbox = DhtOutbox()
            val dht =
                DirectoryDht(
                    store,
                    gossip,
                    prekeys,
                    limits,
                    { nanos.get() },
                    { wall[0] },
                    rendezvous,
                    localIdentity,
                    outbox,
                )

            fun stop() {
                store.releaseAll()
                gossip.stop()
                prekeys.stop()
            }
        }

        fun withRig(
            store: BlockingIpnsValueStore = BlockingIpnsValueStore(),
            limits: DirectoryDhtLimits = DirectoryDhtLimits(minRepublishInterval = Duration.ZERO),
            localIdentity: Secp256k1PublicKey? = null,
            body: (Rig) -> Unit,
        ) {
            val rig = Rig(store, limits, localIdentity)
            try {
                body(rig)
            } finally {
                rig.stop()
            }
        }

        fun BlockingIpnsValueStore.awaitEntered(call: Int) {
            gate(call).entered.await(30, TimeUnit.SECONDS) shouldBe true
        }

        /**
         * Waits until [waiter] has finished; fails as soon as it is BLOCKED on a monitor held by [holder] (the
         * behaviour this finding is about), instead of running into the test timeout.
         */
        fun awaitNotBlockedBy(
            waiter: Thread,
            holder: Thread,
        ) {
            val threads = ManagementFactory.getThreadMXBean()
            val deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos()
            while (waiter.isAlive && System.nanoTime() < deadline) {
                val info = threads.getThreadInfo(waiter.threadId())
                withClue("blocked on the publish lock") {
                    (info?.threadState == Thread.State.BLOCKED && info.lockOwnerId == holder.threadId()) shouldBe false
                }
                waiter.join(10)
            }
            waiter.isAlive shouldBe false
        }

        /** A call on its own thread, so that the test can watch and interrupt it. */
        class Call<T>(
            body: () -> T,
        ) {
            val result = CompletableFuture<T>()

            @Volatile var interruptedAfterwards = false

            val thread =
                Thread {
                    try {
                        result.complete(body())
                    } catch (e: Throwable) {
                        interruptedAfterwards = Thread.currentThread().isInterrupted
                        result.completeExceptionally(e)
                    }
                }.apply {
                    isDaemon = true
                    start()
                }

            fun get(): T = result.get(30, TimeUnit.SECONDS)

            fun failure(): Throwable = shouldThrow<ExecutionException> { get() }.cause!!
        }

        /** Waits until [thread] is parked in a timed wait on a condition (a tombstone waiting for another). */
        fun awaitWaitingOnCondition(thread: Thread) {
            val threads = ManagementFactory.getThreadMXBean()
            val deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos()
            var waiting = false
            while (!waiting && thread.isAlive && System.nanoTime() < deadline) {
                val info = threads.getThreadInfo(thread.threadId())
                waiting = info?.threadState == Thread.State.TIMED_WAITING &&
                    info.lockName?.contains("ConditionObject") == true
                if (!waiting) thread.join(10)
            }
            waiting shouldBe true
        }

        fun tombstone(a: DirectoryPublisher): PeerRecord =
            PeerRecord.create(a.identity, emptyList(), emptySet(), 1, Instant.now().epochSecond + 3600)

        fun Rig.publishTombstone(
            a: DirectoryPublisher,
            timeout: Duration = Duration.ofSeconds(30),
        ) = dht.publishTombstone(a.identity, tombstone(a), timeout)

        fun BlockingIpnsValueStore.heldIsTombstone(a: DirectoryPublisher): Boolean {
            val value = DirectoryDhtValueCodec.decode(held(a.peerId)!!.value)
            return PeerRecordCodec.decode(value.peerRecordBytes!!).addresses.isEmpty() && value.outboxEntries.isEmpty()
        }

        fun BlockingIpnsValueStore.sequences(): List<Long> = published.map { it.sequence }

        fun List<Long>.shouldBeStrictlyIncreasing() {
            zipWithNext().all { (x, y) -> y > x } shouldBe true
        }

        /** Holds the first provide call until the returned gate is released. */
        fun Rig.holdFirstProvide(): BlockingIpnsValueStore.Gate {
            val gate = BlockingIpnsValueStore.Gate()
            val calls = AtomicInteger()
            rendezvous.onProvide = {
                if (calls.getAndIncrement() == 0) {
                    gate.entered.countDown()
                    check(gate.release.await(60, TimeUnit.SECONDS)) { "the test never released the provide call" }
                }
            }
            return gate
        }

        test("a publishOwn stuck on a slow peer does not block a second publishOwn").config(timeout = TEST_TIMEOUT) {
            withRig { rig ->
                val a = DirectoryPublisher()
                val record = a.peerRecord()
                val first = Thread { runCatching { rig.dht.publishOwn(a.identity, record, null) } }
                val result = CompletableFuture<DirectoryDhtPublishResult>()
                val second =
                    Thread {
                        runCatching { rig.dht.publishOwn(a.identity, record, null) }
                            .onSuccess { result.complete(it) }
                            .onFailure { result.completeExceptionally(it) }
                    }
                try {
                    first.start()
                    rig.store.awaitEntered(0)
                    second.start()
                    awaitNotBlockedBy(second, first)

                    val outcome = result.get(30, TimeUnit.SECONDS)
                    outcome.skippedInFlight shouldBe true
                    outcome.acknowledged shouldBe 0
                    rig.store.published.size shouldBe 1
                } finally {
                    rig.store.releaseAll()
                    first.join(30_000)
                    second.join(30_000)
                }
            }
        }
        for (blockBeforePut in listOf(false, true)) {
            test("a tombstone overtakes a stuck publishOwn (stuck before the put: $blockBeforePut)")
                .config(timeout = TEST_TIMEOUT) {
                    withRig(
                        store = BlockingIpnsValueStore(blockBeforePut = blockBeforePut),
                        limits = DirectoryDhtLimits(),
                    ) { rig ->
                        val a = DirectoryPublisher()
                        rig.outbox.offer(outboxEntry())
                        rig.outbox.offer(outboxEntry())
                        val descriptor = OnionRelayPublisher(a).descriptor()
                        val own =
                            Call {
                                rig.dht.publishOwn(a.identity, a.peerRecord(), null, onionRelayDescriptor = descriptor)
                            }
                        rig.store.awaitEntered(0)

                        rig.publishTombstone(a).acknowledged shouldBe 1
                        rig.store.sequences().shouldBeStrictlyIncreasing()
                        rig.store.heldIsTombstone(a) shouldBe true

                        rig.store
                            .gate(0)
                            .release
                            .countDown()
                        if (blockBeforePut) {
                            (own.failure() is NabuStorageException) shouldBe true
                        } else {
                            own.get().rendezvousAnnounced shouldBe 0
                        }
                        rig.rendezvous.provided.size shouldBe 0
                        rig.store.heldIsTombstone(a) shouldBe true
                        // the tombstone started the republish floor
                        rig.dht.publishOwn(a.identity, a.peerRecord(), null).skippedByRateLimit shouldBe true
                    }
                }
        }

        test("a second tombstone waits for the first and then publishes with a higher sequence")
            .config(timeout = TEST_TIMEOUT) {
                withRig { rig ->
                    val a = DirectoryPublisher()
                    val first = Call { rig.publishTombstone(a) }
                    rig.store.awaitEntered(0)
                    val second = Call { rig.publishTombstone(a) }
                    awaitWaitingOnCondition(second.thread)
                    rig.store.published.size shouldBe 1

                    rig.store
                        .gate(0)
                        .release
                        .countDown()
                    first.get().acknowledged shouldBe 1
                    second.get().acknowledged shouldBe 1
                    rig.store.published.size shouldBe 2
                    rig.store.sequences().shouldBeStrictlyIncreasing()
                    rig.store.maxInFlight.get() shouldBe 1
                }
            }

        test("a waiting tombstone gives up after its own timeout without calling the store")
            .config(timeout = TEST_TIMEOUT) {
                withRig { rig ->
                    val a = DirectoryPublisher()
                    val first = Call { rig.publishTombstone(a) }
                    rig.store.awaitEntered(0)
                    shouldThrow<NabuStorageBusyException> { rig.publishTombstone(a, Duration.ofMillis(300)) }
                    rig.store.published.size shouldBe 1
                    rig.store
                        .gate(0)
                        .release
                        .countDown()
                    first.get()
                }
            }

        test("a publication skipped as in flight starts no republish floor, and a failed one frees the slot")
            .config(timeout = TEST_TIMEOUT) {
                withRig(limits = DirectoryDhtLimits()) { rig ->
                    val a = DirectoryPublisher()
                    val first = Call { rig.dht.publishOwn(a.identity, a.peerRecord(), null) }
                    rig.store.awaitEntered(0)
                    rig.dht.publishOwn(a.identity, a.peerRecord(), null).skippedInFlight shouldBe true

                    rig.store.gate(0).failOnRelease = NabuStorageException("no peers")
                    rig.store
                        .gate(0)
                        .release
                        .countDown()
                    (first.failure() is NabuStorageException) shouldBe true

                    val third = rig.dht.publishOwn(a.identity, a.peerRecord(), null)
                    third.skippedByRateLimit shouldBe false
                    third.skippedInFlight shouldBe false
                    rig.store.published.size shouldBe 2
                    rig.store.sequences().shouldBeStrictlyIncreasing()
                }
            }

        test("after a held publication has succeeded the republish floor applies").config(timeout = TEST_TIMEOUT) {
            withRig(limits = DirectoryDhtLimits()) { rig ->
                val a = DirectoryPublisher()
                val first = Call { rig.dht.publishOwn(a.identity, a.peerRecord(), null) }
                rig.store.awaitEntered(0)
                rig.dht.publishOwn(a.identity, a.peerRecord(), null).skippedInFlight shouldBe true
                rig.store
                    .gate(0)
                    .release
                    .countDown()
                first.get().skippedByRateLimit shouldBe false

                rig.dht.publishOwn(a.identity, a.peerRecord(), null).skippedByRateLimit shouldBe true
                rig.store.published.size shouldBe 1
            }
        }

        test("many concurrent callers put at most one publishOwn and one tombstone on the network")
            .config(timeout = TEST_TIMEOUT) {
                withRig(store = BlockingIpnsValueStore(blockedCalls = setOf(0, 1))) { rig ->
                    val a = DirectoryPublisher()
                    val record = a.peerRecord()
                    val first = Call { rig.dht.publishOwn(a.identity, record, null) }
                    rig.store.awaitEntered(0)

                    val barrier = CyclicBarrier(18)
                    val owns =
                        List(16) {
                            Call {
                                barrier.await(30, TimeUnit.SECONDS)
                                rig.dht.publishOwn(a.identity, record, null)
                            }
                        }
                    val tombstones =
                        List(2) {
                            Call {
                                barrier.await(30, TimeUnit.SECONDS)
                                rig.publishTombstone(a)
                            }
                        }
                    owns.forEach { it.get().skippedInFlight shouldBe true }
                    rig.store.awaitEntered(1)
                    rig.store.published.size shouldBe 2

                    rig.store
                        .gate(1)
                        .release
                        .countDown()
                    tombstones.forEach { it.get().acknowledged shouldBe 1 }
                    rig.store
                        .gate(0)
                        .release
                        .countDown()
                    first.get()

                    rig.store.published.size shouldBe 3
                    rig.store.maxInFlight.get() shouldBe 2
                    rig.store.sequences().shouldBeStrictlyIncreasing()
                }
            }

        test("an interrupted publishOwn keeps the interrupt flag and frees the slot").config(timeout = TEST_TIMEOUT) {
            withRig { rig ->
                val a = DirectoryPublisher()
                val first = Call { rig.dht.publishOwn(a.identity, a.peerRecord(), null) }
                rig.store.awaitEntered(0)
                first.thread.interrupt()
                (first.failure() is NabuStorageException) shouldBe true
                first.interruptedAfterwards shouldBe true

                rig.dht.publishOwn(a.identity, a.peerRecord(), null).skippedInFlight shouldBe false
                rig.store.published.size shouldBe 2
            }
        }

        test("an interrupted waiting tombstone leaves the running one alone").config(timeout = TEST_TIMEOUT) {
            withRig { rig ->
                val a = DirectoryPublisher()
                val first = Call { rig.publishTombstone(a) }
                rig.store.awaitEntered(0)
                val second = Call { rig.publishTombstone(a) }
                awaitWaitingOnCondition(second.thread)
                second.thread.interrupt()
                val failure = second.failure()
                (failure is NabuStorageException) shouldBe true
                (failure.cause is InterruptedException) shouldBe true
                second.interruptedAfterwards shouldBe true

                // the first tombstone still holds the slot
                shouldThrow<NabuStorageBusyException> { rig.publishTombstone(a, Duration.ofMillis(300)) }
                rig.store
                    .gate(0)
                    .release
                    .countDown()
                first.get()
                rig.publishTombstone(a).acknowledged shouldBe 1
                rig.store.published.size shouldBe 2
            }
        }

        test("a stuck announcement holds no lock, and a tombstone stops the announcements not yet sent")
            .config(timeout = TEST_TIMEOUT) {
                withRig(store = BlockingIpnsValueStore(blockedCalls = emptySet())) { rig ->
                    val a = DirectoryPublisher()
                    repeat(3) { rig.outbox.offer(outboxEntry()) }
                    val descriptor = OnionRelayPublisher(a).descriptor()

                    fun publish() =
                        rig.dht.publishOwn(a.identity, a.peerRecord(), null, onionRelayDescriptor = descriptor)

                    val gate = rig.holdFirstProvide()
                    val first = Call { publish() }
                    gate.entered.await(30, TimeUnit.SECONDS) shouldBe true

                    Call { publish() }.get().skippedInFlight shouldBe true
                    Call { rig.publishTombstone(a) }.get().acknowledged shouldBe 1

                    gate.release.countDown()
                    first.get().rendezvousAnnounced shouldBe 1
                    rig.rendezvous.provided.size shouldBe 1

                    // the recipient already announced is not announced again; the other two and the relay are
                    publish().rendezvousAnnounced shouldBe 3
                    rig.rendezvous.provided.size shouldBe 4
                    rig.rendezvous.provided
                        .toSet()
                        .size shouldBe 4
                }
            }

        test("announcements dropped at the deadline are due again with the next publication")
            .config(timeout = TEST_TIMEOUT) {
                withRig(store = BlockingIpnsValueStore(blockedCalls = emptySet())) { rig ->
                    val a = DirectoryPublisher()
                    repeat(3) { rig.outbox.offer(outboxEntry()) }
                    val descriptor = OnionRelayPublisher(a).descriptor()

                    fun publish() =
                        rig.dht.publishOwn(a.identity, a.peerRecord(), null, onionRelayDescriptor = descriptor)

                    rig.rendezvous.onProvide = { rig.nanos.addAndGet(Duration.ofSeconds(60).toNanos()) }
                    publish().rendezvousAnnounced shouldBe 1
                    rig.rendezvous.onProvide = null

                    publish().rendezvousAnnounced shouldBe 3
                    rig.rendezvous.provided
                        .toSet()
                        .size shouldBe 4
                    publish().rendezvousAnnounced shouldBe 0
                }
            }

        test("resolve and inbox discovery finish while a publication is stuck").config(timeout = TEST_TIMEOUT) {
            val local = DirectoryPublisher()
            withRig(localIdentity = local.key) { rig ->
                val other = DirectoryPublisher()
                val first = Call { rig.dht.publishOwn(local.identity, local.peerRecord(), null) }
                rig.store.awaitEntered(0)

                Call { rig.dht.resolve(other.key, other.peerId) }.get() shouldBe DirectoryDhtResolution.NotFound
                Call { rig.dht.discoverInbox() }.get().throttled shouldBe false
                first.result.isDone shouldBe false

                rig.store
                    .gate(0)
                    .release
                    .countDown()
                first.get()
            }
        }
    })

private val TEST_TIMEOUT = kotlin.time.Duration.parse("60s")
