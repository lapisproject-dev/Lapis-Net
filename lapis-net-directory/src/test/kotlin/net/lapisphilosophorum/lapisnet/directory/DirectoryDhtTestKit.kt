package net.lapisphilosophorum.lapisnet.directory

import io.libp2p.core.PeerId
import io.libp2p.core.crypto.PrivKey
import io.libp2p.core.multiformats.Multiaddr
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.EncryptionKeyBinding
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.identity.X25519KeyPair
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import net.lapisphilosophorum.lapisnet.ratchet.OneTimePrekey
import net.lapisphilosophorum.lapisnet.ratchet.PrekeyBundle
import net.lapisphilosophorum.lapisnet.storage.IpnsPublishResult
import net.lapisphilosophorum.lapisnet.storage.IpnsValue
import net.lapisphilosophorum.lapisnet.storage.NabuStorageBusyException
import net.lapisphilosophorum.lapisnet.storage.NabuStorageException
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** One test identity with builders for everything it can publish. */
internal class DirectoryPublisher(
    val identity: DualKeyIdentity = DualKeyIdentity.generate(),
) {
    val key: Secp256k1PublicKey = identity.secp256k1KeyPair.publicKey
    val peerId: PeerId = identity.deriveLibp2pPeerId()
    private val x25519 = X25519KeyPair.generate()
    val encryptionBinding: EncryptionKeyBinding =
        EncryptionKeyBinding.create(
            identity.secp256k1KeyPair,
            x25519.publicKey,
        )

    fun peerRecord(
        sequence: Long = 0,
        expiresInSeconds: Long = 3600,
        port: Int = 4001,
    ): PeerRecord =
        PeerRecord.create(
            identity,
            listOf(Multiaddr("/ip4/127.0.0.1/tcp/$port")),
            setOf(PeerCapability.DM),
            sequence,
            Instant.now().epochSecond + expiresInSeconds,
        )

    fun bundle(
        sequence: Long = 0,
        expiresInSeconds: Long = 3600,
        oneTimePrekeys: Int = 1,
    ): PrekeyBundle =
        PrekeyBundle.create(
            identity = identity,
            encryptionBinding = encryptionBinding,
            signedPrekeyId = 0,
            signedPrekey = X25519KeyPair.generate().publicKey,
            oneTimePrekeys = List(oneTimePrekeys) { OneTimePrekey(it, X25519KeyPair.generate().publicKey) },
            sequenceNumber = sequence,
            notValidAfterEpochSecond = Instant.now().epochSecond + expiresInSeconds,
        )

    fun value(
        peerRecord: PeerRecord? = peerRecord(),
        bundle: PrekeyBundle? = bundle(),
    ): DirectoryDhtValue =
        DirectoryDhtValue(
            key,
            identity.binding,
            peerRecord?.let { PeerRecordCodec.encode(it) },
            bundle?.let {
                net.lapisphilosophorum.lapisnet.ratchet.PrekeyBundleCodec
                    .encode(it)
            },
        )
}

/** [bytes] as an [IpnsValue] published by [publisher] (what `resolveIpnsValue` would hand back). */
internal fun ipnsValueOf(
    publisher: PeerId,
    bytes: ByteArray,
    sequence: Long = 1,
): IpnsValue = IpnsValue(publisher, bytes, sequence, Instant.now().plusSeconds(3600), Duration.ofMinutes(5))

/** An in-memory [IpnsValueStore] that behaves like a perfectly reliable DHT, and counts its calls. */
internal class FakeIpnsValueStore : IpnsValueStore {
    val published = mutableListOf<Published>()
    val resolveCalls = mutableListOf<PeerId>()
    private val byPublisher = HashMap<PeerId, IpnsValue>()

    /** When set, [maxRecordValidity] reports this (a store with its own, smaller cap). */
    var maxRecordValidityOverride: Duration? = null

    override val maxRecordValidity: Duration? get() = maxRecordValidityOverride

    /** Runs on every [resolve] call, e.g. to advance an injected clock. */
    var onResolve: (() -> Unit)? = null

    /** When set, [resolve] throws this. */
    var resolveFailure: RuntimeException? = null

    /** When set, [resolve] returns this instead of looking up. */
    var resolveOverride: IpnsValue? = null

    class Published(
        val publisher: PeerId,
        val value: ByteArray,
        val sequence: Long,
        val notValidAfter: Instant,
    )

    override fun publish(
        signingKey: PrivKey,
        value: ByteArray,
        sequence: Long,
        notValidAfter: Instant,
        ttl: Duration,
        timeout: Duration,
    ): IpnsPublishResult {
        val publisher = PeerId.fromPubKey(signingKey.publicKey())
        published += Published(publisher, value, sequence, notValidAfter)
        byPublisher[publisher] = IpnsValue(publisher, value, sequence, notValidAfter, ttl)
        return IpnsPublishResult(1, 1)
    }

    override fun resolve(
        publisher: PeerId,
        timeout: Duration,
    ): IpnsValue? {
        resolveCalls += publisher
        onResolve?.invoke()
        resolveFailure?.let { throw it }
        return resolveOverride ?: byPublisher[publisher]
    }

    fun busy(): FakeIpnsValueStore = also { resolveFailure = NabuStorageBusyException() }
}

/**
 * A thread-safe [IpnsValueStore] whose [publish] calls can be held on a latch. It behaves like the real
 * record store: it keeps the highest sequence per publisher and refuses an older or equal one. The calls are
 * numbered from 0 in the order they enter; those in [blockedCalls] wait for [Gate.release]. With
 * [blockBeforePut] the record is stored only after the release, otherwise before the wait.
 */
internal class BlockingIpnsValueStore(
    private val blockBeforePut: Boolean = false,
    private val blockedCalls: Set<Int> = setOf(0),
) : IpnsValueStore {
    class Gate {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)

        /** Thrown by the held call once released, instead of succeeding. */
        @Volatile var failOnRelease: RuntimeException? = null
    }

    class Published(
        val publisher: PeerId,
        val value: ByteArray,
        val sequence: Long,
    )

    private val gates = ConcurrentHashMap<Int, Gate>()
    private val calls = AtomicInteger()
    private val inFlight = AtomicInteger()
    private val held = HashMap<PeerId, Published>()

    val maxInFlight = AtomicInteger()

    /** Every call, in the order it entered, whether or not it succeeded. */
    val published = ConcurrentLinkedQueue<Published>()

    fun gate(call: Int): Gate = gates.computeIfAbsent(call) { Gate() }

    fun held(publisher: PeerId): Published? = synchronized(held) { held[publisher] }

    fun releaseAll() {
        (0..calls.get()).forEach { gate(it).release.countDown() }
        blockedCalls.forEach { gate(it).release.countDown() }
    }

    private fun put(record: Published) {
        synchronized(held) {
            val current = held[record.publisher]
            if (current != null && record.sequence <= current.sequence) {
                throw NabuStorageException("a newer record for this IPNS name is already held")
            }
            held[record.publisher] = record
        }
    }

    override fun publish(
        signingKey: PrivKey,
        value: ByteArray,
        sequence: Long,
        notValidAfter: Instant,
        ttl: Duration,
        timeout: Duration,
    ): IpnsPublishResult {
        val record = Published(PeerId.fromPubKey(signingKey.publicKey()), value, sequence)
        val call = calls.getAndIncrement()
        published += record
        val now = inFlight.incrementAndGet()
        maxInFlight.accumulateAndGet(now, ::maxOf)
        try {
            if (!blockBeforePut) put(record)
            val gate = gate(call)
            gate.entered.countDown()
            if (call in blockedCalls) {
                try {
                    check(gate.release.await(60, TimeUnit.SECONDS)) { "the test never released call $call" }
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw NabuStorageException("interrupted while publishing", e)
                }
                gate.failOnRelease?.let { throw it }
            }
            if (blockBeforePut) put(record)
            return IpnsPublishResult(1, 1)
        } finally {
            inFlight.decrementAndGet()
        }
    }

    override fun resolve(
        publisher: PeerId,
        timeout: Duration,
    ): IpnsValue? =
        held(publisher)?.let {
            IpnsValue(publisher, it.value, it.sequence, Instant.now().plusSeconds(3600), Duration.ofMinutes(5))
        }
}
