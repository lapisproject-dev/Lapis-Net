package net.lapisphilosophorum.lapisnet.storage

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.libp2p.core.Connection
import io.libp2p.core.Host
import io.libp2p.core.PeerId
import io.libp2p.core.crypto.PrivKey
import io.libp2p.core.multiformats.Multiaddr
import net.lapisphilosophorum.lapisnet.core.fs.OwnerOnlyFiles
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.storage.atrest.BlockstoreKind
import net.lapisphilosophorum.lapisnet.storage.atrest.BlockstoreLegacyMigration
import net.lapisphilosophorum.lapisnet.storage.atrest.EncryptedFileBlockstore
import org.peergos.BlockRequestAuthoriser
import org.peergos.PeerAddresses
import org.peergos.Want
import org.peergos.blockstore.Blockstore
import org.peergos.blockstore.FileBlockstore
import org.peergos.protocol.bitswap.Bitswap
import org.peergos.protocol.dht.Kademlia
import org.peergos.protocol.dht.pb.Dht
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.Collections
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

private val logger = KotlinLogging.logger {}

private val DEFAULT_TIMEOUT: Duration = Duration.ofSeconds(10)
private val DEFAULT_CONNECT_TIMEOUT: Duration = Duration.ofSeconds(5)
private const val DEFAULT_DESIRED_PROVIDER_COUNT = 4
private const val RPC_POOL_SIZE = 4

/** How long a (block, peer) pair is not asked again by [NabuStorage.get]; matches Nabu's own want lifetime. */
private val FETCH_REPEAT_WINDOW: Duration = Duration.ofMinutes(5)
private const val RECENT_FETCH_CAPACITY = 4096

/** A value resolved from the DHT by [NabuStorage.resolveIpnsValue]: signed by [publisher], newest of what was found. */
class IpnsValue(
    val publisher: PeerId,
    value: ByteArray,
    val sequence: Long,
    val notValidAfter: Instant,
    val ttl: Duration,
) {
    private val stored: ByteArray = value.copyOf()

    /** The published value (a copy). */
    val value: ByteArray get() = stored.copyOf()
}

/**
 * Outcome of [NabuStorage.publishIpnsValue]: [acknowledged] of the [attempted] peers echoed the
 * record back (a real acknowledgement - unlike `ADD_PROVIDER`, `PUT_VALUE` has a reply). The record
 * is always also held locally, so `attempted == 0` means "stored here only".
 */
data class IpnsPublishResult(
    val acknowledged: Int,
    val attempted: Int,
)

/** Thrown when a storage or DHT operation fails or times out. */
open class NabuStorageException(
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

/** Thrown when every DHT slot was taken and nothing was asked; callers may retry later. */
class NabuStorageBusyException : NabuStorageException("DHT busy")

/** Allows every block read - no read-access control in this wave; see docs/architecture.adoc. */
private val allowAllReads =
    BlockRequestAuthoriser { _, _, _ -> CompletableFuture.completedFuture(true) }

private fun daemonThreads(prefix: String): ThreadFactory {
    val counter = AtomicInteger()
    return ThreadFactory { task -> Thread(task, "$prefix-${counter.incrementAndGet()}").apply { isDaemon = true } }
}

/**
 * DHT (Kademlia) + Bitswap content storage, layered on an already-`start()`-ed [LapisNode]'s
 * libp2p [Host] (see [attach]). Domain-agnostic by design: [ByteArray]/[Cid] in and out - no
 * Veritas-specific structure lives here (that lands in a later wave, built on top of this).
 *
 * **The DHT layer is this project's own since V0.9.11** (see [DhtWalker], [LapisKademliaEngine],
 * [BoundedProviderStore], [PeerAddressSanitizer], [InboundDhtRequestPolicy] and [DhtLimits]):
 * Nabu supplies the wire protocol, the routing table and Bitswap, but none of its blocking lookup
 * methods (`findClosestPeers`, `findProviders`, `getCloserPeers`, `provideBlock`,
 * `bootstrapRoutingTable`, `publishValue`, `resolveValue`) is ever called, because they have no
 * deadline, run on a non-daemon pool that wedges permanently, and parse untrusted responses with
 * unbounded parsers. Every operation here has an absolute deadline measured from the start of the
 * call.
 */
class NabuStorage private constructor(
    private val host: Host,
    private val blockstore: Blockstore,
    /** Blocks received over anonymous paths: never handed to Bitswap or the DHT engine, see [putUnserved]. */
    private val privateBlockstore: Blockstore,
    private val bitswap: Bitswap,
    private val bitswapEngine: RefreshableBitswapEngine,
    private val kademlia: Kademlia,
    private val engine: LapisKademliaEngine,
    private val limits: DhtLimits,
    private val localDht: Boolean,
    /** Nanosecond clock of the repeat window and the want lifetime; tests age both with it. */
    private val clock: () -> Long = System::nanoTime,
    /** UTC wall clock of IPNS record validity; tests move it. */
    private val wallClock: () -> Instant = Instant::now,
    /** Wave V0.10.0-J1a: [StorageNetworkMode.LOCAL_ONLY] in anonymity mode, see there. */
    val networkMode: StorageNetworkMode = StorageNetworkMode.NETWORK,
    /** Wave V0.10.0-J1a: the only way to content not held locally in [StorageNetworkMode.LOCAL_ONLY]; may be `null`. */
    private val remote: RemoteContentSource? = null,
    /** Wave Q18-E: persistence of the IPNS high-water marks; only in [StorageNetworkMode.LOCAL_ONLY]. Owned here. */
    ipnsHighWaterStore: IpnsHighWaterStore? = null,
    /** The encrypting blockstores and their legacy migration, closed by [stop] (migration first). Empty = plain. */
    private val atRestResources: List<AutoCloseable> = emptyList(),
) {
    /** Number of network operations refused in [StorageNetworkMode.LOCAL_ONLY] (tests, status). */
    val refusedNetworkOperations: Long get() = refused.get()

    private val refused =
        java.util.concurrent.atomic
            .AtomicLong(0)

    /** Wave Q18-E: `true` when the IPNS high-water marks of this storage survive a restart. */
    val persistsIpnsHighWater: Boolean = ipnsHighWaterStore != null

    /**
     * Wave Q18: newest validated record per publisher seen through the remote source, LOCAL_ONLY only. Records stay in
     * memory; with a store (Q18-E) only the marks are persisted.
     */
    private val remoteIpnsHighWater = RemoteIpnsHighWater(wallClock = wallClock, store = ipnsHighWaterStore)
    private val remoteIpnsRollbackRejectedCount =
        java.util.concurrent.atomic
            .AtomicLong(0)

    /** Throws [AnonymousStorageRefusedException] in [StorageNetworkMode.LOCAL_ONLY]. The message names no key. */
    private fun requireNetwork(operation: String) {
        if (networkMode == StorageNetworkMode.LOCAL_ONLY) {
            refused.incrementAndGet()
            throw AnonymousStorageRefusedException("$operation is not available in anonymity mode")
        }
    }

    /**
     * [StorageNetworkMode.LOCAL_ONLY]: a block from the [remote] source's cache, accepted only when it is a raw block
     * whose SHA-256 matches [cid]; stored unserved, so it is never offered to anyone.
     */
    private fun remoteCached(
        cid: Cid,
        timeout: Duration,
    ): ByteArray? {
        val source = remote ?: return null
        val bytes = runCatching { source.blockIfCached(cid) }.getOrNull() ?: return null
        if (!matchesCid(cid, bytes)) {
            logger.debug { "remote content source returned a block that does not match its CID - dropped" }
            return null
        }
        runCatching { putUnserved(bytes, timeout) }
            .onFailure { logger.debug { "could not store a remotely fetched block: ${it.javaClass.simpleName}" } }
        return bytes
    }

    private val stopped = AtomicBoolean(false)

    /** Completed by [stop]; ends every blocking DHT wait early. */
    private val stopSignal = CompletableFuture<Unit>()

    /** How far ahead a published IPNS record may be valid (see [DhtLimits.maxRecordValidity]). */
    val maxRecordValidity: Duration get() = limits.maxRecordValidity

    private val operationPermits = Semaphore(limits.maxConcurrentDhtOperations)
    private val addressLock = Any()

    /** Runs the (non-blocking) write continuations of DHT exchanges, never the Netty event loop. */
    private val rpcPool =
        ThreadPoolExecutor(
            RPC_POOL_SIZE,
            RPC_POOL_SIZE,
            30,
            TimeUnit.SECONDS,
            LinkedBlockingQueue(),
            daemonThreads("lapis-dht-rpc"),
        ).apply { allowCoreThreadTimeOut(true) }

    /**
     * A rejected task (after [stop]) is dropped instead of thrown: a [RejectedExecutionException]
     * raised inside a `thenComposeAsync` step surfaces on the thread that completed the previous
     * stage - the Netty event loop - and would leave the dependent future open forever. The
     * exchange's own `orTimeout` cleans up.
     */
    private val rpcExecutor =
        Executor { task ->
            try {
                rpcPool.execute(task)
            } catch (_: RejectedExecutionException) {
                logger.debug { "DHT exchange task dropped: storage is stopped" }
            }
        }

    /**
     * Runs the blocking part of a fetch (connecting to a provider, then Bitswap's `get`, which dials
     * synchronously and starts a `Thread` per call that re-sends the want until it expires). Bounded
     * twice: [DhtLimits.maxConcurrentFetches] run at once and a queue of one call's worth of providers
     * per slot waits; beyond that [get] returns `null` at once ("busy"). Daemon threads - the inner
     * Bitswap thread inherits that - so a stuck dial never pins the JVM.
     */
    private val fetchExecutor =
        ThreadPoolExecutor(
            limits.maxConcurrentFetches,
            limits.maxConcurrentFetches,
            30,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(limits.maxConcurrentFetches * limits.maxProvidersPerKey),
            daemonThreads("lapis-bitswap-fetch"),
            ThreadPoolExecutor.AbortPolicy(),
        ).apply { allowCoreThreadTimeOut(true) }

    /** Number of Bitswap requests actually sent by [get]; lets tests observe the repeat window. */
    internal val bitswapRequestsSent = AtomicInteger()

    /** Tests only (fix wave F7): runs in the fetch task after the pair was claimed, before Bitswap is asked. */
    @Volatile
    internal var afterRequestClaimedForTest: ((Cid, PeerId) -> Unit)? = null

    /** Bitswap requests this storage sent so far (tests and diagnostics of other modules; a number only). */
    val bitswapRequestCount: Int get() = bitswapRequestsSent.get()

    private val recentFetches: MutableMap<Pair<String, PeerId>, Long> =
        Collections.synchronizedMap(
            object : LinkedHashMap<Pair<String, PeerId>, Long>(16, 0.75f, true) {
                override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Pair<String, PeerId>, Long>): Boolean =
                    size > RECENT_FETCH_CAPACITY
            },
        )

    private val walker =
        DhtWalker(host, kademlia, engine, limits, localDht, rpcExecutor, stopSignal) { peer, addresses ->
            mergeDhtLearned(peer, addresses)
        }

    /** Stores [bytes] in the local blockstore (no network) and returns its [Cid]. */
    fun put(
        bytes: ByteArray,
        timeout: Duration = DEFAULT_TIMEOUT,
    ): Cid {
        val cid = awaitOrWrap("put block", timeout) { blockstore.put(bytes, Cid.Codec.Raw) }
        logger.debug { "stored block $cid (${bytes.size} bytes)" }
        return cid
    }

    /**
     * Stores [bytes] in a local blockstore that is NOT served: neither Bitswap (WANT_HAVE and WANT_BLOCK) nor the DHT
     * engine can see it, so a remote peer cannot probe whether (or when) this node accepted something received over an
     * anonymous path. [get] and [getLocal] still return it locally. The private store lives next to the public one.
     */
    fun putUnserved(
        bytes: ByteArray,
        timeout: Duration = DEFAULT_TIMEOUT,
    ): Cid {
        val cid = awaitOrWrap("put private block", timeout) { privateBlockstore.put(bytes, Cid.Codec.Raw) }
        logger.debug { "stored unserved block $cid (${bytes.size} bytes)" }
        return cid
    }

    private fun localLookup(
        cid: Cid,
        timeout: Duration,
    ): java.util.Optional<ByteArray> {
        val pub = awaitOrWrap("check local blockstore", timeout) { blockstore.get(cid) }
        if (pub.isPresent) return pub
        return awaitOrWrap("check private blockstore", timeout) { privateBlockstore.get(cid) }
    }

    /**
     * Wave Q20: `true` iff [cid] is in the SERVED (public) blockstore - the one Bitswap and the DHT engine see. The
     * unserved store of [putUnserved] is never consulted, so a block received over an anonymous path is never reported
     * here and therefore never announced. No network I/O; a local fault throws like [getLocal].
     */
    fun isServed(
        cid: Cid,
        timeout: Duration = DEFAULT_TIMEOUT,
    ): Boolean = awaitOrWrap("check local blockstore", timeout) { blockstore.get(cid) }.isPresent

    /** `true` once [stop] ran. */
    val isStopped: Boolean get() = stopped.get()

    /**
     * Wave Q20: this storage as the target of a [BlockProvideScheduler] ([provide] with a fanout, [isServed] for the
     * served store only).
     */
    fun asProvideTarget(): BlockProvideTarget =
        object : BlockProvideTarget {
            override fun provide(
                cid: Cid,
                timeout: Duration,
                fanout: Int,
            ): Int = this@NabuStorage.provide(cid, timeout, fanout)

            override fun isServed(cid: Cid): Boolean = this@NabuStorage.isServed(cid)

            override fun isStopped(): Boolean = this@NabuStorage.isStopped
        }

    /**
     * Returns the bytes for [cid] from the LOCAL blockstore only - guaranteed no network I/O and
     * no [findProviders] call, unlike [get]. `null` if [cid] is not held locally.
     *
     * **V0.8.6 addition, for exactly one shape of caller: "is this blob already on my own disk?"**
     * (`lapis-net-dm`'s `DmAttachmentFetcher`). Neither of [get]'s own two forms answers that
     * question correctly: `get(cid, peers = emptySet())` falls through to [findProviders] on a
     * local miss - which costs a full DHT round trip, and, before the V0.9.8 repair described on
     * [provide], never resolved anything at all - and `get(cid, peers =
     * setOf(somePeer))` forces a real Bitswap dial-and-timeout against a peer that may not even be
     * reachable, just to answer a question [get]'s own first line (`blockstore.get(cid)`) already
     * answers for free. This method is exactly that first line, exposed directly.
     */
    fun getLocal(
        cid: Cid,
        timeout: Duration = DEFAULT_TIMEOUT,
    ): ByteArray? {
        val local = localLookup(cid, timeout)
        return if (local.isPresent) local.get() else null
    }

    /**
     * Returns the bytes for [cid], or `null` if it can't be found anywhere reachable. Checks
     * the local blockstore first (no network involved). If absent: fetches from [peers] via
     * Bitswap if given, otherwise looks up providers via the DHT first and fetches from whatever
     * it finds. A DHT lookup or Bitswap fetch that fails or times out is treated as "not found"
     * (returns `null`) rather than propagating [NabuStorageException] - an unreachable or
     * non-responding peer is exactly the "can't be found anywhere reachable" case this method
     * documents, not a distinct error condition callers need to handle separately. A failure
     * checking the *local* blockstore still throws, since that signals a real local fault (e.g.
     * disk I/O), not a not-found result. After [stop] only the local blockstore is consulted.
     *
     * **Bounds (V0.9.11).** [timeout] is an absolute deadline from the start of the call: a DHT
     * lookup, if needed, gets the first half of it and the fetch wait whatever remains. At most
     * [DhtLimits.maxProvidersPerKey] peers are tried, each dialled with at most
     * [DhtLimits.maxAddressesPerPeer] addresses. Fetches run on a bounded pool; if every slot is
     * busy this returns `null` immediately instead of queueing.
     *
     * **Known residual risk.** Nabu has no API to cancel a want. A fetch that times out leaves its
     * want registered, and Bitswap's re-send thread for it keeps running - but only against the peer
     * it was asked of, and only until five minutes after the want was last requested FROM THAT PEER
     * ([RefreshableBitswapEngine] tracks wants per peer; activity for other peers or blocks does not
     * keep the thread alive). The dial it makes is bounded only by libp2p's own limits (TCP connect
     * 15 s, Noise read 5 s). The same (block, peer) pair is not requested again within five minutes
     * while that request is still being re-sent, so repeated `get` calls do not multiply those threads
     * and return `null` at once (a block that arrives through the running re-send lands in the
     * blockstore, the next `get` finds it locally). A mark whose want completed or expired meanwhile
     * is overwritten and the request is sent again (fix wave F6). Checking and claiming a pair is atomic since fix
     * wave F7 ([claimRequest]), so concurrent calls can not send the same request twice; once the five minutes are over, the next
     * `get` really sends the request again and renews the want's lifetime for that peer - Nabu alone
     * would never send it again. Since F6 the holder answers such a re-send even for a block it already
     * sent to this node once ([RefreshableBitswapEngine]).
     *
     * **Address book.** What a DHT response says about a provider's addresses is unverified. It is
     * used for this one fetch only; an address enters the address book only after a connection over
     * it was made and the peer on the other end proved to be the provider ([connectForFetch]).
     *
     * **Information leak.** With `peers` empty, the block's bare multihash is sent to every peer
     * the lookup queries (at most `walkParallelism x maxWalkRounds` plus the routing-table seeds).
     * The CID is the access token for a block (reads are always authorised) - callers that must not
     * reveal it to the DHT pass explicit `peers`.
     */
    fun get(
        cid: Cid,
        peers: Set<PeerId> = emptySet(),
        timeout: Duration = DEFAULT_TIMEOUT,
    ): ByteArray? {
        val start = System.nanoTime()
        requirePositive(timeout)
        val deadline = start + timeout.toNanos()
        val local = localLookup(cid, timeout)
        if (local.isPresent) return local.get()
        if (networkMode == StorageNetworkMode.LOCAL_ONLY) {
            // explicit peers would mean a direct dial; without them only the remote source's cache is asked
            if (peers.isNotEmpty()) requireNetwork("fetching from a named peer")
            return if (stopped.get()) null else remoteCached(cid, timeout)
        }
        if (stopped.get()) return null

        return try {
            // addresses the DHT named for a provider: unverified, they only serve this call's dials
            val hints = HashMap<PeerId, List<Multiaddr>>()
            val targets: List<PeerId> =
                if (peers.isNotEmpty()) {
                    peers.take(limits.maxProvidersPerKey)
                } else {
                    val discovered = lookupProviders(cid, limits.maxProvidersPerKey, start + timeout.toNanos() / 2)
                    discovered.forEach { hints[it.peerId] = it.addresses }
                    discovered.map { it.peerId }
                }
            if (targets.isEmpty()) return null
            fetch(cid, targets, hints, deadline)
        } catch (e: NabuStorageException) {
            logger.debug(e) { "get() could not reach any peer within the timeout - treating as not found" }
            null
        }
    }

    /**
     * Wave V0.10.0-J2, the LOOKUP role of a relay: fetches [cid] for an anonymous client WITHOUT keeping it. Only in
     * [StorageNetworkMode.NETWORK]. A block in the PUBLIC blockstore is returned at once; the unserved store (blocks
     * this node received over anonymous paths) is never consulted, so a lookup can not probe it. Otherwise providers
     * are looked up and the block is fetched like [get] does, but the Bitswap want is registered with
     * `addToBlockstore = false` (Nabu then writes the received block nowhere), so the relay neither stores nor serves
     * nor announces what anonymous clients ask for; [provide] is never called. Exception: a want for the same block
     * that this node itself already registered (own [get]) keeps its own setting. `null` when not found in [timeout].
     *
     * **Repeated lookups (fix wave F6).** A provider asked within the repeat window is not asked again; if that
     * request is still being re-sent, this call waits for it (up to [timeout]) instead of returning `null` at once. If
     * it completed meanwhile, the provider is asked again - and since F6 a holder answers a block it already sent to
     * this relay ([RefreshableBitswapEngine]), so the same relay can serve the same block to the next client.
     */
    fun fetchTransient(
        cid: Cid,
        timeout: Duration,
    ): ByteArray? {
        check(networkMode == StorageNetworkMode.NETWORK) { "fetchTransient is a relay function (network mode only)" }
        val start = System.nanoTime()
        requirePositive(timeout)
        val deadline = start + timeout.toNanos()
        val local = awaitOrWrap("check local blockstore", timeout) { blockstore.get(cid) }
        if (local.isPresent) return local.get()
        if (stopped.get()) return null
        return try {
            val hints = HashMap<PeerId, List<Multiaddr>>()
            val discovered = lookupProviders(cid, limits.maxProvidersPerKey, start + timeout.toNanos() / 2)
            discovered.forEach { hints[it.peerId] = it.addresses }
            val targets = discovered.map { it.peerId }
            if (targets.isEmpty()) return null
            // a later lookup within the repeat window either waits for the still running request or, if that want
            // completed meanwhile (stale mark), asks again - see fetch
            fetch(cid, targets, hints, deadline, persist = false)
        } catch (e: NabuStorageException) {
            logger.debug { "transient fetch failed: ${e.javaClass.simpleName}" }
            null
        }
    }

    /**
     * Wave V0.10.0-J2: [StorageNetworkMode.LOCAL_ONLY] only. The local stores first, then the [RemoteContentSource]
     * (circuit lookups), blocking up to [timeout]; a block that does not hash to [cid] is dropped, a valid one is
     * stored unserved. Never call it on an event loop. [get] stays non-blocking in this mode (it asks only the
     * source's cache); this explicit call is for consumers that may wait.
     */
    fun getThroughRemote(
        cid: Cid,
        timeout: Duration,
    ): ByteArray? {
        check(networkMode == StorageNetworkMode.LOCAL_ONLY) { "getThroughRemote is for anonymity mode only" }
        requirePositive(timeout)
        val local = localLookup(cid, timeout)
        if (local.isPresent) return local.get()
        if (stopped.get()) return null
        val source = remote ?: return null
        val bytes = runCatching { source.fetchBlock(cid, LookupLimits.MAX_CONTENT, timeout) }.getOrNull() ?: return null
        if (bytes.size > LookupLimits.MAX_CONTENT || !matchesCid(cid, bytes)) {
            logger.debug { "remote content source returned a block that does not match its CID - dropped" }
            return null
        }
        runCatching { putUnserved(bytes, timeout) }
            .onFailure { logger.debug { "could not store a remotely fetched block: ${it.javaClass.simpleName}" } }
        return bytes
    }

    /** Wave V0.10.0-J3: what [localOrRemoteState] found; [bytes] only when the block is here. */
    class LocalOrRemote(
        bytes: ByteArray?,
        val state: RemoteBlockState,
        /** `true` when this call started a background lookup at the remote source. */
        val newlyScheduled: Boolean,
    ) {
        private val stored = bytes?.copyOf()
        val bytes: ByteArray? get() = stored?.copyOf()
    }

    /**
     * Wave V0.10.0-J3: [StorageNetworkMode.LOCAL_ONLY] only, never blocks on the network. The local stores first (a hit
     * is [RemoteBlockState.CACHED] with the bytes), then the [RemoteContentSource]'s view of [cid]; with [schedule] a
     * miss there starts one background lookup. A block the source has cached is checked against [cid] (a mismatch is
     * dropped and reported [RemoteBlockState.UNAVAILABLE]) and stored unserved, like [get] does.
     */
    fun localOrRemoteState(
        cid: Cid,
        schedule: Boolean,
        timeout: Duration = DEFAULT_TIMEOUT,
    ): LocalOrRemote {
        check(networkMode == StorageNetworkMode.LOCAL_ONLY) { "localOrRemoteState is for anonymity mode only" }
        requirePositive(timeout)
        val local = localLookup(cid, timeout)
        if (local.isPresent) return LocalOrRemote(local.get(), RemoteBlockState.CACHED, newlyScheduled = false)
        if (stopped.get()) return LocalOrRemote(null, RemoteBlockState.NONE, newlyScheduled = false)
        val source = remote ?: return LocalOrRemote(null, RemoteBlockState.NONE, newlyScheduled = false)
        val view = runCatching { source.blockState(cid, schedule) }.getOrNull() ?: RemoteBlockView.NONE
        if (view.state != RemoteBlockState.CACHED) return LocalOrRemote(null, view.state, view.newlyScheduled)
        val bytes = view.bytes
        if (bytes == null || bytes.size > LookupLimits.MAX_CONTENT || !matchesCid(cid, bytes)) {
            logger.debug { "remote content source returned a block that does not match its CID - dropped" }
            return LocalOrRemote(null, RemoteBlockState.UNAVAILABLE, view.newlyScheduled)
        }
        runCatching { putUnserved(bytes, timeout) }
            .onFailure { logger.debug { "could not store a remotely fetched block: ${it.javaClass.simpleName}" } }
        return LocalOrRemote(bytes, RemoteBlockState.CACHED, view.newlyScheduled)
    }

    private fun fetch(
        cid: Cid,
        targets: List<PeerId>,
        hints: Map<PeerId, List<Multiaddr>>,
        deadlineNanos: Long,
        persist: Boolean = true,
    ): ByteArray? {
        // The want future is shared by every waiter for this block; it must never be cancelled here.
        val want = bitswapEngine.getWant(Want(cid), persist)
        var submitted = 0
        // targets whose earlier request for this want is still being re-sent (fix wave F6)
        var live = 0
        for (peer in targets) {
            // the request of the repeat window is still running its course: nothing new to send. Read only: a stale
            // mark (that want completed or expired since) is overwritten by claimRequest, never removed here
            if (recentlyRequested(cid, peer) && bitswapEngine.isRequestedFrom(Want(cid), peer)) {
                live++
                continue
            }
            try {
                fetchExecutor.execute {
                    // a task that waited in the queue past this call's deadline has nobody left to serve
                    val connected =
                        System.nanoTime() < deadlineNanos && connectForFetch(peer, hints[peer].orEmpty(), deadlineNanos)
                    if (connected && claimRequest(cid, peer)) {
                        bitswapRequestsSent.incrementAndGet()
                        afterRequestClaimedForTest?.invoke(cid, peer)
                        runCatching { bitswap.get(Want(cid), host, setOf(peer), persist) }
                            .onFailure { logger.debug { "bitswap request failed: ${it.javaClass.simpleName}" } }
                    }
                }
                submitted++
            } catch (_: RejectedExecutionException) {
                logger.debug { "all bitswap fetch slots busy" }
                if (submitted == 0 && (live == 0 || persist)) return null
                break
            }
        }
        // Every target was asked recently and that request is still re-sent every five seconds. [get] returns at once:
        // a block that arrives later lands in the blockstore, and the timeline (one sequential get per post) stays
        // fast. A relay lookup (not persisted) waits for the shared want instead - the holder answers its re-send
        // since fix wave F6 - because nothing else would deliver the block to the waiting client.
        if (submitted == 0 && (live == 0 || persist)) return null
        val remaining = deadlineNanos - System.nanoTime()
        return try {
            want.get(maxOf(remaining, 0), TimeUnit.NANOSECONDS).block
        } catch (_: TimeoutException) {
            null
        } catch (e: ExecutionException) {
            logger.debug { "bitswap want failed: ${e.cause?.javaClass?.simpleName}" }
            null
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        }
    }

    /**
     * Makes sure there is a live connection to [peer] BEFORE Bitswap is asked to use it, within
     * [DhtLimits.fetchConnectTimeout]. Bitswap's own dial blocks without a bound of ours; this way a
     * silent or unroutable provider costs one bounded wait and no re-send thread, and the pending
     * dials are cancelled. With a connection in place Bitswap's dial returns immediately.
     *
     * [hints] are addresses a third party (a DHT response) claims for [peer]. They are tried after the
     * addresses already on file and are NOT stored: only the address of a connection that really came
     * up and whose far end authenticated as [peer] is put in the address book (Bitswap resolves
     * addresses from there). So a responder cannot fill the address book with peers that never
     * answered, nor push a victim's real addresses out of its capped entry with made-up ones.
     */
    private fun connectForFetch(
        peer: PeerId,
        hints: List<Multiaddr>,
        deadlineNanos: Long,
    ): Boolean {
        val known =
            host.addressBook
                .getAddrs(peer)
                .join()
                .orEmpty()
        host.network.connections.firstOrNull { it.secureSession().remoteId == peer }?.let { existing ->
            // Bitswap resolves an address from the book before it dials - and then reuses this connection.
            // The connection's own remote address is the one proven to belong to the peer (for an incoming
            // connection it is no address to dial back, but the connection is what will be used).
            if (known.isEmpty()) learnVerifiedAddress(peer, existing, listOf(existing.remoteAddress()))
            return true
        }
        val addresses = (known + hints).distinctBy { it.toString() }.take(limits.maxAddressesPerPeer)
        if (addresses.isEmpty()) return false
        val timeoutNanos = minOf(limits.fetchConnectTimeout.toNanos(), deadlineNanos - System.nanoTime())
        if (timeoutNanos <= 0) return false
        val connecting = host.network.connect(peer, *addresses.toTypedArray())
        return try {
            val connection = connecting.get(timeoutNanos, TimeUnit.NANOSECONDS)
            if (connection.secureSession().remoteId != peer) {
                logger.debug { "a provider's address led to a different peer - not used" }
                runCatching { connection.close() }
                return false
            }
            learnVerifiedAddress(peer, connection, addresses)
            true
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            connecting.cancel(true)
            false
        } catch (e: Exception) {
            logger.debug { "could not connect to a provider: ${e.javaClass.simpleName}" }
            connecting.cancel(true)
            false
        }
    }

    /**
     * Puts into the address book the address [connection] to [peer] actually runs over, if it is one of
     * [candidates] - the single address that is proven to belong to [peer].
     */
    private fun learnVerifiedAddress(
        peer: PeerId,
        connection: Connection,
        candidates: List<Multiaddr>,
    ) {
        val remote = runCatching { connection.remoteAddress().withP2P(peer) }.getOrNull() ?: return
        val match =
            candidates
                .mapNotNull { runCatching { it.withP2P(peer) }.getOrNull() }
                .firstOrNull { it.toString() == remote.toString() } ?: return
        mergeDhtLearned(peer, listOf(match))
    }

    /** Read-only: was a Bitswap request for this (block, peer) pair actually sent within the repeat window? */
    private fun recentlyRequested(
        cid: Cid,
        peer: PeerId,
    ): Boolean {
        val last = synchronized(recentFetches) { recentFetches[cid.toString() to peer] } ?: return false
        return clock() - last < FETCH_REPEAT_WINDOW.toNanos()
    }

    /** Fix wave F6, tests only: is the want for [cid] still pending and re-sent to [peer]? */
    internal fun isWantLiveFor(
        cid: Cid,
        peer: PeerId,
    ): Boolean = bitswapEngine.isRequestedFrom(Want(cid), peer)

    /** Fix wave F6, numbers only: how often this node, as a holder, re-sent or refused to re-send a block. */
    internal fun bitswapResendStats(): ResendStats = bitswapEngine.resendStats()

    /**
     * Called only when a Bitswap request is about to be sent (a connection exists): claims the pair and returns
     * `false` if another call claimed it within the repeat window and that request is still being re-sent. A pair
     * whose connect failed, whose task was rejected or whose deadline passed in the queue is therefore never marked.
     * A mark whose want completed or expired meanwhile is stale and simply overwritten.
     *
     * **Atomic (fix wave F7).** Mark and want registration ([RefreshableBitswapEngine.refresh]) happen under one lock,
     * so no concurrent caller can see a mark without a registered want, take it for stale and send a second request
     * (a second Nabu re-send thread for the same (block, peer) pair). Nabu's want expires five minutes after its
     * creation; the refresh starts a new lifetime, or a block whose first fetch failed could never be fetched again.
     * The want is registered for THIS peer only, so it is put in no other peer's wantlist.
     *
     * **Lock order:** `recentFetches`, then the engine's per-want entry monitor. [RefreshableBitswapEngine] never calls
     * into this class, so the reverse order can not happen; keep it that way.
     */
    private fun claimRequest(
        cid: Cid,
        peer: PeerId,
    ): Boolean {
        val key = cid.toString() to peer
        synchronized(recentFetches) {
            val now = clock()
            val last = recentFetches[key]
            val running =
                last != null &&
                    now - last < FETCH_REPEAT_WINDOW.toNanos() &&
                    bitswapEngine.isRequestedFrom(Want(cid), peer)
            if (running) return false
            recentFetches[key] = now
            bitswapEngine.refresh(Want(cid), peer)
            return true
        }
    }

    /**
     * Announces to the DHT that this node has [cid] available for retrieval: walks Kademlia's
     * keyspace towards [cid]'s key (the bare multihash) and sends an `ADD_PROVIDER` RPC naming this
     * node to each of the [fanout] closest peers it found ([fanout] is clamped to
     * `1..`[DhtLimits.provideFanout]; wave Q20). Since wave Q20 a browser node in normal mode also
     * calls this for the newest post bodies it holds ([BlockProvideScheduler]); the provider record
     * then tells the DHT peers near [cid] that this node (PeerId and addresses) holds it. A later
     * [findProviders] call for [cid] by any node that can reach one of those peers then resolves
     * back to this node. Peers that can't be dialled, or that time out, are skipped - the
     * announcement is best-effort by nature. Returns how many `ADD_PROVIDER` messages were SENT;
     * **the protocol has no acknowledgement, so this is not a delivery count**. Returns 0 if no DHT
     * peer is known.
     *
     * [timeout] is an absolute deadline from the first line of this call: the walk gets the first
     * half, the announcement the rest. Throws [NabuStorageException] if the storage is stopped, if
     * the DHT is busy ([DhtLimits.maxConcurrentDhtOperations]), if the thread is interrupted
     * (the flag is restored) or if the walk itself fails.
     *
     * **Why this does not call Nabu's own `Kademlia.provideBlock` (V0.9.8 repair, Nabu v0.8.0).**
     * `provideBlock` chains the announcement onto the dial as
     * `dialPeer(peer, host).thenCompose { it.provide(...) }`, so `KademliaController.provide`'s
     * `stream.writeAndFlush(...)` executes *inside the `getController()` completion callback*,
     * i.e. on the Netty event-loop thread that just completed that future - and the write is
     * silently dropped there. Nothing surfaces it: `KademliaProtocol.ReplyHandler.send` is
     * fire-and-forget (it returns `completedFuture(true)` without ever observing the write's own
     * future), so `provideBlock` reports success for an RPC that never reached the wire. Verified
     * by a three-way diagnostic spike against real loopback nodes: identical peer, identical
     * addresses, identical message - `thenCompose` (on-loop) delivered nothing, while both
     * `thenComposeAsync` on a separate executor and a plain blocking
     * `dial(...).controller.get()` followed by `provide(...)` delivered the `ADD_PROVIDER`
     * every time. The repair did the dial-then-announce itself, off the event loop.
     *
     * **V0.9.11:** that repair still used Nabu's `findClosestPeers` for the walk, which has no
     * deadline and runs on a non-daemon pool. The walk is now [DhtWalker.closestPeers], also off
     * the event loop and bounded. See docs/architecture.adoc.
     */
    fun provide(
        cid: Cid,
        timeout: Duration = DEFAULT_TIMEOUT,
        fanout: Int = limits.provideFanout,
    ): Int {
        val start = System.nanoTime()
        requirePositive(timeout)
        val peerCount = fanout.coerceIn(1, limits.provideFanout)
        val deadline = start + timeout.toNanos()
        val walkDeadline = start + timeout.toNanos() / 2
        requireNetwork("providing a block")
        failIfStopped()
        val us = PeerAddresses.fromHost(host)
        return withOperationPermit(deadline) {
            val closest =
                try {
                    walker.closestPeers(dhtKeyFor(cid), peerCount, walkDeadline)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw NabuStorageException("interrupted while finding DHT peers to announce to", e)
                } catch (e: Exception) {
                    throw NabuStorageException("failed to find DHT peers to announce to", e)
                }
            failIfStopped()
            if (closest.peers.isEmpty()) {
                // debug since wave Q20 (the post body scheduler would repeat it every cycle on a peerless node);
                // the return value 0 tells every caller
                logger.debug { "provide: no DHT peers known - nothing announced" }
                return@withOperationPermit 0
            }
            val sent =
                try {
                    walker.announce(cid, closest.peers, us, deadline)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw NabuStorageException("interrupted while announcing", e)
                } catch (e: Exception) {
                    throw NabuStorageException("failed to announce", e)
                }
            // debug since wave Q20: the post body scheduler provides up to ~480 times an hour
            logger.debug {
                "provide: sent ADD_PROVIDER to $sent of ${closest.peers.size} candidate peers " +
                    "(delivery unconfirmed: the protocol has no acknowledgement)"
            }
            logger.debug { "provide: announced $cid" }
            sent
        }
    }

    /**
     * Looks up which known peers have announced [cid] via [provide], by walking Kademlia's
     * keyspace with `GET_PROVIDERS` RPCs (first consulting this node's own provider store). Also
     * resolves peers that never called [provide] but simply hold [cid] in their local blockstore -
     * Nabu's responder side adds itself to any `GET_PROVIDERS` reply for a block it already has.
     * [desiredCount] is clamped to [DhtLimits.maxProvidersPerKey].
     *
     * [timeout] is an absolute deadline from the start of the call; whatever was found when it
     * passes is returned (possibly an empty set). Throws [NabuStorageException] if the storage is
     * stopped, the DHT is busy, the thread is interrupted (the flag is restored) or the walk fails.
     *
     * Returns only peer IDs. [get] resolves the addresses itself and registers them. Note that on a
     * loopback-only deployment those addresses can come back empty for the "responder holds the
     * block itself" case: `KademliaEngine`'s `GET_PROVIDERS` handler filters its own advertised
     * addresses to publicly-routable ones, which loopback addresses are not. Such entries are kept
     * with an empty address list. Provider entries that arrived through a real
     * [provide]/`ADD_PROVIDER` are not filtered and do carry their addresses.
     *
     * Like [get] without `peers`, this reveals the block's bare multihash to the peers it queries.
     */
    fun findProviders(
        cid: Cid,
        desiredCount: Int = DEFAULT_DESIRED_PROVIDER_COUNT,
        timeout: Duration = DEFAULT_TIMEOUT,
    ): Set<PeerId> {
        val start = System.nanoTime()
        requirePositive(timeout)
        requireNetwork("finding providers")
        failIfStopped()
        return lookupProviders(cid, desiredCount, start + timeout.toNanos()).map { it.peerId }.toSet()
    }

    private fun lookupProviders(
        cid: Cid,
        desired: Int,
        deadlineNanos: Long,
    ): List<DhtWalker.WalkPeer> =
        withOperationPermit(deadlineNanos) {
            try {
                walker.findProviders(cid.bareMultihash(), desired, deadlineNanos)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw NabuStorageException("interrupted while finding DHT providers", e)
            } catch (e: Exception) {
                throw NabuStorageException("failed to find DHT providers", e)
            }
        }

    /**
     * Publishes [value] under the IPNS name of [signingKey]'s peer ID (V0.9.13): signs a record valid
     * until [notValidAfter] with [sequence], keeps it in this node's own record store and sends it to the
     * [DhtLimits.valuePutFanout] closest peers with `PUT_VALUE`. [sequence] must increase with every
     * publication (a record with a lower sequence than the one held is not accepted anywhere);
     * [notValidAfter] must lie within [DhtLimits.maxRecordValidity] of now, the signed record within
     * [DhtLimits.maxIpnsRecordBytes]. Only Ed25519 keys have an IPNS name here.
     *
     * [timeout] is an absolute deadline: the walk gets the first half, the writes the rest. Returns how
     * many peers acknowledged (see [IpnsPublishResult]). Throws [IllegalArgumentException] for a record
     * that cannot be built, [NabuStorageException] if the storage is stopped, the DHT is busy, a newer
     * record is already held, the thread is interrupted (flag restored) or the walk fails.
     *
     * **Information leak.** Every peer that receives the `PUT_VALUE` learns that [signingKey]'s peer ID
     * is online and publishing now; the peers a walk asks learn the peer ID being looked for. See
     * docs/architecture.adoc, "DHT fallback", for why this is accepted until traffic anonymisation exists.
     */
    fun publishIpnsValue(
        signingKey: PrivKey,
        value: ByteArray,
        sequence: Long,
        notValidAfter: Instant,
        ttl: Duration = Duration.ofMinutes(5),
        timeout: Duration = DEFAULT_TIMEOUT,
    ): IpnsPublishResult {
        val start = System.nanoTime()
        requirePositive(timeout)
        val deadline = start + timeout.toNanos()
        val walkDeadline = start + timeout.toNanos() / 2
        requireNetwork("publishing an IPNS value")
        failIfStopped()
        val publisher = PeerId.fromPubKey(signingKey.publicKey())
        val key =
            runCatching { ipnsKeyFor(publisher) }.getOrNull()
                ?: throw IllegalArgumentException("only Ed25519 keys have an IPNS name")
        val record = IpnsRecordCodec.create(signingKey, value, sequence, notValidAfter, ttl, limits.maxIpnsRecordBytes)
        val now = wallClock()
        val validated =
            IpnsRecordCodec.validate(key, record, now, limits)
                ?: throw IllegalArgumentException("notValidAfter must lie within the allowed validity window")
        if (!engine.ipnsStore.putIfNewer(validated, now)) {
            throw NabuStorageException("a newer record for this IPNS name is already held")
        }
        return withOperationPermit(deadline) {
            val closest =
                try {
                    walker.closestPeers(key, limits.valuePutFanout, walkDeadline)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw NabuStorageException("interrupted while finding DHT peers to publish to", e)
                } catch (e: Exception) {
                    throw NabuStorageException("failed to find DHT peers to publish to", e)
                }
            failIfStopped()
            if (closest.peers.isEmpty()) {
                logger.warn { "publishIpnsValue: no DHT peers known - value held locally only" }
                return@withOperationPermit IpnsPublishResult(0, 0)
            }
            val acknowledged =
                try {
                    walker.putValue(key, record, closest.peers, deadline)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw NabuStorageException("interrupted while publishing", e)
                } catch (e: Exception) {
                    throw NabuStorageException("failed to publish", e)
                }
            logger.debug { "publishIpnsValue: $acknowledged of ${closest.peers.size} peers acknowledged" }
            IpnsPublishResult(acknowledged, closest.peers.size)
        }
    }

    /**
     * Looks up the value [publisher] published with [publishIpnsValue]: this node's own record store
     * first, then a `GET_VALUE` walk that stops once [DhtLimits.resolveQuorum] valid answers are in.
     * Every answer is validated completely (signature by [publisher]'s own key, canonical encoding, expiry
     * in UTC); the one with the highest sequence (then the latest expiry) wins, so a peer that withholds or
     * replays an older record cannot hide a newer one that another answered. Returns `null` if nothing
     * valid was found before the [timeout] deadline - a network timeout is "not found", not an error,
     * as with [get]. Throws [IllegalArgumentException] for a [publisher] without an IPNS name (not Ed25519),
     * [NabuStorageException] if the storage is stopped, the DHT is busy, the thread is interrupted (flag
     * restored) or the walk fails.
     *
     * **Information leak.** Each peer the walk asks learns which peer ID is being looked up, and the
     * authenticated peer ID of the asker.
     */
    fun resolveIpnsValue(
        publisher: PeerId,
        timeout: Duration = DEFAULT_TIMEOUT,
    ): IpnsValue? {
        val start = System.nanoTime()
        requirePositive(timeout)
        val deadline = start + timeout.toNanos()
        failIfStopped()
        val key =
            runCatching { ipnsKeyFor(publisher) }.getOrNull()
                ?: throw IllegalArgumentException("only Ed25519 peer IDs have an IPNS name")
        if (networkMode == StorageNetworkMode.LOCAL_ONLY) return resolveThroughRemote(publisher, key, timeout)
        val best = resolveBest(publisher, key, deadline) ?: return null
        return IpnsValue(best.publisher, best.value, best.sequence, best.notValidAfter, best.ttl)
    }

    /**
     * Wave V0.10.0-J2, the LOOKUP role of a relay: the raw signed record behind the routing key [key]
     * (`/ipns/<Ed25519 multihash>`), found and validated exactly like [resolveIpnsValue] (the newest valid record
     * wins). Only in [StorageNetworkMode.NETWORK]; `null` for a key that is no canonical Ed25519 IPNS name or when
     * nothing valid was found within [timeout].
     */
    fun resolveIpnsRecordRaw(
        key: ByteArray,
        timeout: Duration,
    ): ByteArray? {
        check(
            networkMode == StorageNetworkMode.NETWORK,
        ) { "resolveIpnsRecordRaw is a relay function (network mode only)" }
        val start = System.nanoTime()
        requirePositive(timeout)
        failIfStopped()
        if (!RemoteContentVerifier.isIpnsRoutingKey(key)) return null
        val publisher = parseIpnsKey(key) ?: return null
        return try {
            resolveBest(publisher, key.copyOf(), start + timeout.toNanos())?.raw?.copyOf()
        } catch (e: NabuStorageException) {
            logger.debug { "relay-side IPNS resolution failed: ${e.javaClass.simpleName}" }
            null
        }
    }

    /** The newest valid record of [publisher] from the own store and a bounded `GET_VALUE` walk. */
    private fun resolveBest(
        publisher: PeerId,
        key: ByteArray,
        deadline: Long,
    ): ValidatedIpnsRecord? {
        val local = engine.ipnsStore.get(publisher, wallClock())
        val remote =
            withOperationPermit(deadline) {
                try {
                    walker.getValue(key, deadline, limits.resolveQuorum) { raw ->
                        IpnsRecordCodec.validate(key, raw, wallClock(), limits)?.takeIf { it.publisher == publisher }
                    }
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw NabuStorageException("interrupted while resolving", e)
                } catch (e: Exception) {
                    throw NabuStorageException("failed to resolve", e)
                }
            }
        return (remote + listOfNotNull(local)).fold(null as ValidatedIpnsRecord?) { acc, r ->
            if (acc == null || r.isNewerThan(acc)) r else acc
        }
    }

    /**
     * [StorageNetworkMode.LOCAL_ONLY]: asks the [remote] source for the raw record and validates it completely here
     * (signature by [publisher]'s key, name, expiry), exactly like an answer of a DHT peer. `null` without a source.
     */
    private fun resolveThroughRemote(
        publisher: PeerId,
        key: ByteArray,
        timeout: Duration,
    ): IpnsValue? {
        val source = remote ?: return null
        val minSequence = remoteIpnsHighWater.minSequence(publisher)
        val raw =
            runCatching { source.resolveIpnsRecord(key.copyOf(), timeout, minSequence) }.getOrNull()
                ?: return null
        val fresh =
            IpnsRecordCodec.validate(key, raw, wallClock(), limits)?.takeIf { it.publisher == publisher }
                ?: run {
                    logger.debug { "remote content source returned an IPNS record that does not validate - dropped" }
                    return null
                }
        return when (val offer = remoteIpnsHighWater.offerResult(fresh)) {
            is RemoteIpnsHighWater.Offer.Accepted -> offer.record.toValue()
            is RemoteIpnsHighWater.Offer.Held -> {
                if (fresh.sequence < offer.record.sequence) {
                    remoteIpnsRollbackRejectedCount.incrementAndGet()
                    logger.debug { "remote content source returned an older IPNS record than already seen - rejected" }
                }
                offer.record.toValue()
            }
            RemoteIpnsHighWater.Offer.BelowPersistedMark -> {
                remoteIpnsRollbackRejectedCount.incrementAndGet()
                logger.debug {
                    "remote content source returned an IPNS record older than a mark from an earlier run - rejected"
                }
                null
            }
            RemoteIpnsHighWater.Offer.Closed -> null
        }
    }

    private fun ValidatedIpnsRecord.toValue(): IpnsValue = IpnsValue(publisher, value, sequence, notValidAfter, ttl)

    /**
     * Registers [address] (must include a `/p2p/<peerId>` component, e.g. via
     * [Multiaddr.withP2P]) as a peer's dialable address, so a later [get] call can pass that
     * peer explicitly and have Bitswap actually reach it. Bitswap's wire protocol resolves peer
     * addresses from the libp2p [Host]'s address book rather than accepting them inline, and
     * this project's plain `host { }` DSL (see [LapisNode.create]) has no automatic
     * identify-based address-book population on connect, unlike Nabu's own (unused)
     * `org.peergos.HostBuilder`. Not needed when a peer's address is already known some other
     * way (e.g. via [connectToDhtPeer] or DHT-driven discovery inside [get]).
     *
     * The address is put FIRST in the peer's list; the list is capped at
     * [DhtLimits.maxAddressesPerPeer], oldest dropped.
     */
    fun registerPeerAddress(
        address: Multiaddr,
        timeout: Duration = DEFAULT_TIMEOUT,
    ) {
        requireNetwork("registering a peer address")
        val peerId =
            address.getPeerId()
                ?: throw NabuStorageException("address is missing a /p2p/<peerId> component: $address")
        awaitOrWrap("register peer address", timeout) {
            mergeExplicit(peerId, listOf(address))
            CompletableFuture.completedFuture(Unit)
        }
    }

    /**
     * Explicitly connects this node's DHT routing table to the peer listening at [address]
     * (must include a `/p2p/<peerId>` component, e.g. via [Multiaddr.withP2P]). A deterministic,
     * loopback-friendly alternative to a real-network bootstrap - mirrors [LapisNode.connect]'s
     * "explicit local peer" pattern. Returns `true` if the peer was reachable within [timeout] and
     * routable afterwards, `false` otherwise - including when it answered but its bucket was already
     * full, so it only reached the replacement cache and no walk will use it.
     *
     * Deliberately not Nabu's `bootstrapRoutingTable`: that one resolves DNS, runs on the
     * non-daemon `ioExec` pool and leaves the stream it opens unclosed.
     */
    fun connectToDhtPeer(
        address: Multiaddr,
        timeout: Duration = DEFAULT_CONNECT_TIMEOUT,
    ): Boolean {
        requireNetwork("connecting to a DHT peer")
        val peerId =
            address.getPeerId()
                ?: throw NabuStorageException("address is missing a /p2p/<peerId> component: $address")
        mergeExplicit(peerId, listOf(address))
        val promise =
            try {
                kademlia.dial(host, peerId, address)
            } catch (e: Exception) {
                logger.debug { "connectToDhtPeer: dial setup failed: ${e.javaClass.simpleName}" }
                return false
            }
        // Close only once the exchange is over (controller done OR failed): the stream future
        // completes when the channel exists, BEFORE protocol negotiation has finished, and
        // resetting it that early would fail the negotiation itself.
        promise.controller.whenComplete { _, _ -> promise.stream.thenAccept { it.close() } }
        return try {
            // Completing the controller is what adds the peer to the routing table (onStartInitiator),
            // synchronously, but admission depends on the bucket's capacity.
            promise.controller.get(timeout.toNanos(), TimeUnit.NANOSECONDS)
            engine.isRoutable(peerId).also {
                if (!it) {
                    logger.debug { "connectToDhtPeer: peer reachable, but its bucket is full (replacement cache only)" }
                }
            }
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        } catch (e: Exception) {
            logger.debug { "connectToDhtPeer failed: ${e.javaClass.simpleName}" }
            false
        }
    }

    /**
     * Ends every blocking DHT wait early and stops accepting new network work: afterwards [provide]
     * and [findProviders] throw and [get] only consults the local blockstore. The libp2p [Host] is
     * owned by [LapisNode], which stops it on its own. Idempotent. A pending IPNS high-water mark is written and the
     * [IpnsHighWaterStore] closed (wave Q18-E).
     */
    fun stop() {
        if (stopped.compareAndSet(false, true)) {
            stopSignal.complete(Unit)
            remoteIpnsHighWater.stopAndClear()
            fetchExecutor.shutdown()
            rpcPool.shutdown()
            // after the network side: the keys of the encrypting blockstores are zeroised, reads then fail
            for (resource in atRestResources) runCatching { resource.close() }
        }
    }

    /** Wave Q18: answers of a remote source older than a record already seen in this run, rejected (tests, status). */
    internal val remoteIpnsRollbackRejected: Long get() = remoteIpnsRollbackRejectedCount.get()

    internal fun remoteIpnsHighWaterSizeForTest(): Int = remoteIpnsHighWater.sizeForTest()

    /** How many inbound DHT requests [InboundDhtRequestPolicy] rejected (tests). */
    internal fun inboundRejectedCount(): Long = engine.rejectedInboundRequests

    /** How many inbound DHT requests passed validation but made Nabu's responder throw (tests). */
    internal fun inboundFailedCount(): Long = engine.failedInboundRequests

    /** Inbound IPNS `PUT_VALUE` requests accepted / rejected and `GET_VALUE` requests answered (tests). */
    internal fun ipnsPutsAccepted(): Long = engine.ipnsResponder.ipnsPutsAccepted

    internal fun ipnsPutsRejected(): Long = engine.ipnsResponder.ipnsPutsRejected

    internal fun ipnsGetsAnswered(): Long = engine.ipnsResponder.ipnsGetsAnswered

    /** Number of IPNS records this node's responder currently holds (tests). */
    internal fun heldIpnsRecords(): Int = engine.ipnsStore.size()

    /**
     * Wave Q20: the peers this node holds a provider record (`ADD_PROVIDER`) for [cid] from - local state only, no
     * network. Lets multi-node tests in other modules tell a real announcement from Nabu's responder naming itself
     * because it holds the block (loopback answers carry no addresses, see [findProviders]).
     */
    fun heldProviderRecords(cid: Cid): Set<PeerId> =
        engine
            .localProviders(cid.bareMultihash())
            .mapNotNull { runCatching { PeerId(it.id.toByteArray()) }.getOrNull() }
            .toSet()

    /** The provider records this node itself holds for [cid] (tests). */
    internal fun localProviderRecords(cid: Cid): List<Dht.Message.Peer> = engine.localProviders(cid.bareMultihash())

    private fun failIfStopped() {
        if (stopped.get()) throw NabuStorageException("storage is stopped")
    }

    private fun requirePositive(timeout: Duration) {
        require(!timeout.isNegative && !timeout.isZero) { "timeout must be positive" }
    }

    private fun <T> withOperationPermit(
        deadlineNanos: Long,
        block: () -> T,
    ): T {
        val acquired =
            try {
                operationPermits.tryAcquire(maxOf(deadlineNanos - System.nanoTime(), 0), TimeUnit.NANOSECONDS)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw NabuStorageException("interrupted while waiting for a DHT slot", e)
            }
        if (!acquired) throw NabuStorageBusyException()
        try {
            failIfStopped()
            return block()
        } finally {
            operationPermits.release()
        }
    }

    /** [address]es go first; the list is capped at [DhtLimits.maxAddressesPerPeer]. */
    private fun mergeExplicit(
        peer: PeerId,
        addresses: List<Multiaddr>,
    ) {
        synchronized(addressLock) {
            val existing =
                host.addressBook
                    .getAddrs(peer)
                    .join()
                    .orEmpty()
            setCapped(peer, addresses + existing)
        }
    }

    /**
     * Existing addresses go first, new ones are appended up to the cap: a responder can neither
     * displace the real addresses of an honest peer nor grow an entry past the cap by answering
     * repeatedly. (A plain `setAddrs` with the new list would let a malicious responder replace
     * them, and `addAddrs` grows without bound.)
     */
    private fun mergeDhtLearned(
        peer: PeerId,
        addresses: List<Multiaddr>,
    ) {
        if (addresses.isEmpty()) return
        synchronized(addressLock) {
            val existing =
                host.addressBook
                    .getAddrs(peer)
                    .join()
                    .orEmpty()
            setCapped(peer, existing + addresses)
        }
    }

    private fun setCapped(
        peer: PeerId,
        addresses: List<Multiaddr>,
    ) {
        val capped = addresses.distinctBy { it.toString() }.take(limits.maxAddressesPerPeer)
        host.addressBook.setAddrs(peer, 0, *capped.toTypedArray()).join()
    }

    private fun <T> awaitOrWrap(
        action: String,
        timeout: Duration,
        block: () -> CompletableFuture<T>,
    ): T =
        try {
            block().get(timeout.toMillis(), TimeUnit.MILLISECONDS)
        } catch (e: TimeoutException) {
            throw NabuStorageException("timed out waiting to $action", e)
        } catch (e: ExecutionException) {
            throw NabuStorageException("failed to $action", e.cause ?: e)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw NabuStorageException("interrupted while waiting to $action", e)
        } catch (e: NabuStorageException) {
            // Already funneled (e.g. a future refactor of `block` that calls back into another
            // NabuStorage method) - rethrow as-is instead of wrapping a NabuStorageException in
            // another one below.
            throw e
        } catch (e: Exception) {
            // `block()` itself can throw synchronously, before it ever produces a
            // CompletableFuture for `.get()` above to wait on - e.g. Nabu's FileBlockstore.put/
            // get catch a local IOException (disk full, permission denied, read-only filesystem)
            // and rethrow it as a bare RuntimeException on the calling thread, never delivering
            // it via a failed future. The catches above only see failures that *do* make it into
            // a future (or its .get() call); this catches everything else so no exception from a
            // storage/DHT call can escape this class unwrapped.
            throw NabuStorageException("failed to $action", e)
        }

    companion object {
        /**
         * Attaches Nabu's Bitswap + Kademlia DHT protocols to [node]'s already-`start()`-ed
         * libp2p [Host], storing blocks under [blockstoreDir]. Must be called after
         * [LapisNode.start], and at most once per [node] - calling it twice on the same node
         * would register duplicate protocol/connection handlers on the shared [Host]. [localDht]
         * selects Kademlia's LAN vs WAN protocol ID - this project has no real WAN bootstrap
         * infrastructure yet ([LapisNode]'s bootstrap peers are non-functional
         * documentation-range placeholders), so it defaults to `true`; with `false`, addresses
         * learned from the DHT are additionally restricted to public ones. [limits] bounds every
         * DHT operation, see [DhtLimits].
         */
        fun attach(
            node: LapisNode,
            blockstoreDir: Path,
            localDht: Boolean = true,
            limits: DhtLimits = DhtLimits(),
            /** Wave V0.10.0-J1a: [StorageNetworkMode.LOCAL_ONLY] in anonymity mode (nothing registered on the host). */
            networkMode: StorageNetworkMode = StorageNetworkMode.NETWORK,
            /** Wave V0.10.0-J1a: content source for [StorageNetworkMode.LOCAL_ONLY]; ignored in [StorageNetworkMode.NETWORK]. */
            remote: RemoteContentSource? = null,
            /**
             * Wave Q18-E: persistence of the IPNS high-water marks. The storage owns it and closes it in [stop]; in
             * [StorageNetworkMode.NETWORK] it is closed at once and never used.
             */
            ipnsHighWaterStore: IpnsHighWaterStore? = null,
            /**
             * The identity whose key encrypts the blocks on disk (AES-256-GCM, see [EncryptedFileBlockstore]). Every
             * production caller passes it. `null` keeps Nabu's plaintext `FileBlockstore` and logs a warning: only for
             * tests, demos and tools.
             */
            atRestIdentity: DualKeyIdentity? = null,
        ): NabuStorage =
            attachWithClock(
                node,
                blockstoreDir,
                localDht,
                limits,
                System::nanoTime,
                networkMode = networkMode,
                remote = remote,
                ipnsHighWaterStore = ipnsHighWaterStore,
                atRestIdentity = atRestIdentity,
            )

        /** [attach] with an injectable clock for the repeat window and the want lifetime (tests age both). */
        internal fun attachWithClock(
            node: LapisNode,
            blockstoreDir: Path,
            localDht: Boolean,
            limits: DhtLimits,
            clock: () -> Long,
            wallClock: () -> Instant = Instant::now,
            networkMode: StorageNetworkMode = StorageNetworkMode.NETWORK,
            remote: RemoteContentSource? = null,
            resendLimits: BitswapResendLimits = BitswapResendLimits(),
            ipnsHighWaterStore: IpnsHighWaterStore? = null,
            atRestIdentity: DualKeyIdentity? = null,
            migrationBucket: net.lapisphilosophorum.lapisnet.storage.atrest.WriteBudgetBucket? = null,
        ): NabuStorage {
            val serving = networkMode == StorageNetworkMode.NETWORK
            val host = node.host
            val privateDir = blockstoreDir.resolveSibling(blockstoreDir.fileName.toString() + "-private")
            OwnerOnlyFiles.createDirectories(privateDir)
            val blockstore: Blockstore
            val privateBlockstore: Blockstore
            var migration: BlockstoreLegacyMigration? = null
            val atRestResources = ArrayList<AutoCloseable>()
            if (atRestIdentity != null) {
                // throws (fail closed) if a directory belongs to another identity; nothing is attached yet
                val served = EncryptedFileBlockstore(blockstoreDir, BlockstoreKind.SERVED, atRestIdentity)
                val unserved =
                    try {
                        EncryptedFileBlockstore(privateDir, BlockstoreKind.UNSERVED, atRestIdentity)
                    } catch (e: Throwable) {
                        served.close()
                        throw e
                    }
                blockstore = served
                privateBlockstore = unserved
                migration =
                    if (migrationBucket != null) {
                        BlockstoreLegacyMigration(listOf(served, unserved), migrationBucket)
                    } else {
                        BlockstoreLegacyMigration(listOf(served, unserved))
                    }
                atRestResources += migration
                atRestResources += served
                atRestResources += unserved
            } else {
                logger.warn { "blockstore at-rest encryption is off (no identity given)" }
                blockstore = FileBlockstore(blockstoreDir)
                privateBlockstore = FileBlockstore(privateDir)
            }

            val bitswapEngine =
                RefreshableBitswapEngine(blockstore, allowAllReads, Bitswap.MAX_MESSAGE_SIZE, resendLimits, clock)
            val bitswap = Bitswap(bitswapEngine)
            // Bitswap implements both ConnectionHandler and AddressBookConsumer - mirroring
            // org.peergos.HostBuilder.build()'s own wiring exactly. addProtocolHandler alone is
            // not enough: without addConnectionHandler the responder side never learns about
            // connected peers, and without setAddressBook, dialPeer() can't resolve addresses -
            // both failures are swallowed silently inside Bitswap.sendWants's try/catch.
            bitswap.setAddressBook(host.addressBook)
            if (serving) host.addProtocolHandler(bitswap)
            // node.addConnectionHandler, NOT host.addConnectionHandler: a relayed inbound
            // connection is accepted by the circuit-relay stop protocol rather than by a listening
            // transport, so it never reaches jvm-libp2p's own connection-handler broadcast. A
            // Bitswap registered on the Host alone would simply not know that a peer reachable only
            // through a relay exists, and would never answer or send wants to it - the same gap
            // GossipPubSub.attach closes the same way. See LapisNode.addConnectionHandler.
            if (serving) node.addConnectionHandler(bitswap)

            val ourPeerId = Multihash.deserialize(host.peerId.bytes)
            val engine =
                LapisKademliaEngine(
                    ourPeerId,
                    BoundedProviderStore(limits),
                    BoundedIpnsRecordStore(limits.recordStoreCapacity),
                    blockstore,
                    limits,
                    wallClock,
                )
            val kademlia = Kademlia(engine, localDht)
            kademlia.setAddressBook(host.addressBook)
            // LOCAL_ONLY: neither Bitswap nor Kademlia answers anyone (no "holds CID X" probe, no routing-table entry)
            if (serving) host.addProtocolHandler(kademlia)

            // Register this node's own listen addresses in its own address book. Nabu's
            // KademliaEngine looks its own addresses up there - not from the Host - when it
            // answers a GET_PROVIDERS for a block it holds locally:
            //
            //     addressBook.getAddrs(PeerId.fromBase58(ourPeerId.toBase58())).join()
            //         .stream().filter(a -> isPublic(a)) ...
            //
            // jvm-libp2p's address book returns *null* (not an empty collection) for a peer it
            // has never heard of, and a plain `host { }`-built Host never records its own
            // addresses there - only Nabu's own unused HostBuilder installs a connection handler
            // that populates the address book. So without this line that `.stream()` call throws
            // NPE inside receiveRequest, the responder writes no reply at all, and the asking
            // node's GET_PROVIDERS just times out into an empty provider list. That is the
            // "cross-node DHT provider discovery does not work" defect documented since V0.1.4;
            // see docs/architecture.adoc and MultiNodeDhtProviderDiscoveryTest. setAddrs (not
            // addAddrs) so that attaching twice or re-registering never duplicates entries.
            if (serving) host.addressBook.setAddrs(host.peerId, 0, *host.listenAddresses().toTypedArray()).join()

            migration?.start()
            return NabuStorage(
                host,
                blockstore,
                privateBlockstore,
                bitswap,
                bitswapEngine,
                kademlia,
                engine,
                limits,
                localDht,
                clock,
                wallClock,
                networkMode,
                if (serving) null else remote,
                if (serving) {
                    ipnsHighWaterStore?.close()
                    null
                } else {
                    ipnsHighWaterStore
                },
                atRestResources,
            )
        }
    }
}

/** `true` iff [bytes] is the raw block that [cid] (CIDv1, raw codec, SHA-256) names. A new digest per call. */
internal fun matchesCid(
    cid: Cid,
    bytes: ByteArray,
): Boolean {
    if (cid.codec != Cid.Codec.Raw || cid.type != Multihash.Type.sha2_256) return false
    val digest =
        java.security.MessageDigest
            .getInstance("SHA-256")
            .digest(bytes)
    return java.security.MessageDigest.isEqual(digest, cid.hash)
}
