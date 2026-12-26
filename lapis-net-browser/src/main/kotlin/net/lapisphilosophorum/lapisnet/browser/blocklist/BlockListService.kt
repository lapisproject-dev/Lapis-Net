package net.lapisphilosophorum.lapisnet.browser.blocklist

import io.github.oshai.kotlinlogging.KotlinLogging
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.io.IOException
import java.time.Instant
import java.util.concurrent.atomic.AtomicLong

private val logger = KotlinLogging.logger {}

/** How far in the future an Undo may date an entry (clock steps). */
private const val MAX_RESTORE_SKEW_SECONDS = 60L

internal class BlockListView(
    val publicKeyHex: String,
    val fingerprint: String,
    val state: BlockState,
    val sinceEpochSecond: Long,
) {
    override fun toString(): String = "BlockListView(REDACTED)"
}

/** Delivery attempts refused since the start of the node; counts only, never who. */
internal class RefusedCounts(
    val dm: Long,
    val mail: Long,
    val call: Long,
)

internal class BlockListStatus(
    val loadState: BlockListLoadState,
    val persisted: Boolean,
    val readOnly: Boolean,
    val count: Int,
    val max: Int,
    val refused: RefusedCounts,
)

internal sealed interface BlockPutOutcome {
    class Saved(
        val view: BlockListView,
        val previous: BlockState?,
        val persisted: Boolean,
    ) : BlockPutOutcome

    data object OwnKey : BlockPutOutcome

    data object LimitReached : BlockPutOutcome

    data object ReadOnly : BlockPutOutcome

    data object NotSaved : BlockPutOutcome
}

internal sealed interface BlockRemoveOutcome {
    class Removed(
        val previous: BlockState,
        val persisted: Boolean,
    ) : BlockRemoveOutcome

    data object Unknown : BlockRemoveOutcome

    data object ReadOnly : BlockRemoveOutcome

    data object NotSaved : BlockRemoveOutcome
}

internal enum class ResetOutcome { RESET, NOT_DAMAGED, NOT_SAVED }

/**
 * The local mute and block list of the running node. Every change is transactional: it is written first and becomes
 * visible only if that succeeded. Without a usable [store] the changes are kept in memory only, and every answer says
 * so.
 *
 * A list that could not be read ([BlockListLoadState.damaged]) refuses nobody (there is no set of keys it could refuse
 * instead), is read-only and says so until [reset].
 */
internal class BlockListService(
    private val ownKey: Secp256k1PublicKey,
    private val store: EncryptedFileBlockListStore?,
    private val maxEntries: Int = BlockListLimits.MAX_ENTRIES,
    private val clockSeconds: () -> Long = { Instant.now().epochSecond },
) {
    private val mutex = Mutex()

    /** Immutable; replaced as a whole. Read without a lock on the paths of inbound messages and calls. */
    @Volatile
    private var snapshot: Map<Secp256k1PublicKey, BlockListEntry> =
        when (val result = store?.load()) {
            is EncryptedFileBlockListStore.LoadResult.Loaded -> result.entries.associateBy { it.publicKey }
            else -> emptyMap()
        }

    private val refusedDm = AtomicLong()
    private val refusedMail = AtomicLong()
    private val refusedCall = AtomicLong()

    private val loadState: BlockListLoadState get() = store?.loadState ?: BlockListLoadState.OK
    private val readOnly: Boolean get() = loadState.damaged
    private val persisted: Boolean get() = store?.persisted == true && !readOnly

    fun stateOf(key: Secp256k1PublicKey): BlockState? = snapshot[key]?.state

    fun isBlocked(key: Secp256k1PublicKey): Boolean = stateOf(key) == BlockState.BLOCK

    fun recordRefusedDm() {
        refusedDm.incrementAndGet()
    }

    fun recordRefusedMail() {
        refusedMail.incrementAndGet()
    }

    fun recordRefusedCall() {
        refusedCall.incrementAndGet()
    }

    /** Blocked first, then the newest first. */
    suspend fun list(): List<BlockListView> =
        mutex.withLock {
            snapshot.values
                .map(::view)
                .sortedWith(
                    compareByDescending<BlockListView> { it.state == BlockState.BLOCK }
                        .thenByDescending { it.sinceEpochSecond }
                        .thenBy { it.publicKeyHex },
                )
        }

    /** [restoreSince] is the time an Undo gives an entry back; an implausible one is ignored. */
    suspend fun put(
        key: Secp256k1PublicKey,
        state: BlockState,
        restoreSince: Long? = null,
    ): BlockPutOutcome {
        if (key == ownKey) return BlockPutOutcome.OwnKey
        return mutex.withLock {
            if (readOnly) return@withLock BlockPutOutcome.ReadOnly
            val existing = snapshot[key]
            if (existing != null && existing.state == state) {
                return@withLock BlockPutOutcome.Saved(view(existing), state, persisted)
            }
            if (existing == null && snapshot.size >= maxEntries) return@withLock BlockPutOutcome.LimitReached
            val now = clockSeconds()
            val since = restoreSince?.takeIf { it > 0 && it <= now + MAX_RESTORE_SKEW_SECONDS } ?: now
            val entry = BlockListEntry(key, state, since)
            val onDisk = commit(snapshot + (key to entry)) ?: return@withLock BlockPutOutcome.NotSaved
            BlockPutOutcome.Saved(view(entry), existing?.state, onDisk)
        }
    }

    suspend fun remove(key: Secp256k1PublicKey): BlockRemoveOutcome =
        mutex.withLock {
            if (readOnly) return@withLock BlockRemoveOutcome.ReadOnly
            val existing = snapshot[key] ?: return@withLock BlockRemoveOutcome.Unknown
            val onDisk = commit(snapshot - key) ?: return@withLock BlockRemoveOutcome.NotSaved
            BlockRemoveOutcome.Removed(existing.state, onDisk)
        }

    /** Starts a new, empty list after a damaged one. */
    suspend fun reset(): ResetOutcome =
        mutex.withLock {
            val target = store
            if (target == null || !loadState.damaged) return@withLock ResetOutcome.NOT_DAMAGED
            try {
                withContext(Dispatchers.IO) { target.writeEmptyAfterReset() }
                snapshot = emptyMap()
                ResetOutcome.RESET
            } catch (e: IOException) {
                logger.warn { "The block list could not be reset (${e.javaClass.simpleName})" }
                ResetOutcome.NOT_SAVED
            }
        }

    suspend fun status(): BlockListStatus =
        mutex.withLock {
            BlockListStatus(
                loadState,
                persisted,
                readOnly,
                snapshot.size,
                maxEntries,
                RefusedCounts(refusedDm.get(), refusedMail.get(), refusedCall.get()),
            )
        }

    /** `true` = on disk, `false` = kept in memory only, `null` = the write failed and nothing changed. */
    private suspend fun commit(next: Map<Secp256k1PublicKey, BlockListEntry>): Boolean? {
        val target = store
        if (target == null || !target.persisted) {
            snapshot = next
            return false
        }
        return try {
            withContext(Dispatchers.IO) { target.write(next.values.toList()) }
            snapshot = next
            true
        } catch (e: IOException) {
            logger.warn { "The block list could not be written (${e.javaClass.simpleName})" }
            null
        }
    }

    private fun view(entry: BlockListEntry) =
        BlockListView(
            publicKeyHex = entry.publicKey.bytes.joinToString("") { "%02x".format(it) },
            fingerprint = entry.publicKey.fingerprint(),
            state = entry.state,
            sinceEpochSecond = entry.sinceEpochSecond,
        )
}
