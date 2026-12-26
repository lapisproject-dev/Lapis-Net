package net.lapisphilosophorum.lapisnet.browser.addressbook

import io.github.oshai.kotlinlogging.KotlinLogging
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.io.IOException

private val logger = KotlinLogging.logger {}

/** One entry as the UI gets it. [ambiguityReason] is `SAME_NAME`, `MIXED_SCRIPTS` or `null`. */
internal class AddressBookView(
    val publicKeyHex: String,
    val fingerprint: String,
    val name: String,
    val note: String,
    val ambiguityReason: String?,
) {
    val ambiguous: Boolean get() = ambiguityReason != null

    override fun toString(): String = "AddressBookView(REDACTED)"
}

internal class AddressBookStatus(
    val persisted: Boolean,
    val count: Int,
    val max: Int,
    val loadState: AddressBookLoadState,
)

internal sealed interface PutOutcome {
    class Saved(
        val view: AddressBookView,
        val persisted: Boolean,
    ) : PutOutcome

    /** Nothing was saved: the name looks like another one or mixes scripts; send again with `confirmSimilar`. */
    class Similar(
        val similarToFingerprints: List<String>,
        val mixedScripts: Boolean,
    ) : PutOutcome

    /** [field] is `key`, `name` or `note`. */
    class Rejected(
        val code: AddressBookError,
        val field: String,
    ) : PutOutcome

    data object LimitReached : PutOutcome

    data object NotSaved : PutOutcome
}

internal enum class RemoveOutcome { REMOVED, UNKNOWN, NOT_SAVED }

internal const val AMBIGUITY_SAME_NAME = "SAME_NAME"
internal const val AMBIGUITY_MIXED_SCRIPTS = "MIXED_SCRIPTS"

/**
 * The address book of the running node. Every change is transactional: it is written first and becomes visible only if
 * that succeeded. Without a usable [store] the changes are kept in memory only, and every answer says so.
 */
internal class AddressBookService(
    private val ownKey: Secp256k1PublicKey,
    private val store: EncryptedFileAddressBookStore?,
    private val maxEntries: Int = AddressBookValidation.MAX_ENTRIES,
) {
    private val mutex = Mutex()
    private var entries: Map<Secp256k1PublicKey, AddressBookEntry> =
        when (val result = store?.load()) {
            is EncryptedFileAddressBookStore.LoadResult.Loaded -> result.entries.associateBy { it.publicKey }
            else -> emptyMap()
        }

    private val persisted: Boolean get() = store?.persisted == true

    suspend fun list(): List<AddressBookView> =
        mutex.withLock {
            val bySkeleton = entries.values.groupingBy { AddressBookSimilarity.skeleton(it.name) }.eachCount()
            entries.values
                .map { view(it, (bySkeleton[AddressBookSimilarity.skeleton(it.name)] ?: 0) > 1) }
                .sortedBy { it.publicKeyHex }
        }

    suspend fun put(
        key: Secp256k1PublicKey,
        rawName: String,
        rawNote: String,
        confirmSimilar: Boolean,
    ): PutOutcome {
        if (key == ownKey) return PutOutcome.Rejected(AddressBookError.OWN_KEY, "key")
        val name =
            when (val result = AddressBookValidation.normalizeName(rawName)) {
                is AddressBookValidation.Result.Ok -> result.value
                is AddressBookValidation.Result.Rejected -> return PutOutcome.Rejected(result.code, "name")
            }
        val note =
            when (val result = AddressBookValidation.normalizeNote(rawNote)) {
                is AddressBookValidation.Result.Ok -> result.value
                is AddressBookValidation.Result.Rejected -> return PutOutcome.Rejected(result.code, "note")
            }
        return mutex.withLock {
            val existing = entries[key]
            if (existing == null && entries.size >= maxEntries) return@withLock PutOutcome.LimitReached
            // an unchanged name was accepted before; only OTHER keys are compared
            if (!confirmSimilar && existing?.name != name) {
                val similar = AddressBookSimilarity.similarKeys(name, key, entries.values)
                val mixed = AddressBookSimilarity.isMixedScript(name)
                if (similar.isNotEmpty() || mixed) {
                    return@withLock PutOutcome.Similar(similar.map { it.fingerprint() }.sorted(), mixed)
                }
            }
            val entry = AddressBookEntry(key, name, note)
            val next = entries + (key to entry)
            val onDisk = commit(next) ?: return@withLock PutOutcome.NotSaved
            val sameName = AddressBookSimilarity.similarKeys(name, key, next.values).isNotEmpty()
            PutOutcome.Saved(view(entry, sameName), onDisk)
        }
    }

    suspend fun remove(key: Secp256k1PublicKey): RemoveOutcome =
        mutex.withLock {
            if (key !in entries) return@withLock RemoveOutcome.UNKNOWN
            if (commit(entries - key) == null) RemoveOutcome.NOT_SAVED else RemoveOutcome.REMOVED
        }

    suspend fun status(): AddressBookStatus =
        mutex.withLock {
            AddressBookStatus(persisted, entries.size, maxEntries, store?.loadState ?: AddressBookLoadState.OK)
        }

    /** `true` = on disk, `false` = kept in memory only, `null` = the write failed and nothing changed. */
    private suspend fun commit(next: Map<Secp256k1PublicKey, AddressBookEntry>): Boolean? {
        val target = store
        if (target == null || !target.persisted) {
            entries = next
            return false
        }
        return try {
            withContext(Dispatchers.IO) { target.write(next.values.toList()) }
            entries = next
            true
        } catch (e: IOException) {
            logger.warn { "The address book could not be written (${e.javaClass.simpleName})" }
            null
        }
    }

    private fun view(
        entry: AddressBookEntry,
        sameName: Boolean,
    ) = AddressBookView(
        publicKeyHex = entry.publicKey.bytes.joinToString("") { "%02x".format(it) },
        fingerprint = entry.publicKey.fingerprint(),
        name = entry.name,
        note = entry.note,
        ambiguityReason =
            when {
                sameName -> AMBIGUITY_SAME_NAME
                AddressBookSimilarity.isMixedScript(entry.name) -> AMBIGUITY_MIXED_SCRIPTS
                else -> null
            },
    )
}
