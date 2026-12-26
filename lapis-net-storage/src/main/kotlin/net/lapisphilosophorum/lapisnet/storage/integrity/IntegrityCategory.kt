package net.lapisphilosophorum.lapisnet.storage.integrity

/** How the files of an [IntegrityCategory] change. */
enum class TrackKind { SINGLE, MULTI_MUTABLE, WRITE_ONCE }

private const val RING_SINGLE = 16
private const val RING_KEYS = 32
private const val RING_MULTI = 4
private const val RING_WRITE_ONCE = 1
private const val MAX_PEERS = 4096
private const val MAX_MAILS = 8000

/**
 * What the rollback watermark watches. [code] is stored on disk and must never be reused or renumbered (1..32, it is
 * also the bit of the category in the pending-findings mask). [aeadFreshNonce] is `true` only if EVERY write of such a
 * file draws a fresh nonce, so that the same bytes can never be written twice by the node itself. [ringSize] is how
 * many earlier states are remembered per file, [maxEntries] how many present files are tracked at most.
 *
 * A code is never assigned a second time. A build that does not know a code of a stored watermark discards that
 * watermark as a whole (see `RollbackWatermarkFile.decode`), so its rollback protection starts over.
 */
enum class IntegrityCategory(
    val code: Int,
    val id: String,
    val kind: TrackKind,
    val aeadFreshNonce: Boolean,
    val ringSize: Int,
    val maxEntries: Int,
) {
    CONTACTS(1, "contacts", TrackKind.SINGLE, true, RING_SINGLE, 1),
    DM_HISTORY(2, "dm-history", TrackKind.MULTI_MUTABLE, true, RING_MULTI, MAX_PEERS),
    DM_SESSIONS(3, "dm-sessions", TrackKind.MULTI_MUTABLE, true, RING_MULTI, MAX_PEERS),

    /** The unencrypted handshake files next to the sessions (`.x3dhinit`, `.x3dhpending`). */
    DM_HANDSHAKE(4, "dm-handshake", TrackKind.MULTI_MUTABLE, false, RING_MULTI, 2 * MAX_PEERS),

    /** Treated as plaintext because the prekey store has an unencrypted mode. */
    PREKEYS(5, "prekeys", TrackKind.SINGLE, false, RING_SINGLE, 4),
    MAIL_INBOX(6, "mail-inbox", TrackKind.WRITE_ONCE, true, RING_WRITE_ONCE, MAX_MAILS),
    MAIL_SENT(7, "mail-sent", TrackKind.WRITE_ONCE, true, RING_WRITE_ONCE, MAX_MAILS),
    VERITAS_INDEX(8, "veritas-index", TrackKind.SINGLE, false, RING_SINGLE, 1),
    LTR_INDEX(9, "ltr-index", TrackKind.SINGLE, false, RING_SINGLE, 1),
    KARMA_INDEX(10, "karma-index", TrackKind.SINGLE, false, RING_SINGLE, 1),
    POST_INDEX(11, "post-index", TrackKind.SINGLE, false, RING_SINGLE, 1),
    LTR_CHAIN(12, "ltr-chain", TrackKind.SINGLE, false, RING_SINGLE, 1),
    KARMA_ANCHORS(13, "karma-anchors", TrackKind.SINGLE, false, RING_SINGLE, 1),
    IPNS_HIGH_WATER(14, "ipns-high-water", TrackKind.SINGLE, true, RING_SINGLE, 1),
    GUARDS(15, "guards", TrackKind.SINGLE, true, RING_SINGLE, 1),
    ONION_KEYS(16, "onion-keys", TrackKind.SINGLE, true, RING_SINGLE, 1),
    DIRECTORY_MODE(17, "directory-mode", TrackKind.SINGLE, false, RING_SINGLE, 1),

    /** The month keys of the DM history; a longer ring, so that an old copy is recognised for some months. */
    DM_HISTORY_KEYS(18, "dm-history-keys", TrackKind.SINGLE, true, RING_KEYS, 1),

    /** The local petnames of the browser node; every write draws a fresh nonce. */
    ADDRESS_BOOK(19, "address-book", TrackKind.SINGLE, true, RING_SINGLE, 1),

    /** The local mute and block list of the browser node; every write draws a fresh nonce. */
    BLOCK_LIST(20, "block-list", TrackKind.SINGLE, true, RING_SINGLE, 1),
    ;

    internal val maskBit: Int get() = 1 shl (code - 1)

    internal companion object {
        fun ofCode(code: Int): IntegrityCategory? = entries.firstOrNull { it.code == code }
    }
}

/** Which file names of a directory belong to a [TrackedLocation]. */
sealed interface FileMatch {
    data class Exact(
        val name: String,
    ) : FileMatch

    data class Suffix(
        val suffix: String,
    ) : FileMatch
}

/** A place inside the data directory: [subdirectory] (`null` = the directory itself) and the matching files. */
data class TrackedLocation(
    val category: IntegrityCategory,
    val subdirectory: String?,
    val match: FileMatch,
)

/**
 * The layout of a Lapis Net data directory. The names are repeated here (this module does not depend on the modules
 * that own the stores); tests of the browser module pin them against the owners' constants. Not watched, on purpose:
 * the content-addressed block stores, the identity keystore, owner markers and salts, and the files a user edits by
 * hand (`browser.properties`, `bootstrap.peers`).
 */
object IntegrityLocations {
    val DEFAULT: List<TrackedLocation> =
        listOf(
            exact(IntegrityCategory.CONTACTS, "dm-accepted-contacts", "contacts.bin"),
            exact(IntegrityCategory.ADDRESS_BOOK, "address-book", "address-book.bin"),
            exact(IntegrityCategory.BLOCK_LIST, "block-list", "block-list.bin"),
            suffix(IntegrityCategory.DM_HISTORY, "dm-history", ".dmh"),
            exact(IntegrityCategory.DM_HISTORY_KEYS, "dm-history", "keys.bin"),
            suffix(IntegrityCategory.DM_SESSIONS, "dm-sessions", ".lndm"),
            suffix(IntegrityCategory.DM_HANDSHAKE, "dm-sessions", ".lndm.x3dhinit"),
            suffix(IntegrityCategory.DM_HANDSHAKE, "dm-sessions", ".lndm.x3dhpending"),
            suffix(IntegrityCategory.PREKEYS, "dm-prekeystore", ".lnpk"),
            suffix(IntegrityCategory.MAIL_INBOX, "mail-inbox", ".lmi"),
            suffix(IntegrityCategory.MAIL_SENT, "mail-sent", ".lms"),
            exact(IntegrityCategory.VERITAS_INDEX, null, "veritas-grants.manifest"),
            exact(IntegrityCategory.LTR_INDEX, null, "ltr-records.manifest"),
            exact(IntegrityCategory.KARMA_INDEX, null, "karma-votes.manifest"),
            exact(IntegrityCategory.POST_INDEX, null, "post-index.manifest"),
            exact(IntegrityCategory.LTR_CHAIN, null, "ltr-chain-verification.manifest"),
            exact(IntegrityCategory.KARMA_ANCHORS, null, "karma-anchor-verification.state"),
            exact(IntegrityCategory.IPNS_HIGH_WATER, "onion", "ipns-high-water.bin"),
            exact(IntegrityCategory.GUARDS, "onion", "guards.bin"),
            exact(IntegrityCategory.ONION_KEYS, null, "onion-relay.onionkeys"),
            exact(IntegrityCategory.DIRECTORY_MODE, null, "directory-mode.state"),
        )

    private fun exact(
        category: IntegrityCategory,
        subdirectory: String?,
        name: String,
    ) = TrackedLocation(category, subdirectory, FileMatch.Exact(name))

    private fun suffix(
        category: IntegrityCategory,
        subdirectory: String?,
        suffix: String,
    ) = TrackedLocation(category, subdirectory, FileMatch.Suffix(suffix))
}
