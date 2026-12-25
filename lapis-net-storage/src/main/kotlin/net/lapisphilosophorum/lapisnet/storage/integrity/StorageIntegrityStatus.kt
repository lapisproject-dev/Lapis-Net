package net.lapisphilosophorum.lapisnet.storage.integrity

/** Outcome of the check as a whole. */
enum class IntegrityState(
    val wire: String,
) {
    OK("ok"),
    FINDING("finding"),
    BASELINE_NEW("baseline-new"),
    WATERMARK_UNREADABLE("watermark-unreadable"),
    WATERMARK_NEWER_FORMAT("watermark-newer-format"),
    DISABLED("disabled"),
}

/** How the node stopped the last time, as far as the watermark knows. */
enum class PreviousStop(
    val wire: String,
) {
    CLEAN("clean"),
    UNCLEAN("unclean"),
    UNKNOWN("unknown"),
}

/** State of the Bitcoin time anchor, which only says how old the data is. */
enum class AnchorState(
    val wire: String,
) {
    NONE("none"),
    BLOCKED_BY_ANONYMITY("blocked-by-anonymity"),
    PENDING("pending"),
    AVAILABLE("available"),
    FAILED("failed"),
}

/** From this data age (about 30 days) a node was "long offline", which looks exactly like a restored backup. */
const val LONG_OFFLINE_BLOCKS: Int = 4320

const val BLOCKS_PER_DAY: Int = 144

/**
 * What the rollback check found: numbers and fixed identifiers only, never a file name, path or digest.
 * [older], [missing] and [reappeared] stay until acknowledged; the other counters describe the check at start.
 * The heights are those of this start: [confirmedHeight] is what an earlier run last saw, [currentHeight] the first
 * tip of this run.
 */
data class StorageIntegrityStatus(
    val state: IntegrityState,
    val older: Int = 0,
    val missing: Int = 0,
    val reappeared: Int = 0,
    val uncertain: Int = 0,
    val unknown: Int = 0,
    val metadataOnly: Int = 0,
    val untracked: Int = 0,
    /** [IntegrityCategory.id] of the categories with a pending finding. */
    val categories: List<String> = emptyList(),
    val previousStop: PreviousStop = PreviousStop.UNKNOWN,
    val anchor: AnchorState = AnchorState.NONE,
    val confirmedHeight: Int? = null,
    val currentHeight: Int? = null,
    val ageBlocks: Int? = null,
    val longOffline: Boolean = false,
) {
    /** The fixed warning for a finding, `null` without one. The browser UI words it the same way. */
    fun alertText(): String? =
        if (state != IntegrityState.FINDING) {
            null
        } else {
            "Possible rollback detected: $older file(s) match an older state, $missing are missing, " +
                "$reappeared deleted file(s) reappeared (${categories.joinToString(", ")}). Nothing was deleted."
        }
}

/** Where the current chain tip height comes from. [currentTipHeight] may block and throws on failure. */
fun interface ChainTipSource {
    fun currentTipHeight(): Int
}
