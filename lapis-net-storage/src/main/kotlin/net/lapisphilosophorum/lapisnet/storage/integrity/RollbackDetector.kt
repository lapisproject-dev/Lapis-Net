package net.lapisphilosophorum.lapisnet.storage.integrity

private const val MAX_GONE_ENTRIES = 1024

/** Most remembered deletions of a category: never more than it can hold present files. */
internal val IntegrityCategory.maxGoneEntries: Int get() = minOf(MAX_GONE_ENTRIES, maxEntries)

internal enum class EntryStatus { PRESENT, GONE }

/** One watched file: [ring] holds the digests of its states, newest first. */
internal data class WatermarkEntry(
    val category: IntegrityCategory,
    val nameTag: Long,
    val status: EntryStatus,
    val ring: List<Long>,
)

/** Findings the user has not acknowledged yet. */
internal data class PendingFinding(
    val older: Int = 0,
    val missing: Int = 0,
    val reappeared: Int = 0,
    val categoryMask: Int = 0,
) {
    val any: Boolean get() = older > 0 || missing > 0 || reappeared > 0

    val categories: List<IntegrityCategory>
        get() = IntegrityCategory.entries.filter { categoryMask and it.maskBit != 0 }
}

internal data class RollbackWatermark(
    val cleanShutdown: Boolean,
    /** `-1` = unknown, for both heights. */
    val maxTipSeen: Int = -1,
    val confirmedHeight: Int = -1,
    val pending: PendingFinding = PendingFinding(),
    val entries: List<WatermarkEntry> = emptyList(),
)

/** What one comparison found. Only [older], [missing] and [reappeared] are alarms. */
internal data class DetectionOutcome(
    val watermark: RollbackWatermark,
    val older: Int = 0,
    val missing: Int = 0,
    val reappeared: Int = 0,
    val uncertain: Int = 0,
    val unknown: Int = 0,
    val metadataOnly: Int = 0,
    val untracked: Int = 0,
)

/**
 * The comparison of the remembered state with the observed one, without any I/O.
 *
 * With `judge = true` (the check before the stores are opened) changes are classified; with `judge = false` (the
 * checkpoints of a running node, which saw its own writes and deletions) they are only remembered. Changes that a
 * crash of the node itself could explain are counted as uncertain, never as an alarm: after an unclean stop a missing
 * file, and, for files without a fresh nonce per write, a return to an earlier state.
 */
internal object RollbackDetector {
    fun compare(
        previous: RollbackWatermark?,
        observed: ScanResult,
        judge: Boolean,
    ): DetectionOutcome = Comparison(previous, observed, judge).run()

    private class Comparison(
        private val previous: RollbackWatermark?,
        private val observed: ScanResult,
        private val judge: Boolean,
    ) {
        private val previousClean = previous?.cleanShutdown == true
        private var older = 0
        private var missing = 0
        private var reappeared = 0
        private var uncertain = 0
        private var unknown = 0
        private var untracked = observed.overflow
        private var mask = 0

        private val present = HashMap<IntegrityCategory, Int>()
        private val kept = ArrayList<WatermarkEntry>()

        /** In list order: the oldest deletion first. */
        private val gone = ArrayList<WatermarkEntry>()
        private val newlyGone = ArrayList<WatermarkEntry>()

        fun run(): DetectionOutcome {
            val files = LinkedHashMap<Pair<IntegrityCategory, Long>, ScannedFile>()
            for (file in observed.files) files.putIfAbsent(file.category to file.nameTag, file)
            val metadataOnly = files.values.count { it.digest == null }
            val revived = ArrayList<Pair<WatermarkEntry, ScannedFile>>()
            for (entry in previous?.entries.orEmpty()) {
                if (entry.category !in observed.watched) {
                    keep(entry)
                    continue
                }
                val file = files.remove(entry.category to entry.nameTag)
                when {
                    entry.status == EntryStatus.GONE && file == null -> gone += entry
                    entry.status == EntryStatus.GONE -> revived += entry to file!!
                    file != null -> keep(changed(entry, file))
                    entry.category in observed.incomplete -> keep(entry)
                    else -> disappeared(entry)
                }
            }
            // entries already known come first, so that a full category keeps them
            for ((entry, file) in revived) {
                if (hasRoom(entry.category)) {
                    keep(returned(entry, file))
                } else {
                    untracked++
                    gone += entry
                }
            }
            for (file in files.values) {
                if (hasRoom(file.category)) {
                    keep(WatermarkEntry(file.category, file.nameTag, EntryStatus.PRESENT, listOfNotNull(file.digest)))
                } else {
                    untracked++
                }
            }
            return outcome(metadataOnly)
        }

        private fun hasRoom(category: IntegrityCategory): Boolean = (present[category] ?: 0) < category.maxEntries

        private fun keep(entry: WatermarkEntry) {
            if (entry.status == EntryStatus.PRESENT) {
                present.merge(entry.category, 1, Int::plus)
                kept += entry
            } else {
                gone += entry
            }
        }

        private fun changed(
            entry: WatermarkEntry,
            file: ScannedFile,
        ): WatermarkEntry {
            val digest = file.digest ?: return entry
            if (judge && entry.ring.isNotEmpty() && digest != entry.ring.first()) {
                if (digest in entry.ring) {
                    if (alarms(entry.category)) {
                        older++
                        mask = mask or entry.category.maskBit
                    } else {
                        uncertain++
                    }
                } else {
                    unknown++
                }
            }
            return entry.copy(ring = pushed(entry, digest))
        }

        private fun returned(
            entry: WatermarkEntry,
            file: ScannedFile,
        ): WatermarkEntry {
            val digest = file.digest ?: return entry.copy(status = EntryStatus.PRESENT)
            if (judge && digest in entry.ring) {
                if (alarms(entry.category)) {
                    reappeared++
                    mask = mask or entry.category.maskBit
                } else {
                    uncertain++
                }
            }
            return entry.copy(status = EntryStatus.PRESENT, ring = pushed(entry, digest))
        }

        private fun disappeared(entry: WatermarkEntry) {
            if (judge) {
                if (previousClean) {
                    missing++
                    mask = mask or entry.category.maskBit
                } else {
                    uncertain++
                }
            }
            newlyGone += entry.copy(status = EntryStatus.GONE)
        }

        private fun alarms(category: IntegrityCategory): Boolean = category.aeadFreshNonce || previousClean

        private fun pushed(
            entry: WatermarkEntry,
            digest: Long,
        ): List<Long> = (listOf(digest) + entry.ring.filter { it != digest }).take(entry.category.ringSize)

        private fun trimmedGone(): List<WatermarkEntry> {
            val count = HashMap<IntegrityCategory, Int>()
            return (gone + newlyGone)
                .asReversed()
                .filter { count.merge(it.category, 1, Int::plus)!! <= it.category.maxGoneEntries }
                .asReversed()
        }

        private fun outcome(metadataOnly: Int): DetectionOutcome {
            val before = previous?.pending ?: PendingFinding()
            val pending =
                PendingFinding(
                    saturated(before.older, older),
                    saturated(before.missing, missing),
                    saturated(before.reappeared, reappeared),
                    before.categoryMask or mask,
                )
            val watermark =
                RollbackWatermark(
                    cleanShutdown = false,
                    maxTipSeen = previous?.maxTipSeen ?: -1,
                    confirmedHeight = previous?.confirmedHeight ?: -1,
                    pending = pending,
                    entries = kept + trimmedGone(),
                )
            return DetectionOutcome(
                watermark,
                older,
                missing,
                reappeared,
                uncertain,
                unknown,
                metadataOnly,
                untracked,
            )
        }

        private fun saturated(
            a: Int,
            b: Int,
        ): Int = minOf(a.toLong() + b, Int.MAX_VALUE.toLong()).toInt()
    }
}
