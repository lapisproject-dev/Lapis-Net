package net.lapisphilosophorum.lapisnet.virtus

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.storage.BlockDigestManifest
import net.lapisphilosophorum.lapisnet.storage.blockDigest
import java.io.IOException

private val logger = KotlinLogging.logger {}

/**
 * Owns the manifest-line bookkeeping of [LtrGossip]: appends the line of a newly stored record and gives the line of
 * an evicted, non-Lightning record back.
 *
 * Without this, a record the [LtrRecordIndex] evicted would keep its manifest line forever, and a stream of free,
 * never-proven on-chain records would fill the manifest (its foreign-line cap is 7/8 of the entries) until no record,
 * Lightning ones included, could be listed any more.
 *
 * Evicted lines are collected and removed in batches ([batch]) because every removal rewrites the file. A pending
 * line is removed only if its record holds no persistence reservation at that moment: a record that was evicted and
 * then received again before the flush has re-reserved, and keeps its line.
 *
 * Lock order: this object, then the manifest or the index; never the index first. [evicted] is called by the index
 * outside its lock. I/O failures are logged (exception type only) and never affect a record.
 */
internal class LtrManifestLines(
    private val manifest: BlockDigestManifest,
    private val isReserved: (LtrContentId) -> Boolean,
    private val maxPending: Int,
    private val batch: Int = defaultBatch(maxPending),
) {
    private val pending = LinkedHashMap<LtrContentId, ByteArray>()

    /** An evicted record: remembers its line for removal unless it is a Lightning record (its line stays). */
    @Synchronized
    fun evicted(record: LtrRecord) {
        if (record.proof is LightningProof) return
        val digest = record.contentId()
        pending[LtrContentId(digest)] = digest
        if (pending.size >= batch || pending.size >= maxPending) flush()
    }

    /**
     * Appends the line of [bytes]; when the manifest is full and lines are pending they are removed first and the
     * append is tried once more. `false` if the line is not on file afterwards.
     */
    @Synchronized
    fun append(
        bytes: ByteArray,
        own: Boolean,
    ): Boolean =
        try {
            val digest = blockDigest(bytes)
            if (manifest.append(digest, own)) {
                true
            } else if (pending.isNotEmpty()) {
                flush()
                manifest.append(digest, own)
            } else {
                false
            }
        } catch (e: IOException) {
            logger.debug { "LTR index manifest append failed (${e.javaClass.simpleName})" }
            false
        } catch (e: RuntimeException) {
            logger.debug { "LTR index manifest append failed (${e.javaClass.simpleName})" }
            false
        }

    /** Removes the pending lines whose record has no reservation; returns how many lines were removed. */
    @Synchronized
    fun flush(): Int {
        val ids = pending.filterKeys { !isReserved(it) }.values.toList()
        pending.clear()
        if (ids.isEmpty()) return 0
        return try {
            manifest.forget(ids)
        } catch (e: IOException) {
            logger.debug { "LTR index manifest forget failed (${e.javaClass.simpleName})" }
            0
        } catch (e: RuntimeException) {
            logger.debug { "LTR index manifest forget failed (${e.javaClass.simpleName})" }
            0
        }
    }

    /** Number of evicted lines waiting for the next flush (tests). */
    @Synchronized
    fun pendingCount(): Int = pending.size

    internal companion object {
        fun defaultBatch(maxEntries: Int): Int = maxOf(1, maxEntries / 16)
    }
}
