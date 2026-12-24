package net.lapisphilosophorum.lapisnet.storage

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.time.Duration
import java.util.IdentityHashMap
import java.util.concurrent.TimeUnit

private val logger = KotlinLogging.logger {}

private const val DIGEST_BYTES = 32
private const val HEX_CHARS = DIGEST_BYTES * 2
private const val BYTES_PER_ENTRY = HEX_CHARS + 1
private const val SLACK_BYTES = 64
private const val MAX_STALE_TEMP_FILES = 16

/** One eighth of the lines is kept back for this node's OWN entries; gossip entries can not use it. */
private const val OWN_RESERVE_DIVISOR = 8

/** SHA-256 of [bytes]; a new [MessageDigest] per call (thread-safe). */
fun blockDigest(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

/**
 * The raw CIDv1 (sha2-256) exactly as `NabuStorage.put` / Nabu's `FileBlockstore` derive it for [bytes], with no
 * storage I/O. If Nabu ever changes its scheme, `BlockDigestManifestTest` (which compares against a real `put`) fails.
 */
fun rawBlockCid(bytes: ByteArray): Cid = rawBlockCidOfDigest(blockDigest(bytes))

/** As [rawBlockCid], from the SHA-256 [digest] of the block bytes. */
fun rawBlockCidOfDigest(digest: ByteArray): Cid {
    require(digest.size == DIGEST_BYTES) { "digest must be $DIGEST_BYTES bytes" }
    return Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, digest)
}

/**
 * Wave R1: a local list of the SHA-256 digests of the blocks an in-memory index durably stored, so the index can be
 * rebuilt after a restart (the blockstore itself can not be enumerated). Format: a header line (for example
 * `lapis-veritas-grants v1`), then one line per digest: 64 lowercase hex characters, in append order. No CID strings
 * are stored: the CID is rebuilt with [rawBlockCidOfDigest], so no CID parser ever sees file content.
 *
 * Reading is bounded (at most [maxEntries] lines, at most `header + maxEntries * 65 + 64` bytes) and never fails on
 * content: a line of the wrong length, with upper case or non-hex characters, or a cut-off last line is skipped and
 * counted. A file with an unknown header, a symlink or a directory is "foreign": it is neither restored nor ever
 * written, so a newer format stays intact. Appending is idempotent per digest and capped at [maxEntries] lines;
 * the last `maxEntries / 8` lines are reserved for the node's own entries (`append(digest, own = true)`), so a flood of
 * foreign gossip entries can not keep the node's own grants, votes and records out of the list.
 * [compact] rewrites the file atomically (temporary file, fsync, atomic move). New files are created 0600 and a new
 * parent directory 0700 where POSIX permissions exist. Log lines carry counts only, never digests or paths.
 *
 * [load], [append], [compact] and [close] are synchronized.
 */
class BlockDigestManifest(
    private val path: Path,
    private val header: String,
    private val maxEntries: Int,
) {
    /** [digests] are in append order, without duplicates. */
    class LoadResult(
        val digests: List<ByteArray>,
        val skippedLines: Int,
        val oversized: Boolean,
        /** The file holds junk, a cut-off line or too much: [compact] is advisable. */
        val needsCompaction: Boolean,
        /** The file is not ours (unknown header, not a regular file): nothing was read, nothing will be written. */
        val foreign: Boolean,
        /**
         * The file's modification time before this process wrote to it, `null` if there was no readable file. Used
         * only to judge the local clock (wave R4); never logged.
         */
        val modifiedSeconds: Long? = null,
    )

    private val foreignLimit = maxEntries - maxEntries / OWN_RESERVE_DIVISOR
    private val maxBytes = header.length + 1 + maxEntries.toLong() * BYTES_PER_ENTRY + SLACK_BYTES

    // insertion-ordered: the append order is kept across load, append, compact and forget
    private val known = LinkedHashSet<String>()
    private var lineCount = 0
    private var loaded = false
    private var writable = true
    private var foreign = false
    private var needsHeader = true
    private var needsNewline = false

    @Synchronized
    @Throws(IOException::class)
    fun load(): LoadResult {
        loaded = true
        known.clear()
        lineCount = 0
        needsHeader = true
        needsNewline = false
        writable = true
        foreign = false
        cleanStaleTempFiles()
        if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) return LoadResult(emptyList(), 0, false, false, false)
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return foreignResult("not a regular file")
        // read before anything can write the file
        val modified =
            runCatching { Files.getLastModifiedTime(path, LinkOption.NOFOLLOW_LINKS).to(TimeUnit.SECONDS) }.getOrNull()
        tightenPermissions()
        val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes((maxBytes + 1).toInt()) }
        if (bytes.isEmpty()) return LoadResult(emptyList(), 0, false, false, false, modified)
        val oversized = bytes.size > maxBytes
        val text = String(bytes, 0, minOf(bytes.size.toLong(), maxBytes).toInt(), Charsets.ISO_8859_1)
        val complete = text.endsWith('\n')
        val lines = text.split('\n')
        if (lines.size < 2 || lines.first() != header) {
            // a header that was cut off while the file was created is rewritten; anything else is left alone
            if (lines.size == 1 && !oversized && header.startsWith(lines.first())) {
                truncateFile()
                return LoadResult(emptyList(), 0, false, false, false, modified)
            }
            return foreignResult("unknown format")
        }
        needsHeader = false
        needsNewline = !complete
        val result = ArrayList<ByteArray>()
        var skipped = 0
        // the last element is empty (complete file) or a cut-off line
        for (line in lines.subList(1, lines.size - 1)) {
            if (lineCount >= maxEntries) break
            lineCount++
            if (!isValidLine(line)) {
                skipped++
            } else if (known.add(line)) {
                result.add(parseHex(line))
            } else {
                skipped++
            }
        }
        if (!complete) {
            lineCount++
            skipped++
        }
        if (oversized) writable = false
        val needsCompaction = skipped > 0 || oversized
        if (needsCompaction) logger.debug { "block digest manifest: $skipped lines skipped, oversized=$oversized" }
        return LoadResult(result, skipped, oversized, needsCompaction, false, modified)
    }

    /**
     * Appends [digest]; `true` if it is on file afterwards, `false` once the cap is reached or the file is not ours.
     * An entry that is not [own] (received by gossip) is refused once only the own-entry reserve is left.
     */
    @Synchronized
    @Throws(IOException::class)
    fun append(
        digest: ByteArray,
        own: Boolean = false,
    ): Boolean {
        require(digest.size == DIGEST_BYTES) { "digest must be $DIGEST_BYTES bytes" }
        if (!loaded) load()
        if (!writable || foreign) return false
        val hex = toHex(digest)
        if (hex in known) return true
        if (lineCount >= (if (own) maxEntries else foreignLimit)) return false
        if (needsHeader) create()
        val text =
            buildString {
                if (needsNewline) append('\n')
                if (needsHeader) append(header).append('\n')
                append(hex).append('\n')
            }
        try {
            Files.write(
                path,
                text.toByteArray(Charsets.US_ASCII),
                StandardOpenOption.APPEND,
                LinkOption.NOFOLLOW_LINKS,
            )
        } catch (e: IOException) {
            if (needsHeader) {
                // a partial header must not stay in front of the next header: empty the file again
                try {
                    truncateFile()
                } catch (t: IOException) {
                    writable = false
                }
            } else {
                // a partial write may have left a cut-off line: start the next one on a new line
                needsNewline = true
            }
            throw e
        }
        needsHeader = false
        needsNewline = false
        known.add(hex)
        lineCount++
        return true
    }

    /**
     * Rewrites the file to exactly [keep] (at most [maxEntries], duplicates dropped): temporary file, fsync, atomic
     * move. A foreign file is never touched. If the file system can not move atomically, the old file stays.
     */
    @Synchronized
    @Throws(IOException::class)
    fun compact(keep: List<ByteArray>) {
        if (!loaded) load()
        if (foreign) return
        if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS) && keep.isEmpty()) return
        val unique = LinkedHashSet<String>()
        for (d in keep) {
            if (unique.size >= maxEntries) break
            unique.add(toHex(d))
        }
        val dir = path.toAbsolutePath().parent
        Files.createDirectories(dir, *dirAttributes())
        val tmp =
            if (posix()) {
                Files.createTempFile(
                    dir,
                    ".${path.fileName}.",
                    ".tmp",
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
                )
            } else {
                Files.createTempFile(dir, ".${path.fileName}.", ".tmp")
            }
        try {
            val content =
                buildString {
                    append(header).append('\n')
                    unique.forEach { append(it).append('\n') }
                }.toByteArray(Charsets.US_ASCII)
            java.nio.channels.FileChannel.open(tmp, StandardOpenOption.WRITE).use { ch ->
                ch.write(java.nio.ByteBuffer.wrap(content))
                ch.force(true)
            }
            Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (e: AtomicMoveNotSupportedException) {
            Files.deleteIfExists(tmp)
            logger.debug { "block digest manifest not compacted: atomic move unsupported" }
            return
        } catch (e: IOException) {
            runCatching { Files.deleteIfExists(tmp) }
            throw e
        }
        known.clear()
        known.addAll(unique)
        lineCount = unique.size
        needsHeader = false
        needsNewline = false
        writable = true
    }

    /**
     * Removes the lines of [digests] (the order of the remaining lines is kept) via [compact] and returns how many of
     * them were on file. Returns 0 without touching the file when none is listed, or when the file is not ours. This
     * is how a caller gives manifest room back for entries it no longer tracks (see the LTR index eviction).
     */
    @Synchronized
    @Throws(IOException::class)
    fun forget(digests: Collection<ByteArray>): Int {
        if (!loaded) load()
        if (foreign) return 0
        val drop = HashSet<String>()
        for (d in digests) {
            require(d.size == DIGEST_BYTES) { "digest must be $DIGEST_BYTES bytes" }
            val hex = toHex(d)
            if (hex in known) drop.add(hex)
        }
        if (drop.isEmpty()) return 0
        compact(known.filter { it !in drop }.map { parseHex(it) })
        return drop.size
    }

    @Synchronized
    fun close() {
        loaded = true
        writable = false
    }

    private fun foreignResult(why: String): LoadResult {
        foreign = true
        writable = false
        logger.debug { "block digest manifest ignored: $why" }
        return LoadResult(emptyList(), 0, false, false, true)
    }

    /** Empties the file without following a symbolic link. */
    private fun truncateFile() {
        java.nio.channels.FileChannel
            .open(path, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS)
            .close()
    }

    private fun posix() = "posix" in path.fileSystem.supportedFileAttributeViews()

    private fun dirAttributes() =
        if (posix()) {
            arrayOf(PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        } else {
            emptyArray()
        }

    private fun create() {
        Files.createDirectories(path.toAbsolutePath().parent, *dirAttributes())
        try {
            if (posix()) {
                Files.createFile(
                    path,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
                )
            } else {
                Files.createFile(path)
            }
        } catch (_: FileAlreadyExistsException) {
            // an empty file left behind by an earlier run
        }
    }

    private fun tightenPermissions() {
        if (!posix()) return
        runCatching {
            val current = Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS)
            val wanted = PosixFilePermissions.fromString("rw-------")
            if (current != wanted) {
                Files
                    .getFileAttributeView(
                        path,
                        java.nio.file.attribute.PosixFileAttributeView::class.java,
                        LinkOption.NOFOLLOW_LINKS,
                    ).setPermissions(wanted)
                logger.debug { "block digest manifest permissions tightened" }
            }
        }
    }

    private fun cleanStaleTempFiles() {
        val dir = path.toAbsolutePath().parent ?: return
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return
        val prefix = ".${path.fileName}."
        runCatching {
            Files.newDirectoryStream(dir, "$prefix*.tmp").use { stream ->
                var n = 0
                for (p in stream) {
                    if (n++ >= MAX_STALE_TEMP_FILES) break
                    if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) runCatching { Files.delete(p) }
                }
            }
        }
    }

    private companion object {
        private val HEX = "0123456789abcdef"

        fun isValidLine(line: String): Boolean =
            line.length == HEX_CHARS && line.all { it in '0'..'9' || it in 'a'..'f' }

        fun toHex(digest: ByteArray): String {
            val sb = StringBuilder(HEX_CHARS)
            for (b in digest) {
                sb.append(HEX[(b.toInt() shr 4) and 0xF]).append(HEX[b.toInt() and 0xF])
            }
            return sb.toString()
        }

        fun parseHex(line: String): ByteArray =
            ByteArray(DIGEST_BYTES) { i ->
                ((Character.digit(line[2 * i], 16) shl 4) or Character.digit(line[2 * i + 1], 16)).toByte()
            }
    }
}

/** Counters of one [restoreIndexFromManifestCounts] run. */
internal data class RestoreCounts(
    /** Entries restored into the index and still live. */
    val restored: Int,
    /** Entries that were restored and then dropped because they are older than the retention. */
    val expired: Int,
    /** Entries that could not be restored (missing, damaged, invalid, refused by the index, or replaced). */
    val skipped: Int,
    /** Entries that were restored and then dropped because they are stamped too far ahead of the clock. */
    val future: Int = 0,
    /** Entries were ahead of the clock but kept, because the local clock looks implausible. */
    val clockSuspect: Boolean = false,
)

/**
 * Shared restart restore for a gossip index (wave R1, expiry added in R3, future entries in R4): reads [manifest], and for each listed
 * digest, in append order, fetches the block from the LOCAL store only ([NabuStorage.getLocal]: no Bitswap, no DHT),
 * checks size and digest, then runs [decodeAndVerify] (the SAME function the gossip validator uses) and [admit]
 * (dedup, persistence reservation, index add). Anything that fails is skipped and counted; an exception per entry is
 * contained. The manifest is compacted to the entries that are still [isTracked] when anything was dropped. Never
 * throws.
 *
 * Expiry (R3), applied in this order:
 *  1. Every entry is admitted first, expired or not. Dropping an old entry before the admit could bring back an
 *     earlier entry that a later (older-stamped) one had replaced in the index.
 *  2. Wave R4: a tracked entry with `retention.isTooFarAhead(timestampOf(entry), wall)` (more than
 *     `maxFutureOffset` ahead of the raw wall clock, which is read once) is dropped like an expired one. Nothing is
 *     dropped this way when the clock looks implausible: (G1) it is more than `maxClockSkew` behind the manifest's
 *     last modification time, or (G2) a strict majority of the tracked entries with a timestamp are too far ahead.
 *     Then the manifest is also not compacted, so the file and its modification time stay as they are.
 *  3. The "effective now" is `min(wall clock, newest valid timestamp + retention.maxClockSkew)`. A clock that jumped
 *     far ahead therefore expires only what is old relative to the newest entry. While step 2 is active, entries
 *     that are too far ahead do not count as the newest one, so they can not raise the effective now.
 *  4. Each tracked entry that is too far ahead, or for which `retention.isExpired(timestampOf(entry), effectiveNow)`
 *     holds, is passed to [forget] (which must remove it from the index and release its persistence reservation) and
 *     leaves the manifest, unless [retainWhenExpired] keeps its line (so that a state derived from it, such as a
 *     spent-payment nullifier, survives the next restart). [retainWhenExpired] also applies to entries dropped as too
 *     far ahead.
 *  5. The manifest is compacted when anything was dropped (not while the clock looks implausible). The blocks
 *     themselves stay in the block store.
 *
 * A type without a signed time ([timestampOf] returns `null`) never expires. Log lines carry counts only.
 *
 * @return the number of restored, live entries
 */
fun <T : Any> restoreIndexFromManifest(
    manifest: BlockDigestManifest,
    storage: NabuStorage,
    maxBlockBytes: Int,
    what: String,
    decodeAndVerify: (ByteArray) -> T?,
    admit: (T) -> Boolean,
    isTracked: (T) -> Boolean,
    timestampOf: (T) -> Long? = { null },
    retention: IndexRetention = IndexRetention.NONE,
    nowSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
    forget: (T) -> Unit = {},
    retainWhenExpired: (T) -> Boolean = { false },
): Int =
    restoreIndexFromManifestCounts(
        manifest,
        storage,
        maxBlockBytes,
        what,
        decodeAndVerify,
        admit,
        isTracked,
        timestampOf,
        retention,
        nowSeconds,
        forget,
        retainWhenExpired,
    ).restored

internal fun <T : Any> restoreIndexFromManifestCounts(
    manifest: BlockDigestManifest,
    storage: NabuStorage,
    maxBlockBytes: Int,
    what: String,
    decodeAndVerify: (ByteArray) -> T?,
    admit: (T) -> Boolean,
    isTracked: (T) -> Boolean,
    timestampOf: (T) -> Long? = { null },
    retention: IndexRetention = IndexRetention.NONE,
    nowSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
    forget: (T) -> Unit = {},
    retainWhenExpired: (T) -> Boolean = { false },
): RestoreCounts {
    val loaded =
        try {
            manifest.load()
        } catch (e: IOException) {
            logger.warn { "$what index could not be read (${e.javaClass.simpleName})" }
            manifest.close()
            return RestoreCounts(0, 0, 0)
        } catch (e: RuntimeException) {
            logger.warn { "$what index could not be read (${e.javaClass.simpleName})" }
            manifest.close()
            return RestoreCounts(0, 0, 0)
        }
    if (loaded.foreign) return RestoreCounts(0, 0, 0)
    val restored = ArrayList<Pair<ByteArray, T>>()
    for (digest in loaded.digests) {
        val item =
            try {
                restoreOne(digest, storage, maxBlockBytes, decodeAndVerify)
            } catch (e: Exception) {
                null
            }
        if (item != null && runCatching { admit(item) }.getOrDefault(false)) restored.add(digest to item)
    }
    // a later entry (Karma: a newer vote of the same voter and target) may have replaced an earlier one
    val tracked = restored.filter { (_, item) -> runCatching { isTracked(item) }.getOrDefault(false) }
    val keep = ArrayList<ByteArray>(tracked.size)
    var live = 0
    var expired = 0
    var future = 0
    var clockSuspect = false
    if (retention.maxAge == null && retention.maxFutureOffset == null) {
        tracked.forEach { keep.add(it.first) }
        live = tracked.size
    } else {
        val wall = runCatching { nowSeconds() }.getOrNull()
        // every timestamp is read exactly once, so all steps below see the same value
        val stamps =
            IdentityHashMap<T, Long?>().apply {
                restored.forEach { (_, item) -> put(item, runCatching { timestampOf(item) }.getOrNull()) }
            }

        fun isAhead(ts: Long?) = wall != null && ts != null && retention.isTooFarAhead(ts, wall)

        val aheadCount = tracked.count { isAhead(stamps[it.second]) }
        if (wall != null && aheadCount > 0) {
            val timestamped = tracked.count { stamps[it.second] != null }
            val behindFile = isBehindFile(wall, loaded.modifiedSeconds, retention)
            val majorityAhead = aheadCount.toLong() * 2 > timestamped
            clockSuspect = behindFile || majorityAhead
        }
        val effectiveNow =
            if (retention.maxAge == null || wall == null) {
                null
            } else {
                val counted = restored.mapNotNull { stamps[it.second] }.filter { clockSuspect || !isAhead(it) }
                effectiveNow(counted, wall, retention.maxClockSkew)
            }
        for ((digest, item) in tracked) {
            val ts = stamps[item]
            val isFuture = !clockSuspect && isAhead(ts)
            val isExpired =
                !isFuture && effectiveNow != null && ts != null && retention.isExpired(ts, effectiveNow)
            if (!isFuture && !isExpired) {
                keep.add(digest)
                live++
                continue
            }
            if (isFuture) future++ else expired++
            runCatching { forget(item) }
            if (runCatching { retainWhenExpired(item) }.getOrDefault(false)) keep.add(digest)
        }
        if (clockSuspect) {
            logger.warn { "$what: local clock looks implausible, $aheadCount entries ahead of it kept" }
        }
    }
    val dropped = loaded.digests.size - keep.size
    if ((loaded.needsCompaction || dropped > 0) && !clockSuspect) {
        try {
            manifest.compact(keep)
        } catch (e: IOException) {
            logger.warn { "$what index could not be compacted (${e.javaClass.simpleName})" }
        }
    }
    val skipped = loaded.digests.size - live - expired - future
    logger.info {
        "restored $live $what from the local index, $expired expired, $future ahead of the clock, $skipped skipped"
    }
    return RestoreCounts(live, expired, skipped, future, clockSuspect)
}

/** `wall < modified - maxClockSkew`: the clock is behind the last write of the file. Overflow-safe. */
private fun isBehindFile(
    wall: Long,
    modifiedSeconds: Long?,
    retention: IndexRetention,
): Boolean {
    if (modifiedSeconds == null) return false
    val floor =
        try {
            Math.subtractExact(modifiedSeconds, retention.maxClockSkew.seconds)
        } catch (_: ArithmeticException) {
            Long.MIN_VALUE
        }
    return wall < floor
}

/**
 * `min(wall, newest timestamp + maxClockSkew)`, overflow-safe; `null` if there is no timestamp (nothing can expire
 * then).
 */
private fun effectiveNow(
    timestamps: List<Long>,
    wall: Long,
    maxClockSkew: Duration,
): Long? {
    val newest = timestamps.maxOrNull() ?: return null
    val ceiling =
        try {
            Math.addExact(newest, maxClockSkew.seconds)
        } catch (_: ArithmeticException) {
            Long.MAX_VALUE
        }
    return minOf(wall, ceiling)
}

private fun <T : Any> restoreOne(
    digest: ByteArray,
    storage: NabuStorage,
    maxBlockBytes: Int,
    decodeAndVerify: (ByteArray) -> T?,
): T? {
    val bytes = storage.getLocal(rawBlockCidOfDigest(digest)) ?: return null
    if (bytes.size > maxBlockBytes) return null
    if (!blockDigest(bytes).contentEquals(digest)) return null
    return decodeAndVerify(bytes)
}
