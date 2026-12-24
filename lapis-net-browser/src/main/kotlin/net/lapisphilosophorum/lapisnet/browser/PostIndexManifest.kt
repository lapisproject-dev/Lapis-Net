package net.lapisphilosophorum.lapisnet.browser

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ipfs.cid.Cid
import net.lapisphilosophorum.lapisnet.core.fs.OwnerOnlyFiles
import java.io.IOException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions

private val logger = KotlinLogging.logger {}

private const val HEADER = "lapis-post-index v1"
private const val MAX_LINE_CHARS = 128
private const val BYTES_PER_ENTRY = MAX_LINE_CHARS + 2
private const val SLACK_BYTES = 64

/**
 * Fix wave F7: the local list of the announcement wrapper CIDs this node durably stored, so that the post index (and
 * with it the timeline) can be rebuilt from the local blockstore after a restart - the blockstore itself can not be
 * enumerated. Format: the line `lapis-post-index v1`, then one CID string per line in append order.
 *
 * Reading is bounded (at most [maxEntries] lines of at most 128 characters, at most `maxEntries * 130 + 64` bytes) and
 * never fails on content: an unparseable or cut-off line is skipped and counted. A file with an unknown header is
 * neither read nor written (a newer format stays intact). At most [maxEntries] lines are ever written, junk lines
 * included. Appending is idempotent per CID. The file is created owner-only where POSIX permissions exist.
 *
 * Not thread-safe beyond [load], [append] and [close], which are synchronized. Log lines carry counts only.
 */
internal class PostIndexManifest(
    private val path: Path,
    private val maxEntries: Int = PostAnnouncementIndex.MAX_PERSISTED_ANNOUNCEMENTS,
) {
    private val maxBytes = maxEntries * BYTES_PER_ENTRY + SLACK_BYTES
    private val known = HashSet<Cid>()
    private var lineCount = 0
    private var loaded = false

    /** `false`: the file is not ours (unknown header, not a regular file) or [close] ran. */
    private var writable = true
    private var needsHeader = true
    private var needsNewline = false

    /** The CIDs on file, in append order, without duplicates. A missing file gives an empty list. */
    @Synchronized
    fun load(): List<Cid> {
        loaded = true
        known.clear()
        lineCount = 0
        needsHeader = true
        needsNewline = false
        if (Files.notExists(path)) return emptyList()
        if (!Files.isRegularFile(path)) {
            writable = false
            logger.debug { "post index file ignored: not a regular file" }
            return emptyList()
        }
        val bytes = Files.newInputStream(path).use { it.readNBytes(maxBytes + 1) }
        if (bytes.isEmpty()) return emptyList()
        val oversized = bytes.size > maxBytes
        val text = String(bytes, 0, minOf(bytes.size, maxBytes), Charsets.ISO_8859_1)
        val complete = text.endsWith('\n')
        val lines = text.split('\n')
        if (lines.size < 2 || lines.first() != HEADER) {
            // a header that was cut off while the file was created is rewritten; anything else is left alone
            if (lines.size == 1 && !oversized && HEADER.startsWith(lines.first())) {
                Files.write(path, ByteArray(0))
            } else {
                writable = false
                logger.debug { "post index file ignored: unknown format" }
            }
            return emptyList()
        }
        needsHeader = false
        needsNewline = !complete
        val result = ArrayList<Cid>()
        var skipped = 0
        // the last element is empty (complete file) or a cut-off line
        for (line in lines.subList(1, lines.size - 1)) {
            if (lineCount >= maxEntries) break
            lineCount++
            val cid = if (line.length <= MAX_LINE_CHARS) parseCidOrNull(line) else null
            if (cid == null) {
                skipped++
            } else if (known.add(cid)) {
                result.add(cid)
            }
        }
        if (!complete) {
            lineCount++
            skipped++
        }
        // an oversized file is not extended: everything beyond the bound would never be read
        if (oversized) writable = false
        if (skipped > 0 || oversized) {
            logger.debug { "post index file: $skipped unreadable lines skipped, oversized=$oversized" }
        }
        return result
    }

    /** Appends [cid]; `true` if it is on file afterwards, `false` once the cap is reached or the file is not ours. */
    @Synchronized
    @Throws(IOException::class)
    fun append(cid: Cid): Boolean {
        if (!loaded) load()
        if (!writable) return false
        if (cid in known) return true
        if (lineCount >= maxEntries) return false
        val line = cid.toString()
        if (line.length > MAX_LINE_CHARS) return false
        if (needsHeader) create()
        val text =
            buildString {
                if (needsNewline) append('\n')
                if (needsHeader) append(HEADER).append('\n')
                append(line).append('\n')
            }
        try {
            Files.write(path, text.toByteArray(Charsets.US_ASCII), StandardOpenOption.APPEND)
        } catch (e: IOException) {
            // a partial write may have left a cut-off line: start the next one on a new line
            needsNewline = !needsHeader
            throw e
        }
        needsHeader = false
        needsNewline = false
        known.add(cid)
        lineCount++
        return true
    }

    @Synchronized
    fun close() {
        loaded = true
        writable = false
    }

    private fun create() {
        path.toAbsolutePath().parent?.let { OwnerOnlyFiles.createDirectories(it) }
        try {
            if ("posix" in path.fileSystem.supportedFileAttributeViews()) {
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
}
