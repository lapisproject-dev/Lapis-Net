package net.lapisphilosophorum.lapisnet.karma

import io.github.oshai.kotlinlogging.KotlinLogging
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions

private val logger = KotlinLogging.logger {}

/** File name (inside the node's data directory) of the verified Karma anchor results. */
const val KARMA_ANCHOR_STATE_FILE = "karma-anchor-verification.state"

private const val HEADER = "lapis-karma-anchor-verification v1"
private const val MAX_LINE_BYTES = 280
private val GENESIS_LINE = Regex("G ([0-9a-f]{66}) ([0-9]{1,8}) ([0-9a-f]{64}) ([0-9a-f]{64}) ([0-9]{1,12})")
private val TIP_LINE = Regex("T ([0-9]{1,8}) ([0-9a-f]{64}) ([0-9]{1,12})")

/** One verified result: [key] is a genesis (`G`) or tip (`T`) key in its line form, see [KarmaAnchorStore]. */
internal data class StoredAnchor(
    val key: String,
    val blockHashHex: String,
    val blockTime: Long,
)

/**
 * The durable VERIFIED results of [KarmaAnchorVerifier] and nothing else. After a restart, up to 10,000 voters would
 * otherwise have to be checked again at one call per second and server (around 14 to 20 hours without foreign
 * Karma). Negative and pending states are never stored: they are cheap to produce in bulk and are re-evaluated.
 *
 * Lines: `G <voter pubkey hex> <genesis height> <genesis txid hex> <block hash hex> <block time>` and
 * `T <tip height> <block hash hex> <block time>`. Bounded (the oldest are dropped), rewritten atomically, owner-only
 * permissions; reading never fails on content (bad lines are skipped, a file with another header is ignored and
 * never overwritten). A tampered file can only make this node believe what its own operator wrote.
 */
internal class KarmaAnchorStore(
    private val path: Path,
    private val maxEntries: Int = 14_096,
) {
    private val entries = LinkedHashMap<String, StoredAnchor>()
    private var dirty = false
    private var writable = true

    @Synchronized
    fun load(): List<StoredAnchor> {
        entries.clear()
        dirty = false
        writable = true
        try {
            if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) return emptyList()
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return foreign()
            val maxBytes = HEADER.length + 1 + maxEntries.toLong() * MAX_LINE_BYTES
            val bytes =
                Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes((maxBytes + 1).toInt()) }
            if (bytes.isEmpty()) return emptyList()
            val lines = String(bytes, 0, minOf(bytes.size.toLong(), maxBytes).toInt(), Charsets.ISO_8859_1).split('\n')
            if (lines.first() != HEADER) return foreign()
            for (line in lines.drop(1).dropLast(1)) parse(line)?.let { keep(it) }
        } catch (e: IOException) {
            logger.warn { "Karma anchor state could not be read (${e.javaClass.simpleName})" }
            writable = false
        }
        return entries.values.toList()
    }

    @Synchronized
    fun put(anchor: StoredAnchor) {
        keep(anchor)
        dirty = true
    }

    /** Rewrites the file if something changed. Never throws. */
    @Synchronized
    fun flush() {
        if (!dirty || !writable) return
        var tmp: Path? = null
        try {
            val dir = path.toAbsolutePath().parent
            val posix = "posix" in path.fileSystem.supportedFileAttributeViews()
            if (posix) {
                Files.createDirectories(
                    dir,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")),
                )
                tmp =
                    Files.createTempFile(
                        dir,
                        ".${path.fileName}.",
                        ".tmp",
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
                    )
            } else {
                Files.createDirectories(dir)
                tmp = Files.createTempFile(dir, ".${path.fileName}.", ".tmp")
            }
            val content =
                buildString {
                    append(HEADER).append('\n')
                    for (e in entries.values) {
                        append(e.key)
                            .append(' ')
                            .append(e.blockHashHex)
                            .append(' ')
                            .append(e.blockTime)
                            .append('\n')
                    }
                }.toByteArray(Charsets.US_ASCII)
            FileChannel.open(tmp, StandardOpenOption.WRITE).use { channel ->
                val buffer = ByteBuffer.wrap(content)
                while (buffer.hasRemaining()) channel.write(buffer)
                channel.force(true)
            }
            try {
                Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (e: AtomicMoveNotSupportedException) {
                logger.debug { "Karma anchor state not written: atomic move unsupported" }
                return
            }
            dirty = false
        } catch (e: IOException) {
            logger.warn { "Karma anchor state could not be written (${e.javaClass.simpleName})" }
        } finally {
            tmp?.let { runCatching { Files.deleteIfExists(it) } }
        }
    }

    private fun foreign(): List<StoredAnchor> {
        writable = false
        logger.warn { "Karma anchor state ignored: unknown format" }
        return emptyList()
    }

    private fun keep(anchor: StoredAnchor) {
        entries.remove(anchor.key)
        entries[anchor.key] = anchor
        while (entries.size > maxEntries) entries.remove(entries.keys.first())
    }

    private fun parse(line: String): StoredAnchor? {
        GENESIS_LINE.matchEntire(line)?.let {
            val (voter, height, txid, hash, time) = it.destructured
            return StoredAnchor("G $voter $height $txid", hash, time.toLong())
        }
        TIP_LINE.matchEntire(line)?.let {
            val (height, hash, time) = it.destructured
            return StoredAnchor("T $height", hash, time.toLong())
        }
        return null
    }
}
