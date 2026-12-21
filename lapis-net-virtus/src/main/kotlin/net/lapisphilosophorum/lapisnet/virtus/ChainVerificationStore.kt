package net.lapisphilosophorum.lapisnet.virtus

import io.github.oshai.kotlinlogging.KotlinLogging
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions

private val logger = KotlinLogging.logger {}

/** File name (inside the node's data directory, next to [LTR_INDEX_FILE]) of the final chain check results. */
const val LTR_CHAIN_VERIFICATION_FILE = "ltr-chain-verification.manifest"

private const val HEADER = "lapis-ltr-chain-verification v1"
private const val MAX_LINE_BYTES = 220
private val LINE = Regex("([0-9a-f]{64}):([0-9]{1,6}) ([0-9a-f]{64}) ([a-z_]{1,40}) ([0-9]{1,12})")

/** A claimed transaction output; [txidHex] is in internal byte order. */
internal data class Outpoint(
    val txidHex: String,
    val vout: Int,
) {
    /** For DEBUG logs only: the first 8 bytes. */
    fun preview(): String = txidHex.take(16) + ":" + vout
}

internal data class StoredResult(
    val outpoint: Outpoint,
    val contentId: LtrContentId,
    val contentIdHex: String,
    val reason: ProofCheckReason,
    val blockTime: Long,
)

/** The reasons that never change again, and therefore the only ones that are stored. */
internal val FINAL_REASONS: Set<ProofCheckReason> =
    setOf(
        ProofCheckReason.VERIFIED_ONCHAIN,
        ProofCheckReason.BAD_OUTPUT_INDEX,
        ProofCheckReason.WRONG_RECIPIENT,
        ProofCheckReason.MISSING_BINDING,
        ProofCheckReason.BINDING_MISMATCH,
        ProofCheckReason.AMOUNT_EXCEEDS_PAYMENT,
        ProofCheckReason.TIMESTAMP_AFTER_CONFIRMATION,
        ProofCheckReason.INVALID_TRANSACTION,
        ProofCheckReason.DUPLICATE_PAYMENT,
        ProofCheckReason.EXPIRED,
    )

/**
 * The durable final results of [OnChainProofVerifier], one line per record:
 * `<txid hex (internal order)>:<vout> <content id hex> <reason> <block time>`. The entries outlive their records,
 * so that a payment stays spent across restarts and retention. Bounded (the oldest entries are dropped), rewritten
 * atomically, owner-only permissions. Reading never fails on content: bad lines are skipped, a file that is not
 * ours (unknown header, not a regular file) is ignored and never overwritten.
 */
internal class ChainVerificationStore(
    private val path: Path,
    private val maxEntries: Int = LtrRecordIndex.MAX_PERSISTED_RECORDS,
) {
    private val entries = LinkedHashMap<String, StoredResult>()

    /** Content ids of the entries that are not [ProofCheckReason.VERIFIED_ONCHAIN], oldest first. */
    private val unverified = LinkedHashSet<String>()
    private var dirty = false
    private var writable = true

    @Synchronized
    fun load(): List<StoredResult> {
        entries.clear()
        unverified.clear()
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
            // the last element is empty (complete file) or a cut-off line
            for (line in lines.subList(1, lines.size - 1)) {
                parse(line)?.let { keep(it) }
            }
        } catch (e: IOException) {
            logger.warn { "chain verification state could not be read (${e.javaClass.simpleName})" }
            writable = false
        }
        return entries.values.toList()
    }

    @Synchronized
    fun put(result: StoredResult) {
        keep(result)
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
                        append(e.outpoint.txidHex).append(':').append(e.outpoint.vout).append(' ')
                        append(e.contentIdHex).append(' ').append(e.reason.wire).append(' ')
                        append(e.blockTime).append('\n')
                    }
                }.toByteArray(Charsets.US_ASCII)
            FileChannel.open(tmp, StandardOpenOption.WRITE).use { channel ->
                val buffer = java.nio.ByteBuffer.wrap(content)
                while (buffer.hasRemaining()) channel.write(buffer)
                channel.force(true)
            }
            try {
                Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (e: AtomicMoveNotSupportedException) {
                logger.debug { "chain verification state not written: atomic move unsupported" }
                return
            }
            dirty = false
        } catch (e: IOException) {
            logger.warn { "chain verification state could not be written (${e.javaClass.simpleName})" }
        } finally {
            tmp?.let { runCatching { Files.deleteIfExists(it) } }
        }
    }

    private fun foreign(): List<StoredResult> {
        writable = false
        logger.warn { "chain verification state ignored: unknown format" }
        return emptyList()
    }

    private fun keep(result: StoredResult) {
        entries.remove(result.contentIdHex)
        unverified.remove(result.contentIdHex)
        entries[result.contentIdHex] = result
        if (result.reason != ProofCheckReason.VERIFIED_ONCHAIN) unverified.add(result.contentIdHex)
        // a verified result stands for a real on-chain fee, a negative one is cheap to produce in bulk: over the
        // limit the oldest negative result goes first and a verified one only if nothing else is left
        while (entries.size > maxEntries) {
            val victim = unverified.firstOrNull() ?: entries.keys.first()
            entries.remove(victim)
            unverified.remove(victim)
        }
    }

    private fun parse(line: String): StoredResult? {
        val match = LINE.matchEntire(line) ?: return null
        val (txid, vout, contentId, wire, time) = match.destructured
        val reason = FINAL_REASONS.firstOrNull { it.wire == wire } ?: return null
        val idBytes =
            ByteArray(32) { i -> contentId.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
        return StoredResult(Outpoint(txid, vout.toInt()), LtrContentId(idBytes), contentId, reason, time.toLong())
    }
}
