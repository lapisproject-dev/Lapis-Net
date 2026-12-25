package net.lapisphilosophorum.lapisnet.storage.integrity

import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestAead
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestFiles
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestKeys
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestNameTagger
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.security.SecureRandom

private val MAGIC = "LNRW".toByteArray(Charsets.US_ASCII)
private const val VERSION: Byte = 1
private const val HEADER_BYTES = 4 + 1 + AtRestAead.NONCE_LENGTH
internal const val MAX_WATERMARK_BYTES = 2 * 1024 * 1024
private val AEAD_INFO = "LapisNet:rollback-watermark:aead:v1".toByteArray(Charsets.US_ASCII)
private val NAME_TAG_INFO = "LapisNet:rollback-watermark:name-tag:v1".toByteArray(Charsets.US_ASCII)
private val NAME_TAG_DOMAIN = "LapisNet:rw-tag:v1".toByteArray(Charsets.US_ASCII)
private const val FIXED_PLAIN_BYTES = 1 + 4 + 4 + 4 * 4 + 4
private const val ENTRY_HEADER_BYTES = 1 + 8 + 1 + 1
private const val FLAG_CLEAN = 1
private const val MAX_STORED_HEIGHT = 100_000_000
private const val WHAT = "rollback watermark"

internal sealed interface WatermarkLoad {
    data object Missing : WatermarkLoad

    data class Loaded(
        val watermark: RollbackWatermark,
    ) : WatermarkLoad

    /** Damaged or of another identity: to be moved aside. */
    data object Invalid : WatermarkLoad

    /** Written by a newer version: never overwritten. */
    data object NewerFormat : WatermarkLoad

    /** Not a regular file, or not readable: never overwritten. */
    data object NotRegular : WatermarkLoad
}

/**
 * The encrypted watermark file:
 *
 * ```
 * "LNRW"(4) | version=1(1) | nonce(12) | AES-256-GCM(plain) + tag(16)
 * AAD    = "LNRW" | 1 | SHA-256(identity secp256k1 public key)
 * key    = HKDF-SHA256(identity secp256k1 private key, empty salt, "LapisNet:rollback-watermark:aead:v1")
 * tagKey = HKDF-SHA256(same, "LapisNet:rollback-watermark:name-tag:v1")
 * nameTag = first 8 bytes of HMAC-SHA256(tagKey, "LapisNet:rw-tag:v1" | UTF-8(relative path with '/'))
 * plain  = flags(u8, bit0 cleanShutdown) | maxTipSeen(i32) | confirmedHeight(i32)
 *        | pendingOlder(u32) | pendingMissing(u32) | pendingReappeared(u32) | pendingCategoryMask(u32)
 *        | entryCount(u32) | entryCount x [category(u8) | nameTag(i64) | status(u8) | n(u8) | n x digest(i64)]
 * digest = first 8 bytes of SHA-256(file bytes as on disk)
 * ```
 */
internal class RollbackWatermarkFile(
    private val file: Path,
    identity: DualKeyIdentity,
    random: SecureRandom = SecureRandom(),
) : AutoCloseable {
    private val aead: AtRestAead
    private val tagger: AtRestNameTagger
    private val aad: ByteArray =
        MAGIC + byteArrayOf(VERSION) +
            MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)

    init {
        val ikm = identity.secp256k1KeyPair.privateKey.bytes
        try {
            aead = AtRestAead(AtRestKeys.hkdf(ikm, AEAD_INFO), random)
            tagger = AtRestNameTagger(AtRestKeys.hkdf(ikm, NAME_TAG_INFO))
        } finally {
            ikm.fill(0)
        }
    }

    fun nameTag(relativePath: String): Long =
        ByteBuffer.wrap(tagger.tag(NAME_TAG_DOMAIN, relativePath.toByteArray(Charsets.UTF_8))).getLong()

    fun load(): WatermarkLoad {
        val directory = file.toAbsolutePath().parent
        if (Files.exists(directory, LinkOption.NOFOLLOW_LINKS) &&
            !Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)
        ) {
            return WatermarkLoad.NotRegular
        }
        if (Files.notExists(file, LinkOption.NOFOLLOW_LINKS)) return WatermarkLoad.Missing
        val bytes =
            try {
                val attributes = Files.readAttributes(file, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
                if (!attributes.isRegularFile) return WatermarkLoad.NotRegular
                AtRestFiles.readBounded(file, MAX_WATERMARK_BYTES) ?: return WatermarkLoad.Invalid
            } catch (_: IOException) {
                return WatermarkLoad.NotRegular
            }
        if (bytes.size <= MAGIC.size || !MAGIC.indices.all { bytes[it] == MAGIC[it] }) return WatermarkLoad.Invalid
        val version = bytes[MAGIC.size].toInt() and 0xFF
        if (version > VERSION) return WatermarkLoad.NewerFormat
        if (version != VERSION.toInt()) return WatermarkLoad.Invalid
        val plain = aead.open(bytes, HEADER_BYTES, aad) ?: return WatermarkLoad.Invalid
        val watermark =
            try {
                decode(plain)
            } catch (_: RuntimeException) {
                null
            }
        return watermark?.let { WatermarkLoad.Loaded(it) } ?: WatermarkLoad.Invalid
    }

    /** Renames a damaged file away; `false` if that was not possible. */
    fun moveAside(): Boolean = AtRestFiles.moveAside(file)

    @Throws(IOException::class)
    fun save(watermark: RollbackWatermark) {
        val content = aead.seal(MAGIC, VERSION, aad, encode(watermark))
        if (content.size > MAX_WATERMARK_BYTES) throw IOException("$WHAT file would exceed its size limit")
        AtRestFiles.ensureOwnerOnlyDirectory(file.toAbsolutePath().parent, WHAT)
        AtRestFiles.writeAtomically(file, content, WHAT)
    }

    override fun close() {
        aead.close()
        tagger.close()
    }

    override fun toString(): String = "RollbackWatermarkFile(REDACTED)"

    internal fun encode(watermark: RollbackWatermark): ByteArray {
        val size = FIXED_PLAIN_BYTES + watermark.entries.sumOf { ENTRY_HEADER_BYTES + it.ring.size * 8 }
        val buffer = ByteBuffer.allocate(size)
        buffer.put((if (watermark.cleanShutdown) FLAG_CLEAN else 0).toByte())
        buffer.putInt(watermark.maxTipSeen)
        buffer.putInt(watermark.confirmedHeight)
        buffer.putInt(watermark.pending.older)
        buffer.putInt(watermark.pending.missing)
        buffer.putInt(watermark.pending.reappeared)
        buffer.putInt(watermark.pending.categoryMask)
        buffer.putInt(watermark.entries.size)
        for (entry in watermark.entries) {
            buffer.put(entry.category.code.toByte())
            buffer.putLong(entry.nameTag)
            buffer.put(entry.status.ordinal.toByte())
            buffer.put(entry.ring.size.toByte())
            entry.ring.forEach { buffer.putLong(it) }
        }
        return buffer.array()
    }

    /** Strict: anything unexpected makes the whole file invalid (`null`, or a [RuntimeException] when truncated). */
    private fun decode(plain: ByteArray): RollbackWatermark? {
        val buffer = ByteBuffer.wrap(plain)
        val flags = buffer.get().toInt()
        if (flags != 0 && flags != FLAG_CLEAN) return null
        val maxTipSeen = buffer.getInt()
        val confirmedHeight = buffer.getInt()
        if (maxTipSeen !in -1..MAX_STORED_HEIGHT || confirmedHeight !in -1..MAX_STORED_HEIGHT) return null
        val pending = PendingFinding(buffer.getInt(), buffer.getInt(), buffer.getInt(), buffer.getInt())
        if (pending.older < 0 || pending.missing < 0 || pending.reappeared < 0) return null
        val count = buffer.getInt()
        if (count < 0 || count > buffer.remaining() / ENTRY_HEADER_BYTES) return null
        val entries = ArrayList<WatermarkEntry>(count)
        val seen = HashSet<Pair<IntegrityCategory, Long>>()
        val perStatus = HashMap<Pair<IntegrityCategory, EntryStatus>, Int>()
        repeat(count) {
            val category = IntegrityCategory.ofCode(buffer.get().toInt() and 0xFF) ?: return null
            val nameTag = buffer.getLong()
            val status = EntryStatus.entries.getOrNull(buffer.get().toInt()) ?: return null
            val size = buffer.get().toInt()
            if (size < 0 || size > category.ringSize) return null
            val ring = List(size) { buffer.getLong() }
            if (!seen.add(category to nameTag)) return null
            val cap = if (status == EntryStatus.PRESENT) category.maxEntries else category.maxGoneEntries
            if (perStatus.merge(category to status, 1, Int::plus)!! > cap) return null
            entries += WatermarkEntry(category, nameTag, status, ring)
        }
        if (buffer.hasRemaining()) return null
        return RollbackWatermark(flags == FLAG_CLEAN, maxTipSeen, confirmedHeight, pending, entries)
    }
}
