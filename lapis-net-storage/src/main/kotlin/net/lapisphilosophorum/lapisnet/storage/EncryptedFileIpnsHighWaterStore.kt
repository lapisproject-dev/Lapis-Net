package net.lapisphilosophorum.lapisnet.storage

import io.github.oshai.kotlinlogging.KotlinLogging
import io.libp2p.core.PeerId
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private val logger = KotlinLogging.logger {}

private val MAGIC = "LNHW".toByteArray(Charsets.US_ASCII)
private const val VERSION: Byte = 1
private const val NONCE_BYTES = 12
private const val GCM_TAG_BYTES = 16
private const val HEADER_BYTES = 4 + 1 + NONCE_BYTES
private const val KEY_BYTES = 32
private const val NAME_TAG_BYTES = 32
private const val SLOT_BYTES = NAME_TAG_BYTES + 8 + 8
private const val COUNT_BYTES = 2
private const val MAX_FILE_BYTES = 16 * 1024
private val AEAD_INFO = "LapisNet:ipns-high-water:aead:v1".toByteArray(Charsets.US_ASCII)
private val NAME_TAG_INFO = "LapisNet:ipns-high-water:name-tag:v1".toByteArray(Charsets.US_ASCII)
private val NAME_TAG_DOMAIN = "LapisNet:ipns-hw-tag:v1".toByteArray(Charsets.US_ASCII)

/**
 * Wave Q18-E: the high-water marks on disk (`onion/ipns-high-water.bin`), encrypted and of constant size:
 *
 * ```
 * "LNHW"(4) | version=1(1) | nonce(12) | AES-256-GCM(plaintext) + tag(16)
 * AAD       = "LNHW" | version | SHA-256(identity secp256k1 public key)
 * plaintext = count(u16) | capacity x slot,  slot = nameTag(32) | sequence(i64) | notValidAfterEpochSecond(i64)
 * AES key   = HKDF-SHA256(identity secp256k1 private key, salt empty, "LapisNet:ipns-high-water:aead:v1")
 * tag key   = HKDF-SHA256(same ikm, salt empty, "LapisNet:ipns-high-water:name-tag:v1")
 * nameTag   = HMAC-SHA256(tag key, "LapisNet:ipns-hw-tag:v1" | peer id bytes)
 * ```
 * Unused slots are zero, so with the default capacity the file is always 12,323 bytes. A fresh nonce for every write,
 * atomic replace (temp file `0600`, fsync, atomic move, directory `0700` when created here).
 *
 * The file is NOT protected against somebody who can read the identity key (it lives next to it): they can decrypt it
 * and test candidate names. Deleting it or restoring an older copy weakens the protection; this store does not detect
 * that itself (`RollbackWatermarkService` warns about some of these cases, see its limits).
 */
class EncryptedFileIpnsHighWaterStore(
    private val file: Path,
    identity: DualKeyIdentity,
    private val capacity: Int = RemoteIpnsHighWater.DEFAULT_CAPACITY,
    private val random: SecureRandom = SecureRandom(),
    private val clock: Clock = Clock.systemUTC(),
    limits: DhtLimits = DhtLimits(),
) : IpnsHighWaterStore {
    /** The longest a persisted expiry may lie ahead: what a record that validated with [limits] can carry. */
    private val maxAhead: Duration = limits.maxRecordValidity.plus(limits.maxClockSkew)

    init {
        require(capacity in 1..RemoteIpnsHighWater.DEFAULT_CAPACITY) {
            "capacity must be in 1..${RemoteIpnsHighWater.DEFAULT_CAPACITY}"
        }
    }

    private val aeadKey: ByteArray
    private val tagKey: ByteArray
    private val aad: ByteArray =
        MAGIC + byteArrayOf(VERSION) +
            MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)
    private val plainBytes = COUNT_BYTES + capacity * SLOT_BYTES
    private val fileBytes = HEADER_BYTES + plainBytes + GCM_TAG_BYTES

    private var closed = false

    /** `null` until [load] ran; `false` for a foreign file, which is then never written. */
    private var writable: Boolean? = null

    init {
        val ikm = identity.secp256k1KeyPair.privateKey.bytes
        try {
            aeadKey = hkdf(ikm, AEAD_INFO)
            tagKey = hkdf(ikm, NAME_TAG_INFO)
        } finally {
            ikm.fill(0)
        }
    }

    @Synchronized
    override fun tagFor(publisher: PeerId): IpnsNameTag {
        check(!closed) { "the store is closed" }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(tagKey, "HmacSHA256"))
        mac.update(NAME_TAG_DOMAIN)
        return IpnsNameTag(mac.doFinal(publisher.bytes))
    }

    @Synchronized
    override fun load(): IpnsHighWaterLoad {
        if (closed) return IpnsHighWaterLoad.Missing
        val result =
            try {
                read()
            } catch (e: IOException) {
                // unreadable: what we can not read we do not overwrite
                logger.warn { "IPNS high-water file could not be read (${e.javaClass.simpleName})" }
                IpnsHighWaterLoad.Foreign
            } catch (e: RuntimeException) {
                logger.warn { "IPNS high-water file could not be decoded (${e.javaClass.simpleName})" }
                IpnsHighWaterLoad.Invalid
            }
        writable = result != IpnsHighWaterLoad.Foreign
        return result
    }

    private fun read(): IpnsHighWaterLoad {
        if (Files.notExists(file, LinkOption.NOFOLLOW_LINKS)) {
            runCatching { Files.deleteIfExists(temporaryFile()) }
            return IpnsHighWaterLoad.Missing
        }
        val attributes = Files.readAttributes(file, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        if (!attributes.isRegularFile || attributes.size() > MAX_FILE_BYTES) return IpnsHighWaterLoad.Foreign
        val bytes = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(MAX_FILE_BYTES + 1) }
        if (bytes.size > MAX_FILE_BYTES) return IpnsHighWaterLoad.Foreign
        if (bytes.size < MAGIC.size + 1 || !bytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
            return IpnsHighWaterLoad.Invalid
        }
        if (bytes[MAGIC.size] != VERSION) return IpnsHighWaterLoad.Foreign
        if (bytes.size != fileBytes) return IpnsHighWaterLoad.Invalid
        val nonce = bytes.copyOfRange(MAGIC.size + 1, HEADER_BYTES)
        val plain =
            try {
                cipher(Cipher.DECRYPT_MODE, nonce).doFinal(bytes, HEADER_BYTES, bytes.size - HEADER_BYTES)
            } catch (_: GeneralSecurityException) {
                return IpnsHighWaterLoad.Invalid
            }
        try {
            return decode(plain)
        } finally {
            plain.fill(0)
        }
    }

    /**
     * A count above the capacity, a zero or duplicate tag, a negative sequence or a non-zero unused slot make the whole
     * file invalid; an entry with an implausible expiry is dropped alone.
     */
    private fun decode(plain: ByteArray): IpnsHighWaterLoad {
        if (plain.size != plainBytes) return IpnsHighWaterLoad.Invalid
        val buffer = ByteBuffer.wrap(plain)
        val count = buffer.getShort().toInt() and 0xFFFF
        if (count > capacity) return IpnsHighWaterLoad.Invalid
        val latest = clock.instant().plus(maxAhead).epochSecond
        val seen = HashSet<IpnsNameTag>()
        val marks = ArrayList<IpnsMark>(count)
        repeat(count) {
            val tagBytes = ByteArray(NAME_TAG_BYTES).also { buffer.get(it) }
            val sequence = buffer.getLong()
            val notValidAfter = buffer.getLong()
            if (tagBytes.all { it == 0.toByte() } || sequence < 0) return IpnsHighWaterLoad.Invalid
            val tag = IpnsNameTag(tagBytes)
            if (!seen.add(tag)) return IpnsHighWaterLoad.Invalid
            if (notValidAfter in 0..latest) marks += IpnsMark(tag, sequence, notValidAfter)
        }
        while (buffer.hasRemaining()) {
            if (buffer.get() != 0.toByte()) return IpnsHighWaterLoad.Invalid
        }
        return IpnsHighWaterLoad.Loaded(marks)
    }

    @Synchronized
    @Throws(IOException::class)
    override fun save(marks: List<IpnsMark>) {
        // after close the keys are zeroised: writing would replace the file with undecryptable content
        if (closed) return
        if (writable == null) load()
        if (writable != true) return
        val kept = marks.takeLast(capacity)
        val plain = ByteArray(plainBytes)
        try {
            val buffer = ByteBuffer.wrap(plain)
            buffer.putShort(kept.size.toShort())
            for (mark in kept) {
                buffer.put(mark.tag.bytes)
                buffer.putLong(mark.sequence)
                buffer.putLong(mark.notValidAfterEpochSecond)
            }
            writeAtomically(seal(plain))
        } finally {
            plain.fill(0)
        }
    }

    /** The complete file content for [plain], with a fresh nonce. Internal so that tests can craft content. */
    @Synchronized
    internal fun seal(plain: ByteArray): ByteArray {
        check(!closed) { "the store is closed" }
        val nonce = ByteArray(NONCE_BYTES).also(random::nextBytes)
        return MAGIC + byteArrayOf(VERSION) + nonce + cipher(Cipher.ENCRYPT_MODE, nonce).doFinal(plain)
    }

    @Synchronized
    override fun close() {
        closed = true
        aeadKey.fill(0)
        tagKey.fill(0)
    }

    override fun toString(): String = "EncryptedFileIpnsHighWaterStore(capacity=$capacity)"

    private fun cipher(
        mode: Int,
        nonce: ByteArray,
    ): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").also {
            it.init(mode, SecretKeySpec(aeadKey, "AES"), GCMParameterSpec(GCM_TAG_BYTES * 8, nonce))
            it.updateAAD(aad)
        }

    private fun temporaryFile(): Path = file.resolveSibling(file.fileName.toString() + ".tmp")

    private fun writeAtomically(content: ByteArray) {
        val tmp = temporaryFile()
        try {
            val parent = file.toAbsolutePath().parent
            if (parent != null && !Files.exists(parent)) {
                Files.createDirectories(parent)
                runCatching { Files.setPosixFilePermissions(parent, PosixFilePermissions.fromString("rwx------")) }
            }
            Files.deleteIfExists(tmp)
            val options = setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
            val posix = "posix" in tmp.fileSystem.supportedFileAttributeViews()
            val channel =
                if (posix) {
                    val ownerOnly = PosixFilePermissions.fromString("rw-------")
                    FileChannel.open(tmp, options, PosixFilePermissions.asFileAttribute(ownerOnly))
                } else {
                    FileChannel.open(tmp, options)
                }
            channel.use {
                val buffer = ByteBuffer.wrap(content)
                while (buffer.hasRemaining()) it.write(buffer)
                it.force(true)
            }
            try {
                Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING)
            }
            if (posix) {
                runCatching { Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------")) }
            }
            // best effort: makes the rename itself durable where the platform allows opening a directory
            if (parent != null) {
                runCatching { FileChannel.open(parent, StandardOpenOption.READ).use { it.force(true) } }
            }
        } catch (e: IOException) {
            runCatching { Files.deleteIfExists(tmp) }
            // no cause: its message would carry the path
            throw IOException("IPNS high-water file could not be written (${e.javaClass.simpleName})")
        }
    }

    private companion object {
        fun hkdf(
            ikm: ByteArray,
            info: ByteArray,
        ): ByteArray {
            val generator = HKDFBytesGenerator(SHA256Digest())
            generator.init(HKDFParameters(ikm, ByteArray(0), info))
            return ByteArray(KEY_BYTES).also { generator.generateBytes(it, 0, KEY_BYTES) }
        }
    }
}
