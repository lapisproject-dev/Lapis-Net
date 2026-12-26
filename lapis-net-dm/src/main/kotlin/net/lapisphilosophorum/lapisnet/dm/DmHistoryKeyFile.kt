package net.lapisphilosophorum.lapisnet.dm

import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestAead
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestFiles
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestKeys
import java.io.IOException
import java.nio.BufferUnderflowException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Collections
import java.util.SortedMap
import java.util.TreeMap

internal const val KEY_ID_BYTES = 16
internal const val MONTH_KEY_BYTES = 32
internal const val MAX_MONTH_KEYS = 1200
internal const val MAX_KEYS_FILE_BYTES = 128 * 1024
internal const val KEYS_FILE_NAME = "keys.bin"
internal const val KEYS_TEMPORARY_NAME = "keys.bin.tmp"

private val KEYS_MAGIC = "LNDK".toByteArray(Charsets.US_ASCII)
private const val KEYS_VERSION: Byte = 1
private val KEK_INFO = "LapisNet:dm-history:keywrap:v1".toByteArray(Charsets.US_ASCII)

/** The key of one month. [keyId] is the random name the conversation files know it by. */
internal class DmHistoryMonthKey(
    val keyId: ByteArray,
    val key: ByteArray,
) {
    override fun toString(): String = "DmHistoryMonthKey(REDACTED)"
}

/**
 * The content of `keys.bin`. Immutable; the copy functions share the key arrays. [live] are the months that can
 * still be read (all after [destroyedThrough]), [destroyed] the key ids of the deleted ones.
 */
internal data class DmHistoryKeyState(
    val guard: GuardState,
    val destroyedThrough: Int = -1,
    val migrationMonth: Int = -1,
    /** The retention used last, `0` = never. */
    val lastRetentionDays: Int = 0,
    val deferUntil: Long = -1,
    val deferFromRetentionDays: Int = 0,
    val noticeAcknowledged: Boolean = false,
    val live: SortedMap<Int, DmHistoryMonthKey> = Collections.emptySortedMap(),
    val destroyed: SortedMap<Int, ByteArray> = Collections.emptySortedMap(),
) {
    fun withKey(
        month: Int,
        key: DmHistoryMonthKey,
    ): DmHistoryKeyState {
        require(month > destroyedThrough) { "the month was already destroyed" }
        require(month !in live) { "the month already has a key" }
        check(live.size < MAX_MONTH_KEYS) { "too many month keys" }
        return copy(live = TreeMap(live).also { it[month] = key })
    }

    /** Without the keys of [month] and everything before it; their ids are remembered. */
    fun destroyThrough(month: Int): DmHistoryKeyState {
        val remaining = TreeMap(live)
        val gone = TreeMap(destroyed)
        val expired = remaining.headMap(month + 1)
        expired.forEach { (m, key) -> gone[m] = key.keyId }
        expired.clear()
        while (gone.size > MAX_MONTH_KEYS) gone.remove(gone.firstKey())
        return copy(destroyedThrough = maxOf(destroyedThrough, month), live = remaining, destroyed = gone)
    }

    fun zeroize() = live.values.forEach { it.key.fill(0) }

    override fun toString(): String = "DmHistoryKeyState(REDACTED)"
}

internal sealed interface KeyFileLoad {
    data object Missing : KeyFileLoad

    class Loaded(
        val state: DmHistoryKeyState,
    ) : KeyFileLoad

    data object Invalid : KeyFileLoad

    data object NewerFormat : KeyFileLoad

    data object NotRegular : KeyFileLoad

    class Unreadable(
        val cause: String,
    ) : KeyFileLoad
}

/**
 * `keys.bin` of the DM history: the random month keys, wrapped under a key derived from the identity.
 *
 * ```
 * "LNDK" | 1 | nonce(12) | AES-256-GCM(plain) + tag(16)    AAD = "LNDK" | 1 | SHA-256(own secp256k1 public key)
 * KEK = HKDF-SHA256(identity secp256k1 private key, salt empty, "LapisNet:dm-history:keywrap:v1")
 * plain (big-endian):
 *   destroyedThrough i32 (-1 = none) | highWater i64 | migrationMonth i32 (-1) | lastRetentionDays i32 (0 = never)
 *   deferUntil i64 (-1) | deferFromRetentionDays i32
 *   pause u8 | pauseStartWall i64 | pauseLastWall i64 | pauseUptimeSeconds i64 | noticeAcknowledged u8
 *   liveCount u16 | (month i32 | keyId(16) | key(32))*        strictly increasing, all > destroyedThrough
 *   destroyedCount u16 | (month i32 | keyId(16))*             strictly increasing, all <= destroyedThrough
 * ```
 *
 * A key removed from this file cannot be restored from the identity. A copy of an older file brings it back.
 */
internal class DmHistoryKeyFile(
    private val directory: Path,
    identity: DualKeyIdentity,
    random: SecureRandom,
) : AutoCloseable {
    private val file = directory.resolve(KEYS_FILE_NAME)
    private val aead: AtRestAead
    private val aad: ByteArray

    init {
        val ikm = identity.secp256k1KeyPair.privateKey.bytes
        try {
            aead = AtRestAead(AtRestKeys.hkdf(ikm, KEK_INFO), random)
        } finally {
            ikm.fill(0)
        }
        aad =
            KEYS_MAGIC + byteArrayOf(KEYS_VERSION) +
            MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)
    }

    fun load(): KeyFileLoad =
        try {
            val attributes = Files.readAttributes(file, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            when {
                !attributes.isRegularFile -> KeyFileLoad.NotRegular
                attributes.size() > MAX_KEYS_FILE_BYTES -> KeyFileLoad.Invalid
                else -> AtRestFiles.readBounded(file, MAX_KEYS_FILE_BYTES)?.let(::parse) ?: KeyFileLoad.Invalid
            }
        } catch (_: NoSuchFileException) {
            KeyFileLoad.Missing
        } catch (e: IOException) {
            KeyFileLoad.Unreadable(e.javaClass.simpleName)
        }

    private fun parse(bytes: ByteArray): KeyFileLoad {
        if (bytes.size <= KEYS_MAGIC.size || !KEYS_MAGIC.indices.all { bytes[it] == KEYS_MAGIC[it] }) {
            return KeyFileLoad.Invalid
        }
        if (bytes[KEYS_MAGIC.size] != KEYS_VERSION) return KeyFileLoad.NewerFormat
        val plain =
            aead.open(bytes, KEYS_MAGIC.size + 1 + AtRestAead.NONCE_LENGTH, aad) ?: return KeyFileLoad.Invalid
        return try {
            decode(plain)?.let { KeyFileLoad.Loaded(it) } ?: KeyFileLoad.Invalid
        } finally {
            plain.fill(0)
        }
    }

    /** @throws IOException without a path. */
    fun save(state: DmHistoryKeyState) {
        AtRestFiles.ensureOwnerOnlyDirectory(directory, "DM history")
        val plain = encode(state)
        try {
            AtRestFiles.writeAtomically(file, aead.seal(KEYS_MAGIC, KEYS_VERSION, aad, plain), "DM history key")
        } finally {
            plain.fill(0)
        }
    }

    fun moveAside(): Boolean = AtRestFiles.moveAside(file, maxSlots = 8)

    override fun close() = aead.close()

    override fun toString(): String = "DmHistoryKeyFile(REDACTED)"

    private fun encode(state: DmHistoryKeyState): ByteArray {
        val size =
            FIXED_BYTES + state.live.size * LIVE_BYTES + state.destroyed.size * DESTROYED_BYTES
        val buffer = ByteBuffer.allocate(size)
        buffer.putInt(state.destroyedThrough)
        buffer.putLong(state.guard.highWater)
        buffer.putInt(state.migrationMonth)
        buffer.putInt(state.lastRetentionDays)
        buffer.putLong(state.deferUntil)
        buffer.putInt(state.deferFromRetentionDays)
        buffer.put(if (state.guard.paused) 1 else 0)
        buffer.putLong(state.guard.pauseStartWall)
        buffer.putLong(state.guard.pauseLastWall)
        buffer.putLong(state.guard.pauseUptimeSeconds)
        buffer.put(if (state.noticeAcknowledged) 1 else 0)
        buffer.putShort(state.live.size.toShort())
        state.live.forEach { (month, key) ->
            buffer.putInt(month)
            buffer.put(key.keyId)
            buffer.put(key.key)
        }
        buffer.putShort(state.destroyed.size.toShort())
        state.destroyed.forEach { (month, keyId) ->
            buffer.putInt(month)
            buffer.put(keyId)
        }
        return buffer.array()
    }

    private fun decode(plain: ByteArray): DmHistoryKeyState? {
        val live = TreeMap<Int, DmHistoryMonthKey>()
        var complete = false
        return try {
            val buffer = ByteBuffer.wrap(plain)
            val destroyedThrough = buffer.getInt()
            val highWater = buffer.getLong()
            val migrationMonth = buffer.getInt()
            val lastDays = buffer.getInt()
            val deferUntil = buffer.getLong()
            val deferFrom = buffer.getInt()
            val paused = buffer.get().toInt()
            val pauseStart = buffer.getLong()
            val pauseLast = buffer.getLong()
            val pauseUptime = buffer.getLong()
            val acknowledged = buffer.get().toInt()
            if (destroyedThrough != -1 && !isMonth(destroyedThrough)) return null
            if (migrationMonth != -1 && !isMonth(migrationMonth)) return null
            if (highWater < 0 || pauseUptime < 0 || deferUntil < -1) return null
            if (!isDays(lastDays) || (deferUntil >= 0 && !isDays(deferFrom))) return null
            if (paused !in 0..1 || acknowledged !in 0..1) return null
            val keyIds = HashSet<String>()
            val liveCount = buffer.getShort().toInt() and 0xFFFF
            if (liveCount > MAX_MONTH_KEYS) return null
            var previous = destroyedThrough
            repeat(liveCount) {
                val month = buffer.getInt()
                if (!isMonth(month) || month <= previous) return null
                previous = month
                val keyId = ByteArray(KEY_ID_BYTES).also { buffer.get(it) }
                val key = ByteArray(MONTH_KEY_BYTES).also { buffer.get(it) }
                live[month] = DmHistoryMonthKey(keyId, key)
                if (!keyIds.add(keyId.contentToString())) return null
            }
            val destroyedCount = buffer.getShort().toInt() and 0xFFFF
            if (destroyedCount > MAX_MONTH_KEYS) return null
            val destroyed = TreeMap<Int, ByteArray>()
            var last = -1
            repeat(destroyedCount) {
                val month = buffer.getInt()
                if (!isMonth(month) || month <= last || month > destroyedThrough) return null
                last = month
                val keyId = ByteArray(KEY_ID_BYTES).also { buffer.get(it) }
                destroyed[month] = keyId
                if (!keyIds.add(keyId.contentToString())) return null
            }
            if (buffer.hasRemaining()) return null
            complete = true
            DmHistoryKeyState(
                guard = GuardState(highWater, paused == 1, pauseStart, pauseLast, pauseUptime),
                destroyedThrough = destroyedThrough,
                migrationMonth = migrationMonth,
                lastRetentionDays = lastDays,
                deferUntil = deferUntil,
                deferFromRetentionDays = deferFrom,
                noticeAcknowledged = acknowledged == 1,
                live = live,
                destroyed = destroyed,
            )
        } catch (_: BufferUnderflowException) {
            null
        } finally {
            if (!complete) live.values.forEach { it.key.fill(0) }
        }
    }

    private fun isMonth(value: Int) = value in DmHistoryMonth.MIN_INDEX..DmHistoryMonth.MAX_INDEX

    private fun isDays(value: Int) = value == 0 || value in DmHistoryRetention.MIN_DAYS..DmHistoryRetention.MAX_DAYS

    private companion object {
        const val FIXED_BYTES = 4 + 8 + 4 + 4 + 8 + 4 + 1 + 8 + 8 + 8 + 1 + 2 + 2
        const val LIVE_BYTES = 4 + KEY_ID_BYTES + MONTH_KEY_BYTES
        const val DESTROYED_BYTES = 4 + KEY_ID_BYTES
    }
}
