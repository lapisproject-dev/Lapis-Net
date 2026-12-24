package net.lapisphilosophorum.lapisnet.storage.atrest

import io.ipfs.cid.Cid
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import org.peergos.blockstore.FileBlockstore
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.SecureRandom

/** Deterministic "randomness": a running counter, so keys and nonces are reproducible. Tests only. */
internal class CountingRandom(
    private var next: Int,
) : SecureRandom() {
    override fun nextBytes(bytes: ByteArray) {
        for (i in bytes.indices) bytes[i] = (next++).toByte()
    }
}

internal fun newBlockstoreRoot(): Path = Files.createTempDirectory("blockstore-at-rest")

/** The file of [cid] below [root], the layout of Nabu's `FileBlockstore` that the encrypting store keeps. */
internal fun blockFile(
    root: Path,
    cid: Cid,
): Path = root.resolve("blocks").resolve(FileBlockstore(root).getFilePath(cid))

internal fun encryptedStore(
    root: Path,
    identity: DualKeyIdentity,
    kind: BlockstoreKind = BlockstoreKind.SERVED,
    maxBlockBytes: Int = EncryptedFileBlockstore.MAX_BLOCK_FILE_BYTES,
    random: SecureRandom = SecureRandom(),
): EncryptedFileBlockstore = EncryptedFileBlockstore(root, kind, identity, random, maxBlockBytes)

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

internal fun containsSubsequence(
    haystack: ByteArray,
    needle: ByteArray,
): Boolean {
    if (needle.isEmpty()) return true
    outer@ for (i in 0..haystack.size - needle.size) {
        for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
        return true
    }
    return false
}
