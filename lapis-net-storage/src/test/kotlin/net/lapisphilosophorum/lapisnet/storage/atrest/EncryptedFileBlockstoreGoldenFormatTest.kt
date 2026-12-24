package net.lapisphilosophorum.lapisnet.storage.atrest

import io.ipfs.cid.Cid
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import java.nio.file.Files
import kotlin.io.path.relativeTo

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

/**
 * Pins the on-disk format of the encrypting blockstore byte for byte: a change here means that the blocks of existing
 * nodes can no longer be read.
 */
class EncryptedFileBlockstoreGoldenFormatTest :
    FunSpec({
        test("owner marker, file name and file bytes are fixed") {
            val identity = DualKeyIdentity.generate(CountingRandom(1))
            val root = newBlockstoreRoot()
            encryptedStore(root, identity, BlockstoreKind.SERVED, random = CountingRandom(201)).use { store ->
                store.put("golden block".toByteArray(), Cid.Codec.Raw).get()
            }
            val files =
                Files.walk(root).use { stream ->
                    stream
                        .filter { Files.isRegularFile(it) }
                        .toList()
                        .associate { it.relativeTo(root).toString() to hex(Files.readAllBytes(it)) }
                }
            files.toSortedMap().entries.joinToString("\n") { "${it.key}=${it.value}" } shouldBe GOLDEN
        }
    })

private val GOLDEN =
    "blocks-owner.bin=4c4e424f01c9cacbcccdcecfd0d1d2d3d4552c87562bf6af141805c28d22be4bc64d71f16" +
        "200caf8efea5cbfa3bd7fdfca" +
        "\n" +
        "blocks/ER/AFKREICVGT5X3YCJEDWXX4BAAFT74ND4RSYVOK3PVUZM6BLLPAABNZ2ERU.data=4c4e424b01d5d6d7" +
        "d8d9dadbdcdddedfe0af9d58e74aa1e2f8a5e7ebde4475f17b4943053de18ee0f031984789"
