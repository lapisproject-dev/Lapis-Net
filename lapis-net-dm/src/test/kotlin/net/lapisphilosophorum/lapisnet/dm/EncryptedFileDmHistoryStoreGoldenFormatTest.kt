package net.lapisphilosophorum.lapisnet.dm

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import java.nio.file.Files
import java.security.SecureRandom
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name

/** Deterministic "randomness": a running counter, so keys and nonces are reproducible. Tests only. */
private class CountingRandom(
    private var next: Int,
) : SecureRandom() {
    override fun nextBytes(bytes: ByteArray) {
        for (i in bytes.indices) bytes[i] = (next++).toByte()
    }
}

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

/**
 * Pins the on-disk format of the DM history byte for byte. The constants were recorded from the implementation
 * BEFORE the at-rest primitives were moved to `storage.atrest`; a change here means stored histories of existing
 * nodes can no longer be read.
 */
class EncryptedFileDmHistoryStoreGoldenFormatTest :
    FunSpec({
        test("owner marker, file name and file bytes are unchanged") {
            val identity = DualKeyIdentity.generate(CountingRandom(1))
            val peer = Secp256k1KeyPair.generate(CountingRandom(101)).publicKey
            val directory = Files.createTempDirectory("dm-golden").resolve("dm-history")
            val store = DmStore()
            val history = EncryptedFileDmHistoryStore(directory, identity, random = CountingRandom(201))
            history.load()
            history.bind(store)
            store.recordOutbound(peer, DmContent("golden body"), DmDeliveryState.SENT, epochSecond = 1_700_000_000)
            history.close()

            val files = directory.listDirectoryEntries().associate { it.name to hex(Files.readAllBytes(it)) }
            files.toSortedMap().entries.joinToString("\n") { "${it.key}=${it.value}" } shouldBe GOLDEN
        }
    })

private val GOLDEN =
    "b8164df954db5aab27c7f7dd8546e251f04bdb4f2d17e2f7d7e156013694034b.dmh=4c4e444801d5d6d7d8d9dadbdcd" +
        "ddedfe0e821f8593076fdfde49633d9f91f7e9b68e3e09ea2afddf14f23a34893b5d3992263c6063444d2145da43f49c" +
        "b9b54081251af5a9b9112c5a1d7d6fca2824c61710fbeb8d11df01b878ba3b2088c57ce54ba41d3a5efb1\n" +
        "owner.bin=4c4e444f01c9cacbcccdcecfd0d1d2d3d448cc2058442187c584878328708b08ec2a86706747b4b500bdc8" +
        "0d3fb1ed8960"
