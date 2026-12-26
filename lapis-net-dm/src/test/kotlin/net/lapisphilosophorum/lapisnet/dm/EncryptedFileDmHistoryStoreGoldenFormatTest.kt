package net.lapisphilosophorum.lapisnet.dm

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import java.nio.file.Files
import java.nio.file.Path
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

private fun unhex(text: String) = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

private fun dump(directory: Path) =
    directory
        .listDirectoryEntries()
        .associate { it.name to hex(Files.readAllBytes(it)) }
        .toSortedMap()
        .entries
        .joinToString("\n") { "${it.key}=${it.value}" }

/** 2027-01-15T12:00:00Z */
private const val GOLDEN_NOW = 1_800_014_400L

/**
 * Pins the on-disk format of the DM history byte for byte. A change here means stored histories of existing nodes
 * can no longer be read. The version 1 constants were recorded BEFORE the at-rest primitives were moved to
 * `storage.atrest`; nothing writes version 1 any more, so for it the guarantee is that exactly these bytes are
 * still read and migrated without loss.
 */
class EncryptedFileDmHistoryStoreGoldenFormatTest :
    FunSpec({
        test("the version 1 bytes are still read, migrated without loss and the owner marker left as it is") {
            val identity = DualKeyIdentity.generate(CountingRandom(1))
            val peer = Secp256k1KeyPair.generate(CountingRandom(101)).publicKey
            val directory = Files.createTempDirectory("dm-golden").resolve("dm-history")
            Files.createDirectory(directory)
            val fixture = GOLDEN_V1.split("\n").associate { it.substringBefore('=') to unhex(it.substringAfter('=')) }
            fixture.forEach { (name, bytes) -> Files.write(directory.resolve(name), bytes) }
            val store = DmStore()
            val history = EncryptedFileDmHistoryStore.openAndRestore(directory, identity, store)

            val entry = store.historyFor(peer).single() as DmHistoryEntry.Outbound
            entry.content.body shouldBe "golden body"
            entry.epochSecond shouldBe 1_700_000_000L
            entry.deliveryState shouldBe DmDeliveryState.SENT
            entry.route shouldBe DmRoute.DIRECT
            history.close()

            val migrated = fixture.keys.single { it.endsWith(".dmh") }
            Files.readAllBytes(directory.resolve(migrated))[4] shouldBe 2.toByte()
            hex(Files.readAllBytes(directory.resolve("owner.bin"))) shouldBe hex(fixture.getValue("owner.bin"))
        }

        test("version 2 files and keys.bin are unchanged") {
            val identity = DualKeyIdentity.generate(CountingRandom(1))
            val peer = Secp256k1KeyPair.generate(CountingRandom(101)).publicKey
            val directory = Files.createTempDirectory("dm-golden").resolve("dm-history")
            val store = DmStore()
            val history =
                EncryptedFileDmHistoryStore(
                    directory,
                    identity,
                    random = CountingRandom(201),
                    wallClock = { GOLDEN_NOW },
                    monoClock = { 0L },
                )
            history.load()
            history.bind(store)
            history.awaitStartupTick()
            store.recordOutbound(peer, DmContent("golden body"), DmDeliveryState.SENT, epochSecond = 1_700_000_000)
            history.close()

            dump(directory) shouldBe GOLDEN_V2
        }
    })

private val GOLDEN_V1 =
    "b8164df954db5aab27c7f7dd8546e251f04bdb4f2d17e2f7d7e156013694034b.dmh=4c4e444801d5d6d7d8d9dadbdcd" +
        "ddedfe0e821f8593076fdfde49633d9f91f7e9b68e3e09ea2afddf14f23a34893b5d3992263c6063444d2145da43f49c" +
        "b9b54081251af5a9b9112c5a1d7d6fca2824c61710fbeb8d11df01b878ba3b2088c57ce54ba41d3a5efb1\n" +
        "owner.bin=4c4e444f01c9cacbcccdcecfd0d1d2d3d448cc2058442187c584878328708b08ec2a86706747b4b500bdc8" +
        "0d3fb1ed8960"

private val GOLDEN_V2 =
    "b8164df954db5aab27c7f7dd8546e251f04bdb4f2d17e2f7d7e156013694034b.dmh=4c4e4448020001c9cacbcccdcecfd0d" +
        "1d2d3d4d5d6d7d8000000571112131415161718191a1b1cf7cb740a2620cce84207fe29012d95f6c023ed735bbfeebb1fa46" +
        "e2233a6f2c8e7e75a46ab07f59c1b84c6333b7e3aebbb346be9d8b7eb0bc2452c6aa588c55be7cc299253fb23d858b640e60" +
        "19b4f264dfdfc7494dcc2" +
        "\n" +
        "keys.bin=4c4e444b01f9fafbfcfdfeff0001020304699c5960796c59d1de894548cd06fc0a11ea5c5a86192131d595aa448" +
        "dda3e6b179c22e52466057d0720c64e6e5ea3d70e3a0398e2adfdd42b954d528357a18cb9bcb65d3d99fa6d4f2a541df9f34" +
        "ff7c0651ec483aaae1962981cb094d339a0242788460868c717fa3226c0d6d0bee315bd44070088dccdecf98178e459e595c" +
        "cdd" +
        "\n" +
        "owner.bin=4c4e444f0105060708090a0b0c0d0e0f1038882b1eb8697055e5d29c2cda4eeee439d7a556642164ffe3f5b06e" +
        "4efa9f8d"
