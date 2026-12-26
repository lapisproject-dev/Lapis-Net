package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListEntry
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListFileCodec
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockState
import net.lapisphilosophorum.lapisnet.browser.blocklist.MalformedBlockListException
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import java.nio.ByteBuffer

private fun key() = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

private fun plain(
    version: Int = 1,
    count: Int = 1,
    keyBytes: ByteArray = key().bytes,
    state: Int = 1,
    since: Long = 5,
): ByteArray =
    ByteBuffer
        .allocate(3 + 42)
        .put(version.toByte())
        .putShort(count.toShort())
        .put(keyBytes)
        .put(state.toByte())
        .putLong(since)
        .array()

class BlockListFileCodecTest :
    FunSpec({
        test("entries survive a round trip, also 1000 of them") {
            val entries =
                List(1000) {
                    BlockListEntry(key(), if (it % 2 == 0) BlockState.MUTE else BlockState.BLOCK, it.toLong())
                }
            val encoded = BlockListFileCodec.encodePlain(entries)
            encoded.size shouldBe 3 + 1000 * 42
            BlockListFileCodec.decodePlain(encoded).map { Triple(it.publicKey, it.state, it.sinceEpochSecond) } shouldBe
                entries.map { Triple(it.publicKey, it.state, it.sinceEpochSecond) }
            BlockListFileCodec.decodePlain(BlockListFileCodec.encodePlain(emptyList())).size shouldBe 0
        }

        test("every deviation is refused and no message carries a key") {
            val one = key()
            val twice = BlockListEntry(one, BlockState.MUTE, 1)
            val tooMany = List(1001) { BlockListEntry(key(), BlockState.MUTE, 1) }
            val bad =
                listOf(
                    ByteArray(2),
                    plain(version = 2),
                    plain(count = 2),
                    plain(count = 0),
                    plain(keyBytes = ByteArray(33) { 7 }),
                    plain(state = 0),
                    plain(state = 3),
                    plain(since = -1),
                    plain() + 0,
                    plain().copyOf(20),
                    BlockListFileCodec.encodePlain(listOf(twice, twice)),
                    BlockListFileCodec.encodePlain(tooMany),
                )
            for (bytes in bad) {
                val error = shouldThrow<MalformedBlockListException> { BlockListFileCodec.decodePlain(bytes) }
                (error.message!!.length < 40) shouldBe true
            }
            BlockListFileCodec.decodePlain(plain()).size shouldBe 1
        }
    })
