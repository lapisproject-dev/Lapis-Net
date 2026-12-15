package net.lapisphilosophorum.lapisnet.dm

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import java.nio.ByteBuffer

private fun newKey() = Secp256k1KeyPair.generate().publicKey

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

class DmAcceptedContactsFileCodecTest :
    FunSpec({
        test("round trip keeps the order") {
            val peers = List(5) { newKey() }
            val plain = DmAcceptedContactsFileCodec.encodePlain(peers)
            plain.size shouldBe 4 + 5 * 33
            DmAcceptedContactsFileCodec.decodePlain(plain, 10) shouldBe peers
        }

        test("the empty set round-trips") {
            DmAcceptedContactsFileCodec.decodePlain(DmAcceptedContactsFileCodec.encodePlain(emptyList()), 10) shouldBe
                emptyList()
        }

        test("a count that does not match the length is rejected, too long and too short") {
            val plain = DmAcceptedContactsFileCodec.encodePlain(listOf(newKey(), newKey()))
            shouldThrow<MalformedDmAcceptedContactsException> {
                DmAcceptedContactsFileCodec.decodePlain(plain + byteArrayOf(0), 10)
            }
            shouldThrow<MalformedDmAcceptedContactsException> {
                DmAcceptedContactsFileCodec.decodePlain(plain.copyOf(plain.size - 1), 10)
            }
            shouldThrow<MalformedDmAcceptedContactsException> {
                DmAcceptedContactsFileCodec.decodePlain(byteArrayOf(0, 0), 10)
            }
        }

        test("a duplicate key is rejected") {
            val key = newKey()
            val plain = DmAcceptedContactsFileCodec.encodePlain(listOf(key, key))
            shouldThrow<MalformedDmAcceptedContactsException> { DmAcceptedContactsFileCodec.decodePlain(plain, 10) }
        }

        test("a 33-byte value that is no curve point is rejected, and the message holds no key material") {
            val bogus = ByteArray(33) { 7 }.also { it[0] = 0x05 }
            val plain =
                ByteBuffer
                    .allocate(4 + 33)
                    .putInt(1)
                    .put(bogus)
                    .array()
            val error =
                shouldThrow<MalformedDmAcceptedContactsException> {
                    DmAcceptedContactsFileCodec.decodePlain(plain, 10)
                }
            error.message!! shouldNotContain hex(bogus)
        }

        test("more entries than the cap are rejected, a negative count as well") {
            val plain = DmAcceptedContactsFileCodec.encodePlain(List(3) { newKey() })
            shouldThrow<MalformedDmAcceptedContactsException> { DmAcceptedContactsFileCodec.decodePlain(plain, 2) }
            val negative = ByteBuffer.allocate(4).putInt(-1).array()
            shouldThrow<MalformedDmAcceptedContactsException> { DmAcceptedContactsFileCodec.decodePlain(negative, 2) }
        }
    })
