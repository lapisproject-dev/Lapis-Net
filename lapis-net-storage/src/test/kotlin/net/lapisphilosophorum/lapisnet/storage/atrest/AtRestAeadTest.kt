package net.lapisphilosophorum.lapisnet.storage.atrest

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import java.security.SecureRandom

private val magic = "TEST".toByteArray()
private val aad = "aad".toByteArray()
private const val HEADER = 4 + 1 + AtRestAead.NONCE_LENGTH

private fun aead(info: String = "one") =
    AtRestAead(AtRestKeys.hkdf(ByteArray(32) { 7 }, info.toByteArray()), SecureRandom())

class AtRestAeadTest :
    FunSpec({
        test("a sealed file round-trips, with a fresh nonce every time") {
            val plain = "content".toByteArray()
            val cipher = aead()
            val first = cipher.seal(magic, 1, aad, plain)
            val second = cipher.seal(magic, 1, aad, plain)
            first.size shouldBe magic.size + 1 + AtRestAead.OVERHEAD_BYTES + plain.size
            first.copyOf(4).contentEquals(magic) shouldBe true
            first.contentEquals(second) shouldBe false
            cipher.open(first, HEADER, aad)!!.contentEquals(plain) shouldBe true
        }

        test("bit flips, truncation, another AAD and another key do not open") {
            val cipher = aead()
            val sealed = cipher.seal(magic, 1, aad, ByteArray(100) { 3 })
            for (i in 5 until sealed.size) {
                val flipped = sealed.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
                cipher.open(flipped, HEADER, aad) shouldBe null
            }
            cipher.open(sealed.copyOf(sealed.size - 1), HEADER, aad) shouldBe null
            cipher.open(sealed.copyOf(HEADER + 3), HEADER, aad) shouldBe null
            cipher.open(sealed, HEADER, "other".toByteArray()) shouldBe null
            aead("two").open(sealed, HEADER, aad) shouldBe null
        }

        test("close zeroises the key and refuses later use") {
            val key = ByteArray(32) { 9 }
            val cipher = AtRestAead(key, SecureRandom())
            cipher.close()
            key.all { it == 0.toByte() } shouldBe true
            shouldThrow<IllegalStateException> { cipher.seal(magic, 1, aad, ByteArray(1)) }
            val tagKey = ByteArray(32) { 9 }
            val tagger = AtRestNameTagger(tagKey)
            tagger.tag(magic, aad) shouldNotBe null
            tagger.close()
            tagKey.all { it == 0.toByte() } shouldBe true
            shouldThrow<IllegalStateException> { tagger.tag(magic, aad) }
        }
    })
