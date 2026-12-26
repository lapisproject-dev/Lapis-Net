package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookEntry
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookSimilarity.isMixedScript
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookSimilarity.similarKeys
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookSimilarity.skeleton
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity

private fun key() = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

class AddressBookSimilarityTest :
    FunSpec({
        test("Latin, Cyrillic and Greek look-alikes, digits, case and punctuation share a skeleton") {
            skeleton("Peacox") shouldBe skeleton("\u0440\u0435\u0430\u0441\u043e\u0445")
            skeleton("Bob") shouldBe skeleton("B\u03bfb")
            skeleton("Bill") shouldBe skeleton("B\u03b9ll")
            skeleton("B0b") shouldBe skeleton("Bob")
            skeleton("a1ice") shouldBe skeleton("alice")
            skeleton("ALICE") shouldBe skeleton("alice")
            skeleton("A-lice.") shouldBe skeleton("alice")
            skeleton("Alice") shouldNotBe skeleton("Alicia")
            skeleton("\u2605") shouldNotBe skeleton("\u2666")
        }

        test("mixed scripts are detected; spaces, digits and punctuation do not count") {
            isMixedScript("Alice 2!") shouldBe false
            isMixedScript("\u0410\u043b\u0438\u0441\u0430") shouldBe false
            isMixedScript("Al\u0456ce") shouldBe true
        }

        test("only other keys are similar") {
            val own = key()
            val other = key()
            val entries = listOf(AddressBookEntry(own, "Alice", ""), AddressBookEntry(other, "Bob", ""))
            similarKeys("alice", own, entries) shouldBe emptyList()
            similarKeys("alice", other, entries) shouldBe listOf(own)
            similarKeys("alice", key(), entries) shouldBe listOf(own)
        }

        test("an entry never shows its content in toString") {
            AddressBookEntry(key(), "secret-name", "secret-note").toString() shouldBe "AddressBookEntry(REDACTED)"
        }
    })
