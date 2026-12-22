package net.lapisphilosophorum.lapisnet.dm

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread

private class ContactsRecordingSink : DmAcceptedContactsSink {
    val events = CopyOnWriteArrayList<Boolean>()

    override fun contactsChanged(urgent: Boolean) {
        events += urgent
    }
}

private fun newKey() = Secp256k1KeyPair.generate().publicKey

class DmAcceptedContactsTest :
    FunSpec({
        test("a peer is not accepted until accept() is called") {
            val contacts = DmAcceptedContacts()
            val peer = Secp256k1KeyPair.generate().publicKey
            contacts.isAccepted(peer) shouldBe false
            contacts.accept(peer)
            contacts.isAccepted(peer) shouldBe true
        }

        test("accepting is idempotent") {
            val contacts = DmAcceptedContacts()
            val peer = Secp256k1KeyPair.generate().publicKey
            contacts.accept(peer)
            contacts.accept(peer)
            contacts.isAccepted(peer) shouldBe true
        }

        test("LRU bound: the least-recently-accepted peer is evicted once the cap is exceeded") {
            val contacts = DmAcceptedContacts(maxTracked = 3)
            val peers = List(4) { Secp256k1KeyPair.generate().publicKey }
            peers.forEach { contacts.accept(it) }

            contacts.isAccepted(peers[0]) shouldBe false
            contacts.isAccepted(peers[1]) shouldBe true
            contacts.isAccepted(peers[2]) shouldBe true
            contacts.isAccepted(peers[3]) shouldBe true
        }

        test("remove reports true and an urgent change only if the peer was present") {
            val contacts = DmAcceptedContacts()
            val sink = ContactsRecordingSink().also(contacts::attachSink)
            val peer = newKey()
            contacts.remove(peer) shouldBe false
            sink.events.size shouldBe 0
            contacts.accept(peer)
            contacts.remove(peer) shouldBe true
            contacts.isAccepted(peer) shouldBe false
            sink.events.toList() shouldBe listOf(false, true)
        }

        test("a second remove is false and silent; an unknown peer changes no version; accept brings the peer back") {
            val contacts = DmAcceptedContacts()
            val sink = ContactsRecordingSink().also(contacts::attachSink)
            val peer = newKey()
            val other = newKey()
            contacts.accept(peer)
            contacts.accept(other)
            contacts.remove(peer) shouldBe true
            val versions = contacts.versions()
            val events = sink.events.size
            contacts.remove(peer) shouldBe false
            contacts.remove(newKey()) shouldBe false
            contacts.versions() shouldBe versions
            sink.events.size shouldBe events
            contacts.isAccepted(other) shouldBe true
            contacts.accept(peer)
            contacts.isAccepted(peer) shouldBe true
        }

        test("accept of a known peer and isAccepted hits report nothing but advance the order version") {
            val contacts = DmAcceptedContacts()
            val sink = ContactsRecordingSink().also(contacts::attachSink)
            val peer = newKey()
            contacts.accept(peer)
            val before = contacts.versions()
            contacts.accept(peer)
            contacts.isAccepted(peer) shouldBe true
            contacts.isAccepted(newKey()) shouldBe false
            sink.events.size shouldBe 1
            val after = contacts.versions()
            after.structural shouldBe before.structural
            (after.order - before.order) shouldBe 2L
        }

        test("a new peer and an eviction are reported once as one structural change") {
            val contacts = DmAcceptedContacts(maxTracked = 2)
            val sink = ContactsRecordingSink().also(contacts::attachSink)
            repeat(3) { contacts.accept(newKey()) }
            sink.events.toList() shouldBe listOf(false, false, false)
            contacts.versions().structural shouldBe 3L
            contacts.snapshot().size shouldBe 2
        }

        test("restore keeps the order, the newest maxTracked, and reports nothing") {
            val peers = List(5) { newKey() }
            val contacts = DmAcceptedContacts(maxTracked = 3)
            contacts.restore(peers)
            contacts.snapshot() shouldBe peers.takeLast(3)
            contacts.versions() shouldBe DmAcceptedContacts.Versions(0, 0)
        }

        test("restore needs an empty set and no sink") {
            val filled = DmAcceptedContacts().also { it.accept(newKey()) }
            runCatching { filled.restore(listOf(newKey())) }.isFailure shouldBe true
            val withSink = DmAcceptedContacts().also { it.attachSink(ContactsRecordingSink()) }
            runCatching { withSink.restore(listOf(newKey())) }.isFailure shouldBe true
            runCatching { withSink.attachSink(ContactsRecordingSink()) }.isFailure shouldBe true
        }

        test("the sink is called without the monitor: a sink that reads from another thread does not deadlock") {
            val contacts = DmAcceptedContacts()
            var finished = false
            contacts.attachSink(
                object : DmAcceptedContactsSink {
                    override fun contactsChanged(urgent: Boolean) {
                        val reader = thread { contacts.isAccepted(newKey()) }
                        reader.join(5_000)
                        finished = !reader.isAlive
                    }
                },
            )
            contacts.accept(newKey())
            finished shouldBe true
        }
    })
