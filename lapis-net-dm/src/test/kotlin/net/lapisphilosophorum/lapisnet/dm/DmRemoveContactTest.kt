package net.lapisphilosophorum.lapisnet.dm

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList

private fun await(
    timeout: Duration,
    condition: () -> Boolean,
): Boolean {
    val deadline = Instant.now().plus(timeout)
    while (Instant.now().isBefore(deadline)) {
        if (condition()) return true
        Thread.sleep(100)
    }
    return condition()
}

/** What removing a contact does and does not undo, at the level of two real nodes. */
class DmRemoveContactTest :
    FunSpec({
        test("after a removal, inbound messages and automatic call signals never re-add the peer; own actions do") {
            val contacts = DmAcceptedContacts()
            val c = buildDmTestNode(acceptedContacts = contacts)
            val b = buildDmTestNode(oneTimePrekeyCount = 10)
            try {
                connectAndConverge(c, b)
                val bKey = b.identity.secp256k1KeyPair.publicKey
                val cKey = c.identity.secp256k1KeyPair.publicKey
                val atB = CopyOnWriteArrayList<DmInboundMessage>()
                val atC = CopyOnWriteArrayList<DmInboundMessage>()
                b.dmSessionManager.addInboundListener { atB.add(it) }
                c.dmSessionManager.addInboundListener { atC.add(it) }

                c.dmSessionManager.send(bKey, DmContent(body = "hello"))
                await(Duration.ofSeconds(30)) { atB.any { it.sender == cKey } } shouldBe true
                contacts.isAccepted(bKey) shouldBe true

                contacts.remove(bKey) shouldBe true
                // The peer writes (also racing with the removal): an inbound message promotes nobody.
                b.dmSessionManager.send(cKey, DmContent(body = "reply"))
                await(Duration.ofSeconds(30)) { atC.any { it.sender == bKey } } shouldBe true
                contacts.isAccepted(bKey) shouldBe false

                // An automatic call signal does not either ...
                c.dmSessionManager.sendCallSignal(bKey, "auto".toByteArray(), marksAcceptance = false)
                contacts.isAccepted(bKey) shouldBe false
                // ... but a user-initiated one does.
                c.dmSessionManager.sendCallSignal(bKey, "invite".toByteArray(), marksAcceptance = true)
                contacts.isAccepted(bKey) shouldBe true
            } finally {
                b.stop()
                c.stop()
            }
        }
    })
