package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.dm.DmAcceptanceDecision
import net.lapisphilosophorum.lapisnet.dm.DmAcceptancePolicy
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmDeliveryState
import net.lapisphilosophorum.lapisnet.dm.DmInboundMessage
import net.lapisphilosophorum.lapisnet.dm.DmRoute
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.exists
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name

private val json = Json { ignoreUnknownKeys = true }

private fun newKey(): Secp256k1PublicKey = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

private fun contentsOf(directory: Path): Map<String, List<Byte>> =
    directory.listDirectoryEntries().associate { it.name to Files.readAllBytes(it).toList() }

private val gated =
    BrowserConfig(
        acceptance = DmAcceptanceSettings(veritasGate = true),
        mailAcceptance = MailAcceptanceSettings(veritasGate = true),
    )

private fun conversations(server: BrowserServer): List<DmConversationSummary> {
    val (status, body) =
        rawHttp(server.boundPort, "GET", "/api/dm", mapOf("Host" to "127.0.0.1:${server.boundPort}"))
    status shouldBe 200
    return json.decodeFromString(body)
}

private fun quarantinedFrom(
    server: BrowserServer,
    peer: Secp256k1PublicKey,
) {
    server.dmStoreForTesting.recordInbound(
        DmInboundMessage(peer, ByteArray(0), DmContent("hello", emptyList()), true, ByteArray(32), 1_000),
    )
}

/** What the accept decision of the user does after a restart of a [BrowserServer] on the same data directory. */
class BrowserServerAcceptedContactsRestartTest :
    FunSpec({
        test("accepting survives a restart, via the HTTP route and via the set") {
            val identity = DualKeyIdentity.generate()
            val dataDirectory = Files.createTempDirectory("accepted-contacts-restart")
            val viaRoute = newKey()
            val viaSet = newKey()
            val first = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                quarantinedFrom(first, viaRoute)
                conversations(first).single().accepted shouldBe false
                val headers =
                    mapOf(
                        "Host" to "127.0.0.1:${first.boundPort}",
                        "Origin" to "http://127.0.0.1:${first.boundPort}",
                        "Content-Type" to "application/json",
                    )
                rawHttp(first.boundPort, "POST", "/api/dm/${hexOfKey(viaRoute)}/accept", headers, "{}")
                    .first shouldBe 200
                first.acceptedContactsForTesting().accept(viaSet)
            } finally {
                first.stop()
            }

            val second = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                second.acceptedContactsForTesting().isAccepted(viaRoute) shouldBe true
                second.acceptedContactsForTesting().isAccepted(viaSet) shouldBe true
                second.acceptedContactsForTesting().isAccepted(newKey()) shouldBe false
                // the restored quarantined message of that peer counts as accepted again
                conversations(second).single().accepted shouldBe true
            } finally {
                second.stop()
            }
        }

        test("a restored contact passes the gates of DM and mail after a restart, and not without persistence") {
            val identity = DualKeyIdentity.generate()
            val local = identity.secp256k1KeyPair.publicKey
            val dataDirectory = Files.createTempDirectory("accepted-contacts-gates")
            val contact = newKey()
            val stranger = newKey()
            val first = startWiredTestServer(identity, config = gated, dataDirectory = dataDirectory)
            try {
                first.acceptedContactsForTesting().accept(contact)
            } finally {
                first.stop()
            }

            fun decisionFor(
                server: BrowserServer,
                peer: Secp256k1PublicKey,
            ): Pair<DmAcceptanceDecision, Boolean> {
                val dm = server.acceptanceForTesting.currentForTesting()!!
                val mail = server.acceptanceForTesting.currentMailForTesting()!!
                val decision =
                    DmAcceptancePolicy.classifyDelivered(
                        peer,
                        local,
                        dm.gates,
                        dm.cachedVeritasPathCheck(local),
                        dm.karmaScoreOf,
                        dm.isAcceptedContact,
                    )
                return decision to mail.isAcceptedContact(peer)
            }

            val second = startWiredTestServer(identity, config = gated, dataDirectory = dataDirectory)
            try {
                decisionFor(second, contact) shouldBe (DmAcceptanceDecision.Accept to true)
                val (strangerDecision, strangerMail) = decisionFor(second, stranger)
                (strangerDecision is DmAcceptanceDecision.Quarantine) shouldBe true
                strangerMail shouldBe false
            } finally {
                second.stop()
            }

            val without =
                startWiredTestServer(
                    identity,
                    config = gated,
                    dataDirectory = dataDirectory,
                    persistAcceptedContacts = false,
                )
            try {
                val (decision, mail) = decisionFor(without, contact)
                (decision is DmAcceptanceDecision.Quarantine) shouldBe true
                mail shouldBe false
                without.acceptedContactsStoreForTesting shouldBe null
            } finally {
                without.stop()
            }
        }

        test("a removal survives a restart") {
            val identity = DualKeyIdentity.generate()
            val dataDirectory = Files.createTempDirectory("accepted-contacts-remove")
            val removed = newKey()
            val kept = newKey()
            val first = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                first.acceptedContactsForTesting().accept(removed)
                first.acceptedContactsForTesting().accept(kept)
            } finally {
                first.stop()
            }
            val second = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                second.acceptedContactsForTesting().isAccepted(removed) shouldBe true
                second.acceptedContactsForTesting().remove(removed) shouldBe true
            } finally {
                second.stop()
            }
            val third = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                third.acceptedContactsForTesting().isAccepted(removed) shouldBe false
                third.acceptedContactsForTesting().isAccepted(kept) shouldBe true
            } finally {
                third.stop()
            }
        }

        test("a removal over the HTTP route survives a restart, keeps other contacts, and the gates apply again") {
            val identity = DualKeyIdentity.generate()
            val local = identity.secp256k1KeyPair.publicKey
            val dataDirectory = Files.createTempDirectory("accepted-contacts-remove-route")
            val removed = newKey()
            val kept = newKey()

            fun decisionFor(
                server: BrowserServer,
                peer: Secp256k1PublicKey,
            ): Pair<DmAcceptanceDecision, Boolean> {
                val dm = server.acceptanceForTesting.currentForTesting()!!
                val mail = server.acceptanceForTesting.currentMailForTesting()!!
                val decision =
                    DmAcceptancePolicy.classifyDelivered(
                        peer,
                        local,
                        dm.gates,
                        dm.cachedVeritasPathCheck(local),
                        dm.karmaScoreOf,
                        dm.isAcceptedContact,
                    )
                return decision to mail.isAcceptedContact(peer)
            }

            val first = startWiredTestServer(identity, config = gated, dataDirectory = dataDirectory)
            try {
                quarantinedFrom(first, removed)
                first.acceptedContactsForTesting().accept(removed)
                first.acceptedContactsForTesting().accept(kept)
                decisionFor(first, removed) shouldBe (DmAcceptanceDecision.Accept to true)
                val headers =
                    mapOf(
                        "Host" to "127.0.0.1:${first.boundPort}",
                        "Origin" to "http://127.0.0.1:${first.boundPort}",
                        "Content-Type" to "application/json",
                    )
                val (status, body) =
                    rawHttp(first.boundPort, "POST", "/api/dm/${hexOfKey(removed)}/remove", headers, "{}")
                status shouldBe 200
                json.decodeFromString<DmRemoveResponse>(body).removed shouldBe true
                // live, without a restart: DM and mail gates classify the removed peer like a stranger at once
                val (liveDecision, liveMail) = decisionFor(first, removed)
                (liveDecision is DmAcceptanceDecision.Quarantine) shouldBe true
                liveMail shouldBe false
                conversations(first).single().accepted shouldBe false
            } finally {
                first.stop()
            }

            val second = startWiredTestServer(identity, config = gated, dataDirectory = dataDirectory)
            try {
                second.acceptedContactsForTesting().isAccepted(removed) shouldBe false
                second.acceptedContactsForTesting().isAccepted(kept) shouldBe true
                val (decision, mail) = decisionFor(second, removed)
                (decision is DmAcceptanceDecision.Quarantine) shouldBe true
                mail shouldBe false
                decisionFor(second, kept) shouldBe (DmAcceptanceDecision.Accept to true)
                // the history stays, and a new accept brings the contact back
                conversations(second).single().accepted shouldBe false
                second.acceptedContactsForTesting().accept(removed)
                decisionFor(second, removed) shouldBe (DmAcceptanceDecision.Accept to true)
            } finally {
                second.stop()
            }
        }

        test("a contacts directory of another identity yields no contacts and stays untouched") {
            val origin = Files.createTempDirectory("accepted-contacts-origin")
            val first = startWiredTestServer(DualKeyIdentity.generate(), dataDirectory = origin)
            try {
                first.acceptedContactsForTesting().accept(newKey())
            } finally {
                first.stop()
            }
            // a whole node cannot start on another identity's data directory (prekey store), so only the contacts
            // directory is carried over
            val dataDirectory = Files.createTempDirectory("accepted-contacts-foreign")
            val directory = dataDirectory.resolve(DM_ACCEPTED_CONTACTS_DIRECTORY)
            Files.createDirectories(directory)
            origin.resolve(DM_ACCEPTED_CONTACTS_DIRECTORY).listDirectoryEntries().forEach {
                Files.copy(it, directory.resolve(it.name))
            }
            val before = contentsOf(directory)

            val second = startWiredTestServer(DualKeyIdentity.generate(), dataDirectory = dataDirectory)
            try {
                second.acceptedContactsForTesting().snapshot() shouldBe emptyList()
                second.acceptedContactsForTesting().accept(newKey())
            } finally {
                second.stop()
            }
            contentsOf(directory) shouldBe before
        }

        test("without persistence no directory is created") {
            val dataDirectory = Files.createTempDirectory("accepted-contacts-off")
            val server =
                startWiredTestServer(dataDirectory = dataDirectory, persistAcceptedContacts = false)
            try {
                server.acceptedContactsForTesting().accept(newKey())
            } finally {
                server.stop()
            }
            dataDirectory.resolve(DM_ACCEPTED_CONTACTS_DIRECTORY).exists() shouldBe false
        }

        test("a tampered contacts file yields no contacts, is set aside, and the server still starts") {
            val identity = DualKeyIdentity.generate()
            val dataDirectory = Files.createTempDirectory("accepted-contacts-tamper")
            val first = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                first.acceptedContactsForTesting().accept(newKey())
            } finally {
                first.stop()
            }
            val file = dataDirectory.resolve(DM_ACCEPTED_CONTACTS_DIRECTORY).resolve("contacts.bin")
            Files.write(file, Files.readAllBytes(file).also { it[20] = (it[20].toInt() xor 1).toByte() })

            val second = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                second.acceptedContactsForTesting().snapshot() shouldBe emptyList()
                file.resolveSibling("contacts.bin.unreadable").exists() shouldBe true
            } finally {
                second.stop()
            }
        }

        test("the DM history is never a source of contacts") {
            val identity = DualKeyIdentity.generate()
            val dataDirectory = Files.createTempDirectory("accepted-contacts-history")
            val peer = newKey()
            val first = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                quarantinedFrom(first, peer)
                first.dmStoreForTesting.recordOutbound(
                    peer,
                    DmContent("sent", emptyList()),
                    DmDeliveryState.QUEUED_FOR_PICKUP,
                    2_000,
                    DmRoute.DIRECT,
                )
            } finally {
                first.stop()
            }
            val second = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                second.acceptedContactsForTesting().snapshot() shouldBe emptyList()
                conversations(second).single().accepted shouldBe false
            } finally {
                second.stop()
            }
        }
    })
