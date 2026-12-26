package net.lapisphilosophorum.lapisnet.mail

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.trust.TrustGraph
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicInteger

/** The owner's block list at the inbox: refused mail costs nothing and leaves nothing, on every entry path. */
class InboxGossipSenderRefusalTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()
        val me = identity.secp256k1KeyPair.publicKey
        val node = LapisNode.create(identity)
        node.start(bootstrapPeers = emptyList())
        val directory = Files.createTempDirectory("mail-inbox-refusal")
        val storage = NabuStorage.attach(node, directory)
        val pubsub = GossipPubSub.attach(node)
        val from = DualKeyIdentity.generate().deriveLibp2pPeerId()
        val blocked = Secp256k1KeyPair.generate()
        val refusal = MailSenderRefusal { it == blocked.publicKey }

        afterSpec {
            pubsub.stop()
            runCatching { node.stop() }
        }

        fun envelopeAndBody(sender: Secp256k1KeyPair): Pair<ByteArray, ByteArray> {
            val body = MessageBodyCodec.encode(MessageBody(subject = "s-${System.nanoTime()}", body = "b"))
            val envelope = MessageEnvelope.create(sender, listOf(me), MessageBodyCodec.cidFor(body))
            return MessageEnvelopeCodec.encode(envelope) to body
        }

        fun frame(sender: Secp256k1KeyPair): ByteArray {
            val (envelope, body) = envelopeAndBody(sender)
            return MailFrameCodec.encode(envelope, body)
        }

        fun storedFiles(): Long =
            Files.walk(directory).use { paths -> paths.filter { Files.isRegularFile(it) }.count() }

        test("gossip: a refused sender is ignored (no peer penalty), nothing is stored or indexed") {
            val index = InboxIndex()
            val before = storedFiles()
            InboxGossip.onGossipMessage(frame(blocked), from, storage, index, me, refusal = refusal) shouldBe
                ValidationResult.Ignore
            index.latest().shouldBeEmpty()
            storedFiles() shouldBe before
        }

        test("another sender is accepted as before") {
            val index = InboxIndex()
            InboxGossip.onGossipMessage(
                frame(Secp256k1KeyPair.generate()),
                from,
                storage,
                index,
                me,
                refusal = refusal,
            ) shouldBe ValidationResult.Valid
            index.latest().size shouldBe 1
        }

        test("circuit and DHT paths refuse as well, and an update takes effect from the next message") {
            val inbox = InboxGossip.attachAnonymous(pubsub, storage, me, senderRefusal = refusal)
            val before = storedFiles()
            inbox.anonymousIngest(frame(blocked)) shouldBe InboxIngestOutcome.INVALID
            inbox.dhtCheckEnvelope(envelopeAndBody(blocked).first) shouldBe EnvelopeCheck.Refused
            inbox.messages().shouldBeEmpty()
            storedFiles() shouldBe before
            inbox.updateSenderRefusal(null)
            inbox.anonymousIngest(frame(blocked)) shouldBe InboxIngestOutcome.ACCEPTED
            inbox.updateSenderRefusal(refusal)
            inbox.anonymousIngest(frame(blocked)) shouldBe InboxIngestOutcome.INVALID
            // what was accepted before stays
            inbox.messages().size shouldBe 1
        }

        test("the refusal comes before the gates: no deposit lookup, no reject notification") {
            val lookups = AtomicInteger()
            val rejects = AtomicInteger()
            val gated =
                MailAcceptanceCheck(
                    gates = listOf(MailAcceptanceGate.VeritasPath),
                    trustGraph = TrustGraph.fromEdges(emptyList()),
                    karmaScoreOf = { 0.0 },
                    depositLookup = {
                        lookups.incrementAndGet()
                        null
                    },
                    isAcceptedContact = { false },
                    rejectListener = { rejects.incrementAndGet() },
                )
            InboxGossip.checkEnvelope(envelopeAndBody(blocked).first, me, gated, refusal = refusal) shouldBe
                EnvelopeCheck.Refused
            lookups.get() shouldBe 0
            rejects.get() shouldBe 0
        }

        test("an accepted contact is refused too") {
            val contactsPass =
                MailAcceptanceCheck(
                    gates = listOf(MailAcceptanceGate.VeritasPath),
                    trustGraph = TrustGraph.fromEdges(emptyList()),
                    karmaScoreOf = { 0.0 },
                    isAcceptedContact = { true },
                )
            InboxGossip.checkEnvelope(envelopeAndBody(blocked).first, me, contactsPass, refusal = refusal) shouldBe
                EnvelopeCheck.Refused
        }

        test("a throwing refusal refuses nobody") {
            InboxGossip
                .checkEnvelope(envelopeAndBody(blocked).first, me, null, refusal = { error("boom") })
                .shouldBeInstanceOf<EnvelopeCheck.Passed>()
        }

        test("a forged envelope stays invalid and the refusal is not even asked") {
            val asked = AtomicInteger()
            val bytes = envelopeAndBody(blocked).first
            val forged = bytes.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
            InboxGossip
                .checkEnvelope(forged, me, null, refusal = {
                    asked.incrementAndGet()
                    true
                })
                .shouldBeInstanceOf<EnvelopeCheck.Failed>()
            asked.get() shouldBe 0
        }
    })
