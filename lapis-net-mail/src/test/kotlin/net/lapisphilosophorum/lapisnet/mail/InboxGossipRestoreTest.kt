package net.lapisphilosophorum.lapisnet.mail

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import java.nio.file.Files

class InboxGossipRestoreTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()
        val keys = identity.secp256k1KeyPair
        val me = keys.publicKey
        val node = LapisNode.create(identity)
        node.start(bootstrapPeers = emptyList())
        val storage = NabuStorage.attach(node, Files.createTempDirectory("mail-restore"))
        val pubsub = GossipPubSub.attach(node)
        afterSpec {
            pubsub.stop()
            runCatching { node.stop() }
        }
        val sender = Secp256k1KeyPair.generate()

        test("a restored mail that arrives again is a duplicate on every path and nothing is stored or written") {
            val directory = mailDirectory("mail-inbox")
            val blob = ByteArray(200) { 42 }
            val attachment =
                AttachmentRef(MessageBodyCodec.cidFor(blob), "a.bin", "x/y", blob.size.toLong())
            val mail = testMail(sender, listOf(me), "restored", attachments = listOf(attachment))
            val firstIndex = InboxIndex()
            val first = EncryptedFileMailFolderStore.openAndRestoreInbox(directory, keys, firstIndex)
            firstIndex.add(mail.received()) shouldBe true
            first.close()

            var store: EncryptedFileMailFolderStore? = null
            var index: InboxIndex? = null
            val inbox =
                InboxGossip.attachAnonymous(pubsub, storage, me) {
                    index = it
                    store = EncryptedFileMailFolderStore.openAndRestoreInbox(directory, keys, it)
                }
            inbox.messages().map { it.id() } shouldBe listOf(mail.id())

            val frame = MailFrameCodec.decode(mail.frameBytes)
            val from = DualKeyIdentity.generate().deriveLibp2pPeerId()
            InboxGossip.onGossipMessage(mail.frameBytes, from, storage, index!!, me) shouldBe
                ValidationResult.Invalid
            inbox.anonymousIngest(mail.frameBytes) shouldBe InboxIngestOutcome.DUPLICATE
            inbox.dhtIngest(mail.envelope, frame.envelopeBytes, frame.bodyBytes) shouldBe InboxIngestOutcome.DUPLICATE
            val sink = InboxAnonymousSink(inbox, storage) { null }
            sink.acceptAnonymousMail(mail.frameBytes, listOf(blob))

            sink.acceptedCount() shouldBe 0
            storage.getLocal(MessageBodyCodec.cidFor(blob)) shouldBe null
            storage.getLocal(mail.bodyCid) shouldBe null
            store!!.flushNow()
            store!!.writes.get() shouldBe 0
            store!!.close()
        }

        test("restore runs before the inbox topic is subscribed") {
            val own = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            val topic = InboxTopics.forRecipient(own)
            var subscribedDuringRestore: Boolean? = null
            var sizeDuringRestore: Int? = null
            val inbox =
                InboxGossip.attach(pubsub, storage, own) {
                    subscribedDuringRestore = topic in pubsub.subscribedTopics()
                    sizeDuringRestore = it.size()
                }
            subscribedDuringRestore shouldBe false
            sizeDuringRestore shouldBe 0
            (topic in pubsub.subscribedTopics()) shouldBe true
            inbox.stop()
        }

        test("only a mail that was really added reaches the sink") {
            val index = InboxIndex()
            var added = 0
            index.attachSink(
                object : MailFolderSink<InboxMessage> {
                    override fun added(message: InboxMessage) {
                        added++
                    }

                    override fun removed(contentId: MailContentId) = Unit
                },
            )
            val message = testMail(sender, listOf(me)).received()
            index.add(message) shouldBe true
            index.add(message) shouldBe false
            added shouldBe 1
        }
    })
