package net.lapisphilosophorum.lapisnet.mail

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import java.nio.ByteBuffer

private const val MAX_ENVELOPE = MailFrameCodec.MAX_ENVELOPE_SECTION_BYTES
private const val MAX_BODY = MessageBodyCodec.MAX_BODY_BLOB_SIZE

class MailFolderFileCodecTest :
    FunSpec({
        val envelope = byteArrayOf(1, 2, 3)
        val body = byteArrayOf(4, 5)
        val sealed = byteArrayOf(6, 7, 8, 9)

        test("inbox entries round-trip, also at the maximum sizes") {
            val decoded = MailFolderFileCodec.decodeInbox(MailFolderFileCodec.encodeInbox(42, envelope, body))
            decoded.sequence shouldBe 42
            decoded.envelopeBytes.toList() shouldBe envelope.toList()
            decoded.bodyBytes.toList() shouldBe body.toList()
            val big = MailFolderFileCodec.encodeInbox(1, ByteArray(MAX_ENVELOPE), ByteArray(MAX_BODY))
            big.size shouldBe MailFolderFileCodec.MAX_INBOX_PLAIN_BYTES
            MailFolderFileCodec.decodeInbox(big).bodyBytes.size shouldBe MAX_BODY
        }

        test("sent entries round-trip with and without a sealed body") {
            val plain = MailFolderFileCodec.decodeSent(MailFolderFileCodec.encodeSent(7, envelope, body, null))
            plain.sealedBody shouldBe null
            plain.plainBody.toList() shouldBe body.toList()
            val hybrid = MailFolderFileCodec.decodeSent(MailFolderFileCodec.encodeSent(8, envelope, body, sealed))
            hybrid.sequence shouldBe 8
            hybrid.sealedBody!!.toList() shouldBe sealed.toList()
            MailFolderFileCodec
                .encodeSent(1, ByteArray(MAX_ENVELOPE), ByteArray(MAX_BODY), ByteArray(MAX_BODY))
                .size shouldBe MailFolderFileCodec.MAX_SENT_PLAIN_BYTES
        }

        test("lengths 0 and above the maximum are refused on both sides") {
            for ((e, b) in listOf(0 to 1, MAX_ENVELOPE + 1 to 1, 1 to 0, 1 to MAX_BODY + 1)) {
                shouldThrow<IllegalArgumentException> { MailFolderFileCodec.encodeInbox(1, ByteArray(e), ByteArray(b)) }
                val raw = ByteBuffer.allocate(8 + 4 + e + 4 + b)
                raw
                    .putLong(1)
                    .putInt(e)
                    .put(ByteArray(e))
                    .putInt(b)
                    .put(ByteArray(b))
                shouldThrow<MalformedMailFolderFileException> { MailFolderFileCodec.decodeInbox(raw.array()) }
            }
            // a huge declared length must not be allocated
            val huge =
                ByteBuffer
                    .allocate(12)
                    .putLong(1)
                    .putInt(Int.MAX_VALUE)
                    .array()
            shouldThrow<MalformedMailFolderFileException> { MailFolderFileCodec.decodeInbox(huge) }
        }

        test("trailing bytes, truncation, unknown flags and a negative sequence are refused") {
            val inbox = MailFolderFileCodec.encodeInbox(1, envelope, body)
            shouldThrow<MalformedMailFolderFileException> { MailFolderFileCodec.decodeInbox(inbox + 0) }
            shouldThrow<MalformedMailFolderFileException> {
                MailFolderFileCodec.decodeInbox(inbox.copyOf(inbox.size - 1))
            }
            val negative = MailFolderFileCodec.encodeInbox(-1, envelope, body)
            shouldThrow<MalformedMailFolderFileException> { MailFolderFileCodec.decodeInbox(negative) }
            val flags = MailFolderFileCodec.encodeSent(1, envelope, body, null).also { it[8] = 2 }
            shouldThrow<MalformedMailFolderFileException> { MailFolderFileCodec.decodeSent(flags) }
        }
    })
