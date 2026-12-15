package net.lapisphilosophorum.lapisnet.mail

import io.ipfs.cid.Cid
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name

/** Delayed tasks only run when the test says so; `submit` still runs on the pool. */
internal class ManualMailExecutor : ScheduledThreadPoolExecutor(1) {
    private val pending = ConcurrentLinkedQueue<Runnable>()

    override fun schedule(
        command: Runnable,
        delay: Long,
        unit: TimeUnit,
    ): ScheduledFuture<*> {
        pending.add(command)
        return super.schedule(Runnable {}, 1, TimeUnit.DAYS)
    }

    fun runPending() {
        val now = generateSequence { pending.poll() }.toList()
        // submit(Callable): submit(Runnable) would go through the overridden schedule()
        now.forEach { task -> submit(Callable { task.run() }).get() }
    }
}

internal fun hexString(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

private val clock = AtomicLong(1_700_000_000)

internal fun testAttachment(seed: Int = 1): AttachmentRef =
    AttachmentRef(
        MessageBodyCodec.cidFor(byteArrayOf(seed.toByte())),
        "Ünï-$seed.bin",
        "application/x-test",
        10L + seed,
        ByteArray(32) { seed.toByte() },
    )

/** A mail as [MailSender] would build it, without any network. */
internal fun testMail(
    sender: Secp256k1KeyPair,
    recipients: List<Secp256k1PublicKey>,
    subject: String = "subject",
    text: String = "text",
    hybrid: Boolean = false,
    attachments: List<AttachmentRef> = emptyList(),
    headers: Map<String, String> = emptyMap(),
    replyTo: Cid? = null,
): SentMessage {
    val body = MessageBody(subject, text, attachments, headers)
    val time = clock.incrementAndGet()
    val sealed =
        if (hybrid) {
            val context = MailAadContext.forNewMessage(sender.publicKey, recipients, time, replyTo, null)
            HybridEcies.seal(body, sender, context)
        } else {
            null
        }
    val content = sealed?.sealedBodyBytes ?: MessageBodyCodec.encode(body)
    val envelope =
        MessageEnvelope.create(
            sender = sender,
            recipients = recipients,
            contentCid = MessageBodyCodec.cidFor(content),
            sentAtEpochSecond = time,
            encryption = if (hybrid) EncryptionMode.HYBRID_ECIES else EncryptionMode.NONE,
            replyTo = replyTo,
            wraps = sealed?.wraps ?: emptyList(),
        )
    val envelopeBytes = MessageEnvelopeCodec.encode(envelope)
    return SentMessage(
        envelope,
        body,
        envelope.contentCid,
        sealedBody = sealed?.sealedBody,
        frameBytes = MailFrameCodec.encode(envelopeBytes, content),
        envelopeCid = MessageBodyCodec.cidFor(envelopeBytes),
    )
}

/** [testMail] as it sits in the recipient's inbox. */
internal fun SentMessage.received(): InboxMessage {
    val sealed = sealedBody
    return if (sealed == null) InboxMessage(envelope, body) else InboxMessage(envelope, sealed)
}

internal fun InboxMessage.id(): String = hexString(envelope.contentId())

internal fun SentMessage.id(): String = hexString(envelope.contentId())

internal fun mailDirectory(name: String): Path = Files.createTempDirectory("mail-folder-test").resolve(name)

internal fun mailFiles(
    directory: Path,
    suffix: String,
): List<Path> =
    if (Files.exists(directory)) {
        directory.listDirectoryEntries().filter { it.name.endsWith(suffix) }
    } else {
        emptyList()
    }
