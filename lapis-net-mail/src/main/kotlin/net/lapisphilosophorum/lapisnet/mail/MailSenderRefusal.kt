package net.lapisphilosophorum.lapisnet.mail

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

private val logger = KotlinLogging.logger {}

/**
 * A local, per-sender refusal of inbound mail (the block list of the node's owner). [InboxGossip] asks it only for an
 * envelope that is addressed to this identity and whose signature has been verified, before the acceptance gates and
 * before anything is stored, on all three entry paths (gossip validator, DHT fetcher, circuits). It runs on the
 * receiving thread, so it must be fast and non-blocking and must not throw; if it does, the mail counts as not refused.
 * Restoring the stored inbox is not filtered: what was already received stays.
 */
fun interface MailSenderRefusal {
    fun refuses(sender: Secp256k1PublicKey): Boolean
}

internal fun MailSenderRefusal.refusesSafely(sender: Secp256k1PublicKey): Boolean =
    try {
        refuses(sender)
    } catch (e: Exception) {
        logger.debug { "the sender refusal failed (${e.javaClass.simpleName}); the mail is not refused" }
        false
    }
