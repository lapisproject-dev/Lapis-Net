package net.lapisphilosophorum.lapisnet.browser.blocklist

import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

/** What the owner of this node decided about one public key. */
internal enum class BlockState { MUTE, BLOCK }

/**
 * One entry of the local mute and block list. Never sent over the network. Deliberately not a `data class`, and
 * [toString] shows nothing, so that no key can reach a log by accident.
 */
internal class BlockListEntry(
    val publicKey: Secp256k1PublicKey,
    val state: BlockState,
    val sinceEpochSecond: Long,
) {
    override fun toString(): String = "BlockListEntry(REDACTED)"
}

internal object BlockListLimits {
    const val MAX_ENTRIES = 1000
    const val MAX_BODY_BYTES = 256
}
