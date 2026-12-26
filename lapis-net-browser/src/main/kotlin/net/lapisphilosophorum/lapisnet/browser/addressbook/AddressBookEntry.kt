package net.lapisphilosophorum.lapisnet.browser.addressbook

import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

/**
 * One local petname: [name] and [note] that the owner of this node gave to [publicKey]. Never sent over the network.
 *
 * Deliberately not a `data class`, and [toString] shows nothing, so that no name, note or key can reach a log by
 * accident.
 */
class AddressBookEntry(
    val publicKey: Secp256k1PublicKey,
    val name: String,
    val note: String,
) {
    override fun toString(): String = "AddressBookEntry(REDACTED)"
}
