package net.lapisphilosophorum.lapisnet.virtus

import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

/**
 * Tells the on-chain intake limiter whether the signing payer of a gossip record is held in good standing by this
 * node, which entitles the record to the reserved share of the intake budget (see [OnChainIntakeLimiter]).
 *
 * The answer must be cheap and must not block for long; the limiter calls it outside its own lock, but on the gossip
 * validation path. An implementation that throws counts as "not in good standing" (fail closed).
 */
fun interface OnChainIntakeStanding {
    /** `true` only for a payer this node holds in good standing; `false` for unknown, neutral or unverifiable. */
    fun hasGoodStanding(payer: Secp256k1PublicKey): Boolean

    companion object {
        /** Nobody has standing: used until the node has bound a real source. */
        val NONE: OnChainIntakeStanding = OnChainIntakeStanding { false }
    }
}
