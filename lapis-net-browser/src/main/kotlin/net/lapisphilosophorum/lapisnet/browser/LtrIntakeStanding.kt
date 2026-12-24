package net.lapisphilosophorum.lapisnet.browser

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.policy.KarmaScoreLookup
import net.lapisphilosophorum.lapisnet.trust.TrustGraph
import net.lapisphilosophorum.lapisnet.trust.VeritasGossip
import net.lapisphilosophorum.lapisnet.trust.VeritasGrant
import net.lapisphilosophorum.lapisnet.virtus.OnChainIntakeStanding

private val logger = KotlinLogging.logger {}

/**
 * The standing signal for the reserved share of the on-chain LTR gossip intake: a payer is in good standing when this
 * node computes a finite, strictly positive verified Karma for that identity.
 *
 * Only votes with a verified chain anchor count, weighted over this node's Veritas paths, so a new or unknown identity
 * has 0 and Sybil voters add nothing. Without checkable Karma (no Electrum, anonymity mode, fewer than two servers) or
 * without Veritas grants nobody has standing. Every failure is "not in good standing" (fail closed).
 *
 * The Veritas trust graph is rebuilt when the grants changed, but at most once per [refreshIntervalNanos] (the grant
 * check is O(1)); the per-identity Karma is cached by [PostKarmaScoreLookup] itself. So the signal can lag by up to
 * about two minutes. Nothing here logs an identity.
 */
internal class LtrIntakeStanding(
    private val localIdentity: Secp256k1PublicKey,
    private val grantsVersion: () -> Long,
    private val currentGrants: () -> Collection<VeritasGrant>,
    private val lookupFactory: (TrustGraph) -> KarmaScoreLookup,
    private val minScoreExclusive: Double = DEFAULT_MIN_SCORE_EXCLUSIVE,
    private val refreshIntervalNanos: Long = REFRESH_INTERVAL_NANOS,
    private val clock: () -> Long = System::nanoTime,
) : OnChainIntakeStanding {
    constructor(
        localIdentity: Secp256k1PublicKey,
        veritas: VeritasGossip,
        lookupFactory: (TrustGraph) -> KarmaScoreLookup,
    ) : this(localIdentity, veritas::grantsVersion, veritas::currentGrants, lookupFactory)

    private class Built(
        val lookup: KarmaScoreLookup,
        val version: Long,
        val checkedAtNanos: Long,
    )

    private val lock = Any()

    @Volatile private var built: Built? = null

    override fun hasGoodStanding(payer: Secp256k1PublicKey): Boolean =
        try {
            val score = current().karmaScoreOf(payer)
            score.isFinite() && score > minScoreExclusive
        } catch (e: Exception) {
            false
        }

    private fun current(): KarmaScoreLookup {
        val now = clock()
        built?.let { if (now - it.checkedAtNanos < refreshIntervalNanos) return it.lookup }
        synchronized(lock) {
            val b = built
            val at = clock()
            if (b != null && at - b.checkedAtNanos < refreshIntervalNanos) return b.lookup
            val version = grantsVersion()
            if (b != null && b.version == version) {
                built = Built(b.lookup, version, at)
                return b.lookup
            }
            val lookup =
                try {
                    lookupFactory(TrustGraph.reachableFrom(localIdentity, currentGrants()))
                } catch (e: Exception) {
                    // fail closed, and remember it for the interval so that a broken source is not retried per arrival
                    logger.debug { "on-chain intake standing: trust graph rebuild failed (${e.javaClass.simpleName})" }
                    built = Built(NOBODY, -1L, at)
                    return NOBODY
                }
            built = Built(lookup, version, at)
            return lookup
        }
    }

    internal companion object {
        private val NOBODY = KarmaScoreLookup { 0.0 }

        const val DEFAULT_MIN_SCORE_EXCLUSIVE = 0.0
        const val REFRESH_INTERVAL_NANOS = 60_000_000_000L
    }
}
