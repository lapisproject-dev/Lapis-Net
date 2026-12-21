package net.lapisphilosophorum.lapisnet.browser

import io.ipfs.cid.Cid
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

/**
 * A raw candidate for [TimelineBuilder.build] to score and sort - one per tracked
 * [PostAnnouncement]/[IndexedPost]. [confirmers] is always `emptyList()` in this wave - see
 * [CredibilityCalculator.credibility]'s doc comment.
 */
data class TimelineCandidate(
    val cid: Cid,
    val author: Secp256k1PublicKey,
    val publishedAtEpochSeconds: Long,
    val confirmers: List<Secp256k1PublicKey> = emptyList(),
)

/**
 * A [TimelineCandidate] after [TimelineBuilder.build] has scored it: its resolved
 * [credibility][Credibility], its accumulated Virtus/LTR sort-weight ([ltrWeightMsat]), its
 * personalized Karma score ([karmaScore]/[karmaVoteCount]), and whether it falls below the caller's
 * credibility filter threshold ([filteredOut]).
 *
 * **[karmaScore]/[karmaVoteCount] are deliberately additive/display-only fields - see
 * [TimelineBuilder.build]'s doc comment for why Karma never affects [filteredOut] or sort order in
 * this wave.**
 */
data class TimelineEntry(
    val cid: Cid,
    val author: Secp256k1PublicKey,
    val publishedAtEpochSeconds: Long,
    val credibility: Credibility,
    val ltrWeightMsat: Double,
    val ltrRecordCount: Int,
    /** The three counts add up to [ltrRecordCount]; only the verified records make up [ltrWeightMsat]. */
    val ltrVerifiedCount: Int,
    val ltrUnverifiedCount: Int,
    val ltrNotCheckableCount: Int,
    val karmaScore: Double,
    val karmaVoteCount: Int,
    /** How the [karmaVoteCount] votes divide up by anchor state, see [KarmaScoring.karmaBreakdown]. Only verified ones are in [karmaScore]. */
    val karmaCounts: KarmaStateCounts = KarmaStateCounts(),
    val filteredOut: Boolean,
)
