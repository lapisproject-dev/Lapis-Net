package net.lapisphilosophorum.lapisnet.karma

/**
 * What an observer knows about a vote's [ChainAnchorClaim]. Only [VERIFIED] lets the claim's `t` count (see
 * [KarmaWeightCalculator.verifiedKarmaValue]); every other state is worth Karma `0`. [apiName] is what the browser
 * API and UI show.
 */
enum class AnchorVerificationState(
    val apiName: String,
) {
    /** The genesis transaction and the tip were proven against block headers, and two servers agree. */
    VERIFIED("verified"),

    /** Not checked yet, waiting for confirmations, or not admitted to the queue yet. Never a verdict. */
    PENDING("pending"),

    /** This node cannot check: no Electrum server, anonymity mode without a SOCKS proxy, or a tip below the checkpoint. */
    NOT_CHECKABLE("not_checkable"),

    /** Only one distinct Electrum server is configured, and a single server is not trusted. */
    SINGLE_SOURCE("single_source"),

    /** Two servers gave different headers for the same block. */
    CONFLICTING("conflicting"),

    /** A server proved the claim wrong (or could not prove it with real proof of work). */
    REJECTED("rejected"),

    /** The vote is stamped more than two hours in the future. */
    REJECTED_FUTURE("rejected_future"),

    /** The servers could not be asked or did not answer; retried with backoff. Never counted. */
    LOOKUP_FAILED("lookup_failed"),

    /** The vote carries no [ChainAnchorClaim] (Karma is `0` by definition). */
    NO_ANCHOR("no_anchor"),
}

/**
 * Where Karma code asks whether a vote's anchor was verified. [stateOf] must be cheap and must never do I/O or block
 * for more than a short lock: it runs in the timeline and acceptance paths.
 */
fun interface KarmaAnchorStatusProvider {
    fun stateOf(vote: KarmaVote): AnchorVerificationState
}
