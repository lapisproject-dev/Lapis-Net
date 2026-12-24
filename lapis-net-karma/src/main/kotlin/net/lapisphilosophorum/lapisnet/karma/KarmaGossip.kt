package net.lapisphilosophorum.lapisnet.karma

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ipfs.cid.Cid
import io.libp2p.core.PeerId
import io.libp2p.core.pubsub.PubsubSubscription
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.core.crypto.fingerprintHex
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.storage.BlockDigestManifest
import net.lapisphilosophorum.lapisnet.storage.IndexRetention
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.storage.NabuStorageException
import net.lapisphilosophorum.lapisnet.storage.blockDigest
import net.lapisphilosophorum.lapisnet.storage.restoreIndexFromManifest
import java.nio.file.Path

private val logger = KotlinLogging.logger {}

/** Wave R1: file name (inside the node's data directory) of the local list of stored Karma votes. */
const val KARMA_INDEX_FILE = "karma-votes.manifest"
private const val KARMA_INDEX_HEADER = "lapis-karma-votes v1"
private const val KARMA_INDEX_MAX_ENTRIES = KarmaVoteIndex.MAX_PERSISTED_VOTES

/**
 * Karma-specific wiring on top of the domain-agnostic [GossipPubSub]: propagates [KarmaVote]s over
 * a dedicated topic, persists every accepted vote into [NabuStorage], and exposes the tracked vote
 * sets ([currentVotesForTarget]/[currentVotesByVoter]) a viewer needs to compute personalized Karma
 * scores (see `net.lapisphilosophorum.lapisnet.browser.KarmaScoring`, one layer up). Mirrors
 * [net.lapisphilosophorum.lapisnet.virtus.LtrGossip]'s structure and persistence-lifecycle ordering
 * precisely - see that class's doc comment for the general pattern this follows.
 *
 * **No chain verification anywhere in this file - the central design decision for this whole
 * module, stated here because [onGossipMessage] is where it is load-bearing.** [onGossipMessage]
 * validates ONLY structure ([KarmaVoteCodec.decode]) and the [KarmaVote] signature
 * ([KarmaVote.verify]) - it never calls Electrum, never resolves a [ChainAnchorClaim] against a
 * real chain, and never makes any network call of any kind. This mirrors
 * [net.lapisphilosophorum.lapisnet.virtus.OnChainProof]'s already-accepted V0.2.1 "structural-only"
 * precedent and is deliberate for three reasons:
 *  1. Gating message acceptance on a blocking third-party network call (an Electrum round-trip)
 *     would make this node's mesh behavior depend on a third party's uptime - a single slow or
 *     down Electrum server could stall or block gossip validation entirely.
 *  2. Different nodes might reach different Electrum servers (or none at all, per
 *     [ElectrumServers.PLACEHOLDER]'s doc comment) and could therefore resolve the identical
 *     [ChainAnchorClaim] to different real-world truth values, or fail differently - breaking this
 *     codebase's established invariant that the SAME structural+signature rules applied to the SAME
 *     bytes always yield the SAME accept/reject decision on every honest node. A GossipSub
 *     validator that can disagree between honest nodes undermines the mesh's re-propagation
 *     guarantees.
 *  3. It would hand a malicious peer a trivial amplification DoS: flood a topic with structurally
 *     valid, validly-signed [KarmaVote]s carrying fabricated [ChainAnchorClaim]s, and force every
 *     relaying node in the mesh to independently perform an outbound Electrum lookup per message.
 *
 * The REAL chain lookup - resolving a voter's OWN [TimeAnchorClaim] before casting a vote - only
 * ever runs client-side, in [KarmaAnchorCache] (one layer up, in `lapis-net-browser`), never here.
 * A [ChainAnchorClaim] gossiped by a peer is trusted exactly as far as its structural validity and
 * the voter's own signature go - no further. This is the same trust model
 * [net.lapisphilosophorum.lapisnet.virtus.OnChainProof]'s doc comment documents for LTR records: a
 * malicious voter can costlessly fabricate an arbitrarily favorable [ChainAnchorClaim] today, and
 * that is a known, accepted limitation of this wave, not a silent gap.
 *
 * **Publishes full vote bytes, not a [Cid] pointer** - same reasoning as
 * [net.lapisphilosophorum.lapisnet.virtus.LtrGossip]'s own doc comment (a
 * [KarmaVoteCodec.MAX_BODY_SIZE]-bounded vote plus a 64-byte signature is tiny relative to any
 * reasonable gossip message-size ceiling).
 *
 * **Persistence lifecycle order is load-bearing, not stylistic** - identical to
 * [net.lapisphilosophorum.lapisnet.virtus.LtrGossip]:
 *  - Local creation ([announce]): `put()` -> `index.add()` -> `publish()`, publish always last.
 *  - Gossip receipt ([onGossipMessage]): [KarmaVoteIndex.canAccept] (cheap, dedup-only) gates
 *    everything; [KarmaVoteIndex.tryReservePersistence] (a separate, non-evicting cap)
 *    independently gates `put()`; reaching the persistence cap must NOT decline or invalidate the
 *    gossip message - this node's disk budget has no bearing on whether the message is valid or
 *    should keep propagating to the rest of the mesh.
 */
class KarmaGossip private constructor(
    private val pubsub: GossipPubSub,
    private val storage: NabuStorage,
    private val index: KarmaVoteIndex,
    private val subscription: PubsubSubscription,
    private val manifest: BlockDigestManifest?,
    private val onIndexed: ((KarmaVote) -> Unit)?,
) {
    /**
     * Persists, indexes, then publishes an already-locally-verified (self-signed) [vote]. Order
     * matters (see class doc comment): `publish()` is the only externally-visible step and always
     * happens last.
     *
     * If [index.add] declines to track this node's own vote (an exact content-id duplicate - see
     * [KarmaVoteIndex.add]; the index evicts rather than rejects for "full", so that is not a
     * possible cause here), that is logged at `warn` - the vote is still durably persisted and
     * still gets published either way, mirroring
     * [net.lapisphilosophorum.lapisnet.virtus.LtrGossip.announce]'s exact contract.
     *
     * **No delivery guarantee** - see [GossipPubSub.publish]'s doc comment, which this defers to.
     */
    fun announce(vote: KarmaVote) {
        val bytes = KarmaVoteCodec.encode(vote)
        storage.put(bytes)
        remember(manifest, bytes, own = true)
        val added = index.add(vote)
        if (!added) {
            logger.warn {
                "own announced vote (content id ${vote.contentId().fingerprintHex()}) was not tracked " +
                    "locally - already durably persisted and will still be published"
            }
        }
        if (added) notifyIndexed(onIndexed, vote)
        pubsub.publish(KARMA_VOTE_GOSSIP_TOPIC, bytes)
    }

    /**
     * A snapshot of every tracked vote that carries a [ChainAnchorClaim]: what [KarmaAnchorVerifier]'s periodic sweep
     * walks (it is the only way a vote restored from disk, or one the gossip budget declined, gets checked).
     */
    fun allAnchoredVotes(): List<KarmaVote> = index.allVotes().filter { it.timeAnchor is ChainAnchorClaim }

    /** Every tracked [KarmaVote] for [cid], in insertion order - see
     * [KarmaVoteIndex.votesForTarget]'s doc comment on why this is never resolved to one winner. */
    fun currentVotesForTarget(cid: Cid): List<KarmaVote> = index.votesForTarget(cid)

    /** Every tracked [KarmaVote] cast by [voter], in insertion order - the raw input
     * [net.lapisphilosophorum.lapisnet.browser.KarmaScoring] (and, beneath it,
     * [KarmaWeightCalculator]) needs to compute a voter's own `n`. */
    fun currentVotesByVoter(voter: Secp256k1PublicKey): List<KarmaVote> = index.votesByVoter(voter)

    /** Unsubscribes from the gossip topic. No other sub-resources to release - mirrors
     * [net.lapisphilosophorum.lapisnet.virtus.LtrGossip.stop] exactly. */
    fun stop() {
        subscription.unsubscribe()
        manifest?.close()
    }

    companion object {
        /** Dedicated GossipSub topic for Karma vote propagation - deliberately a separate string
         * from [KarmaVote]'s own signing domain-separation tag, same reasoning as
         * [net.lapisphilosophorum.lapisnet.virtus.LtrGossip.LTR_RECORD_GOSSIP_TOPIC]'s doc comment. */
        const val KARMA_VOTE_GOSSIP_TOPIC = "LapisNet:karma-vote-gossip:v1"

        /**
         * Attaches Karma-specific GossipSub wiring on top of an already-[GossipPubSub.attach]-ed
         * [pubsub] and an already-[NabuStorage.attach]-ed [storage]. Subscribes to
         * [KARMA_VOTE_GOSSIP_TOPIC] immediately - see [onGossipMessage] for the validator.
         */
        fun attach(
            pubsub: GossipPubSub,
            storage: NabuStorage,
        ): KarmaGossip = attach(pubsub, storage, null)

        /**
         * Wave R1: like the other [attach], and with [manifestPath] the votes listed there are restored first (see
         * [restore]), synchronously and before the subscription, in append order (a newer vote of the same voter and
         * target replaces the older one); newly stored votes are listed there. A broken manifest never affects a vote.
         */
        fun attach(
            pubsub: GossipPubSub,
            storage: NabuStorage,
            manifestPath: Path?,
        ): KarmaGossip = attach(pubsub, storage, manifestPath, KARMA_INDEX_MAX_ENTRIES, KarmaVoteIndex())

        /**
         * Wave R3: like the other [attach] with a [manifestPath], with an explicit [retention] for the restart restore
         * (default [IndexRetention.KARMA_DEFAULT]: votes older than that, by their signed timestamp, are not restored
         * and leave the manifest). Wave R4: the same holds for votes stamped more than `maxFutureOffset` ahead of the
         * local clock, see [net.lapisphilosophorum.lapisnet.storage.restoreIndexFromManifest] for the clock guard.
         * Applies at start-up only; live gossip is unchanged.
         */
        fun attach(
            pubsub: GossipPubSub,
            storage: NabuStorage,
            manifestPath: Path?,
            retention: IndexRetention,
        ): KarmaGossip = attach(pubsub, storage, manifestPath, KARMA_INDEX_MAX_ENTRIES, KarmaVoteIndex(), retention)

        /**
         * Like [attach] with a [manifestPath], and [onIndexed] is called for every vote that newly entered the index (from
         * gossip or from [announce]) - only after it was validated and added. It must be quick and do no I/O (it runs on
         * the gossip thread); an exception in it is logged and never changes the verdict. Used to hand votes to
         * [KarmaAnchorVerifier.enqueue].
         */
        fun attach(
            pubsub: GossipPubSub,
            storage: NabuStorage,
            manifestPath: Path?,
            onIndexed: (KarmaVote) -> Unit,
        ): KarmaGossip =
            attach(
                pubsub,
                storage,
                manifestPath,
                KARMA_INDEX_MAX_ENTRIES,
                KarmaVoteIndex(),
                IndexRetention.KARMA_DEFAULT,
                onIndexed = onIndexed,
            )

        internal fun attach(
            pubsub: GossipPubSub,
            storage: NabuStorage,
            manifestPath: Path?,
            maxEntries: Int,
            index: KarmaVoteIndex,
            retention: IndexRetention = IndexRetention.KARMA_DEFAULT,
            nowSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
            onIndexed: ((KarmaVote) -> Unit)? = null,
        ): KarmaGossip {
            val manifest = manifestPath?.let { BlockDigestManifest(it, KARMA_INDEX_HEADER, maxEntries) }
            manifest?.let { restore(it, storage, index, retention, nowSeconds) }
            val subscription =
                pubsub.subscribe(KARMA_VOTE_GOSSIP_TOPIC) { bytes, from ->
                    onGossipMessage(bytes, from, storage, index, manifest, onIndexed)
                }
            return KarmaGossip(pubsub, storage, index, subscription, manifest, onIndexed)
        }

        /** Decode and signature check, the single path for gossip and restore; `null` if the vote is not valid. */
        private fun decodeAndVerify(bytes: ByteArray): KarmaVote? {
            val vote =
                try {
                    KarmaVoteCodec.decode(bytes)
                } catch (e: MalformedKarmaVoteException) {
                    return null
                } catch (e: RuntimeException) {
                    return null
                }
            return if (KarmaVote.verify(vote)) vote else null
        }

        private fun restore(
            manifest: BlockDigestManifest,
            storage: NabuStorage,
            index: KarmaVoteIndex,
            retention: IndexRetention,
            nowSeconds: () -> Long,
        ) {
            restoreIndexFromManifest(
                manifest,
                storage,
                KarmaVoteCodec.MAX_BODY_SIZE + RESTORE_BLOCK_SLACK_BYTES,
                "Karma votes",
                ::decodeAndVerify,
                { index.canAccept(it) && index.tryReservePersistence(it) && index.add(it) },
                { index.isTracked(it) },
                timestampOf = { it.timestampSeconds },
                retention = retention,
                nowSeconds = nowSeconds,
                forget = { index.remove(it) },
            )
        }

        /** Lists a stored vote; a manifest fault never affects the vote. */
        private fun remember(
            manifest: BlockDigestManifest?,
            bytes: ByteArray,
            own: Boolean = false,
        ) {
            if (manifest == null) return
            runCatching { manifest.append(blockDigest(bytes), own) }
                .onFailure { logger.debug { "Karma index manifest append failed (${it.javaClass.simpleName})" } }
        }

        private const val RESTORE_BLOCK_SLACK_BYTES = 128

        /**
         * Hands a vote that just entered the index to the verification queue ([KarmaAnchorVerifier.enqueue]). The
         * callback never influences the validation result ("same structure, same decision"): a failure in it is
         * logged and swallowed. It runs outside the index's lock and must not block or do I/O.
         */
        private fun notifyIndexed(
            callback: ((KarmaVote) -> Unit)?,
            vote: KarmaVote,
        ) {
            if (callback == null) return
            try {
                callback(vote)
            } catch (e: RuntimeException) {
                logger.warn { "Karma anchor verification hook failed (${e.javaClass.simpleName})" }
            }
        }

        /**
         * The GossipSub validator: structural decode AND signature verification happen here in one
         * step, gating both this node's acceptance and mesh-wide re-propagation. **No network or
         * chain call of any kind happens in this function** - see this class's doc comment for the
         * full reasoning. Mirrors
         * [net.lapisphilosophorum.lapisnet.virtus.LtrGossip.onGossipMessage]'s three-way structure
         * exactly:
         *  1. [KarmaVoteIndex.canAccept] - cheap, in-memory, dedup-only - declines an exact
         *     content-id duplicate immediately, with no persist attempt, no indexing, and no
         *     re-propagation.
         *  2. For anything that clears step 1, [KarmaVoteIndex.tryReservePersistence] - a separate,
         *     non-evicting cap - decides whether [storage].`put()` is even attempted.
         *  3. [KarmaVoteIndex.add] always runs for a vote that cleared step 1, and this function
         *     always returns `Valid` for it - regardless of whether step 2 actually persisted it.
         *     Only a genuine decode failure, signature failure, or `put()` throwing
         *     [NabuStorageException] returns `Invalid`.
         *
         * Visibility is `internal`, not `private`, purely as a test seam - mirrors
         * `LtrGossip.onGossipMessage`'s own documented reasoning.
         */
        internal fun onGossipMessage(
            bytes: ByteArray,
            from: PeerId,
            storage: NabuStorage,
            index: KarmaVoteIndex,
            manifest: BlockDigestManifest? = null,
            onIndexed: ((KarmaVote) -> Unit)? = null,
        ): ValidationResult {
            val vote =
                decodeAndVerify(bytes) ?: run {
                    logger.debug {
                        "rejected malformed or signature-invalid vote from $from on $KARMA_VOTE_GOSSIP_TOPIC"
                    }
                    return ValidationResult.Invalid
                }
            when (index.admission(vote)) {
                KarmaAdmission.NEW -> Unit
                KarmaAdmission.DUPLICATE -> {
                    logger.debug {
                        "declining duplicate (already-tracked) vote from $from on $KARMA_VOTE_GOSSIP_TOPIC - " +
                            "not persisting or re-propagating"
                    }
                    return ValidationResult.Invalid
                }
                // an older vote of the same voter for the same target than the one we hold (or one we already
                // replaced): well formed, so the relay is not punished, but nothing is reserved, stored or forwarded
                KarmaAdmission.SUPERSEDED -> {
                    logger.debug { "ignoring a superseded vote from $from on $KARMA_VOTE_GOSSIP_TOPIC" }
                    return ValidationResult.Ignore
                }
            }
            if (index.tryReservePersistence(vote)) {
                try {
                    storage.put(bytes)
                    remember(manifest, bytes)
                } catch (e: NabuStorageException) {
                    // Couldn't durably persist - don't vouch for it either (never index/re-propagate
                    // something we failed to store). The reserved persistence slot is not rolled
                    // back here - see KarmaVoteIndex.tryReservePersistence's doc comment.
                    logger.warn(e) { "failed to persist gossip-received vote from $from - declining to accept it" }
                    return ValidationResult.Invalid
                }
            } else {
                // Persistence cap reached - NOT a reason to decline the message. This node's live
                // view and mesh-wide propagation don't depend on this node's own disk budget - see
                // this function's doc comment.
                logger.debug {
                    "persistence cap reached - not durably storing vote from $from on " +
                        "$KARMA_VOTE_GOSSIP_TOPIC (still tracking and propagating it)"
                }
            }
            if (index.add(vote)) {
                notifyIndexed(onIndexed, vote)
            } else {
                // Narrow race: canAccept() and add() are two separate @Synchronized lock
                // acquisitions - a concurrent gossip delivery of the identical content id could win
                // the index slot between the two calls above. Still propagates - see
                // LtrGossip.onGossipMessage's identical reasoning.
                logger.debug {
                    "vote from $from on $KARMA_VOTE_GOSSIP_TOPIC was persisted but lost a narrow index " +
                        "race - propagating anyway"
                }
            }
            return ValidationResult.Valid
        }
    }
}
