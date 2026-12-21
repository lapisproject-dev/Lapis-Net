package net.lapisphilosophorum.lapisnet.browser

import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.karma.AnchorVerificationState
import net.lapisphilosophorum.lapisnet.karma.BitcoinTimeAnchorSource
import net.lapisphilosophorum.lapisnet.karma.ChainAnchorClaim
import net.lapisphilosophorum.lapisnet.karma.KarmaAnchorStatusProvider
import net.lapisphilosophorum.lapisnet.karma.KarmaAnchorVerifier
import net.lapisphilosophorum.lapisnet.karma.KarmaVote
import net.lapisphilosophorum.lapisnet.karma.TimeAnchorLookupResult
import net.lapisphilosophorum.lapisnet.trust.TrustGraph
import net.lapisphilosophorum.lapisnet.trust.VeritasGrant

private fun cid(seed: Byte): Cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { seed })

class KarmaVerifiedScoringTest :
    FunSpec({
        val local = Secp256k1KeyPair.generate()
        val voters = List(5) { Secp256k1KeyPair.generate() }
        val graph =
            TrustGraph.fromGrants(
                voters.map { VeritasGrant.create(local, it.publicKey, trustMicros = 1_000_000) },
            )
        val votes =
            voters.mapIndexed { i, v ->
                KarmaVote.create(
                    v,
                    cid(1),
                    ChainAnchorClaim(0, ByteArray(32) { (i + 1).toByte() }, 100),
                    timestampSeconds = 1_000,
                )
            }
        val byVoter: (net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey) -> List<KarmaVote> =
            { key -> votes.filter { it.voter == key } }

        fun statuses(vararg states: AnchorVerificationState) =
            KarmaAnchorStatusProvider { vote -> states[votes.indexOf(vote)] }

        test("only verified votes make up the score; every state but VERIFIED is worth zero") {
            for (state in AnchorVerificationState.entries) {
                val expected = if (state == AnchorVerificationState.VERIFIED) 500.0 else 0.0
                KarmaScoring.personalizedKarmaForTarget(votes, byVoter, graph, local.publicKey) { state } shouldBe
                    expected
            }
        }

        test("the breakdown sorts the states into what a reader sees, and verified plus the rest add up") {
            val provider =
                statuses(
                    AnchorVerificationState.VERIFIED,
                    AnchorVerificationState.PENDING,
                    AnchorVerificationState.LOOKUP_FAILED,
                    AnchorVerificationState.SINGLE_SOURCE,
                    AnchorVerificationState.CONFLICTING,
                )
            KarmaScoring.karmaBreakdown(votes, provider) shouldBe
                KarmaStateCounts(verified = 1, pending = 2, notCheckable = 1, rejected = 1)
            KarmaScoring.karmaBreakdown(
                votes,
                statuses(
                    AnchorVerificationState.NOT_CHECKABLE,
                    AnchorVerificationState.REJECTED,
                    AnchorVerificationState.REJECTED_FUTURE,
                    AnchorVerificationState.NO_ANCHOR,
                    AnchorVerificationState.VERIFIED,
                ),
            ) shouldBe KarmaStateCounts(verified = 1, pending = 0, notCheckable = 1, rejected = 2)
        }

        test("a timeline entry with an uncheckable Karma has score 0 and shows the counters") {
            val author = Secp256k1KeyPair.generate().publicKey
            val candidate = TimelineCandidate(cid(1), author, publishedAtEpochSeconds = 1_000)
            val entry =
                TimelineBuilder
                    .build(
                        graph,
                        local.publicKey,
                        listOf(candidate),
                        emptyMap(),
                        AllVerifiedProvider,
                        karmaVotesByCid = mapOf(cid(1) to votes),
                        karmaVotesByVoter = byVoter,
                        karmaStatus = { AnchorVerificationState.NOT_CHECKABLE },
                    ).single()
            entry.karmaScore shouldBe 0.0
            entry.karmaVoteCount shouldBe 5
            entry.karmaCounts shouldBe KarmaStateCounts(notCheckable = 5)
        }

        test(
            "the own anchor: a claim without a usable verifier is reported as not checkable, a lookup without one as no_anchor",
        ) {
            val identity = Secp256k1KeyPair.generate()
            val found =
                object : BitcoinTimeAnchorSource {
                    var result: TimeAnchorLookupResult = TimeAnchorLookupResult.Found(100, ByteArray(32) { 7 })

                    override fun findFirstOutgoingTransaction(
                        pubkey: net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey,
                    ) = result

                    override fun currentChainTipHeight(): Int = 5_000
                }
            // no verifier at all
            KarmaAnchorCache(found).currentOwnAnchor(identity).state shouldBe AnchorVerificationState.NOT_CHECKABLE
            // a verifier without servers: nothing can be checked, the claim stays in the cache and is not dropped
            KarmaAnchorVerifier.create(emptyList(), null, false, false, null).use { verifier ->
                val cache = KarmaAnchorCache(found, verifier)
                val own = cache.currentOwnAnchor(identity)
                own.state shouldBe AnchorVerificationState.NOT_CHECKABLE
                // the margin of five lives in ElectrumTimeAnchorSource
                (own.claim as ChainAnchorClaim).tipHeightAtVote shouldBe 5_000
                found.result = TimeAnchorLookupResult.NotFound
                cache.currentOwnAnchor(identity).claim.shouldBeChainAnchor() // the genesis stays cached
                val fresh = KarmaAnchorCache(found, verifier).currentOwnAnchor(Secp256k1KeyPair.generate())
                fresh.state shouldBe AnchorVerificationState.NO_ANCHOR
            }
        }
    })

private fun Any.shouldBeChainAnchor() {
    (this is ChainAnchorClaim) shouldBe true
}
