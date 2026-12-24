package net.lapisphilosophorum.lapisnet.karma

import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair

private val TARGET: Cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { 5 })

private fun vote(
    voter: Secp256k1KeyPair = Secp256k1KeyPair.generate(),
    timestampSeconds: Long = System.currentTimeMillis() / 1000,
): KarmaVote =
    KarmaVote.create(
        voter,
        TARGET,
        ChainAnchorClaim(
            100,
            ByteArray(32) {
                1
            },
            200,
        ),
        timestampSeconds = timestampSeconds,
    )

class KarmaVoteIndexRemoveTest :
    FunSpec({
        test("remove drops the vote from every index and a second remove is a no-op") {
            val index = KarmaVoteIndex()
            val v = vote()
            val other = vote()
            index.add(v) shouldBe true
            index.add(other) shouldBe true
            index.remove(v) shouldBe true
            index.votesForTarget(TARGET) shouldBe listOf(other)
            index.votesByVoter(v.voter) shouldBe emptyList()
            index.canAccept(v) shouldBe true
            index.remove(v) shouldBe false
        }

        test("remove releases the persistence reservation") {
            val index = KarmaVoteIndex(10, 1)
            val a = vote()
            val b = vote()
            index.tryReservePersistence(a) shouldBe true
            index.tryReservePersistence(b) shouldBe false
            index.add(a)
            index.remove(a) shouldBe true
            index.tryReservePersistence(b) shouldBe true
        }

        test("a replaced older vote is not brought back by removing the newer one") {
            val index = KarmaVoteIndex()
            val voter = Secp256k1KeyPair.generate()
            // explicit stamps: the newer signed timestamp wins, not the later arrival
            val older = vote(voter, 1_000)
            val newer = vote(voter, 2_000)
            index.add(older)
            index.add(newer) // replaces older
            index.remove(newer) shouldBe true
            index.votesForTarget(TARGET) shouldBe emptyList()
            index.votesByVoter(voter.publicKey) shouldBe emptyList()
            // the (voter, target) slot is free again
            index.add(vote(voter, 3_000)) shouldBe true
            index.votesForTarget(TARGET).size shouldBe 1
        }
    })
