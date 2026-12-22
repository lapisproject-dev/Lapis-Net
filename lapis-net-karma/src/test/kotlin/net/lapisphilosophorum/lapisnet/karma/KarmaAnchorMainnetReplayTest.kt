package net.lapisphilosophorum.lapisnet.karma

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import net.lapisphilosophorum.lapisnet.chain.CHECKPOINT_HEIGHT
import net.lapisphilosophorum.lapisnet.chain.CHECKPOINT_TIME
import net.lapisphilosophorum.lapisnet.chain.DIFFICULTY_FLOOR_TARGET
import net.lapisphilosophorum.lapisnet.chain.LiveVectors
import net.lapisphilosophorum.lapisnet.chain.MainnetFixture
import net.lapisphilosophorum.lapisnet.chain.RecordedElectrumRpc
import net.lapisphilosophorum.lapisnet.chain.liveUnhex
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

/**
 * The Karma anchor verifier on a REAL mainnet claim: a real P2WPKH spend (block 945506, two blocks after a retarget, so
 * its 17-header window crosses it), a real run of headers at a real tip, real difficulty. Honest limit: the "quorum"
 * here is the same recording twice (two replay servers), so it does NOT show that independent servers agree; the opt-in
 * live suite does (see docs/running.adoc). The clock is the one of the capture.
 */
class KarmaAnchorMainnetReplayTest :
    FunSpec({
        val text = MainnetFixture.text()
        val meta = RecordedElectrumRpc(text).meta
        val capturedAt = meta.getValue("capturedAtSeconds").toLong()
        val voter = Secp256k1PublicKey(meta.getValue("voterPubkey").liveUnhex())
        val claim =
            ChainAnchorClaim(
                meta.getValue("genesisHeight").toInt(),
                meta.getValue("genesisTxid").liveUnhex(),
                meta.getValue("tipHeightAtVote").toInt(),
            )

        fun harness(recording: String = text) =
            VerifierHarness(
                servers = listOf(MainnetFixture.rpc(recording), MainnetFixture.rpc(recording)),
                floor = DIFFICULTY_FLOOR_TARGET,
                minTip = CHECKPOINT_HEIGHT,
                startMillis = capturedAt * 1000,
                checkpointTime = CHECKPOINT_TIME,
            )

        suspend fun VerifierHarness.settle(
            who: Secp256k1PublicKey = voter,
            what: ChainAnchorClaim = claim,
        ): AnchorVerificationState {
            verifier.enqueueOwn(who, what)
            drain()
            return verifier.stateOfClaim(who, what, capturedAt)
        }

        test("the genesis txid in the fixture is in internal byte order, as the claim wants it") {
            // the Electrum wire (and the fixture's `raw`/`merkle` keys) use internal order in RecordedElectrumRpc
            claim.genesisTxid.size shouldBe 32
            claim.genesisTxid.toList() shouldBe LiveVectors.P2WPKH_SPEND.txidInternal.toList()
        }

        test("a real claim is VERIFIED on real headers, with real proof of work and a real retarget in its window") {
            harness().settle() shouldBe AnchorVerificationState.VERIFIED
        }

        test("a flipped byte in a real header is not accepted") {
            val lines = text.lines().toMutableList()
            val at = lines.indexOfFirst { it.startsWith("headers 945495 17 ") }
            val parts = lines[at].split(' ').toMutableList()
            // the block of the transaction is the 12th header (index 11 of 17); flip a nibble of its merkle root
            val header = parts[3 + 11].toCharArray()
            header[2 * 40] = if (header[2 * 40] == '0') '1' else '0'
            parts[3 + 11] = String(header)
            lines[at] = parts.joinToString(" ")
            // the forged header no longer meets its own target: both replay servers prove the claim wrong
            harness(lines.joinToString("\n")).settle() shouldBe AnchorVerificationState.REJECTED
        }

        test("a wrong height or a voter who did not sign it is not accepted") {
            harness().settle(
                what = ChainAnchorClaim(claim.genesisBlockHeight + 1, claim.genesisTxid, claim.tipHeightAtVote),
            ) shouldNotBe
                AnchorVerificationState.VERIFIED
            harness().settle(who = Secp256k1KeyPair.generate().publicKey) shouldBe AnchorVerificationState.REJECTED
        }
    })
