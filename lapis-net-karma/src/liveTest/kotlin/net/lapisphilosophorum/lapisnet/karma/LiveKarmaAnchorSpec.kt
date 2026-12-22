package net.lapisphilosophorum.lapisnet.karma

import io.kotest.core.annotation.EnabledIf
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.ints.shouldBeInRange
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.chain.BlockHeaders
import net.lapisphilosophorum.lapisnet.chain.CHECKPOINT_HEIGHT
import net.lapisphilosophorum.lapisnet.chain.CHECKPOINT_TIME
import net.lapisphilosophorum.lapisnet.chain.DIFFICULTY_FLOOR_TARGET
import net.lapisphilosophorum.lapisnet.chain.ElectrumMode
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpcException
import net.lapisphilosophorum.lapisnet.chain.LiveBudgetExhausted
import net.lapisphilosophorum.lapisnet.chain.LiveCallLog
import net.lapisphilosophorum.lapisnet.chain.LiveElectrum
import net.lapisphilosophorum.lapisnet.chain.LiveElectrumGate
import net.lapisphilosophorum.lapisnet.chain.LiveRequestBudget
import net.lapisphilosophorum.lapisnet.chain.LiveVectors
import net.lapisphilosophorum.lapisnet.chain.TokenBucket
import net.lapisphilosophorum.lapisnet.chain.liveClient
import net.lapisphilosophorum.lapisnet.chain.liveHex
import net.lapisphilosophorum.lapisnet.chain.liveUnhex
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import org.opentest4j.TestAbortedException
import java.nio.file.Files

/**
 * KarmaAnchorVerifier and ElectrumTimeAnchorSource on the real chain, through three real servers, throttled to more
 * than one second per server. The verifier is built exactly as `KarmaAnchorVerifier.create()` builds it (clients
 * with `maxHeaders = 17`, the real floor, checkpoint and limits) except for the rate limiter: `create()` allows a burst
 * of 10, which would break the "one request per second" rule of this suite. Driven by hand (`enqueueOwn`,
 * `runDueJob`): no background worker, no sweep.
 */
@EnabledIf(LiveElectrumGate::class)
class LiveKarmaAnchorSpec :
    FunSpec({
        val budget = LiveRequestBudget(120)
        val log = LiveCallLog()
        // A public server can be down on the day. Each one is probed once (its tip); the verifier works with those that
        // answered, and with fewer than two the verifier checks are reported as "not counted" (a quorum needs two).
        val probedTips = mutableListOf<Int>()
        val reachable by lazy {
            LiveElectrum.servers().filter { server ->
                val probe = liveClient(server, maxHeaders = 17, budget = budget, log = log)
                try {
                    probedTips += probe.tipHeight()
                    true
                } catch (e: LiveBudgetExhausted) {
                    throw e
                } catch (e: ElectrumRpcException) {
                    false
                } finally {
                    probe.close()
                }
            }
        }
        val clients by lazy { reachable.map { liveClient(it, maxHeaders = 17, budget = budget, log = log) } }
        val dir = Files.createTempDirectory("lapis-live-karma")
        val storeFile = dir.resolve("karma-anchor.manifest")
        var built: KarmaAnchorVerifier? = null
        val verifier by lazy {
            KarmaAnchorVerifier(
                clients = clients,
                mode = ElectrumMode.CLEARNET,
                clockMillis = System::currentTimeMillis,
                dispatcher = Dispatchers.IO.limitedParallelism(1),
                limits = AnchorVerifierLimits(),
                rateLimiters = clients.map { TokenBucket(capacity = 1, perSecond = 1.0) },
                floorTarget = DIFFICULTY_FLOOR_TARGET,
                minTipHeight = CHECKPOINT_HEIGHT,
                checkpointTime = CHECKPOINT_TIME,
                store = KarmaAnchorStore(storeFile),
            ).also { built = it }
        }

        afterSpec {
            built?.close() // closes the clients as well
            ChainFiles.cleanUp(dir)
            log.writeReport("karma")
        }

        /** A check that could not be made is reported as skipped (neither passed nor failed), never as passed. */
        fun notCounted(reason: String): Nothing {
            println("NOT COUNTED: $reason")
            throw TestAbortedException("not counted: $reason")
        }

        /** Skips the test unless at least two servers answered (the verifier needs a quorum of two). */
        fun requireQuorum() {
            if (reachable.size < 2) {
                notCounted("only ${reachable.size} server(s) answered, the verifier needs two (see the report)")
            }
        }

        fun nowSeconds() = System.currentTimeMillis() / 1000

        /** Queues the claim as this node's own and works until nothing is due (at most four jobs). */
        fun settle(
            voter: Secp256k1PublicKey,
            claim: ChainAnchorClaim,
            timestampSeconds: Long = nowSeconds(),
        ): AnchorVerificationState {
            verifier.enqueueOwn(voter, claim)
            runBlocking { repeat(4) { if (!verifier.runDueJob()) return@runBlocking } }
            return verifier.stateOfClaim(voter, claim, timestampSeconds).also {
                println("claim height ${claim.genesisBlockHeight} tip ${claim.tipHeightAtVote} -> $it")
            }
        }

        /**
         * The verdict must be [expected]. One exception, said out loud: a real server can fail during the run (timeouts
         * were seen on 2026-12-22); the verifier then rightly gives no verdict (LOOKUP_FAILED, PENDING) and retries later.
         * If a server did fail at the connection level, a missing verdict is reported as "not counted" instead of failing;
         * a WRONG verdict (VERIFIED where it must not be, REJECTED where it must be VERIFIED) always fails.
         */
        fun expectState(
            expected: AnchorVerificationState,
            actual: AnchorVerificationState,
        ) {
            if (actual == expected) return
            val noVerdict = actual == AnchorVerificationState.LOOKUP_FAILED || actual == AnchorVerificationState.PENDING
            val dead = log.deadServers().filter { dead -> reachable.any { it.label == dead } }
            check(noVerdict && dead.isNotEmpty()) {
                "expected $expected, got $actual (failed servers: $dead)"
            }
            notCounted("expected $expected, got $actual because of a failed server $dead")
        }

        fun expectRejected(state: AnchorVerificationState) {
            state shouldNotBe AnchorVerificationState.VERIFIED
            expectState(AnchorVerificationState.REJECTED, state)
        }

        val voter = Secp256k1PublicKey(LiveVectors.P2WPKH_SPEND_PUBKEY.liveUnhex())
        val spend = LiveVectors.P2WPKH_SPEND
        var tip = 0

        /** A server that answered the probe can still fail later; that run of the check is then "not counted". */
        fun <T> excusedIfServerFailed(block: () -> T): T {
            try {
                return block()
            } catch (e: ElectrumRpcException) {
                val dead = log.deadServers().filter { dead -> reachable.any { it.label == dead } }
                if (dead.isEmpty()) throw e
                notCounted("a server failed during the check $dead (${e.message})")
            }
        }

        fun claim(
            tx: net.lapisphilosophorum.lapisnet.chain.LiveTx = spend,
            height: Int = tx.height,
            tipHeight: Int = tip - 5,
        ) = ChainAnchorClaim(height, tx.txidInternal, tipHeight)

        test("the lowest tip of the servers is known (the vote claims five blocks below it)") {
            requireQuorum()
            tip = probedTips.min()
            tip shouldBeInRange (LiveVectors.EXPECTED_MIN_TIP..2_000_000)
        }

        test("a real P2WPKH spend with a real tip is VERIFIED, and the stored block is the real block") {
            requireQuorum()
            val state = settle(voter, claim())
            expectState(AnchorVerificationState.VERIFIED, state)
            val stored = KarmaAnchorStore(storeFile).load()
            val genesis = stored.single { it.key.startsWith("G ") }
            // a server that failed during the run is marked dead; ask one that is still alive, and if none is, skip
            val realHash =
                excusedIfServerFailed {
                    val alive =
                        clients.firstOrNull { !it.isDead } ?: notCounted("no server is left to ask for the header")
                    BlockHeaders.hashInternal(BlockHeaders.parse(alive.blockHeaders(spend.height, 1).single()))
                }
            genesis.blockHashHex shouldBe realHash.liveHex()
            stored.map { it.key } shouldContain "T ${tip - 5}"
            // the quorum: the other servers were asked for the header of the proven block and of the block five later
            println("verified; calls per server are in the report below (a quorum needs at least 2 answering servers)")
        }

        test("a vote at exactly the checkpoint height is VERIFIED (lower edge of the tip side)") {
            requireQuorum()
            expectState(AnchorVerificationState.VERIFIED, settle(voter, claim(tipHeight = CHECKPOINT_HEIGHT)))
        }

        test("negative cases are never VERIFIED") {
            requireQuorum()
            // the wrong height: the real transaction is not in that block (servers answer with an error: lookup failed)
            for (wrong in listOf(spend.height - 1, spend.height + 1)) {
                settle(voter, claim(height = wrong)) shouldNotBe AnchorVerificationState.VERIFIED
            }
            // a transaction id that does not exist: "not found" is no verdict, the claim stays pending
            val unknown = ChainAnchorClaim(spend.height, ByteArray(32) { 0x42 }, tip - 5)
            expectState(AnchorVerificationState.PENDING, settle(voter, unknown))
            // a real transaction that this voter did not sign: REJECTED once two servers agree
            expectRejected(settle(voter, claim(LiveVectors.LEGACY_TX)))
            // a tip implausibly far in the future needs no network at all
            settle(voter, claim(tipHeight = tip + 100_000)) shouldBe AnchorVerificationState.REJECTED
            // a tip a little above the real one: not enough headers yet
            settle(voter, claim(tipHeight = tip + 3)) shouldNotBe AnchorVerificationState.VERIFIED
            // a timestamp far in the future
            verifier.stateOfClaim(voter, claim(), nowSeconds() + 3 * 24 * 3_600) shouldBe
                AnchorVerificationState.REJECTED_FUTURE
        }

        test("spends that are no native P2WPKH spend of the voter are REJECTED by design") {
            requireQuorum()
            val multisigVoter = Secp256k1PublicKey(LiveVectors.P2WSH_SPEND_SCRIPT_PUBKEY.liveUnhex())
            expectRejected(settle(multisigVoter, claim(LiveVectors.P2WSH_SPEND)))
            val nestedVoter = Secp256k1PublicKey(LiveVectors.NESTED_P2WPKH_PUBKEY.liveUnhex())
            expectRejected(settle(nestedVoter, claim(LiveVectors.NESTED_P2WPKH)))
            // taproot: a throw-away key, it appears in no witness of that transaction
            val throwAway = Secp256k1KeyPair.generate().publicKey
            expectRejected(settle(throwAway, claim(LiveVectors.TAPROOT_SPEND)))
        }

        test("ElectrumTimeAnchorSource finds the real first spend and the tip (through the servers that answer)") {
            requireQuorum()
            excusedIfServerFailed {
                val source = ElectrumTimeAnchorSource(clients)
                val found = source.findFirstOutgoingTransaction(voter)
                found shouldBe TimeAnchorLookupResult.Found(spend.height, spend.txidInternal)
                val sourceTip = source.currentChainTipHeight()
                sourceTip shouldBeInRange (tip..tip + 3)
                // the tip is asked for twice, a block can arrive in between: accept a window of one block each way
                source.anchorTipHeight(spend.height) shouldBeInRange (sourceTip - 6..sourceTip - 4)
            }
        }
    })

/** Removes the throw-away directory of a spec (kept apart so that the spec file stays about the test). */
private object ChainFiles {
    fun cleanUp(dir: java.nio.file.Path) {
        runCatching { Files.walk(dir).sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}
