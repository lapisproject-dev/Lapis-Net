package net.lapisphilosophorum.lapisnet.karma

import fr.acinq.bitcoin.Transaction
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.ints.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.chain.BlockHeaders
import net.lapisphilosophorum.lapisnet.chain.CoinbaseProof
import net.lapisphilosophorum.lapisnet.chain.EASY_BITS
import net.lapisphilosophorum.lapisnet.chain.ElectrumMode
import net.lapisphilosophorum.lapisnet.chain.ElectrumServerConfig
import net.lapisphilosophorum.lapisnet.chain.FAKE_BLOCK_TIME
import net.lapisphilosophorum.lapisnet.chain.FakeElectrumRpc
import net.lapisphilosophorum.lapisnet.chain.MerkleProof
import net.lapisphilosophorum.lapisnet.chain.SocksProxyConfig
import net.lapisphilosophorum.lapisnet.chain.TokenBucket
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch

private fun dsha(bytes: ByteArray): ByteArray {
    val sha = MessageDigest.getInstance("SHA-256")
    return sha.digest(sha.digest(bytes))
}

private fun servers(world: AnchorWorld): List<FakeElectrumRpc> = VerifierHarness.twoServers(world)

private fun List<FakeElectrumRpc>.calls(): Int = sumOf { it.totalCalls }

private fun harness(
    world: AnchorWorld,
    servers: List<FakeElectrumRpc> = servers(world),
    mode: ElectrumMode = ElectrumMode.CLEARNET,
    limits: AnchorVerifierLimits = AnchorVerifierLimits(),
    floor: java.math.BigInteger = net.lapisphilosophorum.lapisnet.chain.EASY_FLOOR,
    minTip: Int = MIN_TIP,
    stateFile: java.nio.file.Path? = null,
    gossipBudget: TokenBucket = TokenBucket(1_000_000, 1_000.0),
): VerifierHarness =
    VerifierHarness(
        servers,
        mode,
        limits,
        floor,
        minTip,
        stateFile = stateFile,
        gossipBudget = gossipBudget,
    ).also { it.clockAt(world) }

class KarmaAnchorVerifierTest :
    FunSpec({
        suspend fun stateFor(
            world: AnchorWorld,
            configure: (List<FakeElectrumRpc>) -> Unit = {},
            vote: KarmaVote = world.vote(),
            floor: java.math.BigInteger = net.lapisphilosophorum.lapisnet.chain.EASY_FLOOR,
        ): AnchorVerificationState {
            val rpcs = servers(world)
            configure(rpcs)
            val h = harness(world, rpcs, floor = floor)
            return h.check(vote).also { h.verifier.close() }
        }

        test("a consistent claim is not known at first, then verified by two servers") {
            val world = AnchorWorld()
            val rpcs = servers(world)
            val h = harness(world, rpcs)
            val vote = world.vote()
            h.verifier.stateOf(vote) shouldBe AnchorVerificationState.PENDING
            h.check(vote) shouldBe AnchorVerificationState.VERIFIED
            rpcs.forEach { it.totalCalls shouldBeGreaterThan 0 }
            h.verifier.snapshot().verifiedGenesisCount shouldBe 1
            h.verifier.snapshot().verifiedTipCount shouldBe 1
            h.verifier.close()
        }

        test("blocks of any tree shape, odd counts included, verify") {
            stateFor(AnchorWorld(extraBlockTransactions = 3)) shouldBe AnchorVerificationState.VERIFIED
            stateFor(AnchorWorld(extraBlockTransactions = 2)) shouldBe AnchorVerificationState.VERIFIED
            stateFor(AnchorWorld(genesisHeight = 5)) shouldBe AnchorVerificationState.VERIFIED
        }

        test("a genesis header without proof of work is rejected") {
            val world = AnchorWorld(bitsAt = { if (it == 300) 0x1d00ffffL else EASY_BITS })
            stateFor(world) shouldBe AnchorVerificationState.REJECTED
        }

        test("a tip whose headers are easier than the floor is rejected") {
            val harder = BlockHeaders.targetFromBits(0x1f00ffffL)!!
            stateFor(AnchorWorld(), floor = harder) shouldBe AnchorVerificationState.REJECTED
        }

        test("a gap or a header from another chain breaks the link and is rejected") {
            val world = AnchorWorld()
            val other = world.alternative()
            world.chain.headers[world.genesisHeight + 2] = other.headers.getValue(world.genesisHeight + 2)
            stateFor(world) shouldBe AnchorVerificationState.REJECTED
        }

        test("a block time at or below the median time past is rejected") {
            val world =
                AnchorWorld(genesisTimeAt = {
                    if (it ==
                        300
                    ) {
                        FAKE_BLOCK_TIME + 292 * 600L
                    } else {
                        FAKE_BLOCK_TIME + it * 600L
                    }
                })
            stateFor(world) shouldBe AnchorVerificationState.REJECTED
        }

        test("a vote stamped more than two hours in the future is rejected_future, without any call") {
            val world = AnchorWorld()
            val rpcs = servers(world)
            val h = harness(world, rpcs)
            val vote = world.vote(timestamp = h.now / 1000 + 8_000)
            h.check(vote) shouldBe AnchorVerificationState.REJECTED_FUTURE
            rpcs.calls() shouldBe 0
        }

        test("a tip block that is more than two hours younger than the vote is rejected") {
            val world = AnchorWorld()
            val vote = world.vote(timestamp = world.chain.timeAt(world.tipHeight) - 8_000)
            stateFor(world, vote = vote) shouldBe AnchorVerificationState.REJECTED
        }

        test("a genesis block timestamp above the tip block timestamp is not rejected (non-monotonic block times)") {
            val world = AnchorWorld(genesisTimeAt = { FAKE_BLOCK_TIME + it * 600L + 10_000_000L })
            stateFor(world) shouldBe AnchorVerificationState.VERIFIED
        }

        test("an implausibly high tip is rejected, with and without a server answer") {
            val world =
                AnchorWorld(tipHeight = 20_000, tipTimeAt = { FAKE_BLOCK_TIME + 600_000L + (it - 19_989) * 10L })
            stateFor(world) shouldBe AnchorVerificationState.REJECTED

            // refused before any call, from the vote's own time alone
            val honest = AnchorWorld()
            val rpcs = servers(honest)
            val h = harness(honest, rpcs)
            val absurd = honest.vote(anchor = ChainAnchorClaim(300, honest.genesisTxid, 20_000))
            h.check(absurd) shouldBe AnchorVerificationState.REJECTED
            rpcs.calls() shouldBe 0
        }

        test("a merkle proof that does not lead to the header's root is rejected") {
            stateFor(AnchorWorld(), configure = { rpcs ->
                rpcs.forEach { it.merkleHook = { p -> MerkleProof(p.blockHeight, p.pos, listOf(ByteArray(32))) } }
            }) shouldBe AnchorVerificationState.REJECTED
        }

        test("a merkle proof that names another block height is rejected") {
            stateFor(AnchorWorld(), configure = { rpcs ->
                rpcs.forEach { it.merkleHook = { p -> MerkleProof(p.blockHeight + 1, p.pos, p.branchInternal) } }
            }) shouldBe AnchorVerificationState.REJECTED
        }

        test("a branch shorter than the real tree depth (an inner node posing as a leaf) is rejected") {
            val world = AnchorWorld(extraBlockTransactions = 2)
            val coinbase = world.chain.coinbaseTxid(world.genesisHeight)
            val left = dsha(coinbase + world.genesisTxid)
            val right = dsha(ByteArray(32) { 40 } + ByteArray(32) { 41 })
            stateFor(world, configure = { rpcs ->
                rpcs.forEach { it.coinbaseHook = { _ -> CoinbaseProof(left, listOf(right)) } }
            }) shouldBe AnchorVerificationState.REJECTED
        }

        test("a 64-byte transaction (stripped) is rejected") {
            val world = AnchorWorld(genesisOutputScript = ByteArray(4) { 0x51 })
            val stripped =
                world.genesisTx.copy(
                    txIn =
                        world.genesisTx.txIn.map {
                            it.copy(witness = fr.acinq.bitcoin.ScriptWitness.empty)
                        },
                )
            Transaction.write(stripped).size shouldBe 64
            stateFor(world) shouldBe AnchorVerificationState.REJECTED
        }

        test("a raw transaction that does not hash to the asked txid is rejected") {
            val other = AnchorWorld(salt = 3, voter = Secp256k1KeyPair.generate())
            stateFor(AnchorWorld(), configure = { rpcs ->
                rpcs.forEach { it.rawTransactionHook = { _, _ -> Transaction.write(other.genesisTx) } }
            }) shouldBe AnchorVerificationState.REJECTED
        }

        test("a witness that merely ends in the pubkey, over a prevout that is not the voter's P2WPKH, is rejected") {
            stateFor(AnchorWorld(fundingScript = ByteArray(34) { 0x20 })) shouldBe AnchorVerificationState.REJECTED
        }

        test("a nested-P2SH style input (non-empty scriptSig) is rejected") {
            stateFor(AnchorWorld(scriptSig = byteArrayOf(0x16, 0x00, 0x14) + ByteArray(20))) shouldBe
                AnchorVerificationState.REJECTED
        }

        test("two servers that contradict each other are conflicting, and an agreeing pair verifies an hour later") {
            val world = AnchorWorld()
            val alternative = world.alternative()
            val rpcs = listOf(FakeElectrumRpc(world.chain), FakeElectrumRpc(alternative))
            val h = harness(world, rpcs)
            val vote = world.vote()
            h.check(vote) shouldBe AnchorVerificationState.CONFLICTING
            alternative.headers.putAll(world.chain.headers)
            h.advance(59 * 60_000L)
            h.drain()
            h.verifier.stateOf(vote) shouldBe AnchorVerificationState.CONFLICTING
            h.advance(2 * 60_000L)
            h.drain()
            h.verifier.stateOf(vote) shouldBe AnchorVerificationState.VERIFIED
        }

        test("one lying server cannot get a genuine key rejected, whichever server is primary") {
            repeat(2) { liar ->
                val world = AnchorWorld()
                val bad = world.alternative()
                val liarChain = world.alternative()
                // a header from another chain inside the tip window and the genesis window breaks the links
                liarChain.headers[world.tipHeight - 2] = bad.headers.getValue(world.tipHeight - 2)
                liarChain.headers[world.genesisHeight + 2] = bad.headers.getValue(world.genesisHeight + 2)
                val honest = FakeElectrumRpc(world.chain)
                val lying = FakeElectrumRpc(liarChain)
                val rpcs = if (liar == 0) listOf(lying, honest) else listOf(honest, lying)
                val h = harness(world, rpcs)
                val vote = world.vote()
                h.check(vote) shouldBe AnchorVerificationState.CONFLICTING
                h.verifier.close()
            }
        }

        test("one distinct server is single_source and is never asked") {
            val world = AnchorWorld()
            val rpcs = listOf(FakeElectrumRpc(world.chain))
            val h = harness(world, rpcs)
            val vote = world.vote()
            h.check(vote) shouldBe AnchorVerificationState.SINGLE_SOURCE
            rpcs.calls() shouldBe 0
        }

        test("with one of two servers unreachable nothing is verified, and the backoff grows") {
            val world = AnchorWorld()
            val rpcs = servers(world).also { it[1].down = true }
            val h = harness(world, rpcs)
            val vote = world.vote()
            h.check(vote) shouldBe AnchorVerificationState.LOOKUP_FAILED
            var before = rpcs.calls()
            h.advance(20_000)
            h.drain()
            rpcs.calls() shouldBe before
            h.advance(11_000)
            h.drain()
            rpcs.calls() shouldBeGreaterThan before
            before = rpcs.calls()
            h.advance(31_000)
            h.drain()
            rpcs.calls() shouldBe before
            h.advance(30_000)
            h.drain()
            rpcs.calls() shouldBeGreaterThan before
            h.verifier.stateOf(vote) shouldBe AnchorVerificationState.LOOKUP_FAILED
        }

        test("unreachable servers are lookup_failed, never rejected") {
            stateFor(AnchorWorld(), configure = { rpcs -> rpcs.forEach { it.down = true } }) shouldBe
                AnchorVerificationState.LOOKUP_FAILED
        }

        test("an unknown transaction is pending, not a verdict, and is retried after ten minutes") {
            val world = AnchorWorld()
            val rpcs = servers(world).also { list -> list.forEach { it.unknownTransactions = true } }
            val h = harness(world, rpcs)
            val vote = world.vote()
            h.check(vote) shouldBe AnchorVerificationState.PENDING
            rpcs.forEach { it.unknownTransactions = false }
            h.advance(9 * 60_000L)
            h.drain()
            h.verifier.stateOf(vote) shouldBe AnchorVerificationState.PENDING
            h.advance(2 * 60_000L)
            h.drain()
            h.verifier.stateOf(vote) shouldBe AnchorVerificationState.VERIFIED
        }

        test("fewer than six headers from the block are pending") {
            stateFor(AnchorWorld(headersFromGenesis = 4)) shouldBe AnchorVerificationState.PENDING
            stateFor(AnchorWorld(headersFromTip = 5)) shouldBe AnchorVerificationState.PENDING
        }

        test("a tip below the checkpoint is not checkable, without any call") {
            val world = AnchorWorld()
            val rpcs = servers(world)
            val h = harness(world, rpcs, minTip = 2_000)
            h.check(world.vote()) shouldBe AnchorVerificationState.NOT_CHECKABLE
            rpcs.calls() shouldBe 0
        }

        test("without a usable mode nothing is checkable and no client is ever used") {
            for (mode in listOf(ElectrumMode.NONE, ElectrumMode.BLOCKED_BY_ANONYMITY)) {
                val world = AnchorWorld()
                val rpcs = servers(world)
                val h = harness(world, rpcs, mode = mode)
                h.verifier.enqueueOwn(world.voter.publicKey, world.claim)
                h.verifier.start { listOf(world.vote()) }
                h.check(world.vote()) shouldBe AnchorVerificationState.NOT_CHECKABLE
                rpcs.calls() shouldBe 0
                h.verifier.close()
            }
        }

        test("a SOCKS proxy makes the servers usable") {
            val world = AnchorWorld()
            val h = harness(world, mode = ElectrumMode.SOCKS)
            h.check(world.vote()) shouldBe AnchorVerificationState.VERIFIED
        }

        test(
            "the production factory builds no client without a usable transport and tells servers apart by host:port",
        ) {
            val two = listOf(ElectrumServerConfig("a.example", 50001), ElectrumServerConfig("b.example", 50001))
            KarmaAnchorVerifier
                .create(
                    two,
                    null,
                    anonymityActive = true,
                    allowClearnetInAnonymity = false,
                    stateFile = null,
                ).use {
                    it.snapshot().mode shouldBe ElectrumMode.BLOCKED_BY_ANONYMITY
                    it.snapshot().serverCount shouldBe 0
                }
            KarmaAnchorVerifier.create(two, SocksProxyConfig("127.0.0.1", 9050), true, false, null).use {
                it.snapshot().mode shouldBe ElectrumMode.SOCKS
                it.snapshot().serverCount shouldBe 2
            }
            KarmaAnchorVerifier.create(emptyList(), null, false, false, null).use {
                it.snapshot().mode shouldBe ElectrumMode.NONE
            }
            val same =
                listOf(ElectrumServerConfig("A.example", 50001), ElectrumServerConfig("a.example", 50001))
            KarmaAnchorVerifier.create(same, null, false, false, null).use {
                it.snapshot().serverCount shouldBe 1
            }
        }

        test("a flood of gossip votes is bounded by the budget and the queue, and enqueue never calls a server") {
            val world = AnchorWorld()
            val rpcs = servers(world)
            val h = harness(world, rpcs, gossipBudget = TokenBucket(5, 0.0001) { 0L })
            repeat(50) { h.verifier.enqueue(AnchorWorld(voter = Secp256k1KeyPair.generate()).vote()) }
            rpcs.calls() shouldBe 0
            // five votes passed the budget: at most five genesis keys and one shared tip key
            h.verifier.snapshot().queueLength shouldBeLessThanOrEqual 6

            val wide = harness(world, servers(world))
            repeat(600) {
                wide.verifier.enqueue(
                    KarmaVote.create(Secp256k1KeyPair.generate(), targetCid(), world.claim, world.voteTime),
                )
            }
            wide.verifier.snapshot().queueLength shouldBeLessThanOrEqual 256
            wide.servers.filterIsInstance<FakeElectrumRpc>().calls() shouldBe 0
        }

        test("a voter has at most two open genesis keys") {
            val world = AnchorWorld()
            val h = harness(world)
            val votes =
                (1..6).map {
                    KarmaVote.create(
                        world.voter,
                        targetCid(it.toByte()),
                        ChainAnchorClaim(300, ByteArray(32) { _ -> it.toByte() }, 1_000),
                        world.voteTime,
                    )
                }
            h.verifier.sweepOnce(votes)
            // two genesis keys and the one tip key
            h.verifier.snapshot().queueLength shouldBe 3
        }

        test("verified results are not pushed out by a flood of negative ones") {
            val world = AnchorWorld()
            val rpcs = servers(world)
            val h = harness(world, rpcs, limits = AnchorVerifierLimits(maxNegativeEntries = 3))
            val vote = world.vote()
            h.check(vote) shouldBe AnchorVerificationState.VERIFIED
            val flood =
                (1..12).map {
                    KarmaVote.create(
                        Secp256k1KeyPair.generate(),
                        targetCid(),
                        ChainAnchorClaim(300, ByteArray(32) { _ -> 9 }, 1_000),
                        world.voteTime,
                    )
                }
            h.verifier.sweepOnce(flood)
            h.drain()
            h.verifier.stateOf(vote) shouldBe AnchorVerificationState.VERIFIED
        }

        test("stateOf is a lookup only: no call, however often it is asked") {
            val world = AnchorWorld()
            val rpcs = servers(world)
            val h = harness(world, rpcs)
            val vote = world.vote()
            h.check(vote)
            val before = rpcs.calls()
            repeat(5_000) { h.verifier.stateOf(vote) }
            rpcs.calls() shouldBe before
        }

        test("an own anchor goes first, ahead of waiting gossip") {
            val world = AnchorWorld()
            val rpcs = servers(world)
            val h = harness(world, rpcs)
            repeat(5) { h.verifier.enqueue(AnchorWorld(voter = Secp256k1KeyPair.generate()).vote()) }
            h.verifier.enqueueOwn(world.voter.publicKey, world.claim)
            h.verifier.runDueJob() shouldBe true
            rpcs.flatMap { it.rawRequested } shouldContain world.genesisTxid.joinToString("") { "%02x".format(it) }
        }

        test("the watchdog ends a job that hangs") {
            val world = AnchorWorld()
            val rpcs = servers(world).also { list -> list.forEach { it.hang = CountDownLatch(1) } }
            val h = harness(world, rpcs, limits = AnchorVerifierLimits(jobTimeoutMillis = 200))
            val started = System.nanoTime()
            h.check(world.vote()) shouldBe AnchorVerificationState.LOOKUP_FAILED
            ((System.nanoTime() - started) / 1_000_000).toInt() shouldBeLessThanOrEqual 10_000
        }

        test("close ends a job in flight") {
            val world = AnchorWorld()
            val rpcs = servers(world).also { list -> list.forEach { it.hang = CountDownLatch(1) } }
            val h = harness(world, rpcs)
            h.verifier.enqueueOwn(world.voter.publicKey, world.claim)
            h.verifier.start { emptyList() }
            val deadline = System.currentTimeMillis() + 5_000
            while (rpcs.calls() == 0 && System.currentTimeMillis() < deadline) Thread.sleep(10)
            rpcs.calls() shouldBeGreaterThan 0
            val started = System.nanoTime()
            h.verifier.close()
            ((System.nanoTime() - started) / 1_000_000).toInt() shouldBeLessThanOrEqual 5_000
            rpcs.forEach { it.closed shouldBe true }
        }

        test("verified results survive a restart; pending ones do not, a damaged file is ignored") {
            val dir =
                java.nio.file.Files
                    .createTempDirectory("karma-anchor-state")
            val file = dir.resolve(KARMA_ANCHOR_STATE_FILE)
            val world = AnchorWorld()
            val first = harness(world, stateFile = file)
            val vote = world.vote()
            first.check(vote) shouldBe AnchorVerificationState.VERIFIED
            first.verifier.close()

            val rpcs = servers(world)
            val second = harness(world, rpcs, stateFile = file)
            second.verifier.stateOf(vote) shouldBe AnchorVerificationState.VERIFIED
            rpcs.calls() shouldBe 0
            second.verifier.close()

            val pendingWorld = AnchorWorld(headersFromGenesis = 3)
            val third = harness(pendingWorld, stateFile = dir.resolve("pending.state"))
            third.check(pendingWorld.vote()) shouldBe AnchorVerificationState.PENDING
            third.verifier.close()
            val fourth = harness(pendingWorld, stateFile = dir.resolve("pending.state"))
            fourth.verifier.stateOf(pendingWorld.vote()) shouldBe AnchorVerificationState.PENDING
            fourth.verifier.close()

            java.nio.file.Files
                .writeString(dir.resolve("broken.state"), "not our format\nG zz\n")
            val fifth = harness(world, stateFile = dir.resolve("broken.state"))
            fifth.check(vote) shouldBe AnchorVerificationState.VERIFIED
            fifth.verifier.close()
            java.nio.file.Files
                .readString(dir.resolve("broken.state")) shouldBe "not our format\nG zz\n"
        }
    })
