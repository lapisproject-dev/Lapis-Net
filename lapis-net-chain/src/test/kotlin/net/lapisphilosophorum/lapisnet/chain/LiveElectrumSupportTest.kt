package net.lapisphilosophorum.lapisnet.chain

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

/** The pieces of the live suite that need no network: strict server parsing, the budget, the replay's strictness. */
class LiveElectrumSupportTest :
    FunSpec({
        test("the server override is parsed strictly") {
            LiveElectrum.parseServers(null) shouldBe null
            LiveElectrum.parseServers("  ") shouldBe null
            LiveElectrum
                .parseServers("a.example.org:50001, 127.0.0.1:50002")!!
                .map { it.config } shouldBe
                listOf(ElectrumServerConfig("a.example.org", 50001), ElectrumServerConfig("127.0.0.1", 50002))
            for (bad in listOf(
                "a:1,b:2,c:3,d:4",
                "host",
                "host:0",
                "host:65536",
                "host:x",
                "ho st:1",
                "h/ost:1",
                "a:1:2",
                ":50001",
                "user@h:1",
            )) {
                shouldThrow<IllegalArgumentException> { LiveElectrum.parseServers(bad) }
            }
        }

        test("the request budget is a hard stop that no verifier mistakes for a lookup failure") {
            val budget = LiveRequestBudget(2)
            budget.take("tip")
            budget.take("tip")
            val failure = shouldThrow<LiveBudgetExhausted> { budget.take("tip") }
            val asThrowable: Throwable = failure
            (asThrowable is ElectrumRpcException) shouldBe false
        }

        test("a replay knows only what was recorded") {
            val rpc = MainnetFixture.rpc()
            shouldThrow<ElectrumRpcException> { rpc.blockHeaders(1, 1) }
            shouldThrow<ElectrumRpcException> { rpc.rawTransaction(ByteArray(32)) }
            rpc.close()
            shouldThrow<ElectrumRpcException> { rpc.blockHeaders(CHECKPOINT_HEIGHT, 1) }
        }

        /** An [ElectrumRpc] whose `tipHeight` always throws [failure] (or answers 7 when there is none). */
        fun failing(failure: ElectrumRpcException?): ElectrumRpc =
            object : ElectrumRpc {
                override fun scriptHashHistory(scriptHash: ByteArray): List<HistoryEntry> = error("unused")

                override fun rawTransaction(txidInternal: ByteArray): ByteArray = error("unused")

                override fun transactionMerkle(
                    txidInternal: ByteArray,
                    height: Int,
                ): MerkleProof = error("unused")

                override fun coinbaseProof(height: Int): CoinbaseProof = error("unused")

                override fun blockHeaders(
                    startHeight: Int,
                    count: Int,
                ): List<ByteArray> = error("unused")

                override fun tipHeight(): Int = failure?.let { throw it } ?: 7
            }

        fun throttled(
            host: String,
            failure: ElectrumRpcException?,
            singleServer: Boolean,
            log: LiveCallLog = LiveCallLog(),
        ) = ThrottledElectrumRpc(
            failing(failure),
            LiveServer(host, ElectrumServerConfig(host, 50001)),
            LiveRequestBudget(10),
            log,
            singleServer,
        )

        test("a connection failure of a single-server client marks the server dead, and later calls fail at once") {
            val log = LiveCallLog()
            val rpc = throttled("dead1.invalid", ElectrumRpcException("Electrum connection failed (X)"), true, log)
            shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
            rpc.isDead shouldBe true
            log.deadServers() shouldBe listOf("dead1.invalid")
            shouldThrow<ElectrumRpcException> { rpc.tipHeight() }.message shouldBe "live server marked dead"
        }

        test("an error answer of the server does not kill it") {
            val rpc = throttled("alive1.invalid", ElectrumRpcException("server error: method not found"), true)
            shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
            rpc.isDead shouldBe false
        }

        test("a failover client survives a single 'connection failed', but not 'none of the servers answered'") {
            val failover = throttled("failover1.invalid", ElectrumRpcException("Electrum connection failed (X)"), false)
            shouldThrow<ElectrumRpcException> { failover.tipHeight() }
            failover.isDead shouldBe false
            val exhausted = throttled("failover2.invalid", ElectrumRpcException("none of the servers answered"), false)
            shouldThrow<ElectrumRpcException> { exhausted.tipHeight() }
            exhausted.isDead shouldBe true
        }

        test("a working server is not dead") {
            val rpc = throttled("ok1.invalid", null, true)
            rpc.tipHeight() shouldBe 7
            rpc.isDead shouldBe false
        }
    })
