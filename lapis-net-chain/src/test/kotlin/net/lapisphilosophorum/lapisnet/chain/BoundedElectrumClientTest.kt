package net.lapisphilosophorum.lapisnet.chain

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.longs.shouldBeLessThan
import io.kotest.matchers.shouldBe
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.time.Duration
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread

private val TXID = ByteArray(32) { it.toByte() }

/** A local server that answers each request line with whatever [respond] returns for `(id, method)`. */
private class FakeServer(
    private val respond: (Int, String) -> String?,
) : AutoCloseable {
    private val socket = ServerSocket(0, 10, InetAddress.getLoopbackAddress())
    private val open = CopyOnWriteArrayList<Socket>()
    val methods = CopyOnWriteArrayList<String>()
    val config = ElectrumServerConfig("127.0.0.1", socket.localPort)

    init {
        thread(isDaemon = true) {
            while (!socket.isClosed) {
                val client = runCatching { socket.accept() }.getOrNull() ?: break
                open.add(client)
                thread(isDaemon = true) { runCatching { serve(client) } }
            }
        }
    }

    private fun serve(client: Socket) {
        val reader = client.getInputStream().bufferedReader()
        while (true) {
            val line = reader.readLine() ?: return
            val id = Regex("\"id\":(\\d+)").find(line)!!.groupValues[1].toInt()
            val method = Regex("\"method\":\"([^\"]+)\"").find(line)!!.groupValues[1]
            methods.add(method)
            val answer =
                if (method == "server.version") result(id, "[\"fake\",\"1.4\"]") else respond(id, method) ?: continue
            client.getOutputStream().write((answer + "\n").toByteArray())
            client.getOutputStream().flush()
        }
    }

    override fun close() {
        socket.close()
        open.forEach { it.close() }
    }
}

private fun result(
    id: Int,
    json: String,
) = "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":$json}"

private fun client(
    vararg servers: ElectrumServerConfig,
    readTimeout: Duration = Duration.ofSeconds(30),
) = BoundedElectrumClient(servers.toList(), null, readTimeout = readTimeout)

private fun InputStream.readExactly(count: Int): ByteArray = readNBytes(count).also { check(it.size == count) }

class BoundedElectrumClientTest :
    FunSpec({
        fun <T> against(
            respond: (Int, String) -> String?,
            block: (BoundedElectrumClient, FakeServer) -> T,
        ): T = FakeServer(respond).use { server -> client(server.config).use { block(it, server) } }

        test("negotiates the protocol first, skips notifications and reads a transaction") {
            against(
                { id, _ -> "{\"method\":\"blockchain.headers.subscribe\",\"params\":[]}\n" + result(id, "\"00ff\"") },
            ) {
                rpc,
                server,
                ->
                rpc.rawTransaction(TXID).toList() shouldBe listOf<Byte>(0, -1)
                server.methods.toList() shouldBe listOf("server.version", "blockchain.transaction.get")
            }
        }

        test("refuses oversized and malformed answers") {
            against({ id, _ -> result(id, "\"" + "0".repeat(1 shl 21) + "\"") }) { rpc, _ ->
                shouldThrow<ElectrumRpcException> { rpc.rawTransaction(TXID) }
            }
            against({ id, _ -> result(id, "\"" + "00".repeat(400_001) + "\"") }) { rpc, _ ->
                shouldThrow<ElectrumRpcException> { rpc.rawTransaction(TXID) }
            }
            val hash = "\"" + "ab".repeat(32) + "\""
            val branch = List(33) { hash }.joinToString(",")
            against({ id, _ -> result(id, "{\"merkle\":[$branch],\"pos\":0,\"block_height\":1}") }) { rpc, _ ->
                shouldThrow<ElectrumRpcException> { rpc.transactionMerkle(TXID, 1) }
            }
            val history = List(1_001) { "{\"tx_hash\":$hash,\"height\":1}" }.joinToString(",")
            against({ id, _ -> result(id, "[$history]") }) { rpc, _ ->
                shouldThrow<HistoryTooLargeException> { rpc.scriptHashHistory(TXID) }
            }
            against({ id, _ -> result(id, "{\"count\":2,\"hex\":\"00\"}") }) { rpc, _ ->
                shouldThrow<ElectrumRpcException> { rpc.blockHeaders(1, 6) }
            }
        }

        test("reads the coinbase proof of a block and refuses a too deep or malformed one") {
            val hash = "\"" + "ab".repeat(32) + "\""
            against({ id, _ -> result(id, "{\"tx_hash\":$hash,\"merkle\":[$hash,$hash]}") }) { rpc, server ->
                val proof = rpc.coinbaseProof(7)
                proof.branchInternal.size shouldBe 2
                server.methods.toList() shouldBe listOf("server.version", "blockchain.transaction.id_from_pos")
            }
            val deep = List(33) { hash }.joinToString(",")
            against({ id, _ -> result(id, "{\"tx_hash\":$hash,\"merkle\":[$deep]}") }) { rpc, _ ->
                shouldThrow<ElectrumRpcException> { rpc.coinbaseProof(7) }
            }
            against({ id, _ -> result(id, "{\"merkle\":[$hash]}") }) { rpc, _ ->
                shouldThrow<ElectrumRpcException> { rpc.coinbaseProof(7) }
            }
        }

        test("a watchdog of a finished job cannot cancel the next job") {
            against({ id, _ -> result(id, "{\"height\":5}") }) { rpc, _ ->
                val first = rpc.beginJob()
                val second = rpc.beginJob()
                rpc.cancelJob(first)
                rpc.tipHeight() shouldBe 5
                rpc.cancelJob(second)
                shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
            }
        }

        test("a cancelled call stops trying further servers") {
            FakeServer { _, _ -> null }.use { server ->
                client(server.config, server.config, server.config).use { rpc ->
                    val canceller =
                        Thread {
                            Thread.sleep(300)
                            rpc.cancelCurrentCall()
                        }
                    val started = System.nanoTime()
                    canceller.start()
                    shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
                    canceller.join()
                    // without the cancel flag the three tarpitting servers would cost 3 x 30 s
                    ((System.nanoTime() - started) / 1_000_000) shouldBeLessThan 10_000L
                }
            }
        }

        test("an unknown transaction has its own exception and no server text is passed on") {
            against({ id, _ ->
                "{\"id\":$id,\"error\":{\"code\":2,\"message\":\"No such mempool or blockchain transaction\"}}"
            }) { rpc, _ ->
                shouldThrow<TxNotFoundException> { rpc.rawTransaction(TXID) }
            }
        }

        test("gives up after too many foreign answers and after the read timeout") {
            val foreign = List(20) { result(100_000, "1") }.joinToString("\n")
            against({ _, _ -> foreign }) { rpc, _ ->
                shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
            }
            FakeServer { _, _ -> null }.use { server ->
                client(server.config, readTimeout = Duration.ofMillis(500)).use { rpc ->
                    shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
                }
            }
        }

        test("moves on to the next server and connects only when used") {
            val dead = ServerSocket(0).use { ElectrumServerConfig("127.0.0.1", it.localPort) }
            FakeServer { id, _ -> result(id, "{\"height\":7}") }.use { server ->
                client(dead, server.config).use { rpc ->
                    server.methods.size shouldBe 0
                    rpc.tipHeight() shouldBe 7
                    rpc.currentServerIndex shouldBe 1
                }
            }
            val empty = BoundedElectrumClient(emptyList(), null)
            shouldThrow<ElectrumRpcException> { empty.tipHeight() }
        }

        test("hands the host name to the SOCKS proxy unresolved") {
            var addressType = 0
            var requestedHost = ""
            ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { proxy ->
                val handler =
                    thread(isDaemon = true) {
                        proxy.accept().use { client ->
                            val input = client.getInputStream()
                            val greeting = input.readExactly(2)
                            input.readExactly(greeting[1].toInt())
                            client.getOutputStream().write(byteArrayOf(5, 0))
                            val request = input.readExactly(4)
                            addressType = request[3].toInt()
                            if (addressType == 3) {
                                requestedHost = String(input.readExactly(input.read()))
                            }
                        }
                    }
                val rpc =
                    BoundedElectrumClient(
                        listOf(ElectrumServerConfig("electrum.example.onion", 50001)),
                        SocksProxyConfig("127.0.0.1", proxy.localPort),
                        readTimeout = Duration.ofSeconds(5),
                    )
                rpc.use { shouldThrow<ElectrumRpcException> { it.tipHeight() } }
                handler.join(5_000)
            }
            addressType shouldBe 3
            requestedHost shouldBe "electrum.example.onion"
        }
    })
