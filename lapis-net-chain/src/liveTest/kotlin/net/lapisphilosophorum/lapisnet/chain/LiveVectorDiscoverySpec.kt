package net.lapisphilosophorum.lapisnet.chain

import fr.acinq.bitcoin.Transaction
import io.github.oshai.kotlinlogging.KotlinLogging
import io.kotest.core.annotation.EnabledIf
import io.kotest.core.spec.style.FunSpec
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest

private val logger = KotlinLogging.logger {}

/**
 * Vector search (phase 0), run by hand to renew LiveVectors.kt: `-Plapis.live.electrum=true
 * -Plapis.live.electrum.discover=true [-Plapis.live.electrum.discoverHeight=N]`. Walks the transactions of one block
 * (positions 1..[MAX_POSITIONS]) on ONE server (the last configured one), classifies them and, for P2WPKH spends,
 * counts the history of the spending key. Prints candidates to paste into LiveVectors.kt. It needs the raw
 * `id_from_pos` call, which [ElectrumRpc] does not expose for positions above 0, so it brings a tiny line client of
 * its own - same throttle (1.1 s), hard budget, nothing else.
 */
@EnabledIf(LiveElectrumGate::class)
class LiveVectorDiscoverySpec :
    FunSpec({
        test("discover vector candidates in one block") {
            if (!LiveElectrum.discover) {
                println("vector discovery is a separate opt-in (-Plapis.live.electrum.discover=true): skipped")
                return@test
            }
            val height = System.getProperty("lapis.live.electrum.discoverHeight")?.toInt() ?: LiveVectors.VECTOR_BLOCK
            val server = LiveElectrum.servers().last()
            val budget = LiveRequestBudget(BUDGET)
            val log = LiveCallLog()
            LineClient(server, budget, log).use { client ->
                val candidates = mutableListOf<String>()
                for (pos in 1..MAX_POSITIONS) {
                    val txid =
                        try {
                            client
                                .call(
                                    "blockchain.transaction.id_from_pos",
                                    buildJsonArray {
                                        add(JsonPrimitive(height))
                                        add(JsonPrimitive(pos))
                                        add(JsonPrimitive(false))
                                    },
                                ).let { (it as JsonPrimitive).content }
                        } catch (e: ElectrumRpcException) {
                            break
                        }
                    val raw =
                        client
                            .call("blockchain.transaction.get", buildJsonArray { add(JsonPrimitive(txid)) })
                            .let { (it as JsonPrimitive).content.liveUnhex() }
                    candidates += classify(client, pos, txid, raw)
                }
                println("--- candidates in block $height (paste into LiveVectors.kt) ---")
                candidates.forEach { println(it) }
                log.writeReport("discovery")
            }
        }
    }) {
    private companion object {
        const val BUDGET = 160
        const val MAX_POSITIONS = 40
        const val SMALL_HISTORY = 20

        fun classify(
            client: LineClient,
            pos: Int,
            txid: String,
            raw: ByteArray,
        ): String {
            val tx = Transaction.read(raw)
            val segwit = !MessageDigest.isEqual(dsha(raw).reversedArray(), txid.liveUnhex())
            val kinds =
                tx.txIn.map {
                    val stack = it.witness.stack
                    when {
                        stack.isEmpty() -> "legacy"
                        it.signatureScript.size() == 0 && stack.size == 2 && stack[1].size() == 33 -> "p2wpkh"
                        stack.size == 2 && stack[1].size() == 33 -> "nested"
                        stack.size == 1 -> "taproot"
                        else -> "p2wsh"
                    }
                }
            val opReturn =
                tx.txOut.indexOfFirst {
                    it.publicKeyScript.size() > 0 &&
                        it.publicKeyScript[0] == 0x6a.toByte()
                }
            val form = if (segwit) "segwit" else "legacy"
            var line = "pos $pos txid $txid $form inputs $kinds opReturnOutput $opReturn"
            val spend =
                tx.txIn.firstOrNull {
                    it.signatureScript.size() == 0 &&
                        it.witness.stack.size == 2 &&
                        it.witness.stack[1].size() == 33
                }
            if (spend != null && tx.txIn.size == 1) {
                val pubkey = spend.witness.stack[1].toByteArray()
                val history = client.history(BitcoinAddressDerivation.electrumScriptHash(Secp256k1PublicKey(pubkey)))
                line +=
                    " voterPubkey ${pubkey.liveHex()} voterHistory $history" +
                    if (history <= SMALL_HISTORY) " CANDIDATE" else ""
            }
            return line
        }

        fun dsha(bytes: ByteArray): ByteArray {
            val sha = MessageDigest.getInstance("SHA-256")
            return sha.digest(sha.digest(bytes))
        }
    }
}

/** Plain line-based JSON-RPC to one server: throttled, budgeted, logged. Test code only. */
private class LineClient(
    private val server: LiveServer,
    private val budget: LiveRequestBudget,
    private val log: LiveCallLog,
) : AutoCloseable {
    private val socket = Socket()
    private lateinit var reader: BufferedReader
    private var id = 0
    private var lastEnd = 0L

    init {
        try {
            socket.connect(InetSocketAddress(server.config.host, server.config.port), 10_000)
            socket.soTimeout = 15_000
            reader = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8))
            exchange(
                "server.version",
                buildJsonArray {
                    add(JsonPrimitive("lapis-net"))
                    add(JsonPrimitive("1.4"))
                },
            )
        } catch (e: Exception) {
            // the object is never constructed, so `use {}` could not close the socket
            runCatching { socket.close() }
            throw e
        }
    }

    fun call(
        method: String,
        params: JsonArray,
    ): kotlinx.serialization.json.JsonElement {
        budget.take(method)
        val wait = lastEnd + LiveElectrum.MIN_INTERVAL_MILLIS - System.currentTimeMillis()
        if (wait > 0) Thread.sleep(wait)
        val started = System.currentTimeMillis()
        try {
            val result = exchange(method, params)
            log.record(server.label, method, params.toString(), "ok", System.currentTimeMillis() - started)
            return result
        } catch (e: ElectrumRpcException) {
            log.record(server.label, method, params.toString(), "error", System.currentTimeMillis() - started)
            throw e
        } finally {
            lastEnd = System.currentTimeMillis()
        }
    }

    /** Number of history entries of [scriptHash] (candidates are chosen by a small history, so the answer is small). */
    fun history(scriptHash: ByteArray): Int {
        val result =
            call("blockchain.scripthash.get_history", buildJsonArray { add(JsonPrimitive(scriptHash.liveHex())) })
        return (result as JsonArray).size
    }

    private fun exchange(
        method: String,
        params: JsonArray,
    ): kotlinx.serialization.json.JsonElement {
        val request =
            buildJsonObject {
                put("jsonrpc", "2.0")
                put("id", ++id)
                put("method", method)
                put("params", params)
            }
        socket.getOutputStream().write((request.toString() + "\n").toByteArray())
        socket.getOutputStream().flush()
        while (true) {
            val line = reader.readLine() ?: throw ElectrumRpcException("connection closed")
            val response = Json.parseToJsonElement(line) as? JsonObject ?: continue
            if ((response["id"] as? JsonPrimitive)?.content?.toIntOrNull() != id) continue
            if (response["error"] != null && response["error"] !is kotlinx.serialization.json.JsonNull) {
                logger.debug { "server error on $method" }
                throw ElectrumRpcException("server error")
            }
            return response["result"] ?: throw ElectrumRpcException("no result")
        }
    }

    override fun close() = socket.close()
}
