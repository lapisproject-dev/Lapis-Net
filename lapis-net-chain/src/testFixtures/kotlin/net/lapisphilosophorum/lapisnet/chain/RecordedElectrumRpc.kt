package net.lapisphilosophorum.lapisnet.chain

/*
 * Offline replay of answers that real Electrum servers gave (public mainnet chain data), so that `check` exercises
 * the verification code on real proof of work without any network. The text format is the one the live suite
 * captures with -Plapis.live.electrum.capture=true; one answer per line, everything in lower-case hex, txids and
 * merkle hashes in INTERNAL byte order (as ElectrumRpc hands them out):
 *
 *   # comment                      meta <key> <value>
 *   tip <height>
 *   headers <start> <count> <hex>*
 *   coinbase <height> <txid> <branch>*
 *   merkle <txid> <height> <blockHeight> <pos> <branch>*
 *   raw <txid> <rawHex>
 *   history <scriptHash> (<height>:<txid>)*
 *   notfound <method> <args>*
 */

/** Writes (and reads) the lines of the capture format. */
object RecordedFormat {
    fun headers(
        start: Int,
        count: Int,
        result: List<ByteArray>,
    ): String = "headers $start $count " + result.joinToString(" ") { it.liveHex() }

    fun coinbase(
        height: Int,
        proof: CoinbaseProof,
    ): String =
        "coinbase $height ${proof.txidInternal.liveHex()} " + proof.branchInternal.joinToString(" ") { it.liveHex() }

    fun merkle(
        txid: ByteArray,
        height: Int,
        proof: MerkleProof,
    ): String =
        "merkle ${txid.liveHex()} $height ${proof.blockHeight} ${proof.pos} " +
            proof.branchInternal.joinToString(" ") { it.liveHex() }

    fun history(
        scriptHash: String,
        entries: List<HistoryEntry>,
    ): String = "history $scriptHash " + entries.joinToString(" ") { "${it.height}:${it.txidInternal.liveHex()}" }
}

/** An [ElectrumRpc] answering from recorded lines; whatever was not recorded is an [ElectrumRpcException]. */
class RecordedElectrumRpc(
    text: String,
) : ElectrumRpc {
    private val answers = HashMap<String, List<String>>()
    val meta = HashMap<String, String>()
    val calls =
        java.util.concurrent.atomic
            .AtomicInteger()

    @Volatile
    var closed = false

    init {
        for (raw in text.lines()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = line.split(' ').filter { it.isNotEmpty() }
            when (parts[0]) {
                "meta" -> meta[parts[1]] = parts.drop(2).joinToString(" ")
                "tip" -> answers.putIfAbsent("tip", parts.drop(1))
                "headers" -> answers.putIfAbsent("headers ${parts[1]} ${parts[2]}", parts.drop(3))
                "coinbase" -> answers.putIfAbsent("coinbase ${parts[1]}", parts.drop(2))
                "merkle" -> answers.putIfAbsent("merkle ${parts[1]} ${parts[2]}", parts.drop(3))
                "raw" -> answers.putIfAbsent("raw ${parts[1]}", parts.drop(2))
                "history" -> answers.putIfAbsent("history ${parts[1]}", parts.drop(2))
                "notfound" ->
                    answers.putIfAbsent(
                        "${parts[1]} ${parts.drop(2).joinToString(" ")}".trim(),
                        listOf("notfound"),
                    )
            }
        }
    }

    private fun answer(key: String): List<String> {
        calls.incrementAndGet()
        if (closed) throw ElectrumRpcException("closed")
        val found = answers[key.trim()] ?: throw ElectrumRpcException("not recorded: ${key.take(24)}")
        if (found == listOf("notfound")) throw TxNotFoundException("not found")
        return found
    }

    override fun scriptHashHistory(scriptHash: ByteArray): List<HistoryEntry> =
        answer("history ${scriptHash.liveHex()}").map {
            val (height, txid) = it.split(':')
            HistoryEntry(txid.liveUnhex(), height.toInt())
        }

    override fun rawTransaction(txidInternal: ByteArray): ByteArray =
        answer("raw ${txidInternal.liveHex()}").single().liveUnhex()

    override fun transactionMerkle(
        txidInternal: ByteArray,
        height: Int,
    ): MerkleProof {
        val parts = answer("merkle ${txidInternal.liveHex()} $height")
        return MerkleProof(parts[0].toInt(), parts[1].toInt(), parts.drop(2).map { it.liveUnhex() })
    }

    override fun coinbaseProof(height: Int): CoinbaseProof {
        val parts = answer("coinbase $height")
        return CoinbaseProof(parts[0].liveUnhex(), parts.drop(1).map { it.liveUnhex() })
    }

    override fun blockHeaders(
        startHeight: Int,
        count: Int,
    ): List<ByteArray> = answer("headers $startHeight $count").map { it.liveUnhex() }

    override fun tipHeight(): Int = answer("tip").single().toInt()

    override fun close() {
        closed = true
    }
}

/** The real mainnet answers captured on 2026-12-22 (see the comment at the top of the resource file). */
object MainnetFixture {
    private const val RESOURCE = "mainnet-2026-12-22.txt"

    fun text(): String =
        checkNotNull(MainnetFixture::class.java.getResourceAsStream(RESOURCE)) { "fixture $RESOURCE missing" }
            .use { it.readBytes().toString(Charsets.UTF_8) }

    fun rpc(text: String = text()): RecordedElectrumRpc = RecordedElectrumRpc(text)
}
