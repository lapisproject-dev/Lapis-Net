package net.lapisphilosophorum.lapisnet.chain

import java.security.MessageDigest

/** What the three chain live specs share: one budget, one log, the check helper. About 100 calls are expected. */
internal object ChainLive {
    /** More than the first estimate (90): three servers times about 30 calls, plus the cross-server comparison. */
    val budget = LiveRequestBudget(140)
    val log = LiveCallLog()

    /** One client per server as `KarmaAnchorVerifier.create()` builds it (it needs 17 headers; here 6 suffice). */
    fun client(server: LiveServer): ThrottledElectrumRpc = liveClient(server, 6, budget, log)

    /**
     * Runs [block] against one server. A server that does not answer at all (connection failure) is reported as
     * "DID NOT ANSWER" and the check ends without failing: the cross-server spec insists on at least two answers.
     * Any other failure is a failure of the test.
     */
    fun onServer(
        rpc: ThrottledElectrumRpc,
        block: (ThrottledElectrumRpc) -> Unit,
    ) {
        try {
            block(rpc)
        } catch (e: ElectrumRpcException) {
            if (rpc.isDead) {
                println("${rpc.server.label}: DID NOT ANSWER (${e.message}); this check is not counted for it")
            } else {
                throw e
            }
        }
    }

    fun dsha(bytes: ByteArray): ByteArray {
        val sha = MessageDigest.getInstance("SHA-256")
        return sha.digest(sha.digest(bytes))
    }

    fun parse(raw: List<ByteArray>): List<Header> = raw.map { BlockHeaders.parse(it) }

    /** [count] consecutive headers from [start] in calls of at most six (the default limit of `OnChainProofVerifier`). */
    fun headers(
        rpc: ElectrumRpc,
        start: Int,
        count: Int,
    ): List<Header> {
        val result = mutableListOf<ByteArray>()
        while (result.size < count) {
            val chunk = rpc.blockHeaders(start + result.size, minOf(6, count - result.size))
            if (chunk.isEmpty()) break
            result += chunk
        }
        return parse(result)
    }
}
