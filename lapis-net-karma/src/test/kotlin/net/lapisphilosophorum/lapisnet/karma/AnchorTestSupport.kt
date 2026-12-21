package net.lapisphilosophorum.lapisnet.karma

import fr.acinq.bitcoin.ByteVector
import fr.acinq.bitcoin.OutPoint
import fr.acinq.bitcoin.Satoshi
import fr.acinq.bitcoin.ScriptWitness
import fr.acinq.bitcoin.Transaction
import fr.acinq.bitcoin.TxIn
import fr.acinq.bitcoin.TxOut
import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import kotlinx.coroutines.Dispatchers
import net.lapisphilosophorum.lapisnet.chain.BitcoinAddressDerivation
import net.lapisphilosophorum.lapisnet.chain.EASY_FLOOR
import net.lapisphilosophorum.lapisnet.chain.ElectrumMode
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpc
import net.lapisphilosophorum.lapisnet.chain.FakeChain
import net.lapisphilosophorum.lapisnet.chain.FakeElectrumRpc
import net.lapisphilosophorum.lapisnet.chain.TokenBucket
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import java.math.BigInteger
import java.nio.file.Path
import java.util.Random

internal const val MIN_TIP = 1_000
internal const val HOUR_MS = 3_600_000L

internal fun targetCid(seed: Byte = 1): Cid =
    Cid.buildCidV1(
        Cid.Codec.Raw,
        Multihash.Type.sha2_256,
        ByteArray(32) {
            seed
        },
    )

/**
 * One voter with a consistent claim: a funding transaction (not mined), a genesis transaction at [genesisHeight]
 * that spends a P2WPKH output of the voter with the witness `[signature, pubkey]`, and a chain with the headers
 * around the genesis and around the tip. Knobs forge single properties.
 */
internal class AnchorWorld(
    val voter: Secp256k1KeyPair = Secp256k1KeyPair.generate(),
    val genesisHeight: Int = 300,
    val tipHeight: Int = MIN_TIP,
    val salt: Int = 0,
    /** Number of headers mined from the genesis block on (6 is a confirmation). */
    val headersFromGenesis: Int = 6,
    val headersFromTip: Int = 6,
    val fundingScript: ByteArray = BitcoinAddressDerivation.p2wpkhScriptPubKey(voter.publicKey),
    val scriptSig: ByteArray = ByteArray(0),
    val genesisOutputScript: ByteArray = ByteArray(22) { 0x51 },
    val extraBlockTransactions: Int = 0,
    bitsAt: ((Int) -> Long)? = null,
    genesisTimeAt: ((Int) -> Long)? = null,
    tipTimeAt: ((Int) -> Long)? = null,
) {
    val fundingTx: Transaction =
        Transaction(
            version = 2L,
            txIn =
                listOf(
                    TxIn(
                        OutPoint(fr.acinq.bitcoin.TxId(ByteArray(32) { 5 }), 0L),
                        ByteVector.empty,
                        TxIn.SEQUENCE_FINAL,
                    ),
                ),
            txOut = listOf(TxOut(Satoshi(10_000L), ByteVector(fundingScript))),
            lockTime = 0L,
        )
    val genesisTx: Transaction =
        Transaction(
            version = 2L,
            txIn =
                listOf(
                    TxIn(
                        OutPoint(fundingTx.hash, 0L),
                        ByteVector(scriptSig),
                        TxIn.SEQUENCE_FINAL,
                        ScriptWitness(listOf(ByteVector(ByteArray(71) { 0x30 }), ByteVector(voter.publicKey.bytes))),
                    ),
                ),
            txOut = listOf(TxOut(Satoshi(9_000L), ByteVector(genesisOutputScript))),
            lockTime = 0L,
        )
    val genesisTxid: ByteArray = genesisTx.hash.value.toByteArray()
    val chain: FakeChain = FakeChain(salt)

    init {
        val fundingTxid = fundingTx.hash.value.toByteArray()
        chain.addTransaction(Transaction.write(fundingTx), fundingTxid, null)
        chain.addTransaction(
            Transaction.write(genesisTx),
            genesisTxid,
            genesisHeight,
            historyScripts = listOf(BitcoinAddressDerivation.p2wpkhScriptPubKey(voter.publicKey)),
        )
        repeat(extraBlockTransactions) { i ->
            chain.blocks.getValue(genesisHeight).add(ByteArray(32) { (i + 40).toByte() })
        }
        val bits = bitsAt ?: { chain.bits }
        chain.mine(genesisHeight - 11, genesisHeight + headersFromGenesis - 1, bits, genesisTimeAt ?: chain::timeAt)
        chain.mine(tipHeight - 11, tipHeight + headersFromTip - 1, bits, tipTimeAt ?: chain::timeAt)
        chain.tip = tipHeight + 5
    }

    val claim: ChainAnchorClaim = ChainAnchorClaim(genesisHeight, genesisTxid, tipHeight)

    /** Stamped just after the tip block, which is where an honest vote sits. */
    val voteTime: Long get() = chain.timeAt(tipHeight) + 60

    fun vote(
        target: Cid = targetCid(),
        timestamp: Long = voteTime,
        anchor: TimeAnchorClaim = claim,
    ): KarmaVote = KarmaVote.create(voter, target, anchor, timestamp)

    /** The same facts on another chain: every header differs, so two servers with it contradict each other. */
    fun alternative(salt: Int = 99): FakeChain = AnchorWorld(voter, genesisHeight, tipHeight, salt).chain
}

/** A [KarmaAnchorVerifier] over [servers] with a virtual clock; [now] is in milliseconds. */
internal class VerifierHarness(
    val servers: List<ElectrumRpc>,
    mode: ElectrumMode = ElectrumMode.CLEARNET,
    limits: AnchorVerifierLimits = AnchorVerifierLimits(),
    floor: BigInteger = EASY_FLOOR,
    minTip: Int = MIN_TIP,
    startMillis: Long = 0,
    stateFile: Path? = null,
    burst: Int = 1_000,
    gossipBudget: TokenBucket = TokenBucket(1_000_000, 1_000.0),
    checkpointTime: Long? = null,
    seed: Long = 1L,
) {
    var now = startMillis
    var slept = 0L
    val verifier =
        KarmaAnchorVerifier(
            clients = servers,
            mode = mode,
            clockMillis = { now },
            dispatcher = Dispatchers.Default.limitedParallelism(1),
            limits = limits,
            rateLimiters = servers.map { TokenBucket(burst, 1.0) { now } },
            floorTarget = floor,
            minTipHeight = minTip,
            checkpointTime = checkpointTime ?: FakeChain().timeAt(minTip),
            store = stateFile?.let { KarmaAnchorStore(it) },
            sleeper = {
                slept += it
                now += it
            },
            random =
                object : Random(seed) {
                    override fun nextDouble(): Double = 0.5
                },
            gossipBudget = gossipBudget,
        )

    /** The clock right after the voter's tip block. */
    fun clockAt(world: AnchorWorld) {
        now = (world.voteTime + 60) * 1000
    }

    suspend fun drain() {
        var steps = 0
        while (verifier.runDueJob()) check(++steps < 10_000)
    }

    /** Offers [votes] to the sweep, works until nothing is due, and returns the state of the first. */
    suspend fun check(vararg votes: KarmaVote): AnchorVerificationState {
        verifier.sweepOnce(votes.toList())
        drain()
        return verifier.stateOf(votes.first())
    }

    fun advance(millis: Long) {
        now += millis
    }

    companion object {
        fun twoServers(world: AnchorWorld): List<FakeElectrumRpc> =
            listOf(FakeElectrumRpc(world.chain), FakeElectrumRpc(world.chain))
    }
}
