package net.lapisphilosophorum.lapisnet.virtus

import fr.acinq.bitcoin.ByteVector32
import fr.acinq.bitcoin.Chain
import fr.acinq.bitcoin.PrivateKey
import fr.acinq.bitcoin.utils.Either
import fr.acinq.lightning.Feature
import fr.acinq.lightning.FeatureSupport
import fr.acinq.lightning.Features
import fr.acinq.lightning.MilliSatoshi
import fr.acinq.lightning.payment.Bolt11Invoice
import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import java.security.MessageDigest
import java.security.SecureRandom

/** Shared record builders for the eviction/manifest tests (every call yields a distinct record). */
internal object LtrTestRecords {
    private val features =
        Features(
            mapOf(
                Feature.VariableLengthOnion to FeatureSupport.Mandatory,
                Feature.PaymentSecret to FeatureSupport.Mandatory,
            ),
        )

    fun cid(seed: Int): Cid =
        Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { (seed + it).toByte() })

    fun onChain(
        seed: Int,
        timestamp: Long = System.currentTimeMillis() / 1000,
    ): LtrRecord =
        LtrRecord.create(
            Secp256k1KeyPair.generate(),
            cid(seed),
            Secp256k1KeyPair.generate().publicKey,
            1000,
            OnChainProof(ByteArray(32) { (seed * 7 + it).toByte() }, outputIndex = seed and 0xF),
            timestamp,
        )

    fun lightning(
        seed: Int,
        timestamp: Long = System.currentTimeMillis() / 1000,
    ): LtrRecord {
        val viewId = Secp256k1KeyPair.generate()
        val cid = cid(seed)
        val preimage = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val paymentHash = MessageDigest.getInstance("SHA-256").digest(preimage)
        val invoice =
            Bolt11Invoice
                .create(
                    chain = Chain.Mainnet,
                    amount = MilliSatoshi(1000),
                    paymentHash = ByteVector32(paymentHash),
                    privateKey = PrivateKey(viewId.privateKey.bytes),
                    description = Either.Left(LightningProofVerifier.canonicalMemo(cid, viewId.publicKey)),
                    minFinalCltvExpiryDelta = Bolt11Invoice.DEFAULT_MIN_FINAL_EXPIRY_DELTA,
                    features = features,
                ).write()
        return LtrRecord.create(
            Secp256k1KeyPair.generate(),
            cid,
            viewId.publicKey,
            1000,
            LightningProof(preimage, paymentHash, invoice),
            timestamp,
        )
    }

    fun id(record: LtrRecord) = LtrContentId(record.contentId())
}
