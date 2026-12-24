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
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import net.lapisphilosophorum.lapisnet.storage.BlockDigestManifest
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import java.nio.file.Files
import java.security.MessageDigest
import java.security.SecureRandom

private const val NOW = 1_800_000_000L
private const val DAY = 86_400L

private fun cidOf(seed: Byte): Cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { seed })

private val FEATURES =
    Features(
        mapOf(
            Feature.VariableLengthOnion to FeatureSupport.Mandatory,
            Feature.PaymentSecret to FeatureSupport.Mandatory,
        ),
    )

private fun lightningProofFor(
    cid: Cid,
    viewId: Secp256k1KeyPair,
    amountMsat: Long,
): LightningProof {
    val preimage = ByteArray(32).also { SecureRandom().nextBytes(it) }
    val paymentHash = MessageDigest.getInstance("SHA-256").digest(preimage)
    val invoice =
        Bolt11Invoice
            .create(
                chain = Chain.Mainnet,
                amount = MilliSatoshi(amountMsat),
                paymentHash = ByteVector32(paymentHash),
                privateKey = PrivateKey(viewId.privateKey.bytes),
                description = Either.Left(LightningProofVerifier.canonicalMemo(cid, viewId.publicKey)),
                minFinalCltvExpiryDelta = Bolt11Invoice.DEFAULT_MIN_FINAL_EXPIRY_DELTA,
                features = FEATURES,
            ).write()
    return LightningProof(preimage, paymentHash, invoice)
}

private fun lightningRecord(
    payer: Secp256k1KeyPair,
    seed: Byte,
    timestamp: Long,
): LtrRecord {
    val viewId = Secp256k1KeyPair.generate()
    val cid = cidOf(seed)
    return LtrRecord.create(payer, cid, viewId.publicKey, 1000, lightningProofFor(cid, viewId, 1000), timestamp)
}

private fun onChainRecord(
    payer: Secp256k1KeyPair,
    seed: Byte,
    timestamp: Long,
): LtrRecord =
    LtrRecord.create(
        payer,
        cidOf(seed),
        Secp256k1KeyPair.generate().publicKey,
        1000,
        OnChainProof(ByteArray(32) { seed }, outputIndex = 0),
        timestamp,
    )

class LtrFutureTimestampTest :
    FunSpec({
        fun withNode(block: (NabuStorage, GossipPubSub, io.libp2p.core.PeerId) -> Unit) {
            val identity = DualKeyIdentity.generate()
            val node = LapisNode.create(identity)
            node.start(bootstrapPeers = emptyList())
            try {
                val storage = NabuStorage.attach(node, Files.createTempDirectory("ltr-future"))
                val pubsub = GossipPubSub.attach(node)
                try {
                    block(storage, pubsub, DualKeyIdentity.generate().deriveLibp2pPeerId())
                } finally {
                    runCatching { pubsub.stop() }
                }
            } finally {
                node.stop()
            }
        }

        test(
            "a Lightning record stamped 24 h + 1 s ahead is ignored: not indexed, not stored, not listed, no reservation",
        ) {
            withNode { storage, _, from ->
                val payer = Secp256k1KeyPair.generate()
                val far = lightningRecord(payer, 1, NOW + DAY + 1)
                val ok = lightningRecord(payer, 2, NOW)
                val manifestPath = Files.createTempDirectory("ltr-future-m").resolve("m")
                val manifest = BlockDigestManifest(manifestPath, "lapis-ltr-records v1", 100)
                val index = LtrRecordIndex(maxTracked = 100, maxPersisted = 1, maxUnverifiedOnChain = 10)

                LtrGossip.onGossipMessage(
                    LtrRecordCodec.encode(far),
                    from,
                    storage,
                    index,
                    manifest,
                    nowSeconds = { NOW },
                ) shouldBe ValidationResult.Ignore

                index.recordsFor(far.cid, far.viewId).shouldBeEmpty()
                (Files.exists(manifestPath) && Files.readAllLines(manifestPath).count { it.isNotBlank() } > 1) shouldBe
                    false
                // the single persistence slot was not consumed by the ignored record
                index.tryReservePersistence(ok) shouldBe true
                manifest.close()
            }
        }

        test("exactly 24 h ahead and one day in the past are accepted") {
            withNode { storage, _, from ->
                val payer = Secp256k1KeyPair.generate()
                val edge = lightningRecord(payer, 3, NOW + DAY)
                val old = lightningRecord(payer, 4, NOW - DAY)
                val index = LtrRecordIndex()
                LtrGossip.onGossipMessage(
                    LtrRecordCodec.encode(edge),
                    from,
                    storage,
                    index,
                    nowSeconds = { NOW },
                ) shouldBe
                    ValidationResult.Valid
                LtrGossip.onGossipMessage(
                    LtrRecordCodec.encode(old),
                    from,
                    storage,
                    index,
                    nowSeconds = { NOW },
                ) shouldBe
                    ValidationResult.Valid
            }
        }

        test("an on-chain record far in the future is ignored as well") {
            withNode { storage, _, from ->
                val record = onChainRecord(Secp256k1KeyPair.generate(), 5, NOW + 30 * DAY)
                val index = LtrRecordIndex()
                LtrGossip.onGossipMessage(
                    LtrRecordCodec.encode(record),
                    from,
                    storage,
                    index,
                    nowSeconds = { NOW },
                ) shouldBe
                    ValidationResult.Ignore
                index.recordsFor(record.cid, record.viewId).shouldBeEmpty()
            }
        }

        test("a failing clock fails closed: the record is ignored") {
            withNode { storage, _, from ->
                val record = onChainRecord(Secp256k1KeyPair.generate(), 6, NOW)
                val index = LtrRecordIndex()
                LtrGossip.onGossipMessage(
                    LtrRecordCodec.encode(record),
                    from,
                    storage,
                    index,
                    nowSeconds = { error("clock broke") },
                ) shouldBe ValidationResult.Ignore
                index.recordsFor(record.cid, record.viewId).shouldBeEmpty()
            }
        }

        test("announce declines an own record stamped too far ahead and publishes nothing") {
            withNode { storage, pubsub, _ ->
                val index = LtrRecordIndex()
                val gossip = LtrGossip.attach(pubsub, storage, null, 100, index, nowSeconds = { NOW })
                try {
                    val far = onChainRecord(Secp256k1KeyPair.generate(), 7, NOW + 2 * DAY)
                    gossip.announce(far) shouldBe false
                    index.recordsFor(far.cid, far.viewId).shouldBeEmpty()
                    val fine = onChainRecord(Secp256k1KeyPair.generate(), 8, NOW)
                    gossip.announce(fine) shouldBe true
                } finally {
                    gossip.stop()
                }
            }
        }

        test("a negative timestamp is a decode error and cannot be created") {
            val payer = Secp256k1KeyPair.generate()
            shouldThrow<IllegalArgumentException> { onChainRecord(payer, 9, -1L) }
            val marker = 0x1122334455667788L
            val bytes = LtrRecordCodec.encode(onChainRecord(payer, 9, marker))
            val needle =
                java.nio.ByteBuffer
                    .allocate(8)
                    .putLong(marker)
                    .array()
            var at = -1
            for (i in 0..bytes.size - 8) {
                if ((0 until 8).all { bytes[i + it] == needle[it] }) at = i
            }
            check(at >= 0)
            val patched = bytes.copyOf()
            for (i in 0 until 8) patched[at + i] = 0xFF.toByte()
            shouldThrow<MalformedLtrRecordException> { LtrRecordCodec.decode(patched) }
        }

        test("decayedWeightMsat does not misbehave at the Long extremes") {
            val record = onChainRecord(Secp256k1KeyPair.generate(), 10, 1L)
            // "now" absurdly far in the past: the record is in the future, never worth more than its face value
            LtrWeightCalculator.decayedWeightMsat(record, Long.MIN_VALUE) shouldBe record.initialValueMsat.toDouble()
            val zero = onChainRecord(Secp256k1KeyPair.generate(), 11, 0L)
            (LtrWeightCalculator.decayedWeightMsat(zero, Long.MAX_VALUE) < 1e-9) shouldBe true
        }
    })
