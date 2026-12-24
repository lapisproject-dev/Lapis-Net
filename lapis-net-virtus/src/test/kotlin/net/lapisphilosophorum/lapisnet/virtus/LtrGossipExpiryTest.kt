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
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import net.lapisphilosophorum.lapisnet.storage.BlockDigestManifest
import net.lapisphilosophorum.lapisnet.storage.IndexRetention
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.storage.blockDigest
import net.lapisphilosophorum.lapisnet.storage.rawBlockCid
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.FileTime
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

private const val HEADER = "lapis-ltr-records v1"
private const val MAX = LtrRecordIndex.MAX_PERSISTED_RECORDS
private const val DAY = 86_400L
private const val NOW = 1_800_000_000L
private val MAX_AGE = IndexRetention.LTR_DEFAULT.maxAge!!.seconds

private val CID: Cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { 9 })
private val VIEW_KEYS: Secp256k1KeyPair = Secp256k1KeyPair.generate()
private val VIEW = VIEW_KEYS.publicKey

private val INVOICE_FEATURES =
    Features(
        mapOf(
            Feature.VariableLengthOnion to FeatureSupport.Mandatory,
            Feature.PaymentSecret to FeatureSupport.Mandatory,
        ),
    )

private fun onChain(
    ts: Long,
    seed: Byte = 1,
): LtrRecord =
    LtrRecord.create(
        Secp256k1KeyPair.generate(),
        CID,
        VIEW,
        initialValueMsat = 1000,
        proof = OnChainProof(ByteArray(32) { seed }, 0),
        timestampSeconds = ts,
    )

private fun validLightningProof(amountMsat: Long): LightningProof {
    val preimage = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
    val paymentHash =
        java.security.MessageDigest
            .getInstance("SHA-256")
            .digest(preimage)
    val invoice =
        Bolt11Invoice
            .create(
                chain = Chain.Mainnet,
                amount = MilliSatoshi(amountMsat),
                paymentHash = ByteVector32(paymentHash),
                privateKey = PrivateKey(VIEW_KEYS.privateKey.bytes),
                description = Either.Left(LightningProofVerifier.canonicalMemo(CID, VIEW)),
                minFinalCltvExpiryDelta = Bolt11Invoice.DEFAULT_MIN_FINAL_EXPIRY_DELTA,
                features = INVOICE_FEATURES,
            ).write()
    return LightningProof(preimage, paymentHash, invoice)
}

private fun lightning(
    proof: LightningProof,
    ts: Long,
): LtrRecord =
    LtrRecord.create(
        Secp256k1KeyPair.generate(),
        CID,
        VIEW,
        initialValueMsat = 5000,
        proof = proof,
        timestampSeconds = ts,
    )

private fun enc(item: LtrRecord): ByteArray = LtrRecordCodec.encode(item)

private fun snapshot(gossip: LtrGossip): Set<List<Byte>> =
    gossip.currentRecords(CID, VIEW).map { enc(it).toList() }.toSet()

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

private fun lines(dir: Path): List<String> = Files.readAllLines(dir.resolve(LTR_INDEX_FILE))

/** The R4 clock guard reads the manifest's modification time, so tests must not depend on the real clock. */
private fun pinMtime(
    dir: Path,
    seconds: Long = NOW - 3_600,
) {
    Files.setLastModifiedTime(dir.resolve(LTR_INDEX_FILE), FileTime.from(seconds, TimeUnit.SECONDS))
}

private fun <T> session(
    dir: Path,
    now: Long = NOW,
    retention: IndexRetention = IndexRetention.LTR_DEFAULT,
    maxEntries: Int = MAX,
    index: LtrRecordIndex = LtrRecordIndex(),
    block: (NabuStorage, LtrGossip, LtrRecordIndex) -> T,
): T {
    val node = LapisNode.create(DualKeyIdentity.generate())
    node.start(bootstrapPeers = emptyList())
    try {
        val storage = NabuStorage.attach(node, dir)
        try {
            val pubsub = GossipPubSub.attach(node)
            try {
                val gossip =
                    LtrGossip.attach(
                        pubsub,
                        storage,
                        dir.resolve(LTR_INDEX_FILE),
                        maxEntries,
                        index,
                        retention,
                        { now },
                        statusProvider = AllVerifiedProvider,
                    )
                try {
                    return block(storage, gossip, index)
                } finally {
                    gossip.stop()
                }
            } finally {
                pubsub.stop()
            }
        } finally {
            storage.stop()
        }
    } finally {
        node.stop()
    }
}

private fun receive(
    dir: Path,
    storage: NabuStorage,
    bytes: ByteArray,
    index: LtrRecordIndex,
): ValidationResult {
    val manifest = BlockDigestManifest(dir.resolve(LTR_INDEX_FILE), HEADER, MAX)
    try {
        return LtrGossip.onGossipMessage(
            bytes,
            DualKeyIdentity.generate().deriveLibp2pPeerId(),
            storage,
            index,
            manifest,
            nowSeconds = { NOW },
        )
    } finally {
        manifest.close()
    }
}

class LtrGossipExpiryTest :
    FunSpec({
        test("on-chain records: the boundary is kept, one second older is dropped and compacted").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r3-ltr-boundary")
            val fresh = onChain(NOW, 1)
            val atLimit = onChain(NOW - MAX_AGE, 2)
            val expired = onChain(NOW - MAX_AGE - 1, 3)
            session(dir) { _, gossip, _ -> listOf(expired, atLimit, fresh).forEach { gossip.announce(it) } }
            lines(dir).size shouldBe 4
            session(dir) { _, gossip, _ ->
                snapshot(gossip) shouldBe setOf(enc(atLimit).toList(), enc(fresh).toList())
            }
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(atLimit))), hex(blockDigest(enc(fresh))))
            session(dir) { _, gossip, _ -> snapshot(gossip).size shouldBe 2 }
            lines(dir).size shouldBe 3
        }

        test("own and gossiped records are treated alike, an expired one is gone from the weight").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r3-ltr-mixed")
            val ownOld = onChain(NOW - MAX_AGE - 3 * DAY, 4)
            val gossipOld = onChain(NOW - MAX_AGE - 3 * DAY, 5)
            val ownNew = onChain(NOW - DAY, 6)
            val gossipNew = onChain(NOW - 2 * DAY, 7)
            val index = LtrRecordIndex()
            session(dir, index = index) { storage, gossip, _ ->
                gossip.announce(ownOld)
                gossip.announce(ownNew)
                receive(dir, storage, enc(gossipOld), index) shouldBe ValidationResult.Valid
                receive(dir, storage, enc(gossipNew), index) shouldBe ValidationResult.Valid
            }
            session(dir) { _, gossip, _ ->
                snapshot(gossip) shouldBe setOf(enc(ownNew).toList(), enc(gossipNew).toList())
            }
            lines(dir).size shouldBe 3
        }

        test("a record stamped in the future (clock skew) is restored").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r3-ltr-skew")
            val ahead = onChain(NOW + 120, 8)
            session(dir) { _, gossip, _ -> gossip.announce(ahead) }
            session(dir) { _, gossip, _ -> snapshot(gossip) shouldBe setOf(enc(ahead).toList()) }
        }

        test("on-chain records: 24 h ahead is kept, one second more is dropped and compacted").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r4-ltr-boundary")
            val fresh = onChain(NOW, 21)
            val atLimit = onChain(NOW + DAY, 22)
            val beyond = onChain(NOW + DAY + 1, 23)
            // the live future guard (24 h) also applies to announce(): seed with a clock that is just ahead
            session(dir, now = NOW + 1) { _, gossip, _ ->
                listOf(beyond, atLimit, fresh).forEach { gossip.announce(it) }
                // live gossip is unchanged
                snapshot(gossip).size shouldBe 3
            }
            pinMtime(dir)
            session(dir) { _, gossip, _ ->
                snapshot(gossip) shouldBe setOf(enc(atLimit).toList(), enc(fresh).toList())
                gossip.currentWeight(CID, VIEW, NOW + DAY) shouldBe
                    LtrWeightCalculator.accumulatedWeightMsat(listOf(atLimit, fresh), AllVerifiedProvider, NOW + DAY)
            }
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(atLimit))), hex(blockDigest(enc(fresh))))
        }

        test("a future Lightning record stays listed and its payment hash is refused over two restarts").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r4-ltr-replay")
            val proof = validLightningProof(5000)
            val future = lightning(proof, NOW + 10 * DAY)
            val fresh = onChain(NOW, 24)
            session(dir, now = NOW + 10 * DAY) { _, gossip, _ ->
                gossip.announce(future)
                gossip.announce(fresh)
            }
            repeat(2) { _ ->
                pinMtime(dir)
                val index = LtrRecordIndex()
                session(dir, index = index) { storage, gossip, _ ->
                    snapshot(gossip) shouldBe setOf(enc(fresh).toList())
                    index.hasLightningPaymentBeenUsed(CID, VIEW, proof.paymentHash) shouldBe true
                    val replay = lightning(proof, NOW)
                    receive(dir, storage, enc(replay), index) shouldBe ValidationResult.Invalid
                    gossip.announce(replay) shouldBe false
                }
                lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(future))), hex(blockDigest(enc(fresh))))
            }
            // documented behaviour: once the clock has caught up to less than 24 h, the record is restored
            pinMtime(dir)
            session(dir, now = NOW + 10 * DAY - 3_600) { _, gossip, _ ->
                snapshot(gossip) shouldBe setOf(enc(future).toList(), enc(fresh).toList())
            }
        }

        test("a future Lightning record keeps its reservation, a future on-chain record frees it").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r4-ltr-cap")
            val live1 = onChain(NOW, 25)
            val live2 = onChain(NOW, 26)
            session(dir, now = NOW + 10 * DAY, maxEntries = 4) { _, gossip, _ ->
                gossip.announce(lightning(validLightningProof(5000), NOW + 10 * DAY))
                gossip.announce(onChain(NOW + 10 * DAY, 27))
                gossip.announce(live1)
                gossip.announce(live2)
            }
            pinMtime(dir)
            val index = LtrRecordIndex(LtrRecordIndex.MAX_TRACKED_RECORDS, 4)
            session(dir, maxEntries = 4, index = index) { storage, gossip, _ ->
                snapshot(gossip) shouldBe setOf(enc(live1).toList(), enc(live2).toList())
                val x = onChain(NOW, 28)
                val y = onChain(NOW, 29)
                receive(dir, storage, enc(x), index) shouldBe ValidationResult.Valid
                receive(dir, storage, enc(y), index) shouldBe ValidationResult.Valid
                storage.getLocal(rawBlockCid(enc(x))).shouldNotBeNull()
                storage.getLocal(rawBlockCid(enc(y))) shouldBe null
            }
        }

        test("live, future on-chain, future Lightning and expired records together").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r4-ltr-mixed")
            val live = onChain(NOW, 30)
            val futureLightning = lightning(validLightningProof(5000), NOW + 10 * DAY)
            session(dir, now = NOW + 10 * DAY) { _, gossip, _ ->
                gossip.announce(live)
                gossip.announce(onChain(NOW + 10 * DAY, 31))
                gossip.announce(futureLightning)
                gossip.announce(onChain(NOW - MAX_AGE - DAY, 32))
            }
            pinMtime(dir)
            session(dir) { _, gossip, _ -> snapshot(gossip) shouldBe setOf(enc(live).toList()) }
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(live))), hex(blockDigest(enc(futureLightning))))
        }

        test("a clock that is behind the file drops no record").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r4-ltr-behind")
            val r1 = onChain(NOW, 33)
            val r2 = onChain(NOW - DAY, 34)
            session(dir) { _, gossip, _ -> listOf(r1, r2).forEach { gossip.announce(it) } }
            pinMtime(dir, NOW)
            val before = lines(dir)
            session(dir, now = NOW - 60 * DAY) { _, gossip, _ ->
                snapshot(gossip) shouldBe setOf(enc(r1).toList(), enc(r2).toList())
            }
            lines(dir) shouldBe before
        }

        test("a clock that jumped far forward does not wipe the records").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r3-ltr-jump")
            val r1 = onChain(NOW - 10 * DAY, 9)
            val r2 = onChain(NOW - 5 * DAY, 10)
            session(dir) { _, gossip, _ ->
                gossip.announce(r1)
                gossip.announce(r2)
            }
            session(dir, now = NOW + 10 * 365 * DAY) { _, gossip, _ ->
                snapshot(gossip) shouldBe setOf(enc(r1).toList(), enc(r2).toList())
            }
        }

        test("an expired Lightning record stays listed and its spent payment hash is still refused").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r3-ltr-replay")
            val proof = validLightningProof(5000)
            val expired = lightning(proof, NOW - MAX_AGE - 5 * DAY)
            val fresh = onChain(NOW, 11)
            session(dir) { _, gossip, _ ->
                gossip.announce(expired)
                gossip.announce(fresh)
            }
            repeat(2) { _ ->
                val index = LtrRecordIndex()
                session(dir, index = index) { storage, gossip, _ ->
                    // the record itself is no longer in the index (so it carries no weight) ...
                    snapshot(gossip) shouldBe setOf(enc(fresh).toList())
                    // ... but the same Lightning payment, re-signed by a new payer with a fresh timestamp, is refused
                    val replay = lightning(proof, NOW)
                    index.canAccept(replay) shouldBe false
                    receive(dir, storage, enc(replay), index) shouldBe ValidationResult.Invalid
                    gossip.announce(replay) shouldBe false
                    // a different payment for the same pair is not affected
                    val other = lightning(validLightningProof(7000), NOW)
                    index.canAccept(other) shouldBe true
                }
                // the line of the expired Lightning record survives every restart
                lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(expired))), hex(blockDigest(enc(fresh))))
            }
        }

        test("a live Lightning record is restored as before").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r3-ltr-live-ln")
            val live = lightning(validLightningProof(5000), NOW - DAY)
            session(dir) { _, gossip, _ -> gossip.announce(live) }
            session(dir) { _, gossip, _ -> snapshot(gossip) shouldBe setOf(enc(live).toList()) }
        }

        test("without retention nothing expires").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r3-ltr-none")
            val old = onChain(1_000, 12)
            val fresh = onChain(NOW, 13)
            session(dir) { _, gossip, _ ->
                gossip.announce(old)
                gossip.announce(fresh)
            }
            session(dir, retention = IndexRetention.NONE) { _, gossip, _ -> snapshot(gossip).size shouldBe 2 }
        }

        test("expired records release the persistence reservation").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r3-ltr-cap")
            val live = onChain(NOW, 14)
            session(dir, maxEntries = 3) { _, gossip, _ ->
                gossip.announce(onChain(NOW - MAX_AGE - DAY, 15))
                gossip.announce(onChain(NOW - MAX_AGE - 2 * DAY, 16))
                gossip.announce(live)
            }
            val index = LtrRecordIndex(LtrRecordIndex.MAX_TRACKED_RECORDS, 3)
            session(dir, maxEntries = 3, index = index) { storage, gossip, _ ->
                snapshot(gossip) shouldBe setOf(enc(live).toList())
                val x = onChain(NOW, 17)
                val y = onChain(NOW, 18)
                receive(dir, storage, enc(x), index) shouldBe ValidationResult.Valid
                receive(dir, storage, enc(y), index) shouldBe ValidationResult.Valid
                storage.getLocal(rawBlockCid(enc(x))).shouldNotBeNull()
                storage.getLocal(rawBlockCid(enc(y))).shouldNotBeNull()
            }
        }
    })
