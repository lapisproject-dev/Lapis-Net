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
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import net.lapisphilosophorum.lapisnet.storage.BlockDigestManifest
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.storage.blockDigest
import net.lapisphilosophorum.lapisnet.storage.rawBlockCid
import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration.Companion.seconds

private const val HEADER = "lapis-ltr-records v1"
private const val MAX = LtrRecordIndex.MAX_PERSISTED_RECORDS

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

private fun mk(): LtrRecord =
    LtrRecord.create(
        Secp256k1KeyPair.generate(),
        CID,
        VIEW,
        initialValueMsat = 1000,
        proof =
            OnChainProof(
                ByteArray(
                    32,
                ) {
                    1
                },
                0,
            ),
    )

private fun enc(item: LtrRecord): ByteArray = LtrRecordCodec.encode(item)

private fun announce(
    gossip: LtrGossip,
    item: LtrRecord,
) {
    gossip.announce(item)
}

private fun snapshot(gossip: LtrGossip): Set<List<Byte>> =
    gossip
        .currentRecords(CID, VIEW)
        .map {
            enc(it).toList()
        }.toSet()

/** A real, cryptographically valid [LightningProof] whose invoice is signed by [VIEW_KEYS]. */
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

private fun lightningRecord(proof: LightningProof): LtrRecord =
    LtrRecord.create(Secp256k1KeyPair.generate(), CID, VIEW, initialValueMsat = 5000, proof = proof)

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

/** One "process" on [dir]: node, storage, pubsub, gossip with the manifest file of the data directory. */
private fun <T> session(
    dir: Path,
    maxEntries: Int = MAX,
    index: LtrRecordIndex = LtrRecordIndex(),
    block: (NabuStorage, LtrGossip) -> T,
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
                        statusProvider = AllVerifiedProvider,
                    )
                try {
                    return block(storage, gossip)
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

/** What a gossip delivery does, including the manifest entry; uses its own index and manifest handle. */
private fun receive(
    dir: Path,
    storage: NabuStorage,
    bytes: ByteArray,
    index: LtrRecordIndex = LtrRecordIndex(),
): ValidationResult {
    val manifest = BlockDigestManifest(dir.resolve(LTR_INDEX_FILE), HEADER, MAX)
    try {
        return LtrGossip.onGossipMessage(
            bytes,
            DualKeyIdentity.generate().deriveLibp2pPeerId(),
            storage,
            index,
            manifest,
        )
    } finally {
        manifest.close()
    }
}

private fun lines(dir: Path): List<String> = Files.readAllLines(dir.resolve(LTR_INDEX_FILE))

/** Finds the block file holding exactly [bytes] below [dir]. */
private fun blockFile(
    dir: Path,
    bytes: ByteArray,
): Path =
    Files
        .walk(dir)
        .use { paths ->
            paths.filter { Files.isRegularFile(it) && Files.size(it) == bytes.size.toLong() }.toList()
        }.single { Files.readAllBytes(it).contentEquals(bytes) }

class LtrGossipRestartTest :
    FunSpec({
        test("own and gossiped entries are back after a restart, in both views").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-happy")
            val own = mk()
            val other = mk()
            var before = emptySet<List<Byte>>()
            session(dir) { storage, gossip ->
                announce(gossip, own)
                receive(dir, storage, enc(other)) shouldBe ValidationResult.Valid
            }
            session(dir) { _, gossip ->
                before = snapshot(gossip)
            }
            before shouldBe setOf(enc(own).toList(), enc(other).toList())
            session(dir) { _, gossip -> snapshot(gossip) shouldBe before }
            // restarts do not grow the file: header plus two entries
            lines(dir).size shouldBe 3
        }

        test("tampered entries are skipped and compacted away").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-tamper")
            val good = mk()
            val swapped = mk()
            session(dir) { storage, gossip ->
                announce(gossip, good)
                val manifest = BlockDigestManifest(dir.resolve(LTR_INDEX_FILE), HEADER, MAX)
                manifest.load()
                // a broken signature, stored under its own (correct) CID
                val forged = enc(mk())
                forged[forged.size - 1] = (forged[forged.size - 1] + 1).toByte()
                storage.put(forged)
                manifest.append(blockDigest(forged))
                // garbage that does not decode
                val garbage = ByteArray(300) { 7 }
                storage.put(garbage)
                manifest.append(blockDigest(garbage))
                // not stored at all
                manifest.append(blockDigest("never stored".toByteArray()))
                // stored, then the block file replaced by other (validly signed) bytes of the same size
                val original = enc(swapped)
                storage.put(original)
                manifest.append(blockDigest(original))
                val replacement = enc(mk())
                replacement.size shouldBe original.size
                Files.write(blockFile(dir, original), replacement)
                manifest.close()
            }
            session(dir) { _, gossip -> snapshot(gossip) shouldBe setOf(enc(good).toList()) }
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(good))))
        }

        test("a file of an unknown version is neither read nor changed").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-foreign")
            val item = mk()
            session(dir) { storage, _ -> storage.put(enc(item)) }
            val foreign = "${HEADER.dropLast(2)} v2\n${hex(blockDigest(enc(item)))}\n".toByteArray()
            Files.write(dir.resolve(LTR_INDEX_FILE), foreign)
            session(dir) { storage, gossip ->
                snapshot(gossip).shouldBeEmpty()
                announce(gossip, mk())
                receive(dir, storage, enc(mk())) shouldBe ValidationResult.Valid
            }
            Files.readAllBytes(dir.resolve(LTR_INDEX_FILE)).contentEquals(foreign) shouldBe true
        }

        test("the entry cap holds across restarts, also for the persistence reservation").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-cap")
            val items = List(4) { mk() }
            session(dir, maxEntries = 3) { _, gossip -> items.forEach { announce(gossip, it) } }
            // the fourth one is stored, but not listed
            lines(dir).size shouldBe 4
            val fresh = mk()
            val capped = LtrRecordIndex(MAX, 3)
            session(dir, maxEntries = 3, index = capped) { storage, gossip ->
                snapshot(gossip) shouldBe items.take(3).map { enc(it).toList() }.toSet()
                // the persistence cap of 3 is used up by the restored entries: a new foreign entry is propagated
                // and tracked, but not durably stored here
                receive(dir, storage, enc(fresh), index = capped) shouldBe ValidationResult.Valid
                storage.getLocal(rawBlockCid(enc(fresh))).shouldBeNull()
            }
        }

        test("a missing block is dropped and gone from the file after the restart").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-missing")
            val kept = mk()
            session(dir) { _, gossip -> announce(gossip, kept) }
            val manifest = BlockDigestManifest(dir.resolve(LTR_INDEX_FILE), HEADER, MAX)
            manifest.load()
            manifest.append(blockDigest("gone".toByteArray()))
            manifest.close()
            lines(dir).size shouldBe 3
            session(dir) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(kept).toList())
                announce(gossip, mk())
            }
            session(dir) { _, gossip -> snapshot(gossip).size shouldBe 2 }
            lines(dir).size shouldBe 3
        }

        test("an unreadable manifest never prevents the start").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-broken")
            Files.createDirectory(dir.resolve(LTR_INDEX_FILE))
            session(dir) { _, gossip ->
                snapshot(gossip).shouldBeEmpty()
                announce(gossip, mk())
                snapshot(gossip).size shouldBe 1
            }
        }

        test("a validly signed record with a broken Lightning proof is dropped").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-ln-invalid")
            val good = lightningRecord(validLightningProof(5000))
            val valid = validLightningProof(5000)
            val corrupt =
                lightningRecord(
                    LightningProof(ByteArray(32) { 3 }, valid.paymentHash, valid.signedInvoice),
                )
            session(dir) { storage, gossip ->
                announce(gossip, good)
                val manifest = BlockDigestManifest(dir.resolve(LTR_INDEX_FILE), HEADER, MAX)
                manifest.load()
                storage.put(enc(corrupt))
                manifest.append(blockDigest(enc(corrupt)))
                manifest.close()
            }
            session(dir) { _, gossip -> snapshot(gossip) shouldBe setOf(enc(good).toList()) }
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(good))))
        }

        test("the payment hash rule survives the restart: the first record wins, the second is compacted away")
            .config(timeout = 90.seconds) {
                val dir = Files.createTempDirectory("r1-ln-hash")
                val shared = validLightningProof(5000)
                val first = lightningRecord(shared)
                val second = lightningRecord(shared)
                var weight = 0.0
                val at = System.currentTimeMillis() / 1000
                session(dir) { storage, gossip ->
                    announce(gossip, first)
                    // bypass announce() (which would refuse the second record) and list it by hand
                    val manifest = BlockDigestManifest(dir.resolve(LTR_INDEX_FILE), HEADER, MAX)
                    manifest.load()
                    storage.put(enc(second))
                    manifest.append(blockDigest(enc(second)))
                    manifest.close()
                    weight = gossip.currentWeight(CID, VIEW, at)
                }
                lines(dir).size shouldBe 3
                session(dir) { _, gossip ->
                    snapshot(gossip) shouldBe setOf(enc(first).toList())
                    gossip.currentWeight(CID, VIEW, at) shouldBe weight
                }
                lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(first))))
            }
    })
