package net.lapisphilosophorum.lapisnet.virtus

import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair

private val CID_R: Cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { 4 })
private val VIEW_R = Secp256k1KeyPair.generate().publicKey

private fun rec(seed: Byte): LtrRecord =
    LtrRecord.create(
        Secp256k1KeyPair.generate(),
        CID_R,
        VIEW_R,
        1000,
        OnChainProof(ByteArray(32) { seed }, 0),
    )

class LtrRecordIndexRemoveTest :
    FunSpec({
        test("remove drops the record from both views and a second remove is a no-op") {
            val index = LtrRecordIndex()
            val a = rec(1)
            val b = rec(2)
            index.add(a) shouldBe true
            index.add(b) shouldBe true
            index.remove(a) shouldBe true
            index.recordsFor(CID_R, VIEW_R) shouldBe listOf(b)
            index.isTrackedByContentId(a) shouldBe false
            index.canAccept(a) shouldBe true
            index.remove(a) shouldBe false
            index.remove(b) shouldBe true
            index.allPairs() shouldBe emptySet()
        }

        test("remove releases the persistence reservation") {
            val index = LtrRecordIndex(10, 1)
            val a = rec(1)
            val b = rec(2)
            index.tryReservePersistence(a) shouldBe true
            index.tryReservePersistence(b) shouldBe false
            index.add(a)
            index.remove(a) shouldBe true
            index.tryReservePersistence(b) shouldBe true
        }

        test("remove keeps the persistence reservation of a Lightning record, whose manifest line is retained") {
            val index = LtrRecordIndex(10, 1)
            val ln =
                LtrRecord.create(
                    Secp256k1KeyPair.generate(),
                    CID_R,
                    VIEW_R,
                    1000,
                    LightningProof(ByteArray(32), ByteArray(32) { 9 }, "invoice"),
                )
            val b = rec(2)
            index.tryReservePersistence(ln) shouldBe true
            index.add(ln) shouldBe true
            index.remove(ln) shouldBe true
            index.tryReservePersistence(b) shouldBe false
        }
    })
