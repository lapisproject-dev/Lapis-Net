package net.lapisphilosophorum.lapisnet.virtus

import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair

private val QUOTA_VIEW = Secp256k1KeyPair.generate().publicKey

private fun quotaCid(n: Int): Cid =
    Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { (n + it).toByte() })

private fun onChain(n: Int): LtrRecord =
    LtrRecord.create(
        Secp256k1KeyPair.generate(),
        quotaCid(n),
        QUOTA_VIEW,
        1_000,
        OnChainProof(ByteArray(32) { (n + 7).toByte() }, outputIndex = n),
    )

private fun lightning(n: Int): LtrRecord =
    LtrRecord.create(
        Secp256k1KeyPair.generate(),
        quotaCid(n),
        QUOTA_VIEW,
        1_000,
        LightningProof(ByteArray(32) { 1 }, ByteArray(32) { (n + 1).toByte() }, "lnbc1example"),
    )

private fun idOf(record: LtrRecord) = LtrContentId(record.contentId())

class LtrRecordIndexUnverifiedQuotaTest :
    FunSpec({
        test("a flood of unproven on-chain records never pushes out Lightning or proven records") {
            val limit = 10
            val index = LtrRecordIndex(maxTracked = 50, maxPersisted = 1_000, maxUnverifiedOnChain = limit)
            val verified = HashSet<LtrContentId>()
            index.isVerified = { it.proof is LightningProof || idOf(it) in verified }

            val lightningRecords = (1..5).map { lightning(it) }
            val proven = (6..10).map { onChain(it) }
            lightningRecords.forEach { index.add(it) shouldBe true }
            // added as unproven and verified afterwards: the quota has to notice lazily
            proven.forEach { index.add(it) shouldBe true }
            proven.forEach { verified += idOf(it) }

            val flood = (100..100 + 10 * limit).map { onChain(it) }
            flood.forEach { index.add(it) shouldBe true }

            (lightningRecords + proven).forEach { index.isTrackedByContentId(it) shouldBe true }
            val unproven = index.onChainRecordsInOrder().filter { idOf(it) !in verified }
            (unproven.size <= limit) shouldBe true
            unproven.size shouldBe limit
            // the newest ones are the ones kept, in order
            unproven shouldBe flood.takeLast(limit)
            index.recordsFor(quotaCid(100), QUOTA_VIEW).size shouldBe 0
        }

        test("an unproven newcomer is refused when the index is full of protected records") {
            val index = LtrRecordIndex(maxTracked = 5, maxPersisted = 1_000, maxUnverifiedOnChain = 3)
            val protectedRecords = (1..5).map { lightning(it) }
            protectedRecords.forEach { index.add(it) shouldBe true }

            val newcomer = onChain(50)
            index.add(newcomer) shouldBe false
            index.isTrackedByContentId(newcomer) shouldBe false
            protectedRecords.forEach { index.isTrackedByContentId(it) shouldBe true }
            // a protected newcomer still gets in, at the cost of the oldest entry as before
            val another = lightning(6)
            index.add(another) shouldBe true
            index.isTrackedByContentId(protectedRecords.first()) shouldBe false
        }

        test("a record proven after it was added is skipped by the eviction, the next unproven one makes room") {
            val index = LtrRecordIndex(maxTracked = 50, maxPersisted = 1_000, maxUnverifiedOnChain = 2)
            val verified = HashSet<LtrContentId>()
            index.isVerified = { it.proof is LightningProof || idOf(it) in verified }
            val a = onChain(1)
            val b = onChain(2)
            val c = onChain(3)
            index.add(a) shouldBe true
            index.add(b) shouldBe true
            verified += idOf(a)
            index.add(c) shouldBe true
            index.isTrackedByContentId(a) shouldBe true
            index.isTrackedByContentId(b) shouldBe false
            index.isTrackedByContentId(c) shouldBe true
            // and the freed bookkeeping: a no longer counts towards the quota
            val d = onChain(4)
            index.add(d) shouldBe true
            index.isTrackedByContentId(a) shouldBe true
            index.isTrackedByContentId(c) shouldBe true
            index.isTrackedByContentId(d) shouldBe true
        }

        test("evictions keep the per-pair lists in step with the content id map") {
            val index = LtrRecordIndex(maxTracked = 50, maxPersisted = 1_000, maxUnverifiedOnChain = 3)
            val records = (1..10).map { onChain(it) }
            records.forEach { index.add(it) }
            index.onChainRecordsInOrder() shouldBe records.takeLast(3)
            index.allPairs().size shouldBe 3
            records.take(7).forEach { index.recordsFor(it.cid, it.viewId) shouldBe emptyList() }
            records.takeLast(3).forEach { index.recordsFor(it.cid, it.viewId) shouldBe listOf(it) }
            // remove() keeps the quota bookkeeping consistent
            index.remove(records.last()) shouldBe true
            index.add(onChain(20)) shouldBe true
            index.onChainRecordsInOrder().size shouldBe 3
        }
    })
