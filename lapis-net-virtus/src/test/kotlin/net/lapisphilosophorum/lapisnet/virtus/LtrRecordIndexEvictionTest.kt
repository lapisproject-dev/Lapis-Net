package net.lapisphilosophorum.lapisnet.virtus

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

class LtrRecordIndexEvictionTest :
    FunSpec({
        test("an evicted unproven on-chain record gives its persistence reservation back") {
            val index = LtrRecordIndex(maxTracked = 100, maxPersisted = 3, maxUnverifiedOnChain = 2)
            val evicted = mutableListOf<LtrRecord>()
            index.onEvicted = { evicted += it }
            val records = (1..4).map { LtrTestRecords.onChain(it) }
            for (r in records.take(3)) {
                index.tryReservePersistence(r) shouldBe true
                index.add(r) shouldBe true
            }
            // the third add pushed the first (oldest unproven) out
            evicted shouldBe listOf(records[0])
            index.isPersistenceReserved(LtrTestRecords.id(records[0])) shouldBe false
            index.isPersistenceReserved(LtrTestRecords.id(records[1])) shouldBe true
            // without the fix this stays false for good: the 3 reservations are all used up
            index.tryReservePersistence(records[3]) shouldBe true
        }

        test("a Lightning record evicted by the FIFO keeps its reservation (and the listener is told)") {
            val index = LtrRecordIndex(maxTracked = 2, maxPersisted = 10, maxUnverifiedOnChain = 2)
            val evicted = mutableListOf<LtrRecord>()
            index.onEvicted = { evicted += it }
            val l = (1..3).map { LtrTestRecords.lightning(it) }
            for (r in l) {
                index.tryReservePersistence(r) shouldBe true
                index.add(r) shouldBe true
            }
            evicted shouldBe listOf(l[0])
            index.isPersistenceReserved(LtrTestRecords.id(l[0])) shouldBe true
        }

        test("a proven on-chain record evicted by the FIFO gives its reservation back") {
            val index = LtrRecordIndex(maxTracked = 2, maxPersisted = 10, maxUnverifiedOnChain = 2)
            index.isVerified = { true }
            val evicted = mutableListOf<LtrRecord>()
            index.onEvicted = { evicted += it }
            val r = (1..3).map { LtrTestRecords.onChain(it) }
            for (x in r) {
                index.tryReservePersistence(x) shouldBe true
                index.add(x) shouldBe true
            }
            evicted shouldBe listOf(r[0])
            index.isPersistenceReserved(LtrTestRecords.id(r[0])) shouldBe false
        }

        test("remove() still releases a non-Lightning reservation and does not call the eviction listener") {
            val index = LtrRecordIndex(maxTracked = 10, maxPersisted = 10, maxUnverifiedOnChain = 5)
            var called = false
            index.onEvicted = { called = true }
            val r = LtrTestRecords.onChain(1)
            index.tryReservePersistence(r)
            index.add(r)
            index.remove(r) shouldBe true
            index.isPersistenceReserved(LtrTestRecords.id(r)) shouldBe false
            called shouldBe false
        }
    })
