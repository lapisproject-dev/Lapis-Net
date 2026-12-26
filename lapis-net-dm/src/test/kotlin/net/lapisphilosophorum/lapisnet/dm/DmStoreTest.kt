package net.lapisphilosophorum.lapisnet.dm

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

private class RecordingSink : DmHistorySink {
    val dirty = mutableListOf<Secp256k1PublicKey>()
    val removed = mutableListOf<Secp256k1PublicKey>()

    override fun markDirty(peer: Secp256k1PublicKey) {
        dirty += peer
    }

    override fun markRemoved(peer: Secp256k1PublicKey) {
        removed += peer
    }
}

class DmStoreTest :
    FunSpec({
        test("recordInbound/recordOutbound are visible via historyFor, oldest first") {
            val store = DmStore()
            val peer = Secp256k1KeyPair.generate().publicKey
            store.recordOutbound(peer, DmContent(body = "hi"), DmDeliveryState.SENT, epochSecond = 1)
            store.recordInbound(
                DmInboundMessage(
                    peer,
                    ByteArray(0),
                    DmContent(body = "hello back"),
                    false,
                    ByteArray(32),
                    receivedAtEpochSecond = 2,
                ),
            )
            store.recordOutbound(peer, DmContent(body = "how are you"), DmDeliveryState.SENT, epochSecond = 3)

            val history = store.historyFor(peer)
            history.size shouldBe 3
            (history[0] as DmHistoryEntry.Outbound).content.body shouldBe "hi"
            (history[1] as DmHistoryEntry.Inbound).content.body shouldBe "hello back"
            (history[2] as DmHistoryEntry.Outbound).content.body shouldBe "how are you"
        }

        test("history for an unknown peer is empty, never throws") {
            val store = DmStore()
            store.historyFor(Secp256k1KeyPair.generate().publicKey) shouldBe emptyList()
        }

        test("history is bounded per peer - oldest entries evicted first") {
            val store = DmStore(maxHistoryPerPeer = 3)
            val peer = Secp256k1KeyPair.generate().publicKey
            (0 until 5).forEach { i ->
                store.recordOutbound(peer, DmContent(body = "m$i"), DmDeliveryState.SENT, epochSecond = i.toLong())
            }

            val history = store.historyFor(peer)
            history.size shouldBe 3
            history.map { (it as DmHistoryEntry.Outbound).content.body } shouldBe listOf("m2", "m3", "m4")
        }

        test("different peers' histories are independent") {
            val store = DmStore()
            val peerA = Secp256k1KeyPair.generate().publicKey
            val peerB = Secp256k1KeyPair.generate().publicKey
            store.recordOutbound(peerA, DmContent(body = "to A"), DmDeliveryState.SENT)
            store.recordOutbound(peerB, DmContent(body = "to B"), DmDeliveryState.SENT)

            store.historyFor(peerA).size shouldBe 1
            store.historyFor(peerB).size shouldBe 1
            (store.historyFor(peerA).single() as DmHistoryEntry.Outbound).content.body shouldBe "to A"
            (store.historyFor(peerB).single() as DmHistoryEntry.Outbound).content.body shouldBe "to B"
        }

        test("peers() sorts by most recently active conversation, not map access order") {
            val store = DmStore()
            val peerA = Secp256k1KeyPair.generate().publicKey
            val peerB = Secp256k1KeyPair.generate().publicKey
            val peerC = Secp256k1KeyPair.generate().publicKey
            store.recordOutbound(peerA, DmContent(body = "a"), DmDeliveryState.SENT, epochSecond = 10)
            store.recordOutbound(peerB, DmContent(body = "b"), DmDeliveryState.SENT, epochSecond = 30)
            store.recordOutbound(peerC, DmContent(body = "c"), DmDeliveryState.SENT, epochSecond = 20)

            // Read peerA's history - on an access-ordered LinkedHashMap this would move peerA to the
            // "most recently accessed" end, which must NOT change peers()'s activity-based ordering.
            store.historyFor(peerA)

            store.peers() shouldBe listOf(peerB, peerC, peerA)
        }

        test("lastEntryFor returns the most recent entry, null for an unknown peer") {
            val store = DmStore()
            val peer = Secp256k1KeyPair.generate().publicKey
            store.lastEntryFor(peer) shouldBe null

            store.recordOutbound(peer, DmContent(body = "first"), DmDeliveryState.SENT, epochSecond = 1)
            store.recordOutbound(peer, DmContent(body = "second"), DmDeliveryState.SENT, epochSecond = 2)

            (store.lastEntryFor(peer) as DmHistoryEntry.Outbound).content.body shouldBe "second"
        }

        test("restore applies the caps and does not call the sink") {
            val peers = List(3) { Secp256k1KeyPair.generate().publicKey }
            val histories =
                peers.mapIndexed { p, peer ->
                    (0 until 5).map {
                        DmHistoryEntry.Inbound(peer, DmContent("m$it"), (10 * p + it).toLong())
                    }
                }
            val store = DmStore(maxHistoryPerPeer = 3, maxTrackedPeers = 2)
            val sink = RecordingSink()
            store.attachSink(sink)

            // handed over newest first: the insertion order must follow activity, not the list
            store.restore(histories.reversed())

            store.peers() shouldBe listOf(peers[2], peers[1])
            store.historyFor(peers[2]).map { it.content.body } shouldBe listOf("m2", "m3", "m4")
            sink.dirty shouldBe emptyList()
            sink.removed shouldBe emptyList()
        }

        test("eviction reports exactly the evicted peer") {
            val store = DmStore(maxTrackedPeers = 2)
            val sink = RecordingSink()
            store.attachSink(sink)
            val (a, b, c) = List(3) { Secp256k1KeyPair.generate().publicKey }
            listOf(a, b, c).forEach { store.recordOutbound(it, DmContent("m"), DmDeliveryState.SENT) }

            sink.removed shouldBe listOf(a)
            sink.dirty shouldBe listOf(a, b, c)
        }

        test("snapshotWithoutTouch does not change the LRU order") {
            val store = DmStore(maxTrackedPeers = 2)
            val (a, b, c) = List(3) { Secp256k1KeyPair.generate().publicKey }
            store.recordOutbound(a, DmContent("m"), DmDeliveryState.SENT)
            store.recordOutbound(b, DmContent("m"), DmDeliveryState.SENT)

            store.snapshotWithoutTouch(a)?.size shouldBe 1
            store.recordOutbound(c, DmContent("m"), DmDeliveryState.SENT)

            store.snapshotWithoutTouch(a) shouldBe null
            store.snapshotWithoutTouch(b)?.size shouldBe 1
        }

        test("the byte budget evicts oldest first and always keeps the newest entry") {
            val store = DmStore(maxHistoryBytesPerPeer = 1)
            val peer = Secp256k1KeyPair.generate().publicKey
            repeat(3) { store.recordOutbound(peer, DmContent("m$it"), DmDeliveryState.SENT) }

            store.historyFor(peer).map { it.content.body } shouldBe listOf("m2")
        }

        test("storage months never decrease per peer and expiry removes exactly the expired ones") {
            var month = 100
            val sink =
                object : DmHistorySink {
                    val dirty = mutableListOf<Secp256k1PublicKey>()
                    val removed = mutableListOf<Secp256k1PublicKey>()

                    override fun markDirty(peer: Secp256k1PublicKey) {
                        dirty += peer
                    }

                    override fun markRemoved(peer: Secp256k1PublicKey) {
                        removed += peer
                    }

                    override fun storageMonth() = month
                }
            val store = DmStore()
            store.attachSink(sink)
            val mixed = Secp256k1KeyPair.generate().publicKey
            val old = Secp256k1KeyPair.generate().publicKey
            val young = Secp256k1KeyPair.generate().publicKey
            store.recordOutbound(old, DmContent("old"), DmDeliveryState.SENT, epochSecond = 1)
            store.recordOutbound(mixed, DmContent("sent long ago"), DmDeliveryState.SENT, epochSecond = 2)
            month = 101
            store.recordOutbound(young, DmContent("young"), DmDeliveryState.SENT, epochSecond = 3)
            store.recordInbound(
                DmInboundMessage(mixed, ByteArray(0), DmContent("newer"), false, ByteArray(32), 4),
            )
            month = 99
            store.recordInbound(
                DmInboundMessage(mixed, ByteArray(0), DmContent("clamped"), false, ByteArray(32), 5),
            )
            store.snapshotByMonthWithoutTouch(mixed)!!.map { it.first } shouldBe listOf(100, 101, 101)
            store.trackedMonths() shouldBe setOf(100, 101)
            store.weightWithoutTouch(mixed)!!.engaged shouldBe true
            val bytesBefore = store.weightWithoutTouch(mixed)!!.bytes
            sink.dirty.clear()

            val count = store.expireThrough(100)

            count.entries shouldBe 2
            count.peers shouldBe 2
            sink.removed shouldBe listOf(old)
            sink.dirty shouldBe listOf(mixed)
            store.peers() shouldBe listOf(mixed, young)
            store.historyFor(mixed).map { it.content.body } shouldBe listOf("newer", "clamped")
            // the only sent entry is gone
            store.weightWithoutTouch(mixed)!!.engaged shouldBe false
            (store.weightWithoutTouch(mixed)!!.bytes < bytesBefore) shouldBe true
        }

        test("restoreSegmented keeps the months, restore leaves them untracked and never expires them") {
            val peer = Secp256k1KeyPair.generate().publicKey
            val entry = DmHistoryEntry.Inbound(peer, DmContent("x"), 1)
            val segmented = DmStore()
            segmented.restoreSegmented(listOf(listOf(7 to entry, 9 to entry)))
            segmented.snapshotByMonthWithoutTouch(peer)!!.map { it.first } shouldBe listOf(7, 9)
            val plain = DmStore()
            plain.restore(listOf(listOf(entry)))
            plain.trackedMonths() shouldBe emptySet<Int>()
            plain.expireThrough(Int.MAX_VALUE).entries shouldBe 0
            plain.historyFor(peer).size shouldBe 1
        }
    })
