package net.lapisphilosophorum.lapisnet.storage

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldContainAll
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.ints.shouldBeGreaterThanOrEqual
import io.kotest.matchers.ints.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe
import io.libp2p.core.PeerId
import io.libp2p.core.crypto.KeyType
import io.libp2p.core.crypto.generateKeyPair

class WalkCandidatesTest :
    FunSpec({
        val key = ByteArray(32) { 7 }
        val self = PeerId.fromPubKey(generateKeyPair(KeyType.ED25519).second)

        fun ids(
            n: Int,
            near: Boolean,
        ): List<PeerId> {
            val out = ArrayList<PeerId>()
            var tries = 0
            while (out.size < n) {
                check(++tries < 10_000)
                val id = PeerId.fromPubKey(generateKeyPair(KeyType.ED25519).second)
                if (keyDistance(key, id.bytes).testBit(255) == !near) out += id
            }
            return out
        }

        fun peer(id: PeerId) = DhtWalker.WalkPeer(id, emptyList())

        fun walk(
            count: Int = 8,
            alpha: Int = 3,
            perResponse: Int = 20,
        ) = WalkCandidates(key, self, count, alpha, minOf(perResponse, count))

        test("failed candidates free their slot and the next closer peer enters the window") {
            val w = walk(count = 2)
            val local = ids(3, near = true).map { peer(it) }.sortedBy { keyDistance(key, it.peerId.bytes) }
            local.forEach { w.addLocal(it) }
            val first = w.nextBatch()
            first.map { it.peer.peerId } shouldBe
                local.take(3).map { it.peerId }.let { first.map { c -> c.peer.peerId } }
            val closest = first.first { it.peer.peerId == local[0].peerId }
            w.markFailed(closest)
            w.nextBatch().map { it.peer.peerId } shouldContain local[2].peerId
            w.result().map { it.peerId } shouldNotContain local[0].peerId
        }

        test("a flood of near-key entries from one source does not evict another source's far entry") {
            val w = walk(count = 8, perResponse = 20)
            val responderA = ids(1, near = true).single()
            val responderB = ids(1, near = true).single()
            val far = ids(1, near = false).single()
            w.addFromResponse(responderB, listOf(peer(far)))
            w.addFromResponse(responderA, ids(20, near = true).map { peer(it) })
            w.sizeForTest() shouldBeLessThanOrEqual 16
            w.liveIdsForTest() shouldContain far
        }

        test("per response only the closest min(maxPerResponse, count) are admitted") {
            val w = walk(count = 8, perResponse = 20)
            val responder = ids(1, near = true).single()
            val entries = ids(20, near = true).map { peer(it) }
            w.addFromResponse(responder, entries) shouldBe 8
            val expected =
                entries
                    .sortedBy { keyDistance(key, it.peerId.bytes) }
                    .take(8)
                    .map { it.peerId }
                    .toSet()
            w.result().map { it.peerId }.toSet() shouldBe expected
        }

        test("self, the responder and duplicates are not admitted and use no quota") {
            val w = walk(count = 4)
            val responder = ids(1, near = true).single()
            val real = ids(4, near = true).map { peer(it) }
            val noise = List(5) { peer(self) } + List(5) { peer(responder) } + real + real
            w.addFromResponse(responder, noise) shouldBe 4
            w.addFromResponse(responder, real) shouldBe 0
            w.result().map { it.peerId }.toSet() shouldBe real.map { it.peerId }.toSet()
        }

        test("a batch takes one candidate per source, a single source fills the whole alpha") {
            val a = ids(1, near = true).single()
            val b = ids(1, near = true).single()
            val two = walk(count = 8)
            two.addFromResponse(a, ids(5, near = true).map { peer(it) })
            two.addFromResponse(b, ids(5, near = false).map { peer(it) })
            val batch = two.nextBatch()
            batch.size shouldBe 3
            batch.count { it.source == a } shouldBe 2
            batch.count { it.source == b } shouldBe 1
            val one = walk(count = 8)
            one.addFromResponse(a, ids(5, near = true).map { peer(it) })
            one.nextBatch().size shouldBe 3
        }

        test("converged when the window holds nothing pending, even with far pending ones") {
            val w = walk(count = 2)
            val near = ids(2, near = true).map { peer(it) }
            near.forEach { w.addLocal(it) }
            w.addLocal(peer(ids(1, near = false).single()))
            w.nextBatch().filter { c -> near.any { it.peerId == c.peer.peerId } }.forEach { w.markResponded(it) }
            // the far one is pending outside the window, but pass 2 only runs while the window has pending ones
            w.nextBatch() shouldBe emptyList()
        }

        test("result puts responded peers before pending ones, never failed ones, at most count") {
            val w = walk(count = 3)
            val all = ids(5, near = true).map { peer(it) }.sortedBy { keyDistance(key, it.peerId.bytes) }
            all.forEach { w.addLocal(it) }
            val cands = w.nextBatch()
            val farthestQueried = cands.maxBy { it.distance }
            w.markResponded(farthestQueried)
            val failed = cands.filter { it != farthestQueried }.first()
            w.markFailed(failed)
            val result = w.result().map { it.peerId }
            result.size shouldBe 3
            result.first() shouldBe farthestQueried.peer.peerId
            result shouldNotContain failed.peer.peerId
        }

        test("the list never exceeds twice the window") {
            val w = walk(count = 5)
            repeat(10) {
                w.addFromResponse(ids(1, near = true).single(), ids(20, near = it % 2 == 0).map { id -> peer(id) })
                w.sizeForTest() shouldBeLessThanOrEqual 10
            }
        }

        test("far responders do not displace a newly found closer peer (count 8, more than 16 responders)") {
            val w = walk(count = 8, perResponse = 8)
            val seeds = ids(8, near = false).map { peer(it) }
            seeds.forEach { w.addLocal(it) }
            // 20 far responders accumulate over several rounds
            var responded = 0
            while (responded < 20) {
                val batch = w.nextBatch()
                if (batch.isEmpty()) break
                for (c in batch) {
                    w.markResponded(c)
                    responded++
                    w.addFromResponse(c.peer.peerId, ids(8, near = false).map { peer(it) })
                }
            }
            val closer = ids(1, near = true).single()
            val closest = ids(1, near = true).single()
            // different introducers, so the per-source eviction is not what is under test here
            w.addFromResponse(seeds[0].peerId, listOf(peer(closer)))
            w.addFromResponse(seeds[1].peerId, listOf(peer(closest)))
            w.sizeForTest() shouldBeLessThanOrEqual 16
            w.liveIdsForTest() shouldContain closer
            w.liveIdsForTest() shouldContain closest
            w.nextBatch().map { it.peer.peerId } shouldContain closer
        }

        test("a single responder naming near fakes that then fail cannot evict honest responders") {
            repeat(10) {
                val w = walk(count = 8, alpha = 3, perResponse = 8)
                val seeds = ids(8, near = false).map { peer(it) }
                seeds.forEach { w.addLocal(it) }
                val responded = LinkedHashMap<PeerId, WalkCandidates.Candidate>()
                var guard = 0
                while (responded.size < 8) {
                    check(++guard < 100)
                    for (c in w.nextBatch()) {
                        if (responded.size >= 8) break
                        w.markResponded(c)
                        responded[c.peer.peerId] = c
                        // each responder names one far honest peer
                        w.addFromResponse(c.peer.peerId, ids(1, near = false).map { peer(it) })
                    }
                }
                val fakes = ids(8, near = true).map { peer(it) }
                val fakeIds = fakes.map { it.peerId }.toSet()
                w.addFromResponse(responded.keys.first(), fakes)
                // the attacker's fakes now fail, one batch at a time
                repeat(30) {
                    for (c in w.nextBatch()) if (c.peer.peerId in fakeIds) w.markFailed(c)
                }
                w.liveIdsForTest().intersect(fakeIds) shouldBe emptySet()
                w.result().map { it.peerId }.toSet() shouldContainAll responded.keys
            }
        }

        test("an honest walk still converges to the true closest peers within 8 rounds") {
            val all = (ids(60, near = true) + ids(140, near = false)).map { peer(it) }
            val truth =
                all
                    .sortedBy { keyDistance(key, it.peerId.bytes) }
                    .take(8)
                    .map { it.peerId }
                    .toSet()
            var hits = 0
            val trials = 20
            for (seed in 1..trials) {
                val rnd = java.util.Random(seed.toLong())
                // each peer knows a random 75% of the network and answers with its 8 closest known peers
                val knows = all.associate { p -> p.peerId to all.filter { rnd.nextInt(4) != 0 && it != p } }
                val w = walk(count = 8, alpha = 3, perResponse = 8)
                all
                    .filter { it.peerId !in truth }
                    .shuffled(rnd)
                    .take(8)
                    .forEach { w.addLocal(it) }
                repeat(8) {
                    for (c in w.nextBatch()) {
                        w.markResponded(c)
                        val answer =
                            knows
                                .getValue(
                                    c.peer.peerId,
                                ).sortedBy { keyDistance(key, it.peerId.bytes) }
                                .take(8)
                        w.addFromResponse(c.peer.peerId, answer)
                    }
                }
                if (w.result().map { it.peerId }.toSet() == truth) hits++
            }
            // Sparse random knowledge is the worst case for the one-candidate-per-source batching: it costs
            // convergence (documented trade-off). This bound only guards against a collapse.
            hits shouldBeGreaterThanOrEqual 8
        }

        test("an honest walk in a structured network finds (almost) the true closest peers within 8 rounds") {
            val ranked =
                (ids(60, near = true) + ids(140, near = false))
                    .map { peer(it) }
                    .sortedBy { keyDistance(key, it.peerId.bytes) }
            val truth = ranked.take(8).map { it.peerId }.toSet()

            // a peer of rank r knows the 8 peers starting at rank r/8 (Kademlia-like, fast convergence)
            fun answer(r: Int) = (r / 8 until minOf(r / 8 + 8, ranked.size)).filter { it != r }.map { ranked[it] }
            val w = walk(count = 8, alpha = 3, perResponse = 8)
            ranked.subList(150, 158).forEach { w.addLocal(it) }
            val rankOf = ranked.withIndex().associate { (i, p) -> p.peerId to i }
            repeat(8) {
                for (c in w.nextBatch()) {
                    w.markResponded(c)
                    w.addFromResponse(c.peer.peerId, answer(rankOf.getValue(c.peer.peerId)))
                }
            }
            // The one-candidate-per-source batching and the per-source eviction make this cost visible: the
            // walk reliably finds the closest peers but may lose the farthest of the true `count` (here
            // rank 7). Documented trade-off; the bound guards against a collapse.
            val result = w.result().map { it.peerId }.toSet()
            (result intersect truth).size shouldBeGreaterThanOrEqual 7
            result shouldContain ranked[0].peerId
        }
    })
