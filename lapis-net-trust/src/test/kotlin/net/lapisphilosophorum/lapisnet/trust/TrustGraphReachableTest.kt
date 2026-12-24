package net.lapisphilosophorum.lapisnet.trust

import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.util.Random

private typealias E = Triple<Secp256k1PublicKey, Secp256k1PublicKey, Int>

private fun keys(n: Int): List<Secp256k1PublicKey> = List(n) { Secp256k1KeyPair.generate().publicKey }

class TrustGraphReachableTest :
    FunSpec({
        timeout = 120_000L

        test(
            "reachableFrom yields exactly the full-graph path for every target (random graphs, cycles, tied weights)",
        ) {
            val pool = keys(14)
            val rnd = Random(42)
            repeat(200) {
                val edges = ArrayList<E>()
                val seen = HashSet<Pair<Int, Int>>()
                val count = 5 + rnd.nextInt(45)
                repeat(count) {
                    val a = rnd.nextInt(pool.size)
                    val b = rnd.nextInt(pool.size)
                    if (a != b && seen.add(a to b)) {
                        // few distinct weights => many ties
                        edges += Triple(pool[a], pool[b], listOf(300_000, 600_000, 900_000)[rnd.nextInt(3)])
                    }
                }
                val full = TrustGraph.fromEdges(edges)
                val source = pool[rnd.nextInt(pool.size)]
                val reduced = TrustGraph.reachableFromEdges(source, edges)
                reduced.truncated shouldBe false
                for (t in pool) {
                    TrustPathFinder.findPath(reduced, source, t) shouldBe TrustPathFinder.findPath(full, source, t)
                }
            }
        }

        test("hop limit: a 25-edge chain is cut like the full graph (null from hop 21)") {
            val chain = keys(26)
            val edges = chain.zipWithNext().map { (a, b) -> Triple(a, b, 900_000) }
            val full = TrustGraph.fromEdges(edges)
            val reduced = TrustGraph.reachableFromEdges(chain[0], edges)
            for (i in chain.indices) {
                TrustPathFinder.findPath(reduced, chain[0], chain[i]) shouldBe
                    TrustPathFinder.findPath(full, chain[0], chain[i])
            }
            TrustPathFinder.findPath(reduced, chain[0], chain[20]) shouldBe
                TrustPathFinder.findPath(full, chain[0], chain[20])
            (TrustPathFinder.findPath(reduced, chain[0], chain[21]) == null) shouldBe true
            (TrustPathFinder.findPath(reduced, chain[0], chain[20]) != null) shouldBe true
        }

        test("node cap drops the overflowing level whole; result independent of input order") {
            val s = keys(1)[0]
            val l1 = keys(3)
            val l2 = keys(4)
            val l3 = keys(6)
            val edges = ArrayList<E>()
            l1.forEach { edges += Triple(s, it, 800_000) }
            l2.forEachIndexed { i, k -> edges += Triple(l1[i % 3], k, 800_000) }
            l3.forEachIndexed { i, k -> edges += Triple(l2[i % 4], k, 800_000) }
            // nodes: 1 + 3 + 4 = 8 fit, level 3 would make 14 > 10
            val rnd = Random(7)
            val results =
                (0 until 3).map {
                    val shuffled = edges.shuffled(rnd)
                    TrustGraph.reachableFromEdges(s, shuffled, maxNodes = 10, maxEdges = 40)
                }
            for (g in results) {
                g.truncated shouldBe true
                g.nodes shouldBe results[0].nodes
                for (k in l1 + l2) (TrustPathFinder.findPath(g, s, k) != null) shouldBe true
                for (k in l3) TrustPathFinder.findPath(g, s, k) shouldBe null
            }
        }

        test("edge cap overflow is handled separately from the node cap") {
            val s = keys(1)[0]
            val l1 = keys(3)
            val l2 = keys(3)
            val edges = ArrayList<E>()
            l1.forEach { edges += Triple(s, it, 800_000) }
            // 9 edges from level 1 to the 3 level-2 nodes => level 2 has 9 edges
            for (a in l1) for (b in l2) edges += Triple(a, b, 500_000)
            val g = TrustGraph.reachableFromEdges(s, edges, maxNodes = 100, maxEdges = 8)
            g.truncated shouldBe true
            for (k in l1) (TrustPathFinder.findPath(g, s, k) != null) shouldBe true
            for (k in l2) TrustPathFinder.findPath(g, s, k) shouldBe null
        }

        test("duplicate pair is dropped entirely and does not throw") {
            val (a, b, c) = keys(3)
            val g =
                shouldNotThrowAny {
                    TrustGraph.reachableFromEdges(
                        a,
                        listOf(Triple(a, b, 300_000), Triple(a, b, 900_000), Triple(a, c, 500_000)),
                    )
                }
            TrustPathFinder.findPath(g, a, b) shouldBe null
            (TrustPathFinder.findPath(g, a, c) != null) shouldBe true
        }

        test("out-of-range trustMicros is skipped, does not throw") {
            val (a, b, c) = keys(3)
            val g =
                shouldNotThrowAny {
                    TrustGraph.reachableFromEdges(
                        a,
                        listOf(Triple(a, b, 2_000_000), Triple(a, c, -1)),
                    )
                }
            TrustPathFinder.findPath(g, a, b) shouldBe null
            TrustPathFinder.findPath(g, a, c) shouldBe null
        }

        test("source without edges gives an empty graph; self trust axiom still holds") {
            val (a, b, c) = keys(3)
            val g = TrustGraph.reachableFromEdges(a, listOf(Triple(b, c, 500_000)))
            (a in g) shouldBe false
            TrustPathFinder.findPath(g, a, b) shouldBe null
            TrustPathFinder.trustMicros(g, a, a) shouldBe 1_000_000
        }

        test("unreachable flood of 9000 nodes neither throws nor truncates") {
            val (s, t) = keys(2)
            val flood = ArrayList<E>()
            repeat(4_500) {
                val x = Secp256k1KeyPair.generate().publicKey
                val y = Secp256k1KeyPair.generate().publicKey
                flood += Triple(x, y, 500_000)
            }
            val g = shouldNotThrowAny { TrustGraph.reachableFromEdges(s, flood + Triple(s, t, 700_000)) }
            g.truncated shouldBe false
            TrustPathFinder.trustMicros(g, s, t) shouldBe 700_000
        }
    })
