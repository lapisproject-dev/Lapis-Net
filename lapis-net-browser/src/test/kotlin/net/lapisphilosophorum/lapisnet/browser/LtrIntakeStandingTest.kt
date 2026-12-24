package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.policy.KarmaScoreLookup
import net.lapisphilosophorum.lapisnet.trust.TrustGraph
import kotlin.time.Duration.Companion.seconds

private fun key() = Secp256k1KeyPair.generate().publicKey

class LtrIntakeStandingTest :
    FunSpec({
        fun standing(
            score: (Int) -> Double,
            version: () -> Long = { 1L },
            now: () -> Long = { 0L },
            factoryCalls: MutableList<TrustGraph>? = null,
        ) = LtrIntakeStanding(
            localIdentity = key(),
            grantsVersion = version,
            currentGrants = { emptyList() },
            lookupFactory = { graph ->
                factoryCalls?.add(graph)
                KarmaScoreLookup { _ -> score(factoryCalls?.size ?: 0) }
            },
            clock = now,
        )

        test("a new identity with no Karma has no standing") {
            standing({ 0.0 }).hasGoodStanding(key()) shouldBe false
        }

        test("positive Karma is standing; zero, negative, NaN and infinity are not") {
            standing({ 0.5 }).hasGoodStanding(key()) shouldBe true
            standing({ Double.MIN_VALUE }).hasGoodStanding(key()) shouldBe true
            standing({ 0.0 }).hasGoodStanding(key()) shouldBe false
            standing({ -3.0 }).hasGoodStanding(key()) shouldBe false
            standing({ Double.NaN }).hasGoodStanding(key()) shouldBe false
            standing({ Double.POSITIVE_INFINITY }).hasGoodStanding(key()) shouldBe false
            standing({ Double.NEGATIVE_INFINITY }).hasGoodStanding(key()) shouldBe false
        }

        test("a lookup that throws means no standing") {
            val s =
                LtrIntakeStanding(
                    localIdentity = key(),
                    grantsVersion = { 1L },
                    currentGrants = { emptyList() },
                    lookupFactory = { KarmaScoreLookup { error("boom") } },
                )
            s.hasGoodStanding(key()) shouldBe false
        }

        test("a failing graph source means no standing and is not retried within the interval") {
            var now = 0L
            var calls = 0
            val s =
                LtrIntakeStanding(
                    localIdentity = key(),
                    grantsVersion = { 1L },
                    currentGrants = {
                        calls++
                        error("no grants")
                    },
                    lookupFactory = { KarmaScoreLookup { 1.0 } },
                    clock = { now },
                )
            repeat(20) { s.hasGoodStanding(key()) shouldBe false }
            calls shouldBe 1
            now += 60_000_000_000L
            s.hasGoodStanding(key()) shouldBe false
            calls shouldBe 2
        }

        test("the trust graph is rebuilt only when the grants changed, and at most once per interval") {
            var now = 0L
            var version = 1L
            val built = mutableListOf<TrustGraph>()
            val s = standing({ 1.0 }, version = { version }, now = { now }, factoryCalls = built)
            s.hasGoodStanding(key()) shouldBe true
            built.size shouldBe 1
            // the grants change, but the interval has not passed: no rebuild
            version = 2L
            repeat(10) { s.hasGoodStanding(key()) shouldBe true }
            built.size shouldBe 1
            // interval passed: rebuilt once, however many arrivals follow
            now += 60_000_000_000L
            repeat(10) { s.hasGoodStanding(key()) shouldBe true }
            built.size shouldBe 2
            // interval passed again, grants unchanged: the lookup (and its cache) is kept
            now += 60_000_000_000L
            repeat(10) { s.hasGoodStanding(key()) shouldBe true }
            built.size shouldBe 2
        }

        test(
            "a flood of unrelated grants over 8000 nodes does not degrade standing to NOBODY",
        ).config(timeout = 120.seconds) {
            val local = Secp256k1KeyPair.generate()
            val payer = key()
            val grants = ArrayList<net.lapisphilosophorum.lapisnet.trust.VeritasGrant>()
            grants +=
                net.lapisphilosophorum.lapisnet.trust.VeritasGrant
                    .create(local, payer, trustMicros = 900_000)
            repeat(4_001) {
                grants +=
                    net.lapisphilosophorum.lapisnet.trust.VeritasGrant.create(
                        Secp256k1KeyPair.generate(),
                        key(),
                        trustMicros = 500_000,
                    )
            }
            val s =
                LtrIntakeStanding(
                    localIdentity = local.publicKey,
                    grantsVersion = { 1L },
                    currentGrants = { grants },
                    lookupFactory = { graph -> KarmaScoreLookup { sender -> if (sender in graph) 1.0 else 0.0 } },
                )
            s.hasGoodStanding(payer) shouldBe true
            s.hasGoodStanding(key()) shouldBe false
        }
    })
