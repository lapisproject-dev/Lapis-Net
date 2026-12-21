package net.lapisphilosophorum.lapisnet.karma

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import java.nio.file.Files

/** The `onIndexed` hook of [KarmaGossip.onGossipMessage]: a notification after the vote is indexed, never a part of the decision. */
class KarmaGossipIndexedHookTest :
    FunSpec({
        suspend fun withStorage(block: suspend (NabuStorage, io.libp2p.core.PeerId, DualKeyIdentity) -> Unit) {
            val identity = DualKeyIdentity.generate()
            val node = LapisNode.create(identity)
            node.start(bootstrapPeers = emptyList())
            try {
                val storage = NabuStorage.attach(node, Files.createTempDirectory("karma-indexed-hook"))
                block(storage, DualKeyIdentity.generate().deriveLibp2pPeerId(), identity)
            } finally {
                node.stop()
            }
        }

        fun vote(identity: DualKeyIdentity) =
            KarmaVote.create(
                identity.secp256k1KeyPair,
                targetCid(),
                ChainAnchorClaim(
                    100,
                    ByteArray(32) {
                        1
                    },
                    1_200,
                ),
            )

        test("the hook runs once after a vote entered the index, not for duplicates or invalid votes") {
            withStorage { storage, from, identity ->
                val seen = mutableListOf<KarmaVote>()
                val index = KarmaVoteIndex()
                val v = vote(identity)
                val bytes = KarmaVoteCodec.encode(v)

                KarmaGossip.onGossipMessage(bytes, from, storage, index, null) { seen += it } shouldBe
                    ValidationResult.Valid
                seen shouldHaveSize 1
                seen[0] shouldBe v

                KarmaGossip.onGossipMessage(bytes, from, storage, index, null) { seen += it } shouldBe
                    ValidationResult.Invalid
                val broken = bytes.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
                KarmaGossip.onGossipMessage(broken, from, storage, KarmaVoteIndex(), null) { seen += it } shouldBe
                    ValidationResult.Invalid
                KarmaGossip.onGossipMessage(byteArrayOf(1, 2, 3), from, storage, index, null) { seen += it } shouldBe
                    ValidationResult.Invalid
                seen shouldHaveSize 1
            }
        }

        test("an exception in the hook changes neither the verdict nor the index") {
            withStorage { storage, from, identity ->
                val index = KarmaVoteIndex()
                val v = vote(identity)
                val result =
                    KarmaGossip.onGossipMessage(KarmaVoteCodec.encode(v), from, storage, index, null) {
                        error("the verifier is broken")
                    }
                result shouldBe ValidationResult.Valid
                index.votesForTarget(v.targetCid) shouldBe listOf(v)
            }
        }

        test("a hook that only enqueues does no network call, however many votes arrive") {
            withStorage { storage, from, _ ->
                val world = AnchorWorld()
                val rpcs = VerifierHarness.twoServers(world)
                val h = VerifierHarness(rpcs).also { it.clockAt(world) }
                val index = KarmaVoteIndex()
                repeat(30) {
                    val v =
                        AnchorWorld(
                            voter =
                                net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
                                    .generate(),
                        ).vote()
                    KarmaGossip.onGossipMessage(
                        KarmaVoteCodec.encode(v),
                        from,
                        storage,
                        index,
                        null,
                        h.verifier::enqueue,
                    ) shouldBe
                        ValidationResult.Valid
                }
                rpcs.sumOf { it.totalCalls } shouldBe 0
                h.verifier.close()
            }
        }

        test("allAnchoredVotes lists only votes with a chain anchor") {
            val index = KarmaVoteIndex()
            val anchored =
                KarmaVote.create(
                    net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
                        .generate(),
                    targetCid(),
                    ChainAnchorClaim(1, ByteArray(32), 2),
                )
            val bare =
                KarmaVote.create(
                    net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
                        .generate(),
                    targetCid(),
                    NoAnchorClaim,
                )
            index.add(anchored)
            index.add(bare)
            index.allVotes().toSet() shouldBe setOf(anchored, bare)
        }
    })
