package net.lapisphilosophorum.lapisnet.storage

import com.google.protobuf.ByteString
import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.ints.shouldBeGreaterThanOrEqual
import io.kotest.matchers.ints.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.libp2p.core.PeerId
import io.libp2p.core.crypto.KeyType
import io.libp2p.core.crypto.generateKeyPair
import io.libp2p.core.multiformats.Multiaddr
import org.peergos.protocol.dht.pb.Dht
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import kotlin.time.Duration.Companion.seconds

/**
 * Network finding W1 (2026-12-24): one responder naming many near-key peers must not be able to
 * empty a walk (evict honest, farther candidates) or burn its round budget on peers that will
 * never answer. Every test lets a hostile responder H flood the victim with 20 near-key fakes
 * while a relay R names the honest holder P, which sits in the FAR half of the key space.
 */
class DhtWalkCrowdingTest :
    FunSpec({
        /** [n] fresh peer IDs in the near half (bit 255 of the distance clear) of [key]'s key space. */
        fun nearKeyPeerIds(
            key: ByteArray,
            n: Int,
            nearHalf: Boolean = true,
        ): List<PeerId> {
            val out = ArrayList<PeerId>()
            var tries = 0
            while (out.size < n) {
                check(++tries <= 10_000) { "could not grind $n peer IDs" }
                val id = PeerId.fromPubKey(generateKeyPair(KeyType.ED25519).second)
                if (keyDistance(key, id.bytes).testBit(255) == !nearHalf) out += id
            }
            return out
        }

        /** An IPNS publisher whose key puts [holder] in the far half. */
        fun publisherWithFarHolder(holder: PeerId): IpnsIdentity {
            repeat(10_000) {
                val identity = IpnsIdentity.generate()
                if (keyDistance(identity.key, holder.bytes).testBit(255)) return identity
            }
            error("could not grind a publisher")
        }

        fun ScriptedDhtPeer.respond(vararg handlers: Pair<Dht.Message.MessageType, (Dht.Message) -> Dht.Message>) {
            val byType = handlers.toMap()
            engine.responder = { msg, stream -> byType[msg.type]?.let { stream.writeAndFlush(it(msg)) } }
        }

        fun withCloser(entries: List<Dht.Message.Peer>): (Dht.Message) -> Dht.Message =
            { msg -> msg.toBuilder().addAllCloserPeers(entries).build() }

        fun valueReply(
            publisher: IpnsIdentity,
            record: ByteArray,
        ): (Dht.Message) -> Dht.Message =
            { msg ->
                msg
                    .toBuilder()
                    .setRecord(
                        Dht.Record
                            .newBuilder()
                            .setKey(ByteString.copyFrom(publisher.key))
                            .setValue(ByteString.copyFrom(record))
                            .build(),
                    ).build()
            }

        test(
            "a responder flooding near-key peers cannot evict an honest holder (GET_VALUE)",
        ).config(timeout = 60.seconds) {
            val v = newNode()
            val h = ScriptedDhtPeer.start()
            val r = ScriptedDhtPeer.start()
            val p = ScriptedDhtPeer.start()
            try {
                val q = publisherWithFarHolder(p.peerId)
                val record = q.record("found".toByteArray())
                val fakes = nearKeyPeerIds(q.key, 20)
                h.respond(Dht.Message.MessageType.GET_VALUE to withCloser(fakes.map { peerProto(it) }))
                r.respond(
                    Dht.Message.MessageType.GET_VALUE to
                        withCloser(listOf(peerProto(p.peerId, listOf(p.address.serialize())))),
                )
                p.respond(Dht.Message.MessageType.GET_VALUE to valueReply(q, record))
                val storage = storageOn(v)
                storage.connectToDhtPeer(h.address) shouldBe true
                storage.connectToDhtPeer(r.address) shouldBe true

                val value = storage.resolveIpnsValue(q.peerId, Duration.ofSeconds(10))
                value shouldNotBe null
                value!!.value.toString(Charsets.UTF_8) shouldBe "found"
            } finally {
                listOf(h, r, p).forEach { it.stop() }
                runCatching { v.stop() }
            }
        }

        test(
            "a responder flooding near-key peers cannot keep an honest peer out of a publish",
        ).config(timeout = 60.seconds) {
            val v = newNode()
            val h = ScriptedDhtPeer.start()
            val r = ScriptedDhtPeer.start()
            val p = ScriptedDhtPeer.start()
            try {
                val publisher = publisherWithFarHolder(p.peerId)
                val fakes = nearKeyPeerIds(publisher.key, 20)
                h.respond(Dht.Message.MessageType.FIND_NODE to withCloser(fakes.map { peerProto(it) }))
                r.respond(
                    Dht.Message.MessageType.FIND_NODE to
                        withCloser(listOf(peerProto(p.peerId, listOf(p.address.serialize())))),
                )
                p.respond(
                    Dht.Message.MessageType.FIND_NODE to { msg -> msg },
                    Dht.Message.MessageType.PUT_VALUE to { msg -> msg },
                )
                val storage = storageOn(v)
                storage.connectToDhtPeer(h.address) shouldBe true
                storage.connectToDhtPeer(r.address) shouldBe true

                val result =
                    storage.publishIpnsValue(
                        publisher.privKey,
                        "x".toByteArray(),
                        1,
                        Instant.now().plus(Duration.ofHours(1)),
                        timeout = Duration.ofSeconds(10),
                    )
                result.acknowledged shouldBeGreaterThanOrEqual 1
                p.engine.received.any { it.type == Dht.Message.MessageType.PUT_VALUE } shouldBe true
            } finally {
                listOf(h, r, p).forEach { it.stop() }
                runCatching { v.stop() }
            }
        }

        test("stalling fake peers do not eat the walk budget (provide)").config(timeout = 90.seconds) {
            val v = newNode()
            val h = ScriptedDhtPeer.start()
            val r = ScriptedDhtPeer.start()
            val p = ScriptedDhtPeer.start()
            val listeners = List(20) { CountingListener() }
            try {
                var cid: Cid? = null
                var n = 0
                while (cid == null) {
                    check(++n <= 10_000) { "could not grind a CID" }
                    val digest = MessageDigest.getInstance("SHA-256").digest("w1-crowding-$n".toByteArray())
                    val candidate = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, digest)
                    if (keyDistance(dhtKeyFor(candidate), p.peerId.bytes).testBit(255)) cid = candidate
                }
                val key = dhtKeyFor(cid)
                val fakes = nearKeyPeerIds(key, 20)
                val entries =
                    fakes.mapIndexed { i, id ->
                        peerProto(id, listOf(Multiaddr("/ip4/127.0.0.1/tcp/${listeners[i].port}").serialize()))
                    }
                h.respond(Dht.Message.MessageType.FIND_NODE to withCloser(entries))
                r.respond(
                    Dht.Message.MessageType.FIND_NODE to
                        withCloser(listOf(peerProto(p.peerId, listOf(p.address.serialize())))),
                )
                p.respond(Dht.Message.MessageType.FIND_NODE to { msg -> msg })
                val storage = storageOn(v)
                storage.connectToDhtPeer(h.address) shouldBe true
                storage.connectToDhtPeer(r.address) shouldBe true

                storage.provide(cid, Duration.ofSeconds(10))
                awaitCondition(30_000) {
                    p.engine.received.any { it.type == Dht.Message.MessageType.ADD_PROVIDER }
                } shouldBe true
            } finally {
                listeners.forEach { it.close() }
                listOf(h, r, p).forEach { it.stop() }
                runCatching { v.stop() }
            }
        }

        test("garbage, self and duplicate entries never become candidates").config(timeout = 60.seconds) {
            // regression guard: may already hold before the fix
            val v = newNode()
            val h = ScriptedDhtPeer.start()
            val r = ScriptedDhtPeer.start()
            val p = ScriptedDhtPeer.start()
            val listener = CountingListener()
            try {
                val q = publisherWithFarHolder(p.peerId)
                val record = q.record("found".toByteArray())
                val fake = nearKeyPeerIds(q.key, 1).single()
                val fakeEntry = peerProto(fake, listOf(Multiaddr("/ip4/127.0.0.1/tcp/${listener.port}").serialize()))

                fun rawEntry(bytes: ByteArray): Dht.Message.Peer =
                    Dht.Message.Peer
                        .newBuilder()
                        .setId(ByteString.copyFrom(bytes))
                        .build()
                val entries =
                    List(5) { peerProto(v.peerId) } +
                        List(5) { peerProto(h.peerId) } +
                        List(5) { fakeEntry } +
                        listOf(
                            rawEntry(ByteArray(10) { 1 }),
                            rawEntry(ByteArray(60) { 2 }),
                            rawEntry(ByteArray(40) { 3 }),
                        )
                h.respond(Dht.Message.MessageType.GET_VALUE to withCloser(entries))
                r.respond(
                    Dht.Message.MessageType.GET_VALUE to
                        withCloser(listOf(peerProto(p.peerId, listOf(p.address.serialize())))),
                )
                p.respond(Dht.Message.MessageType.GET_VALUE to valueReply(q, record))
                val storage = storageOn(v)
                storage.connectToDhtPeer(h.address) shouldBe true
                storage.connectToDhtPeer(r.address) shouldBe true

                val value = storage.resolveIpnsValue(q.peerId, Duration.ofSeconds(10))
                value shouldNotBe null
                value!!.value.toString(Charsets.UTF_8) shouldBe "found"
                listener.acceptedCount shouldBeLessThanOrEqual 1
            } finally {
                listener.close()
                listOf(h, r, p).forEach { it.stop() }
                runCatching { v.stop() }
            }
        }
    })
