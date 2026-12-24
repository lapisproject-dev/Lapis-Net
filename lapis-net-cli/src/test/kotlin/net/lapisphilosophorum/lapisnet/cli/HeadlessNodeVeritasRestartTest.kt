@file:OptIn(net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi::class)

package net.lapisphilosophorum.lapisnet.cli

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.libp2p.core.multiformats.Multiaddr
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.networking.GossipAnonymityRefusedException
import net.lapisphilosophorum.lapisnet.networking.config.NodeWiringOptions
import net.lapisphilosophorum.lapisnet.storage.blockDigest
import net.lapisphilosophorum.lapisnet.trust.VERITAS_INDEX_FILE
import net.lapisphilosophorum.lapisnet.trust.VeritasGossip
import net.lapisphilosophorum.lapisnet.trust.VeritasGrant
import net.lapisphilosophorum.lapisnet.trust.VeritasGrantCodec
import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration.Companion.seconds

private const val VERITAS_HEADER = "lapis-veritas-grants v1"

/**
 * One identity per data directory: the blockstore in it is encrypted under the identity and refuses another one, as a
 * real node's identity is persistent.
 */
private val identities = java.util.concurrent.ConcurrentHashMap<Path, DualKeyIdentity>()

private fun startNode(
    options: NodeWiringOptions,
    dataDirectory: Path,
): HeadlessNode =
    HeadlessNode.start(
        options = options,
        identity = identities.computeIfAbsent(dataDirectory) { DualKeyIdentity.generate() },
        bootstrapPeers = emptyList(),
        listenAddress = Multiaddr("/ip4/127.0.0.1/tcp/0"),
        dataDirectory = dataDirectory,
        onionKeyPassphrase = { null },
    )

private fun newGrant(): VeritasGrant =
    VeritasGrant.create(Secp256k1KeyPair.generate(), Secp256k1KeyPair.generate().publicKey, trustMicros = 500_000)

private fun snap(gossip: VeritasGossip): Set<List<Byte>> =
    gossip.currentGrants().map { VeritasGrantCodec.encode(it).toList() }.toSet()

private fun enc(grant: VeritasGrant): List<Byte> = VeritasGrantCodec.encode(grant).toList()

private fun manifestLines(dir: Path): List<String> = Files.readAllLines(dir.resolve(VERITAS_INDEX_FILE))

private fun <T> withNode(
    options: NodeWiringOptions,
    dir: Path,
    block: (HeadlessNode) -> T,
): T {
    val node = startNode(options, dir)
    try {
        return block(node)
    } finally {
        node.stop()
    }
}

class HeadlessNodeVeritasRestartTest :
    FunSpec({
        test("Wave R2: normal mode restores the announced grant on a new identity, idempotently").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r2-normal")
            val grant = newGrant()
            val options = NodeWiringOptions()
            withNode(options, dir) { it.veritas.announce(grant) }
            repeat(2) {
                withNode(options, dir) { snap(it.veritas) shouldBe setOf(enc(grant)) }
            }
            manifestLines(dir).size shouldBe 2
            manifestLines(dir).first() shouldBe VERITAS_HEADER
        }

        test("Wave R2: junk manifest lines never prevent the start and only valid grants come back").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r2-junk")
            val grant = newGrant()
            val options = NodeWiringOptions()
            withNode(options, dir) { it.veritas.announce(grant) }
            val missingBlock = blockDigest(ByteArray(64) { 3 }).joinToString("") { "%02x".format(it) }
            Files.write(
                dir.resolve(VERITAS_INDEX_FILE),
                manifestLines(dir) + listOf(missingBlock, "not-hex-at-all", missingBlock.take(21)),
            )
            withNode(options, dir) { snap(it.veritas) shouldBe setOf(enc(grant)) }
            // compacted after the restore with junk: header plus the one valid entry
            manifestLines(dir).size shouldBe 2
        }

        test("Wave R2: a manifest with an unknown version stays untouched and the node still starts").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r2-version")
            val content = "lapis-veritas-grants v2\nabcdef\n".toByteArray()
            Files.write(dir.resolve(VERITAS_INDEX_FILE), content)
            withNode(NodeWiringOptions(), dir) { snap(it.veritas) shouldBe emptySet() }
            Files.readAllBytes(dir.resolve(VERITAS_INDEX_FILE)).toList() shouldBe content.toList()
        }

        test("Wave R2: a directory in place of the manifest does not prevent the start").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r2-dir")
            Files.createDirectory(dir.resolve(VERITAS_INDEX_FILE))
            withNode(NodeWiringOptions(), dir) { snap(it.veritas) shouldBe emptySet() }
        }

        test("Wave R2: anonymity mode writes and restores the manifest too").config(timeout = 120.seconds) {
            val dir = Files.createTempDirectory("r2-anon")
            val grant = newGrant()
            val options = NodeWiringOptions.resolve(mapOf("anonymity" to "on"))
            // Anonymity mode refuses the gossip publish (GossipAnonymityRefusedException), but announce() stores the
            // block and appends the manifest entry before it publishes; only the restore is under test here.
            withNode(options, dir) { shouldThrow<GossipAnonymityRefusedException> { it.veritas.announce(grant) } }
            manifestLines(dir).size shouldBe 2
            withNode(options, dir) { snap(it.veritas) shouldBe setOf(enc(grant)) }
        }
    })
