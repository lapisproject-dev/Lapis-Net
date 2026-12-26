package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockState
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.config.AnonymityMode
import net.lapisphilosophorum.lapisnet.networking.config.NodeWiringOptions
import net.lapisphilosophorum.lapisnet.networking.dcutr.HolePunchMode
import java.nio.file.Files
import kotlin.time.Duration.Companion.seconds

private fun newKey() = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

class BrowserServerBlockListRestartTest :
    FunSpec({
        for ((mode, config) in listOf(
            "off" to BrowserConfig.DEFAULT,
            "on" to BrowserConfig(NodeWiringOptions(anonymity = AnonymityMode.ON, holePunching = HolePunchMode.OFF)),
        )) {
            test("the list survives a restart, anonymity $mode").config(timeout = 90.seconds) {
                val identity = DualKeyIdentity.generate()
                val directory = Files.createTempDirectory("block-list-restart")
                val muted = newKey()
                val blocked = newKey()
                val first = startWiredTestServer(identity, config = config, dataDirectory = directory)
                try {
                    runBlocking {
                        first.blockListForTesting.put(muted, BlockState.MUTE)
                        first.blockListForTesting.put(blocked, BlockState.BLOCK)
                    }
                } finally {
                    first.stop()
                }
                val second = startWiredTestServer(identity, config = config, dataDirectory = directory)
                try {
                    second.blockListForTesting.stateOf(muted) shouldBe BlockState.MUTE
                    second.blockListForTesting.stateOf(blocked) shouldBe BlockState.BLOCK
                } finally {
                    second.stop()
                }
            }
        }

        test("without persistence nothing is created on disk").config(timeout = 90.seconds) {
            val directory = Files.createTempDirectory("block-list-memory")
            val server = startWiredTestServer(dataDirectory = directory, persistBlockList = false)
            try {
                runBlocking { server.blockListForTesting.put(newKey(), BlockState.BLOCK) }
                runBlocking { server.blockListForTesting.status() }.persisted shouldBe false
            } finally {
                server.stop()
            }
            Files.exists(directory.resolve(BLOCK_LIST_DIRECTORY)) shouldBe false
        }
    })
