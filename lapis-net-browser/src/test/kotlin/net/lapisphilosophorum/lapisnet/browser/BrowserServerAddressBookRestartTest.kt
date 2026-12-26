package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.config.AnonymityMode
import net.lapisphilosophorum.lapisnet.networking.config.NodeWiringOptions
import net.lapisphilosophorum.lapisnet.networking.dcutr.HolePunchMode
import java.nio.file.Files
import kotlin.time.Duration.Companion.seconds

private fun newKey() = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

class BrowserServerAddressBookRestartTest :
    FunSpec({
        for ((mode, config) in listOf(
            "off" to BrowserConfig.DEFAULT,
            "on" to BrowserConfig(NodeWiringOptions(anonymity = AnonymityMode.ON, holePunching = HolePunchMode.OFF)),
        )) {
            test("names survive a restart, anonymity $mode").config(timeout = 90.seconds) {
                val identity = DualKeyIdentity.generate()
                val directory = Files.createTempDirectory("address-book-restart")
                val key = newKey()
                val first = startWiredTestServer(identity, config = config, dataDirectory = directory)
                try {
                    runBlocking { first.addressBookForTesting.put(key, "Alice", "note", false) }
                } finally {
                    first.stop()
                }
                val second = startWiredTestServer(identity, config = config, dataDirectory = directory)
                try {
                    runBlocking { second.addressBookForTesting.list() }.map { it.name to it.note } shouldBe
                        listOf("Alice" to "note")
                } finally {
                    second.stop()
                }
            }
        }

        test("without persistence nothing is created on disk").config(timeout = 90.seconds) {
            val directory = Files.createTempDirectory("address-book-memory")
            val server = startWiredTestServer(dataDirectory = directory, persistAddressBook = false)
            try {
                runBlocking { server.addressBookForTesting.put(newKey(), "Alice", "", false) }
                runBlocking { server.addressBookForTesting.status() }.persisted shouldBe false
            } finally {
                server.stop()
            }
            Files.exists(directory.resolve(ADDRESS_BOOK_DIRECTORY)) shouldBe false
        }
    })
