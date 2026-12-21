package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.chain.ElectrumServerConfig
import net.lapisphilosophorum.lapisnet.chain.SocksProxyConfig
import net.lapisphilosophorum.lapisnet.networking.config.InvalidWiringOptionException
import java.nio.file.Files
import java.nio.file.Path

private fun home(content: String = ""): Path {
    val home = Files.createTempDirectory("electrum-config-test")
    if (content.isNotEmpty()) Files.writeString(home.resolve(BrowserConfig.FILE_NAME), content)
    return home
}

class ElectrumConfigTest :
    FunSpec({
        test("there is no Electrum server unless the operator configures one") {
            BrowserConfig.load(emptyList(), emptyMap(), home()).electrum shouldBe ElectrumSettings()
        }

        test("file, environment and arguments, in this order of precedence") {
            val dir =
                home(
                    "electrumServers=file.example:50001\nelectrumSocksProxy=127.0.0.1:9050\n" +
                        "electrumAllowClearnetInAnonymity=true\n",
                )
            BrowserConfig.load(emptyList(), emptyMap(), dir).electrum shouldBe
                ElectrumSettings(
                    listOf(ElectrumServerConfig("file.example", 50001)),
                    SocksProxyConfig("127.0.0.1", 9050),
                    true,
                )
            val env = mapOf("LAPISNET_ELECTRUM_SERVERS" to "127.0.0.1:1,[::1]:65535")
            BrowserConfig.load(emptyList(), env, dir).electrum.servers shouldBe
                listOf(ElectrumServerConfig("127.0.0.1", 1), ElectrumServerConfig("::1", 65535))
            BrowserConfig
                .load(listOf("--electrum-servers=arg.example:2"), env, dir)
                .electrum.servers shouldBe listOf(ElectrumServerConfig("arg.example", 2))
        }

        test("invalid values abort and are not echoed") {
            val invalid =
                listOf(
                    "secret.example:0",
                    "secret.example:65536",
                    "secret.example",
                    "secret example:1",
                    "secret.example:1,secret.example:1",
                    "::1:50001",
                    "[secret.example]:1",
                    (1..9).joinToString(",") { "secret$it.example:1" },
                    "a".repeat(254) + ":1",
                )
            for (value in invalid) {
                val error =
                    shouldThrow<InvalidWiringOptionException> {
                        BrowserConfig.load(listOf("--electrum-servers=$value"), emptyMap(), home())
                    }
                error.message.orEmpty() shouldNotContain "secret"
            }
            shouldThrow<InvalidWiringOptionException> {
                BrowserConfig.load(listOf("--electrum-allow-clearnet-in-anonymity=maybe"), emptyMap(), home())
            }
            shouldThrow<InvalidWiringOptionException> {
                BrowserConfig.load(emptyList(), emptyMap(), home("electrumSocksProxy=nonsense\n"))
            }
        }
    })
