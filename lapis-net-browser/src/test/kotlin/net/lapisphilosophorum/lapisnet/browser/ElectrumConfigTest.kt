package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.chain.CertificatePin
import net.lapisphilosophorum.lapisnet.chain.ElectrumServerConfig
import net.lapisphilosophorum.lapisnet.chain.ElectrumTransport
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

        test("ssl:// servers with a pin come from file, environment and arguments; host:port stays plain TCP") {
            val hex = "cd".repeat(32)
            val dir = home("electrumServers=ssl://file.example:50002/spki-sha256=$hex,legacy.example:50001\n")
            val servers = BrowserConfig.load(emptyList(), emptyMap(), dir).electrum.servers
            servers[0].transport shouldBe ElectrumTransport.SSL
            servers[0].pin!!.fingerprintHex() shouldBe hex
            servers[1] shouldBe ElectrumServerConfig("legacy.example", 50001)
            val env = mapOf("LAPISNET_ELECTRUM_SERVERS" to "ssl://env.example:50002")
            BrowserConfig.load(emptyList(), env, dir).electrum.servers shouldBe
                listOf(ElectrumServerConfig("env.example", 50002, ElectrumTransport.SSL))
            BrowserConfig
                .load(listOf("--electrum-servers=ssl://arg.example:2/cert-sha256=$hex"), env, dir)
                .electrum.servers
                .single()
                .pin!!
                .kind shouldBe CertificatePin.Kind.CERT_SHA256
            BrowserConfig
                .load(listOf("--electrum-socks-proxy=socks5://127.0.0.1:9050"), emptyMap(), home())
                .electrum.socksProxy shouldBe SocksProxyConfig("127.0.0.1", 9050)
        }

        test("invalid TLS entries and a .onion server without a proxy abort and are not echoed") {
            val hex = "cd".repeat(32)
            val onion = "a".repeat(56) + ".onion"
            val invalid =
                listOf(
                    "http://secret.example:1",
                    "ssl://secret.example",
                    "tcp://secret.example:1/spki-sha256=$hex",
                    "ssl://secret.example:1/spki-sha256=" + "c".repeat(63),
                    "ssl://secret.example:1/spki-sha256=" + "z".repeat(64),
                    "ssl://secret.example:1/foo=$hex",
                    "ssl://secret.example:1,tcp://secret.example:1",
                    "$onion:50001",
                )
            for (value in invalid) {
                val error =
                    shouldThrow<InvalidWiringOptionException> {
                        BrowserConfig.load(listOf("--electrum-servers=$value"), emptyMap(), home())
                    }
                error.message.orEmpty() shouldNotContain "secret"
                error.message.orEmpty() shouldNotContain hex
                error.message.orEmpty() shouldNotContain onion
            }
            shouldThrow<InvalidWiringOptionException> {
                BrowserConfig.load(listOf("--electrum-socks-proxy=socks5://h:1/path"), emptyMap(), home())
            }
            // with a proxy the onion server is fine
            BrowserConfig
                .load(
                    listOf("--electrum-servers=$onion:50001", "--electrum-socks-proxy=127.0.0.1:9050"),
                    emptyMap(),
                    home(),
                ).electrum.servers
                .single()
                .isOnion shouldBe true
        }
    })
