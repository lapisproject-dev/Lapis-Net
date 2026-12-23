package net.lapisphilosophorum.lapisnet.chain

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain

private val HEX = "ab".repeat(32)
private val ONION = "a".repeat(56) + ".onion"

class ElectrumServerConfigParseTest :
    FunSpec({
        test("the legacy form is plain TCP, schemes and pins are parsed") {
            ElectrumServerConfig.parse("h.example:50001") shouldBe ElectrumServerConfig("h.example", 50001)
            ElectrumServerConfig.parse("tcp://h.example:50001").transport shouldBe ElectrumTransport.TCP
            ElectrumServerConfig.parse("ssl://h.example:50002").transport shouldBe ElectrumTransport.SSL
            ElectrumServerConfig.parse("ssl://[::1]:50002").host shouldBe "::1"
            val pinned = ElectrumServerConfig.parse("ssl://h.example:50002/spki-sha256=${HEX.uppercase()}")
            pinned.pin!!.kind shouldBe CertificatePin.Kind.SPKI_SHA256
            pinned.pin.fingerprintHex() shouldBe HEX
            ElectrumServerConfig.parse("ssl://h:1/cert-sha256=$HEX").pin!!.kind shouldBe CertificatePin.Kind.CERT_SHA256
            ElectrumServerConfig.parse("$ONION:50001").isOnion shouldBe true
        }

        test("scheme and pin are not part of the quorum identity") {
            ElectrumServerConfig.parse("tcp://A.example:1").identityKey shouldBe
                ElectrumServerConfig.parse("ssl://a.example:1").identityKey
        }

        test("malformed entries are refused and never echoed") {
            val bad =
                listOf(
                    "http://secret.example:1",
                    "SSL://secret.example:1",
                    "ssl://secret.example",
                    "tcp://secret.example:1/spki-sha256=$HEX",
                    "secret.example:1/spki-sha256=$HEX",
                    "ssl://secret.example:1/spki-sha256=" + "a".repeat(63),
                    "ssl://secret.example:1/spki-sha256=" + "a".repeat(65),
                    "ssl://secret.example:1/spki-sha256=" + "g".repeat(64),
                    "ssl://secret.example:1/md5=$HEX",
                    "ssl://secret.example:1/spki-sha256=$HEX/cert-sha256=$HEX",
                    "ssl://secret.example:1/",
                    "ssl://secret.example:0",
                    "ssl://secret.example:65536",
                    "secret.onion:1",
                    "ssl://${"a".repeat(56)}.onion.:1",
                    "ssl://secret.example.:1",
                    "${"a".repeat(55)}.onion:1",
                    "ssl://secret example:1",
                    "ssl://::1:1",
                )
            for (entry in bad) {
                val error = shouldThrow<IllegalArgumentException> { ElectrumServerConfig.parse(entry) }
                error.message.orEmpty() shouldNotContain "secret"
                error.message.orEmpty() shouldNotContain HEX
            }
            shouldThrow<IllegalArgumentException> {
                ElectrumServerConfig("h", 1, ElectrumTransport.TCP, CertificatePin.parse("cert-sha256=$HEX"))
            }
        }

        test("the SOCKS proxy takes host:port and socks5://host:port only") {
            SocksProxyConfig.parse("127.0.0.1:9050") shouldBe SocksProxyConfig("127.0.0.1", 9050)
            SocksProxyConfig.parse("socks5://127.0.0.1:9050") shouldBe SocksProxyConfig("127.0.0.1", 9050)
            SocksProxyConfig.parse("socks5://[::1]:9050").host shouldBe "::1"
            for (bad in listOf("socks5://h:1/x", "socks4://h:1", "http://h:1", "h", "h:0", "user@h:1")) {
                shouldThrow<IllegalArgumentException> { SocksProxyConfig.parse(bad) }
            }
        }

        test("a pin matches only its own certificate and prints only a fingerprint") {
            val cert = TestCert.generate("ip:127.0.0.1")
            val other = TestCert.generate("ip:127.0.0.1")
            val spki = CertificatePin.parse(cert.spkiPin())
            val whole = CertificatePin.parse(cert.certPin())
            spki.matches(cert.certificate) shouldBe true
            whole.matches(cert.certificate) shouldBe true
            spki.matches(other.certificate) shouldBe false
            whole.matches(other.certificate) shouldBe false
            spki.toString() shouldBe cert.spkiPin().replace("=", ":")
        }
    })
