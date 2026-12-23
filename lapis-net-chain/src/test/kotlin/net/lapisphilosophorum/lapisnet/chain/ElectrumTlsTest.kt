package net.lapisphilosophorum.lapisnet.chain

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.longs.shouldBeLessThan
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import java.net.Socket
import java.time.Duration
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

private val IP_CERT by lazy { TestCert.generate("ip:127.0.0.1") }
private val OTHER_NAME_CERT by lazy { TestCert.generate("dns:other.lapis.invalid") }

private fun ssl(
    port: Int,
    pin: String? = null,
    host: String = "127.0.0.1",
) = ElectrumServerConfig(host, port, ElectrumTransport.SSL, pin?.let { CertificatePin.parse(it) })

private fun tlsClient(
    server: ElectrumServerConfig,
    trust: ElectrumTls.TrustSource = ElectrumTls.TrustSource.System,
    connectTimeout: Duration = Duration.ofSeconds(10),
) = BoundedElectrumClient(
    listOf(server),
    null,
    connectTimeout,
    Duration.ofSeconds(10),
    ElectrumLimits(),
    ElectrumTls(trust),
)

private fun trusting(cert: TestCert) = ElectrumTls.TrustSource.Custom(cert.trustFactory())

private fun elapsedMillis(block: () -> Unit): Long {
    val started = System.nanoTime()
    block()
    return (System.nanoTime() - started) / 1_000_000
}

class ElectrumTlsTest :
    FunSpec({
        test("a trusted certificate with a matching IP SAN works over TLS 1.3") {
            TestElectrumServer(IP_CERT).use { server ->
                tlsClient(ssl(server.port), trusting(IP_CERT)).use { it.tipHeight() shouldBe 7 }
                server.protocols.toList() shouldContainExactly listOf("TLSv1.3")
            }
        }

        test("a TLS 1.2 only server works too") {
            TestElectrumServer(IP_CERT, listOf("TLSv1.2")).use { server ->
                tlsClient(ssl(server.port), trusting(IP_CERT)).use { it.tipHeight() shouldBe 7 }
                server.protocols.toList() shouldContainExactly listOf("TLSv1.2")
            }
        }

        test("a pinned self-signed certificate that no trust store knows is accepted (SPKI and whole certificate)") {
            for (pin in listOf(IP_CERT.spkiPin(), IP_CERT.certPin())) {
                TestElectrumServer(IP_CERT).use { server ->
                    tlsClient(ssl(server.port, pin)).use { it.tipHeight() shouldBe 7 }
                }
            }
        }

        test("a wrong pin is refused before any request is sent") {
            val wrong = "spki-sha256=" + "00".repeat(32)
            TestElectrumServer(IP_CERT).use { server ->
                tlsClient(ssl(server.port, wrong)).use { rpc ->
                    val error = shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
                    error.message.orEmpty() shouldNotContain "BEGIN CERTIFICATE"
                }
                server.methods.toList().shouldBeEmpty()
            }
        }

        test("the pin decides even when the certificate is CA-valid and the host name matches") {
            TestElectrumServer(IP_CERT).use { server ->
                tlsClient(ssl(server.port, "cert-sha256=" + "11".repeat(32)), trusting(IP_CERT)).use { rpc ->
                    shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
                }
                server.methods.toList().shouldBeEmpty()
            }
        }

        test("a certificate for another host name is refused without a pin") {
            TestElectrumServer(OTHER_NAME_CERT).use { server ->
                tlsClient(ssl(server.port), trusting(OTHER_NAME_CERT)).use { rpc ->
                    shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
                }
                server.methods.toList().shouldBeEmpty()
            }
        }

        test("an untrusted self-signed certificate without a pin is refused") {
            TestElectrumServer(IP_CERT).use { server ->
                tlsClient(ssl(server.port)).use { rpc -> shouldThrow<ElectrumRpcException> { rpc.tipHeight() } }
                server.methods.toList().shouldBeEmpty()
            }
        }

        test("a plain-text server on an ssl:// port is an error and never receives a request line") {
            TestElectrumServer(null).use { server ->
                tlsClient(ssl(server.port), connectTimeout = Duration.ofSeconds(2)).use { rpc ->
                    shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
                }
                server.methods.toList().shouldBeEmpty()
            }
        }

        test("only TLS 1.3 and 1.2 with forward-secret AEAD suites are enabled") {
            val socket = SSLContext.getDefault().socketFactory.createSocket() as SSLSocket
            socket.use {
                ElectrumTls().configure(it, ssl(1))
                it.enabledProtocols.toList() shouldContainExactly listOf("TLSv1.3", "TLSv1.2")
                for (suite in it.enabledCipherSuites) {
                    val aead = suite.startsWith("TLS_AES_") || suite.startsWith("TLS_CHACHA20_")
                    val ecdhe = suite.startsWith("TLS_ECDHE_") && ("_GCM_" in suite || "CHACHA20" in suite)
                    (aead || ecdhe) shouldBe true
                }
                (it.enabledCipherSuites.size > 0) shouldBe true
                it.sslParameters.endpointIdentificationAlgorithm shouldBe "HTTPS"
            }
            val pinned = SSLContext.getDefault().socketFactory.createSocket() as SSLSocket
            pinned.use {
                ElectrumTls().configure(it, ssl(1, IP_CERT.spkiPin()))
                it.sslParameters.endpointIdentificationAlgorithm shouldBe null
            }
        }

        test("a server that answers with an old protocol version or garbage fails, without a fallback") {
            val oldHello =
                byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x2A, 0x02, 0x00, 0x00, 0x26, 0x03, 0x02) +
                    ByteArray(32) + byteArrayOf(0, 0xC0.toByte(), 0x2F, 0)
            val scripts =
                listOf<(Socket) -> Unit>(
                    { c ->
                        c.getInputStream().read(ByteArray(4096))
                        c.getOutputStream().write(oldHello)
                        c.getOutputStream().flush()
                        Thread.sleep(500)
                    },
                    { c ->
                        c.getInputStream().read(ByteArray(4096))
                        c.getOutputStream().write("HTTP/1.1 200 OK\r\n\r\n".toByteArray())
                        c.getOutputStream().flush()
                        Thread.sleep(500)
                    },
                )
            for (script in scripts) {
                ScriptedServer(script).use { server ->
                    tlsClient(ssl(server.port), connectTimeout = Duration.ofSeconds(5)).use { rpc ->
                        shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
                    }
                }
            }
        }

        test("a server that never finishes the handshake, or drips it, is cut off at the connect deadline") {
            val silent = ScriptedServer { c -> c.getInputStream().read(ByteArray(4096)).also { Thread.sleep(60_000) } }
            val dripping =
                ScriptedServer { c ->
                    val out = c.getOutputStream()
                    repeat(300) {
                        out.write(byteArrayOf(0x16))
                        out.flush()
                        Thread.sleep(100)
                    }
                }
            for (server in listOf(silent, dripping)) {
                server.use {
                    tlsClient(ssl(it.port), connectTimeout = Duration.ofSeconds(1)).use { rpc ->
                        elapsedMillis { shouldThrow<ElectrumRpcException> { rpc.tipHeight() } } shouldBeLessThan 15_000L
                    }
                }
            }
        }

        test("cancelling a call that hangs in the TLS handshake returns promptly") {
            ScriptedServer { c ->
                c.getInputStream().read(ByteArray(4096)).also { Thread.sleep(60_000) }
            }.use { server ->
                tlsClient(ssl(server.port), connectTimeout = Duration.ofSeconds(60)).use { rpc ->
                    var failure: Throwable? = null
                    val caller = Thread { failure = runCatching { rpc.tipHeight() }.exceptionOrNull() }
                    caller.start()
                    Thread.sleep(500)
                    elapsedMillis { rpc.cancelCurrentCall() } shouldBeLessThan 5_000L
                    caller.join(10_000)
                    caller.isAlive shouldBe false
                    (failure is ElectrumRpcException) shouldBe true
                }
            }
        }

        test("a TLS server dripping a record byte by byte is cut off at the read deadline") {
            TestElectrumServer(IP_CERT).use { server ->
                ScriptedServer { c ->
                    val upstream = Socket("127.0.0.1", server.port)
                    Thread {
                        runCatching { c.getInputStream().transferTo(upstream.getOutputStream()) }
                    }.also { it.isDaemon = true }.start()
                    val out = c.getOutputStream()
                    val input = upstream.getInputStream()
                    val buf = ByteArray(1)
                    while (input.read(buf) >= 0) {
                        out.write(buf)
                        out.flush()
                        // once the handshake completed on the server, every byte arrives half a second apart
                        if (server.protocols.isNotEmpty()) Thread.sleep(500)
                    }
                }.use { relay ->
                    val client =
                        BoundedElectrumClient(
                            listOf(ssl(relay.port)),
                            null,
                            Duration.ofSeconds(30),
                            Duration.ofSeconds(2),
                            ElectrumLimits(),
                            ElectrumTls(trusting(IP_CERT)),
                        )
                    client.use { rpc ->
                        elapsedMillis { shouldThrow<ElectrumRpcException> { rpc.tipHeight() } } shouldBeLessThan 8_000L
                    }
                }
            }
        }

        test("a pin mismatch leaves no certificate in the exception chain") {
            TestElectrumServer(IP_CERT).use { server ->
                tlsClient(ssl(server.port, "spki-sha256=" + "22".repeat(32))).use { rpc ->
                    val error = shouldThrow<ElectrumRpcException> { rpc.tipHeight() }
                    var cause: Throwable? = error
                    val certificate =
                        java.util.Base64
                            .getEncoder()
                            .encodeToString(IP_CERT.certificate.encoded)
                    while (cause != null) {
                        cause.message.orEmpty() shouldNotContain "BEGIN CERTIFICATE"
                        cause.message.orEmpty() shouldNotContain certificate.take(40)
                        cause = cause.cause
                    }
                }
            }
        }

        test("ssl:// through SOCKS verifies the configured name, not the proxy") {
            val cert = TestCert.generate("dns:tls.lapis.invalid")
            TestElectrumServer(cert).use { server ->
                TestSocks5Server(mapOf("tls.lapis.invalid" to server.port)).use { proxy ->
                    val config = ssl(server.port, host = "tls.lapis.invalid")
                    val client =
                        BoundedElectrumClient(
                            listOf(config),
                            SocksProxyConfig("127.0.0.1", proxy.port),
                            Duration.ofSeconds(10),
                            Duration.ofSeconds(10),
                            ElectrumLimits(),
                            ElectrumTls(trusting(cert)),
                        )
                    client.use { it.tipHeight() shouldBe 7 }
                    proxy.requests.single().atyp shouldBe 3
                    proxy.requests.single().host shouldBe "tls.lapis.invalid"
                }
            }
        }

        test("ssl:// through SOCKS with a wrong pin, or a certificate for another name, is refused") {
            val cert = TestCert.generate("dns:tls.lapis.invalid")
            TestElectrumServer(cert).use { server ->
                TestSocks5Server(mapOf("tls.lapis.invalid" to server.port)).use { proxy ->
                    val socks = SocksProxyConfig("127.0.0.1", proxy.port)

                    fun attempt(
                        config: ElectrumServerConfig,
                        trust: ElectrumTls.TrustSource,
                    ) = BoundedElectrumClient(
                        listOf(config),
                        socks,
                        Duration.ofSeconds(10),
                        Duration.ofSeconds(10),
                        ElectrumLimits(),
                        ElectrumTls(trust),
                    ).use { shouldThrow<ElectrumRpcException> { it.tipHeight() } }
                    attempt(ssl(server.port, "spki-sha256=" + "33".repeat(32), "tls.lapis.invalid"), trusting(cert))
                    // trusted certificate, but the configured name is a different one
                    attempt(ssl(server.port, host = "wrong.lapis.invalid"), trusting(cert))
                    server.methods.toList().shouldBeEmpty()
                }
            }
        }
    })
