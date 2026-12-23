package net.lapisphilosophorum.lapisnet.chain

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import java.net.InetAddress
import java.net.ServerSocket
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

private fun viaProxy(
    proxyPort: Int,
    vararg servers: ElectrumServerConfig,
) = BoundedElectrumClient(
    servers.toList(),
    SocksProxyConfig("127.0.0.1", proxyPort),
    readTimeout = Duration.ofSeconds(10),
)

/** A target that would accept a DIRECT connection; it must never see one when the proxy fails. */
private class DirectTargetWatch : AutoCloseable {
    private val socket = ServerSocket(0, 10, InetAddress.getLoopbackAddress())
    val accepts = AtomicInteger()
    val port: Int get() = socket.localPort

    init {
        thread(isDaemon = true) {
            while (!socket.isClosed) {
                val client = runCatching { socket.accept() }.getOrNull() ?: break
                accepts.incrementAndGet()
                client.close()
            }
        }
    }

    override fun close() = socket.close()
}

class Socks5ConnectorTest :
    FunSpec({
        test("a host name goes to the proxy unresolved (ATYP 3) and the call works") {
            TestElectrumServer(null).use { server ->
                TestSocks5Server(mapOf("electrum.lapis.invalid" to server.port)).use { proxy ->
                    viaProxy(proxy.port, ElectrumServerConfig("electrum.lapis.invalid", server.port)).use {
                        it.tipHeight() shouldBe 7
                    }
                    proxy.requests.single() shouldBe SocksRequest(3, "electrum.lapis.invalid", server.port)
                    proxy.offeredMethods.single() shouldContainExactly listOf(0)
                }
            }
        }

        test("a v3 onion name is passed through unresolved") {
            val onion = "a".repeat(56) + ".onion"
            TestElectrumServer(null).use { server ->
                TestSocks5Server(mapOf(onion to server.port)).use { proxy ->
                    viaProxy(proxy.port, ElectrumServerConfig.parse("$onion:50001")).use { it.tipHeight() shouldBe 7 }
                    proxy.requests.single().atyp shouldBe 3
                    proxy.requests.single().host shouldBe onion
                }
            }
        }

        test("IP literals are sent as addresses (ATYP 1 and 4), never looked up") {
            Socks5Connector.request("127.0.0.1", 80)[3].toInt() shouldBe 1
            Socks5Connector.request("::1", 80)[3].toInt() shouldBe 4
            Socks5Connector.request("example.org", 80)[3].toInt() shouldBe 3
            // 1.2.3.4.5 is not an address, so it is a (hopeless) name for the proxy, not a local lookup
            Socks5Connector.request("1.2.3.4.5", 80)[3].toInt() shouldBe 3
            TestElectrumServer(null).use { server ->
                TestSocks5Server().use { proxy ->
                    viaProxy(
                        proxy.port,
                        ElectrumServerConfig("127.0.0.1", server.port),
                    ).use { it.tipHeight() shouldBe 7 }
                    proxy.requests.single().atyp shouldBe 1
                }
            }
        }

        test("a proxy that wants authentication is an error") {
            TestSocks5Server(mode = SocksMode.REQUIRE_AUTH).use { proxy ->
                viaProxy(proxy.port, ElectrumServerConfig("electrum.lapis.invalid", 50001)).use {
                    shouldThrow<ElectrumRpcException> { it.tipHeight() }
                }
            }
        }

        test("a refusing proxy fails the call and the target sees no direct connection") {
            DirectTargetWatch().use { target ->
                TestSocks5Server(mode = SocksMode.REFUSE_REPLY).use { proxy ->
                    viaProxy(proxy.port, ElectrumServerConfig("127.0.0.1", target.port)).use {
                        shouldThrow<ElectrumRpcException> { it.tipHeight() }
                    }
                }
                Thread.sleep(300)
                target.accepts.get() shouldBe 0
            }
        }

        test("a closed proxy port fails the call and does not fall back to a direct connection") {
            DirectTargetWatch().use { target ->
                val deadProxy = ServerSocket(0).use { it.localPort }
                viaProxy(deadProxy, ElectrumServerConfig("127.0.0.1", target.port)).use {
                    shouldThrow<ElectrumRpcException> { it.tipHeight() }
                }
                Thread.sleep(300)
                target.accepts.get() shouldBe 0
            }
        }

        test("malformed proxy answers are errors") {
            for (mode in listOf(
                SocksMode.GARBAGE,
                SocksMode.CLOSED,
                SocksMode.BAD_VERSION,
                SocksMode.BAD_ATYP,
                SocksMode.ZERO_DOMAIN,
            )) {
                TestSocks5Server(mode = mode).use { proxy ->
                    viaProxy(proxy.port, ElectrumServerConfig("electrum.lapis.invalid", 50001)).use {
                        shouldThrow<ElectrumRpcException> { it.tipHeight() }
                    }
                }
            }
        }

        test("a host name that SOCKS cannot carry is an error, not a local lookup") {
            shouldThrow<Socks5Exception> { Socks5Connector.request("a".repeat(256), 1) }
            shouldThrow<Socks5Exception> { Socks5Connector.request("b\u00e4d.example", 1) }
        }

        test("a .onion server without a SOCKS proxy is refused before any lookup") {
            val onion = "a".repeat(56) + ".onion"
            val client = BoundedElectrumClient(listOf(ElectrumServerConfig(onion, 50001)), null)
            client.use { shouldThrow<ElectrumRpcException> { it.tipHeight() } }
            shouldThrow<IllegalArgumentException> {
                ElectrumTransportPolicy.requireNoOnionWithoutSocks(listOf(ElectrumServerConfig(onion, 1)), null)
            }
            ElectrumTransportPolicy.requireNoOnionWithoutSocks(
                listOf(ElectrumServerConfig(onion, 1)),
                SocksProxyConfig("127.0.0.1", 9050),
            )
        }
    })
