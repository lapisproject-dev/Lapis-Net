package net.lapisphilosophorum.lapisnet.cli

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.libp2p.core.multiformats.Multiaddr
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.config.NodeWiringOptions
import net.lapisphilosophorum.lapisnet.storage.integrity.AnchorState
import net.lapisphilosophorum.lapisnet.storage.integrity.IntegrityState
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration.Companion.seconds

private fun start(
    identity: DualKeyIdentity,
    directory: Path,
): HeadlessNode =
    HeadlessNode.start(
        options = NodeWiringOptions(),
        identity = identity,
        bootstrapPeers = emptyList(),
        listenAddress = Multiaddr("/ip4/127.0.0.1/tcp/0"),
        dataDirectory = directory,
        onionKeyPassphrase = { null },
    )

class HeadlessNodeRollbackDetectionTest :
    FunSpec({
        test("a headless start without a watermark is a silent baseline with one log line").config(
            timeout = 90.seconds,
        ) {
            val identity = DualKeyIdentity.generate()
            val directory = Files.createTempDirectory("headless-rollback")
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val root = LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME) as Logger
            root.addAppender(appender)
            try {
                val node = start(identity, directory)
                try {
                    node.storageIntegrity().state shouldBe IntegrityState.BASELINE_NEW
                    node.storageIntegrity().anchor shouldBe AnchorState.NONE
                } finally {
                    node.stop()
                }
            } finally {
                root.detachAppender(appender)
            }
            appender.list.filter { it.formattedMessage.startsWith("rollbackCheck") } shouldHaveSize 1
            Files.isRegularFile(directory.resolve("integrity/rollback-watermark.bin")) shouldBe true

            val second = start(identity, directory)
            try {
                second.storageIntegrity().state shouldBe IntegrityState.OK
            } finally {
                second.stop()
            }
        }
    })
