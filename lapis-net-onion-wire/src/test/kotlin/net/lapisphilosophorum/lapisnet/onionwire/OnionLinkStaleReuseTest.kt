package net.lapisphilosophorum.lapisnet.onionwire

import ch.qos.logback.classic.Level
import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.onion.Cell
import net.lapisphilosophorum.lapisnet.onion.CellCommand
import net.lapisphilosophorum.lapisnet.onion.LinkId
import net.lapisphilosophorum.lapisnet.onion.OnionConstants
import org.slf4j.LoggerFactory
import java.time.Duration
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

private const val WAIT_SECONDS = 30L
private val WAIT: Duration = Duration.ofSeconds(WAIT_SECONDS)

/**
 * Fix wave F7: a link without circuits that the other side may be about to reap as idle is not reused. The cut-off is
 * judged with the injected clock of the dialling node; nothing here waits for a timer.
 */
class OnionLinkStaleReuseTest :
    FunSpec({
        val nodes = ArrayList<WireTestNode>()
        afterSpec { nodes.forEach { it.close() } }

        // B must not close a link of these tests for lack of cells
        fun remote() =
            WireTestNode(relay = true, config = fastWireConfig(true).copy(linkHandshakeTimeout = 60.seconds))
                .also { nodes += it }

        class Setup(
            handOutGuardSeconds: Int = 5,
        ) {
            val clock = WireTestClock()
            val b = remote()
            val a =
                WireTestNode(
                    relay = false,
                    config = fastWireConfig(false).copy(extendTimeout = handOutGuardSeconds.seconds),
                    clock = clock,
                ).also { nodes += it }
            val links = a.wire.linksForTest()

            fun link(): LinkId = links.linkTo(b.peerId, b.node.listenAddresses()).get(WAIT_SECONDS, TimeUnit.SECONDS)

            fun staleCloses() = links.closeCountsForTest()[LinkCloseCause.STALE_WITHOUT_CIRCUIT] ?: 0
        }

        /** A circuit view which reports [circuits] on every link and knows every circuit id for this thread only. */
        fun view(
            circuits: Boolean,
            knowsOnThread: Thread? = null,
        ) = object : LinkCircuitView {
            override fun hasCircuits(link: LinkId): Boolean = circuits

            override fun knows(
                link: LinkId,
                circuitId: Int,
            ): Boolean = Thread.currentThread() === knowsOnThread
        }

        test("a stale circuit-less link is closed and replaced, and the log names no peer or link") {
            val s = Setup()
            val first = s.link()
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val root = LoggerFactory.getLogger("net.lapisphilosophorum.lapisnet.onionwire") as Logger
            val previous = root.level
            root.level = Level.DEBUG
            root.addAppender(appender)
            val second =
                try {
                    s.clock.advanceSeconds(20)
                    s.link()
                } finally {
                    root.detachAppender(appender)
                    root.level = previous
                }
            second shouldNotBe first
            s.staleCloses() shouldBe 1
            val log = appender.list.joinToString("\n") { it.formattedMessage }
            log shouldNotContain s.b.peerId.toBase58()
            log shouldNotContain first.value.toString()
            log shouldNotContain second.value.toString()
            awaitTrue(WAIT) {
                s.b.wire.linkCount() == 1 &&
                    s.b.wire
                        .linksForTest()
                        .inboundPeerEntries() == 1
            } shouldBe true
            s.links.linkCount() shouldBe 1
        }

        test("an idle link that carries a circuit is reused") {
            val s = Setup()
            val first = s.link()
            s.links.addCircuitView(view(circuits = true))
            s.clock.advanceSeconds(20)
            s.link() shouldBe first
            s.staleCloses() shouldBe 0
        }

        test("a link handed out a moment ago is not closed, but not handed out again either") {
            val s = Setup(handOutGuardSeconds = 60)
            val first = s.link()
            s.clock.advanceSeconds(20)
            s.link() shouldNotBe first
            s.staleCloses() shouldBe 0
            s.links.linkCount() shouldBe 2
        }

        test("a link younger than the cut-off is reused") {
            val s = Setup()
            val first = s.link()
            s.clock.advanceSeconds(10)
            s.link() shouldBe first
            s.staleCloses() shouldBe 0
        }

        listOf(
            CellCommand.RELAY to true,
            CellCommand.CREATE to false,
            CellCommand.PADDING to false,
        ).forEach { (command, counts) ->
            test("sending a $command cell on a known circuit counts as activity: $counts") {
                val s = Setup()
                val first = s.link()
                s.links.addCircuitView(view(circuits = false, knowsOnThread = Thread.currentThread()))
                s.clock.advanceSeconds(10)
                val circuitId = if (command == CellCommand.PADDING) 0 else 7
                val cell = Cell(circuitId, command, ByteArray(OnionConstants.BODY_SIZE))
                s.links.writeNow(first, cell) shouldBe true
                s.clock.advanceSeconds(10)
                if (counts) s.link() shouldBe first else s.link() shouldNotBe first
            }
        }
    })
