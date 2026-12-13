package net.lapisphilosophorum.lapisnet.storage

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import kotlin.time.Duration.Companion.seconds

private const val EXPIRY_HEADER = "lapis-test-expiry v1"
private const val DAY = 86_400L

/** A fake index entry: a signed timestamp and a name, encoded as `ts:name`. */
private data class Item(
    val ts: Long,
    val name: String,
)

private fun encode(item: Item) = "${item.ts}:${item.name}".toByteArray()

private fun decode(bytes: ByteArray): Item? {
    val s = String(bytes)
    val i = s.indexOf(':')
    if (i < 0) return null
    return Item(s.substring(0, i).toLongOrNull() ?: return null, s.substring(i + 1))
}

class BlockDigestManifestExpiryTest :
    FunSpec({
        val retention = IndexRetention(Duration.ofDays(100))
        val now = 1_800_000_000L
        lateinit var node: LapisNode
        lateinit var storage: NabuStorage

        beforeSpec {
            node = LapisNode.create(DualKeyIdentity.generate())
            node.start(bootstrapPeers = emptyList())
            storage = NabuStorage.attach(node, Files.createTempDirectory("bdm-expiry-store"))
        }
        afterSpec {
            storage.stop()
            node.stop()
        }

        /** Stores [items], lists them in a new manifest and returns its directory. */
        fun setup(items: List<Item>): Path {
            val dir = Files.createTempDirectory("bdm-expiry")
            val m = BlockDigestManifest(dir.resolve("m"), EXPIRY_HEADER, 100)
            for (item in items) {
                val bytes = encode(item)
                storage.put(bytes)
                m.append(blockDigest(bytes))
            }
            m.close()
            return dir
        }

        fun lines(dir: Path) = Files.readAllLines(dir.resolve("m"))

        class Run(
            val counts: RestoreCounts,
            val index: MutableList<Item>,
            val forgotten: MutableList<Item>,
        )

        fun restore(
            dir: Path,
            wall: Long = now,
            ret: IndexRetention = retention,
            forgetThrows: Boolean = false,
            retain: (Item) -> Boolean = { false },
            timestampOf: (Item) -> Long? = { it.ts },
        ): Run {
            val index = ArrayList<Item>()
            val forgotten = ArrayList<Item>()
            val counts =
                restoreIndexFromManifestCounts(
                    BlockDigestManifest(dir.resolve("m"), EXPIRY_HEADER, 100),
                    storage,
                    1024,
                    "test items",
                    ::decode,
                    { index.add(it) },
                    { it in index },
                    timestampOf = timestampOf,
                    retention = ret,
                    nowSeconds = { wall },
                    forget = {
                        if (forgetThrows) error("boom")
                        index.remove(it)
                        forgotten.add(it)
                    },
                    retainWhenExpired = retain,
                )
            return Run(counts, index, forgotten)
        }

        test("mixed: only the live entries are restored and kept, expired ones leave the manifest").config(
            timeout = 90.seconds,
        ) {
            val old1 = Item(now - 101 * DAY, "old1")
            val live1 = Item(now - 100 * DAY, "live-at-boundary")
            val live2 = Item(now - 1, "live2")
            val old2 = Item(now - 500 * DAY, "old2")
            val dir = setup(listOf(old1, live1, old2, live2))
            val run = restore(dir)
            run.index shouldBe listOf(live1, live2)
            run.forgotten.toSet() shouldBe setOf(old1, old2)
            run.counts shouldBe RestoreCounts(restored = 2, expired = 2, skipped = 0)
            lines(dir).size shouldBe 3
            // a second start restores the same two and compacts nothing more
            val again = restore(dir)
            again.index shouldBe listOf(live1, live2)
            again.counts shouldBe RestoreCounts(2, 0, 0)
        }

        test("the newest entry never expires through the effective now, so a long offline time delays expiry") {
            // documented limit (effective now = newest + skew): after a long offline time nothing is expired yet
            val dir = setup(listOf(Item(now - 500 * DAY, "a"), Item(now - 299 * DAY, "b")))
            val run = restore(dir, wall = now)
            run.index shouldBe listOf(Item(now - 299 * DAY, "b"))
            run.forgotten shouldBe listOf(Item(now - 500 * DAY, "a"))
            lines(dir).size shouldBe 2
        }

        test("a retention shorter than the clock skew can expire every entry: the file holds only the header") {
            val dir = setup(listOf(Item(now - 300 * DAY, "a"), Item(now - 299 * DAY, "b")))
            val run = restore(dir, ret = IndexRetention(Duration.ofSeconds(60)))
            run.index shouldBe emptyList()
            run.counts shouldBe RestoreCounts(0, 2, 0)
            lines(dir) shouldBe listOf(EXPIRY_HEADER)
        }

        test("a type without a signed time, or no retention, never expires and never rewrites a clean file") {
            val items = listOf(Item(1, "ancient"), Item(2, "older"))
            val dir = setup(items)
            val before = Files.readAllBytes(dir.resolve("m"))
            val noTime = restore(dir, timestampOf = { null })
            noTime.index shouldBe items
            noTime.counts shouldBe RestoreCounts(2, 0, 0)
            val none = restore(dir, ret = IndexRetention.NONE)
            none.index shouldBe items
            Files.readAllBytes(dir.resolve("m")).contentEquals(before) shouldBe true
        }

        test("a forward clock jump only expires entries that are old relative to the newest entry") {
            val newest = Item(now, "newest")
            val recent = Item(now - 50 * DAY, "recent")
            val old = Item(now - 150 * DAY, "old")
            val dir = setup(listOf(old, recent, newest))
            val run = restore(dir, wall = now + 100 * 365 * DAY)
            run.index shouldBe listOf(recent, newest)
            run.forgotten shouldBe listOf(old)
        }

        test("an entry stamped far in the future can not raise the effective now above the wall clock") {
            val future = Item(4_102_444_800L, "year-2100")
            val nearlyExpired = Item(now - 101 * DAY, "just-expired")
            val live = Item(now - 99 * DAY, "live")
            val dir = setup(listOf(nearlyExpired, live, future))
            val run = restore(dir)
            run.index shouldBe listOf(live, future)
            run.forgotten shouldBe listOf(nearlyExpired)
        }

        test("extreme timestamps are contained") {
            val dir = setup(listOf(Item(Long.MIN_VALUE, "min"), Item(Long.MAX_VALUE, "max"), Item(now, "now")))
            val run = restore(dir)
            run.index.map { it.name }.toSet() shouldBe setOf("max", "now")
            run.forgotten.map { it.name } shouldBe listOf("min")
        }

        test("an expired entry is still admitted first, so a replaced entry is not revived") {
            // models Karma: a later (older-stamped) entry replaces an earlier one in the index
            val a = Item(now, "pair-1-new")
            val b = Item(now - 400 * DAY, "pair-1-old")
            val dir = setup(listOf(a, b))
            val index = ArrayList<Item>()
            val counts =
                restoreIndexFromManifestCounts(
                    BlockDigestManifest(dir.resolve("m"), EXPIRY_HEADER, 100),
                    storage,
                    1024,
                    "test items",
                    ::decode,
                    { item ->
                        index.removeAll { it.name.startsWith("pair-1") }
                        index.add(item)
                    },
                    { it in index },
                    timestampOf = { it.ts },
                    retention = retention,
                    nowSeconds = { now },
                    forget = { index.remove(it) },
                )
            index shouldBe emptyList()
            counts shouldBe RestoreCounts(restored = 0, expired = 1, skipped = 1)
            lines(dir).size shouldBe 1
        }

        test("retainWhenExpired keeps the manifest line of an expired entry, but forgets it") {
            val expiredKept = Item(now - 300 * DAY, "keep-line")
            val expiredGone = Item(now - 301 * DAY, "drop-line")
            val live = Item(now, "live")
            val dir = setup(listOf(expiredGone, expiredKept, live))
            val run = restore(dir, retain = { it.name == "keep-line" })
            run.index shouldBe listOf(live)
            run.counts shouldBe RestoreCounts(1, 2, 0)
            lines(dir).size shouldBe 3
        }

        test("an exception in forget or timestampOf is contained") {
            val dir = setup(listOf(Item(now - 300 * DAY, "old"), Item(now, "live")))
            val run = restore(dir, forgetThrows = true)
            run.counts.expired shouldBe 1
            val dir2 = setup(listOf(Item(now, "live")))
            val run2 = restore(dir2, timestampOf = { error("boom") })
            run2.index shouldBe listOf(Item(now, "live"))
        }

        test("a foreign manifest is neither read nor written, also with a retention") {
            val dir = Files.createTempDirectory("bdm-expiry-foreign")
            val content = "some-other-format v9\nline\n".toByteArray()
            Files.write(dir.resolve("m"), content)
            val run = restore(dir)
            run.counts shouldBe RestoreCounts(0, 0, 0)
            Files.readAllBytes(dir.resolve("m")).contentEquals(content) shouldBe true
        }

        test("log lines carry counts only, no digests or names") {
            val item = Item(now - 300 * DAY, "secret-name-xyz")
            val dir = setup(listOf(item, Item(now, "live")))
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val logger = LoggerFactory.getLogger("net.lapisphilosophorum.lapisnet.storage") as Logger
            val oldLevel = logger.level
            logger.level = ch.qos.logback.classic.Level.DEBUG
            logger.addAppender(appender)
            try {
                restore(dir)
            } finally {
                logger.detachAppender(appender)
                logger.level = oldLevel
            }
            val text = appender.list.joinToString("\n") { it.formattedMessage }
            appender.list.isNotEmpty() shouldBe true
            text shouldNotContain "secret-name-xyz"
            text shouldNotContain hexOf(blockDigest(encode(item)))
            text shouldNotContain dir.toString()
        }
    })

private fun hexOf(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }
