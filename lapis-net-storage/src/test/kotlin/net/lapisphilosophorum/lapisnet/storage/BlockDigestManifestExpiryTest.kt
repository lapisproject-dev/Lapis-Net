package net.lapisphilosophorum.lapisnet.storage

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.FileTime
import java.time.Duration
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

private const val EXPIRY_HEADER = "lapis-test-expiry v1"
private const val DAY = 86_400L

/** A fake index entry: a signed timestamp and a name, encoded as `ts:name`. */
private data class Item(
    val ts: Long,
    val name: String,
)

private fun encode(item: Item) = "${item.ts}:${item.name}".toByteArray()

/** The R4 clock guard reads the manifest's modification time, so tests must not depend on the real clock. */
private fun pinMtime(
    dir: Path,
    seconds: Long,
) {
    Files.setLastModifiedTime(dir.resolve("m"), FileTime.from(seconds, TimeUnit.SECONDS))
}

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
            pinMtime(dir, now - 3_600)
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

        test("an entry stamped far in the future is dropped and can not raise the effective now") {
            val future = Item(4_102_444_800L, "year-2100")
            val oldByWallClock = Item(now - 101 * DAY, "old-by-wall-clock")
            val live = Item(now - 99 * DAY, "live")
            val dir = setup(listOf(oldByWallClock, live, future))
            val run = restore(dir)
            // the effective now is the newest real entry plus the skew, so the older one is not expired yet
            run.index shouldBe listOf(oldByWallClock, live)
            run.forgotten shouldBe listOf(future)
            run.counts shouldBe RestoreCounts(restored = 2, expired = 0, skipped = 0, future = 1)
        }

        test("extreme timestamps are contained") {
            val dir = setup(listOf(Item(Long.MIN_VALUE, "min"), Item(Long.MAX_VALUE, "max"), Item(now, "now")))
            val run = restore(dir)
            run.index.map { it.name } shouldBe listOf("now")
            run.forgotten.map { it.name }.toSet() shouldBe setOf("min", "max")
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

        test("exactly 24 h ahead is kept, one second more leaves index and manifest").config(timeout = 90.seconds) {
            val atLimit = Item(now + DAY, "at-limit")
            val beyond = Item(now + DAY + 1, "beyond")
            val live = Item(now, "live")
            val dir = setup(listOf(atLimit, beyond, live))
            val run = restore(dir)
            run.index shouldBe listOf(atLimit, live)
            run.forgotten shouldBe listOf(beyond)
            run.counts shouldBe RestoreCounts(restored = 2, expired = 0, skipped = 0, future = 1)
            lines(dir) shouldBe
                listOf(EXPIRY_HEADER, hexOf(blockDigest(encode(atLimit))), hexOf(blockDigest(encode(live))))
        }

        test("expired, live, future and junk lines are counted apart").config(timeout = 90.seconds) {
            val old = Item(now - 101 * DAY, "old")
            val live1 = Item(now - 50 * DAY, "live1")
            val live2 = Item(now, "live2")
            val future = Item(now + 2 * DAY, "future")
            val dir = setup(listOf(old, live1, future, live2))
            Files.write(dir.resolve("m"), "junk\n".toByteArray(), java.nio.file.StandardOpenOption.APPEND)
            pinMtime(dir, now - 3_600)
            val run = restore(dir)
            run.counts shouldBe RestoreCounts(restored = 2, expired = 1, skipped = 0, future = 1)
            lines(dir) shouldBe
                listOf(EXPIRY_HEADER, hexOf(blockDigest(encode(live1))), hexOf(blockDigest(encode(live2))))
        }

        test("an entry ahead of the clock does not change what expires").config(timeout = 90.seconds) {
            val a = Item(now - 101 * DAY, "old-by-wall-clock")
            val b = Item(now - 99 * DAY, "newest-real")
            val without = restore(setup(listOf(a, b)))
            val with = restore(setup(listOf(a, b, Item(now + 2 * DAY, "future"))))
            without.index shouldBe listOf(a, b)
            with.index shouldBe without.index
            with.counts shouldBe RestoreCounts(restored = 2, expired = 0, skipped = 0, future = 1)
        }

        test("a clock behind the file keeps everything and leaves file and time alone").config(timeout = 90.seconds) {
            val items = listOf(Item(now, "a"), Item(now - DAY, "b"))
            val dir = setup(items)
            Files.write(dir.resolve("m"), "junk\n".toByteArray(), java.nio.file.StandardOpenOption.APPEND)
            val wall = now - 40 * DAY
            pinMtime(dir, wall + 30 * DAY)
            val before = Files.readAllBytes(dir.resolve("m"))
            val run = restore(dir, wall = wall)
            run.index shouldBe items
            run.forgotten shouldBe emptyList()
            run.counts shouldBe RestoreCounts(2, 0, 0, future = 0, clockSuspect = true)
            Files.readAllBytes(dir.resolve("m")).contentEquals(before) shouldBe true
            Files.getLastModifiedTime(dir.resolve("m")).to(TimeUnit.SECONDS) shouldBe wall + 30 * DAY
        }

        test("a clock months behind the file keeps even a minority that is ahead of it").config(
            timeout = 90.seconds,
        ) {
            val items = listOf(Item(now - 95 * DAY, "a"), Item(now - 92 * DAY, "b"), Item(now - 10 * DAY, "ahead"))
            val wall = now - 90 * DAY
            val dir = setup(items)
            pinMtime(dir, now)
            val run = restore(dir, wall = wall)
            run.index shouldBe items
            run.counts shouldBe RestoreCounts(3, 0, 0, future = 0, clockSuspect = true)
            // control: with a file written before "now" of that clock, the minority is dropped
            pinMtime(dir, wall - 3_600)
            restore(dir, wall = wall).counts shouldBe RestoreCounts(2, 0, 0, future = 1)
        }

        test("the file time guard allows exactly maxClockSkew").config(timeout = 90.seconds) {
            val items = listOf(Item(now, "a"), Item(now, "b"), Item(now + 2 * DAY, "ahead"))
            val behind = setup(items)
            pinMtime(behind, now + 301)
            restore(behind).counts.clockSuspect shouldBe true
            val inside = setup(items)
            pinMtime(inside, now + 300)
            restore(inside).counts shouldBe RestoreCounts(2, 0, 0, future = 1)
        }

        test("a clock set to 1970 with a file from 1970 drops nothing").config(timeout = 90.seconds) {
            val items = listOf(Item(now, "a"), Item(now - DAY, "b"))
            val dir = setup(items)
            pinMtime(dir, 0)
            val run = restore(dir, wall = 0)
            run.index shouldBe items
            run.counts shouldBe RestoreCounts(2, 0, 0, future = 0, clockSuspect = true)
        }

        test("a tie is not a majority, two of three are").config(timeout = 90.seconds) {
            val tie = restore(setup(listOf(Item(now, "a"), Item(now + 2 * DAY, "f1"))))
            tie.counts shouldBe RestoreCounts(1, 0, 0, future = 1)
            val majority = restore(setup(listOf(Item(now, "a"), Item(now + 2 * DAY, "f1"), Item(now + 3 * DAY, "f2"))))
            majority.index.size shouldBe 3
            majority.counts shouldBe RestoreCounts(3, 0, 0, future = 0, clockSuspect = true)
        }

        test("an extreme wall clock is contained").config(timeout = 90.seconds) {
            val items = listOf(Item(now, "a"), Item(now - 1, "b"))
            val min = restore(setup(items), wall = Long.MIN_VALUE)
            min.index shouldBe items
            min.counts.clockSuspect shouldBe true
            val max = restore(setup(items), wall = Long.MAX_VALUE)
            max.index shouldBe items
            max.counts shouldBe RestoreCounts(2, 0, 0)
        }

        test("an entry whose timestamp can not be read is neither future nor expired").config(timeout = 90.seconds) {
            val bad = Item(now + 100 * DAY, "bad")
            val live = Item(now, "live")
            val run =
                restore(setup(listOf(bad, live)), timestampOf = { if (it.name == "bad") error("boom") else it.ts })
            run.index shouldBe listOf(bad, live)
            run.counts shouldBe RestoreCounts(2, 0, 0)
        }

        test("retainWhenExpired keeps the manifest line of an entry ahead of the clock too").config(
            timeout = 90.seconds,
        ) {
            val kept = Item(now + 2 * DAY, "keep-line")
            val live = Item(now, "live")
            val dir = setup(listOf(kept, live))
            val run = restore(dir, retain = { it.name == "keep-line" })
            run.index shouldBe listOf(live)
            run.forgotten shouldBe listOf(kept)
            run.counts shouldBe RestoreCounts(1, 0, 0, future = 1)
            lines(dir).size shouldBe 3
        }

        test("without maxAge a future entry is dropped and nothing expires").config(timeout = 90.seconds) {
            val ancient = Item(1, "ancient")
            val recent = Item(now, "recent")
            val dir = setup(listOf(ancient, recent, Item(now + 2 * DAY, "future")))
            val run = restore(dir, ret = IndexRetention(null))
            run.index shouldBe listOf(ancient, recent)
            run.counts shouldBe RestoreCounts(2, 0, 0, future = 1)
        }

        test("NONE and a type without a timestamp keep a future entry and do not rewrite the file").config(
            timeout = 90.seconds,
        ) {
            val items = listOf(Item(now + 400 * DAY, "future"), Item(now, "a"), Item(now, "b"))
            val dir = setup(items)
            val before = Files.readAllBytes(dir.resolve("m"))
            restore(dir, ret = IndexRetention.NONE).index shouldBe items
            restore(dir, timestampOf = { null }).index shouldBe items
            Files.readAllBytes(dir.resolve("m")).contentEquals(before) shouldBe true
        }

        test("a replaced entry ahead of the clock counts neither as future nor for the majority").config(
            timeout = 90.seconds,
        ) {
            val replaced = Item(now + 10 * DAY, "pair-1-future")
            val future = Item(now + 10 * DAY, "pair-2-future")
            val current = Item(now, "pair-1-now")
            val dir = setup(listOf(replaced, future, current))
            val index = ArrayList<Item>()
            val counts =
                restoreIndexFromManifestCounts(
                    BlockDigestManifest(dir.resolve("m"), EXPIRY_HEADER, 100),
                    storage,
                    1024,
                    "test items",
                    ::decode,
                    { item ->
                        index.removeAll { it.name.substringBeforeLast('-') == item.name.substringBeforeLast('-') }
                        index.add(item)
                    },
                    { it in index },
                    timestampOf = { it.ts },
                    retention = retention,
                    nowSeconds = { now },
                    forget = { index.remove(it) },
                )
            index shouldBe listOf(current)
            counts shouldBe RestoreCounts(restored = 1, expired = 0, skipped = 1, future = 1)
        }

        test("log lines carry counts only, no digests or names") {
            val item = Item(now - 300 * DAY, "secret-name-xyz")
            val dir = setup(listOf(item, Item(now, "live"), Item(now + 2 * DAY, "secret-future-name")))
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
            text shouldContain "1 ahead of the clock"
            text shouldNotContain "secret-name-xyz"
            text shouldNotContain "secret-future-name"
            text shouldNotContain hexOf(blockDigest(encode(item)))
            text shouldNotContain dir.toString()
        }
    })

private fun hexOf(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }
