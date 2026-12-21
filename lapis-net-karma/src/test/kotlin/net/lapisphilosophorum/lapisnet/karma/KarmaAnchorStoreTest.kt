package net.lapisphilosophorum.lapisnet.karma

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import java.nio.file.Files

private val HASH = "ab".repeat(32)
private val VOTER = "02" + "cd".repeat(32)

class KarmaAnchorStoreTest :
    FunSpec({
        test("stored results come back, and the file is bounded: the oldest are dropped") {
            val file = Files.createTempDirectory("karma-store").resolve(KARMA_ANCHOR_STATE_FILE)
            val store = KarmaAnchorStore(file, maxEntries = 3)
            repeat(5) { store.put(StoredAnchor("T ${1_000 + it}", HASH, 1_800_000_000L + it)) }
            store.put(StoredAnchor("G $VOTER 300 ${"ef".repeat(32)}", HASH, 1_800_000_001L))
            store.flush()

            val loaded = KarmaAnchorStore(file, maxEntries = 3).load()
            loaded.map { it.key } shouldBe listOf("T 1003", "T 1004", "G $VOTER 300 ${"ef".repeat(32)}")
            loaded.size shouldBe 3
            loaded.last().blockTime shouldBe 1_800_000_001L
        }

        test("a file in another format is ignored and never overwritten, bad lines are skipped") {
            val dir = Files.createTempDirectory("karma-store")
            val foreign = dir.resolve("foreign")
            Files.writeString(foreign, "something else\n")
            val store = KarmaAnchorStore(foreign)
            store.load() shouldBe emptyList()
            store.put(StoredAnchor("T 1000", HASH, 1L))
            store.flush()
            Files.readString(foreign) shouldBe "something else\n"

            val mixed = dir.resolve("mixed")
            Files.writeString(mixed, "lapis-karma-anchor-verification v1\nT 1000 $HASH 5\ngarbage\nT x $HASH 5\n")
            KarmaAnchorStore(mixed).load().map { it.key } shouldBe listOf("T 1000")
        }

        test("a file holding only the header line (with or without newline) loads as empty") {
            val dir = Files.createTempDirectory("karma-store")
            val bare = dir.resolve("bare")
            Files.writeString(bare, "lapis-karma-anchor-verification v1")
            KarmaAnchorStore(bare).load() shouldBe emptyList()
            val withNewline = dir.resolve("nl")
            Files.writeString(withNewline, "lapis-karma-anchor-verification v1\n")
            KarmaAnchorStore(withNewline).load() shouldBe emptyList()
        }
    })
