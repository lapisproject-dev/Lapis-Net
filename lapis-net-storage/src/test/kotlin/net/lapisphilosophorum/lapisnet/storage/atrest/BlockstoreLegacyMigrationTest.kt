package net.lapisphilosophorum.lapisnet.storage.atrest

import io.ipfs.cid.Cid
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import org.peergos.blockstore.FileBlockstore
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration.Companion.seconds

private val RAW = Cid.Codec.Raw

private fun waitUntil(
    timeoutMillis: Long = 30_000,
    condition: () -> Boolean,
): Boolean {
    val deadline = System.nanoTime() + timeoutMillis * 1_000_000
    while (System.nanoTime() < deadline) {
        if (condition()) return true
        Thread.sleep(20)
    }
    return condition()
}

private fun isCiphertext(
    root: Path,
    cid: Cid,
): Boolean =
    Files.readAllBytes(blockFile(root, cid)).let {
        it.size > 5 && String(it, 0, 4, Charsets.US_ASCII) == "LNBK"
    }

class BlockstoreLegacyMigrationTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()

        test("the sweep rewrites every legacy block of every store and leaves them readable").config(
            timeout = 60.seconds,
        ) {
            val served = newBlockstoreRoot()
            val unserved = newBlockstoreRoot()
            val legacyServed = (0 until 12).map { "served legacy $it".toByteArray() }
            val legacyUnserved = (0 until 5).map { "unserved legacy $it".toByteArray() }
            val servedCids = legacyServed.map { FileBlockstore(served).put(it, RAW).get() }
            val unservedCids = legacyUnserved.map { FileBlockstore(unserved).put(it, RAW).get() }
            val a = encryptedStore(served, identity, BlockstoreKind.SERVED)
            val b = encryptedStore(unserved, identity, BlockstoreKind.UNSERVED)
            val migration = BlockstoreLegacyMigration(listOf(a, b))
            try {
                migration.start()
                waitUntil { migration.done.get() }.shouldBeTrue()
                servedCids.forEach { isCiphertext(served, it).shouldBeTrue() }
                unservedCids.forEach { isCiphertext(unserved, it).shouldBeTrue() }
                a.migrated.get() shouldBe 12L
                b.migrated.get() shouldBe 5L
                servedCids.indices.forEach { a.get(servedCids[it]).get().get() shouldBe legacyServed[it] }
                unservedCids.indices.forEach { b.get(unservedCids[it]).get().get() shouldBe legacyUnserved[it] }
                a.legacyReads.get() shouldBe 0L
            } finally {
                migration.close()
                a.close()
                b.close()
            }
        }

        test("the write budget limits the sweep: nothing beyond the burst until the clock advances").config(
            timeout = 60.seconds,
        ) {
            val root = newBlockstoreRoot()
            val blocks = (0 until 6).map { ByteArray(1000) { i -> (i + it).toByte() } }
            val cids = blocks.map { FileBlockstore(root).put(it, RAW).get() }
            val now = AtomicLong(0)
            val bucket = WriteBudgetBucket(bytesPerSecond = 1000, burst = 2000) { now.get() }
            val store = encryptedStore(root, identity)
            val migration = BlockstoreLegacyMigration(listOf(store), bucket)
            try {
                migration.start()
                // the burst pays for two blocks of 1000 bytes
                waitUntil { store.migrated.get() >= 2 }.shouldBeTrue()
                Thread.sleep(300)
                store.migrated.get() shouldBe 2L
                migration.done.get().shouldBeFalse()
                // one second later: one more block
                now.addAndGet(1_000_000_000L)
                waitUntil { store.migrated.get() >= 3 }.shouldBeTrue()
                // plenty of time: all of them
                waitUntil {
                    now.addAndGet(1_000_000_000L)
                    migration.done.get()
                }.shouldBeTrue()
                store.migrated.get() shouldBe 6L
                cids.forEach { isCiphertext(root, it).shouldBeTrue() }
            } finally {
                migration.close()
                store.close()
            }
        }

        test("a legacy block that get() meets is rewritten through the queue").config(timeout = 60.seconds) {
            val root = newBlockstoreRoot()
            val plain = "met by a read".toByteArray()
            val cid = FileBlockstore(root).put(plain, RAW).get()
            val store = encryptedStore(root, identity)
            // a budget that never lets the sweep run: only an explicit enqueue could, so nothing at all happens
            val migration = BlockstoreLegacyMigration(listOf(store))
            try {
                migration.start()
                store.get(cid).get().get() shouldBe plain
                waitUntil { isCiphertext(root, cid) }.shouldBeTrue()
                store.get(cid).get().get() shouldBe plain
            } finally {
                migration.close()
                store.close()
            }
        }

        test("close stops a sweep that waits for budget, and later reads still work").config(timeout = 60.seconds) {
            val root = newBlockstoreRoot()
            val cids =
                (0 until 4).map {
                    FileBlockstore(
                        root,
                    ).put(ByteArray(1000) { i -> (i * it).toByte() }, RAW).get()
                }
            val bucket = WriteBudgetBucket(bytesPerSecond = 1, burst = 1000) { 0L }
            val store = encryptedStore(root, identity)
            val migration = BlockstoreLegacyMigration(listOf(store), bucket)
            migration.start()
            waitUntil { store.migrated.get() >= 1 }.shouldBeTrue()
            val started = System.nanoTime()
            migration.close()
            ((System.nanoTime() - started) / 1_000_000 < 10_000).shouldBeTrue()
            cids.forEach {
                store
                    .get(it)
                    .get()
                    .isPresent
                    .shouldBeTrue()
            }
            store.close()
        }

        test(
            "a crash between temporary file and rename leaves the legacy file readable and is cleaned at start",
        ).config(
            timeout = 60.seconds,
        ) {
            val root = newBlockstoreRoot()
            val plain = "survives a crash".toByteArray()
            val cid = FileBlockstore(root).put(plain, RAW).get()
            val file = blockFile(root, cid)
            val stale = file.resolveSibling("${file.fileName}.00ff00ff00ff00ff.tmp")
            Files.write(stale, byteArrayOf(1, 2, 3))
            encryptedStore(root, identity).use { store ->
                Files.exists(stale).shouldBeFalse()
                store.get(cid).get().get() shouldBe plain
                store.migrateLegacy(cid) shouldBe MigrationOutcome.MIGRATED
                store.get(cid).get().get() shouldBe plain
            }
        }
    })
