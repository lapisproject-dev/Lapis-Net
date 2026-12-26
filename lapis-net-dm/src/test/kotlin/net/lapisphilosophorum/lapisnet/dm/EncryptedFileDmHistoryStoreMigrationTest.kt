package net.lapisphilosophorum.lapisnet.dm

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.exists
import kotlin.io.path.listDirectoryEntries

private class Legacy(
    start: String = "2026-12-31",
) {
    val directory: Path = newHistoryDirectory()
    val identity: DualKeyIdentity = DualKeyIdentity.generate()
    val clock = TestClock(at(start))

    /** Writes a version 1 file as v0.17.0 did and returns its path. */
    fun write(
        peer: Secp256k1PublicKey,
        entries: List<DmHistoryEntry>,
    ): Path {
        Files.createDirectories(directory)
        return EncryptedFileDmHistoryStore(directory, identity).use { writer ->
            val tag = writer.tagFor(peer)
            val file = directory.resolve(tag.joinToString("") { "%02x".format(it) } + ".dmh")
            Files.write(file, writer.seal(tag, DmHistoryFileCodec.encodePlain(peer, entries)))
            file
        }
    }

    fun open(retention: DmHistoryRetention = DmHistoryRetention.DEFAULT) =
        openRetention(directory, identity, clock, retention)
}

private fun version(file: Path) = Files.readAllBytes(file)[4].toInt()

private fun fields(entry: DmHistoryEntry): List<Any?> =
    listOf(entry.peer, entry.epochSecond, entry.content.body) +
        when (entry) {
            is DmHistoryEntry.Inbound -> listOf("in", entry.quarantined)
            is DmHistoryEntry.Outbound -> listOf("out", entry.deliveryState, entry.route)
        }

private fun message(
    peer: Secp256k1PublicKey,
    body: String = "old",
    epoch: Long = at("2025-03-01"),
) = DmHistoryEntry.Inbound(peer, DmContent(body), epoch)

class EncryptedFileDmHistoryStoreMigrationTest :
    FunSpec({
        test("version 1 files become version 2 without loss and count as stored in the month of the update") {
            val legacy = Legacy()
            val peer = historyPeer()
            val entries =
                listOf(
                    DmHistoryEntry.Inbound(peer, DmContent("q"), 100, quarantined = true),
                    DmHistoryEntry.Outbound(
                        peer,
                        DmContent("o"),
                        101,
                        DmDeliveryState.QUEUED_FOR_PICKUP,
                        DmRoute.CIRCUIT,
                    ),
                )
            val file = legacy.write(peer, entries)
            val session = legacy.open(DmHistoryRetention.Days(30))

            version(file) shouldBe 2
            session.status.migrationMonth shouldBe "2026-12"
            session.status.showNotice shouldBe true
            // the first run on the last day of the month, with the shortest retention, deletes nothing
            session.tick()
            session.store.historyFor(peer).map(::fields) shouldBe entries.map(::fields)
            session.status.nextDeletionDate shouldBe "2027-01-31"
            session.close()

            val again = legacy.open(DmHistoryRetention.Days(30))
            again.store.historyFor(peer).map(::fields) shouldBe entries.map(::fields)
            again.passTo(at("2027-01-31"))
            again.store.peers() shouldBe emptyList()
            again.close()
        }

        test("the acknowledged notice stays away after a restart") {
            val legacy = Legacy()
            val peer = historyPeer()
            legacy.write(peer, listOf(message(peer)))
            val session = legacy.open()
            session.history.acknowledgeNotice().showNotice shouldBe false
            session.close()
            val again = legacy.open()
            again.status.showNotice shouldBe false
            again.status.migrationMonth shouldBe "2026-12"
            again.close()
        }

        test("an interrupted migration leaves the old file and finishes the next time") {
            val legacy = Legacy()
            val peer = historyPeer()
            val file = legacy.write(peer, listOf(message(peer)))
            val old = Files.readAllBytes(file).toList()
            val store = DmStore()
            val history =
                EncryptedFileDmHistoryStore(
                    legacy.directory,
                    legacy.identity,
                    wallClock = { legacy.clock.wall },
                    minPlausibleEpochSecond = 0,
                )
            history.migrationHook = { error("killed") }
            val result = history.load() as EncryptedFileDmHistoryStore.LoadResult.Loaded
            store.restoreSegmented(result.segmented)
            store.historyFor(peer).size shouldBe 1
            Files.readAllBytes(file).toList() shouldBe old
            legacy.directory.listDirectoryEntries("*.tmp") shouldBe emptyList()
            history.abandon()
            // as a killed process would have left it
            val stale = file.resolveSibling(file.fileName.toString() + ".tmp")
            Files.write(stale, byteArrayOf(1, 2, 3))

            legacy.clock.pass(10 * DAY)
            val again = legacy.open()
            stale.exists() shouldBe false
            version(file) shouldBe 2
            // still the month of the update, although it is January by now
            again.status.migrationMonth shouldBe "2026-12"
            again.status.nextDeletionMonth shouldBe "2026-12"
            again.close()
        }

        test("a new content that does not read back never replaces the old file") {
            val legacy = Legacy()
            val peer = historyPeer()
            val file = legacy.write(peer, listOf(message(peer)))
            val old = Files.readAllBytes(file).toList()
            val history = EncryptedFileDmHistoryStore(legacy.directory, legacy.identity)
            history.migrationHook = { written ->
                val bytes = Files.readAllBytes(written)
                bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
                Files.write(written, bytes)
            }
            val result = history.load() as EncryptedFileDmHistoryStore.LoadResult.Loaded
            result.histories.single().size shouldBe 1
            Files.readAllBytes(file).toList() shouldBe old
            legacy.directory.listDirectoryEntries("*.tmp") shouldBe emptyList()
            history.abandon()
        }

        test("a version 1 file written after a downgrade goes into a month not before its newest entry") {
            val legacy = Legacy()
            val first = historyPeer()
            legacy.write(first, listOf(message(first)))
            legacy.open().close()

            legacy.clock.pass(40 * DAY)
            val second = historyPeer()
            val file = legacy.write(second, listOf(message(second, "new", legacy.clock.wall - DAY)))
            val session = legacy.open()
            version(file) shouldBe 2
            session.bodies(first) shouldBe listOf("old")
            session.bodies(second) shouldBe listOf("new")
            session.passTo(at("2027-04-01"))
            session.bodies(first) shouldBe emptyList()
            session.bodies(second) shouldBe listOf("new")
            session.close()
        }

        test("a version 1 file that does not authenticate is set aside") {
            val legacy = Legacy()
            val peer = historyPeer()
            val file = legacy.write(peer, listOf(message(peer)))
            val bytes = Files.readAllBytes(file)
            bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
            Files.write(file, bytes)
            val session = legacy.open()
            session.store.peers() shouldBe emptyList()
            file.exists() shouldBe false
            Files.readAllBytes(file.resolveSibling(file.fileName.toString() + ".unreadable")).toList() shouldBe
                bytes.toList()
            session.close()
        }
    })

private inline fun <T> EncryptedFileDmHistoryStore.use(block: (EncryptedFileDmHistoryStore) -> T): T =
    try {
        block(this)
    } finally {
        close()
    }
