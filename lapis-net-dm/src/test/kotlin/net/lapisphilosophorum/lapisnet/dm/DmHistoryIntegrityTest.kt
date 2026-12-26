package net.lapisphilosophorum.lapisnet.dm

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.ints.shouldBeGreaterThanOrEqual
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.storage.integrity.IntegrityState
import net.lapisphilosophorum.lapisnet.storage.integrity.RollbackWatermarkService
import net.lapisphilosophorum.lapisnet.storage.integrity.StorageIntegrityStatus
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

private class Node(
    start: String = "2026-12-15",
) {
    val data: Path = Files.createTempDirectory("dm-integrity")
    val identity: DualKeyIdentity = DualKeyIdentity.generate()
    val clock = TestClock(at(start))
    val history: Path = data.resolve("dm-history")
    val peer = historyPeer()

    /** One start of the node: the check, then [block] on the store; [clean] = an orderly stop. */
    fun run(
        clean: Boolean = true,
        retention: DmHistoryRetention = DmHistoryRetention.DEFAULT,
        block: (RetentionSession) -> Unit = {},
    ): StorageIntegrityStatus {
        val integrity = RollbackWatermarkService(data, identity)
        val status = integrity.checkBeforeOpen()
        val session = openRetention(history, identity, clock, retention)
        block(session)
        session.close()
        if (clean) integrity.close()
        return status
    }
}

private fun StorageIntegrityStatus.shouldBeQuiet() {
    older shouldBe 0
    missing shouldBe 0
    reappeared shouldBe 0
    state shouldNotBe IntegrityState.FINDING
}

/** The expiry, the migration and a damaged key file must not look like a rollback. */
class DmHistoryIntegrityTest :
    FunSpec({
        for (clean in listOf(true, false)) {
            val stop = if (clean) "a clean" else "an unclean"

            test("expiry with a rewrite and a deletion raises nothing after $stop stop") {
                val node = Node()
                val other = historyPeer()
                node
                    .run { session ->
                        session.say(node.peer, "december")
                        session.say(other, "december only")
                        session.passTo(at("2027-01-10"))
                        session.say(node.peer, "january")
                    }.shouldBeQuiet()
                node
                    .run(clean) { session ->
                        session.passTo(at("2027-04-01"))
                        session.bodies(node.peer) shouldBe listOf("january")
                        session.fileOf(other).toFile().exists() shouldBe false
                    }.shouldBeQuiet()
                node.run().shouldBeQuiet()
            }

            test("the migration raises nothing after $stop stop") {
                val node = Node()
                Files.createDirectory(node.history)
                val writer = EncryptedFileDmHistoryStore(node.history, node.identity)
                val tag = writer.tagFor(node.peer)
                val entry = DmHistoryEntry.Inbound(node.peer, DmContent("old"), 1)
                Files.write(
                    node.history.resolve(tag.joinToString("") { "%02x".format(it) } + ".dmh"),
                    writer.seal(tag, DmHistoryFileCodec.encodePlain(node.peer, listOf(entry))),
                )
                writer.close()
                // a baseline that has seen the version 1 file
                val baseline = RollbackWatermarkService(node.data, node.identity)
                baseline.checkBeforeOpen()
                baseline.close()

                node.run(clean) { it.bodies(node.peer) shouldBe listOf("old") }.shouldBeQuiet()
                node.run().shouldBeQuiet()
            }

            test("a key file set aside raises nothing after $stop stop") {
                val node = Node()
                node.run { it.say(node.peer, "x") }
                val keys = node.history.resolve("keys.bin")
                val bytes = Files.readAllBytes(keys)
                bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
                // damaged and set aside while the node runs, after the check has seen the good file
                val integrity = RollbackWatermarkService(node.data, node.identity)
                integrity.checkBeforeOpen().shouldBeQuiet()
                Files.write(keys, bytes)
                val session = openRetention(node.history, node.identity, node.clock)
                session.status.state shouldBe DmHistoryRetentionState.KEYS_UNREADABLE
                session.close()
                if (clean) integrity.close()
                node.run().shouldBeQuiet()
            }
        }

        test("an older keys.bin is reported") {
            val node = Node()
            node.run { it.say(node.peer, "december") }
            val keys = node.history.resolve("keys.bin")
            val copy = node.data.resolve("keys.copy")
            Files.copy(keys, copy)
            node
                .run { session ->
                    session.passTo(at("2027-01-10"))
                    session.say(node.peer, "january")
                }.shouldBeQuiet()
            Files.copy(copy, keys, StandardCopyOption.REPLACE_EXISTING)

            val integrity = RollbackWatermarkService(node.data, node.identity)
            val status = integrity.checkBeforeOpen()
            status.older shouldBeGreaterThanOrEqual 1
            status.categories shouldContain "dm-history-keys"
            integrity.close()
        }
    })
