package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListLoadState
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListService
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockPutOutcome
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockRemoveOutcome
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockState
import net.lapisphilosophorum.lapisnet.browser.blocklist.EncryptedFileBlockListStore
import net.lapisphilosophorum.lapisnet.browser.blocklist.ResetOutcome
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import java.nio.file.Files
import java.nio.file.Path

private fun key() = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

private fun directory(): Path = Files.createTempDirectory("block-list-service").resolve("block-list")

class BlockListServiceTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()
        val ownKey = identity.secp256k1KeyPair.publicKey
        var now = 1_000L

        fun service(
            dir: Path?,
            max: Int = 1000,
        ) = BlockListService(ownKey, dir?.let { EncryptedFileBlockListStore(it, identity) }, max) { now }

        test("put, change and undo restore state and time exactly") {
            runBlocking {
                val list = service(directory())
                val key = key()
                now = 1_000
                (list.put(key, BlockState.MUTE) as BlockPutOutcome.Saved).previous shouldBe null
                list.stateOf(key) shouldBe BlockState.MUTE
                list.isBlocked(key) shouldBe false
                now = 2_000
                // the same state again keeps the time
                (list.put(key, BlockState.MUTE) as BlockPutOutcome.Saved).view.sinceEpochSecond shouldBe 1_000
                val blocked = list.put(key, BlockState.BLOCK) as BlockPutOutcome.Saved
                blocked.previous shouldBe BlockState.MUTE
                blocked.view.sinceEpochSecond shouldBe 2_000
                list.isBlocked(key) shouldBe true
                val undone = list.put(key, BlockState.MUTE, restoreSince = 1_000) as BlockPutOutcome.Saved
                undone.view.sinceEpochSecond shouldBe 1_000
                (list.remove(key) as BlockRemoveOutcome.Removed).previous shouldBe BlockState.MUTE
                list.stateOf(key) shouldBe null
                list.remove(key) shouldBe BlockRemoveOutcome.Unknown
                for (implausible in listOf(0L, -5L, 5_000L)) {
                    val saved = list.put(key, BlockState.MUTE, implausible) as BlockPutOutcome.Saved
                    saved.view.sinceEpochSecond shouldBe 2_000
                    list.remove(key)
                }
            }
        }

        test("the own key and the limit are refused; blocked entries are listed first, newest first") {
            runBlocking {
                val list = service(directory(), max = 3)
                list.put(ownKey, BlockState.BLOCK) shouldBe BlockPutOutcome.OwnKey
                val muted = key()
                val old = key()
                val new = key()
                now = 30
                list.put(muted, BlockState.MUTE)
                now = 10
                list.put(old, BlockState.BLOCK)
                now = 20
                list.put(new, BlockState.BLOCK)
                list.put(key(), BlockState.MUTE) shouldBe BlockPutOutcome.LimitReached
                // changing an existing entry is possible at the limit
                list.put(muted, BlockState.BLOCK).shouldBeInstanceOf<BlockPutOutcome.Saved>()
                now = 1
                list.put(muted, BlockState.MUTE)
                list.list().map { it.fingerprint } shouldBe
                    listOf(new.fingerprint(), old.fingerprint(), muted.fingerprint())
            }
        }

        test("a damaged list refuses nobody and is read-only until it is reset") {
            runBlocking {
                val dir = directory()
                val key = key()
                service(dir).put(key, BlockState.BLOCK)
                Files.write(dir.resolve("block-list.bin"), ByteArray(10))
                val list = service(dir)
                list.stateOf(key) shouldBe null
                list.status().loadState shouldBe BlockListLoadState.DAMAGED_SET_ASIDE
                list.status().readOnly shouldBe true
                list.status().persisted shouldBe false
                list.put(key, BlockState.BLOCK) shouldBe BlockPutOutcome.ReadOnly
                list.remove(key) shouldBe BlockRemoveOutcome.ReadOnly
                list.reset() shouldBe ResetOutcome.RESET
                Files.exists(dir.resolve("block-list.bin")) shouldBe true
                list.status().readOnly shouldBe false
                list.reset() shouldBe ResetOutcome.NOT_DAMAGED
                list.put(key, BlockState.BLOCK).shouldBeInstanceOf<BlockPutOutcome.Saved>()
                service(dir).isBlocked(key) shouldBe true
            }
        }

        test("a failed write changes nothing") {
            runBlocking {
                val dir = directory()
                val store = EncryptedFileBlockListStore(dir, identity)
                val list = BlockListService(ownKey, store)
                val kept = key()
                list.put(kept, BlockState.BLOCK)
                // a directory in the place of the temporary file makes every write fail
                Files.createDirectory(dir.resolve("block-list.bin.tmp"))
                Files.writeString(dir.resolve("block-list.bin.tmp").resolve("x"), "x")
                list.put(key(), BlockState.MUTE) shouldBe BlockPutOutcome.NotSaved
                list.remove(kept) shouldBe BlockRemoveOutcome.NotSaved
                list.stateOf(kept) shouldBe BlockState.BLOCK
                list.status().count shouldBe 1
            }
        }

        test("without a store and with a foreign one changes stay in memory and say so") {
            runBlocking {
                val dir = directory()
                service(dir).put(key(), BlockState.BLOCK)
                val foreign =
                    BlockListService(ownKey, EncryptedFileBlockListStore(dir, DualKeyIdentity.generate()))
                for (list in listOf(service(null), foreign)) {
                    val key = key()
                    (list.put(key, BlockState.BLOCK) as BlockPutOutcome.Saved).persisted shouldBe false
                    list.isBlocked(key) shouldBe true
                    list.status().persisted shouldBe false
                    list.status().readOnly shouldBe false
                    list.reset() shouldBe ResetOutcome.NOT_DAMAGED
                }
            }
        }

        test("refused deliveries are counted without keys") {
            runBlocking {
                val list = service(null)
                list.recordRefusedDm()
                list.recordRefusedMail()
                list.recordRefusedMail()
                list.recordRefusedCall()
                val refused = list.status().refused
                Triple(refused.dm, refused.mail, refused.call) shouldBe Triple(1L, 2L, 1L)
            }
        }
    })
