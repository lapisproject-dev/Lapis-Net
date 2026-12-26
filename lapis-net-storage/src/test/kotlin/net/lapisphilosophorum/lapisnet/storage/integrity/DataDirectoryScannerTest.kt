package net.lapisphilosophorum.lapisnet.storage.integrity

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import java.nio.file.Files

private fun scanner(
    directory: java.nio.file.Path,
    limits: ScanLimits = ScanLimits(),
) = DataDirectoryScanner(directory, IntegrityLocations.DEFAULT, limits) { it.hashCode().toLong() }

class DataDirectoryScannerTest :
    FunSpec({
        test("only watched files are listed: no temporaries, set-aside files, markers or salts") {
            val directory = newDirectory()
            listOf(
                "mail-inbox/a.lmi",
                "mail-inbox/a.lmi.tmp",
                "mail-inbox/b.lmi.unreadable",
                "mail-inbox/owner.bin",
                "dm-history/.salt",
                "dm-sessions/p.lndm",
                "dm-sessions/p.lndm.x3dhinit",
                "browser.properties",
                "bootstrap.peers",
            ).forEach { write(directory, it, "x") }
            val result = scanner(directory).scan()
            result.files.map { it.category } shouldBe
                listOf(
                    IntegrityCategory.DM_SESSIONS,
                    IntegrityCategory.DM_HANDSHAKE,
                    IntegrityCategory.MAIL_INBOX,
                )
        }

        test("the key file of the DM history is watched, its temporary and set-aside copies are not") {
            val directory = newDirectory()
            listOf("dm-history/keys.bin", "dm-history/keys.bin.tmp", "dm-history/keys.bin.unreadable", "keys.bin")
                .forEach { write(directory, it, "x") }
            scanner(directory).scan().files.map { it.category } shouldBe listOf(IntegrityCategory.DM_HISTORY_KEYS)
        }

        test("the address book is watched, its owner marker and set-aside copies are not") {
            val directory = newDirectory()
            listOf(
                "address-book/address-book.bin",
                "address-book/address-book.bin.tmp",
                "address-book/address-book.bin.unreadable",
                "address-book/owner.bin",
                "address-book.bin",
            ).forEach { write(directory, it, "x") }
            scanner(directory).scan().files.map { it.category } shouldBe listOf(IntegrityCategory.ADDRESS_BOOK)
        }

        test("the block list is watched, its owner marker and set-aside copies are not") {
            val directory = newDirectory()
            listOf(
                "block-list/block-list.bin",
                "block-list/block-list.bin.tmp",
                "block-list/block-list.bin.unreadable",
                "block-list/owner.bin",
                "block-list.bin",
            ).forEach { write(directory, it, "x") }
            scanner(directory).scan().files.map { it.category } shouldBe listOf(IntegrityCategory.BLOCK_LIST)
        }

        test("a file over the per-file limit or the budget is only known to exist, in name order") {
            val directory = newDirectory()
            write(directory, "mail-inbox/a.lmi", "1234")
            write(directory, "mail-inbox/b.lmi", "1234")
            write(directory, "mail-inbox/c.lmi", "123456789")
            val result = scanner(directory, ScanLimits(perFileHashBytes = 8, totalHashBytes = 6)).scan()
            result.files.map { it.digest != null } shouldBe listOf(true, false, false)
        }

        test("symbolic links are not followed: a linked file is unread, a linked directory is not judged") {
            val directory = newDirectory()
            val elsewhere = newDirectory()
            write(elsewhere, "a.lmi", "x")
            Files.createDirectories(directory.resolve("mail-inbox"))
            Files.createSymbolicLink(directory.resolve("mail-inbox/a.lmi"), elsewhere.resolve("a.lmi"))
            Files.createSymbolicLink(directory.resolve("mail-sent"), elsewhere)
            val result = scanner(directory).scan()
            result.files shouldHaveSize 1
            result.files.single().digest shouldBe null
            result.incomplete shouldContain IntegrityCategory.MAIL_SENT
        }

        test("an unchanged file is not read again within a run, a changed one is") {
            val directory = newDirectory()
            val file = write(directory, "mail-inbox/a.lmi", "one")
            val cache = ScanCache()
            val scanner = scanner(directory)
            val first =
                scanner
                    .scan(cache)
                    .files
                    .single()
                    .digest
            scanner
                .scan(cache, reuse = true)
                .files
                .single()
                .digest shouldBe first
            Files.writeString(file, "three")
            (
                scanner
                    .scan(cache, reuse = true)
                    .files
                    .single()
                    .digest != first
            ) shouldBe true
        }

        test("an over-long listing is incomplete and counted") {
            val directory = newDirectory()
            repeat(5) { write(directory, "mail-inbox/$it.lmi", "x") }
            val result = scanner(directory, ScanLimits(maxMatchesPerLocation = 3)).scan()
            result.overflow shouldBe 2
            result.incomplete shouldContain IntegrityCategory.MAIL_INBOX
        }
    })
