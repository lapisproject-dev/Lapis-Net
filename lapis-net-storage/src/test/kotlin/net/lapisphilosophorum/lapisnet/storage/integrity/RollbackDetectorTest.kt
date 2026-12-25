package net.lapisphilosophorum.lapisnet.storage.integrity

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe

private fun scan(
    vararg files: ScannedFile,
    watched: Set<IntegrityCategory> = IntegrityCategory.entries.toSet(),
    incomplete: Set<IntegrityCategory> = emptySet(),
) = ScanResult(files.toList(), watched, incomplete)

private fun file(
    category: IntegrityCategory,
    digest: Long?,
    tag: Long = 1,
) = ScannedFile(category, tag, digest)

/** The states of one file, seen in turn by checkpoints, followed by a stop. */
private fun history(
    category: IntegrityCategory,
    vararg digests: Long?,
    clean: Boolean = true,
): RollbackWatermark {
    var watermark: RollbackWatermark? = null
    for (digest in digests) {
        val observed = if (digest == null) scan() else scan(file(category, digest))
        watermark = RollbackDetector.compare(watermark, observed, judge = false).watermark
    }
    return watermark!!.copy(cleanShutdown = clean)
}

private fun judge(
    previous: RollbackWatermark?,
    observed: ScanResult,
) = RollbackDetector.compare(previous, observed, judge = true)

class RollbackDetectorTest :
    FunSpec({
        test("an older state is an alarm: with fresh nonces always, plaintext after a clean stop") {
            for (clean in listOf(true, false)) {
                val previous = history(IntegrityCategory.CONTACTS, 10, 20, clean = clean)
                val outcome = judge(previous, scan(file(IntegrityCategory.CONTACTS, 10)))
                outcome.older shouldBe 1
                outcome.watermark.pending.categories shouldBe listOf(IntegrityCategory.CONTACTS)
            }
            val plain = history(IntegrityCategory.VERITAS_INDEX, 10, 20)
            judge(plain, scan(file(IntegrityCategory.VERITAS_INDEX, 10))).older shouldBe 1
        }

        test("a missing file after a clean stop is an alarm, after an unclean stop only uncertain") {
            val clean = judge(history(IntegrityCategory.CONTACTS, 10), scan())
            clean.missing shouldBe 1
            clean.watermark.entries
                .single()
                .status shouldBe EntryStatus.GONE
            val unclean = judge(history(IntegrityCategory.CONTACTS, 10, clean = false), scan())
            unclean.missing shouldBe 0
            unclean.uncertain shouldBe 1
            unclean.watermark.pending.any shouldBe false
        }

        test("a deleted mail that is back is an alarm; the same mail written again (new nonce) is not") {
            val deleted = history(IntegrityCategory.MAIL_INBOX, 10, null)
            judge(deleted, scan(file(IntegrityCategory.MAIL_INBOX, 10))).reappeared shouldBe 1
            val again = judge(deleted, scan(file(IntegrityCategory.MAIL_INBOX, 11)))
            again.reappeared shouldBe 0
            again.watermark.pending.any shouldBe false
        }

        test("an unknown state (crash between file and watermark write) is new, not an alarm") {
            val outcome =
                judge(
                    history(IntegrityCategory.CONTACTS, 10, clean = false),
                    scan(file(IntegrityCategory.CONTACTS, 99)),
                )
            outcome.unknown shouldBe 1
            outcome.watermark.pending.any shouldBe false
            outcome.watermark.entries
                .single()
                .ring shouldBe listOf(99L, 10L)
        }

        test("plaintext returning to an earlier state or reappearing after an unclean stop is only uncertain") {
            val older = history(IntegrityCategory.VERITAS_INDEX, 10, 20, clean = false)
            val back = judge(older, scan(file(IntegrityCategory.VERITAS_INDEX, 10)))
            back.older shouldBe 0
            back.uncertain shouldBe 1
            val gone = history(IntegrityCategory.VERITAS_INDEX, 10, null, clean = false)
            val again = judge(gone, scan(file(IntegrityCategory.VERITAS_INDEX, 10)))
            again.reappeared shouldBe 0
            again.uncertain shouldBe 1
        }

        test("a return to identical content within a run is deduplicated and raises nothing") {
            val previous = history(IntegrityCategory.VERITAS_INDEX, 10, 20, 10)
            previous.entries.single().ring shouldBe listOf(10L, 20L)
            judge(previous, scan(file(IntegrityCategory.VERITAS_INDEX, 10))).older shouldBe 0
        }

        test("findings stay pending over later comparisons") {
            val first = judge(history(IntegrityCategory.CONTACTS, 10), scan())
            val second = judge(first.watermark.copy(cleanShutdown = true), scan())
            second.missing shouldBe 0
            second.watermark.pending.missing shouldBe 1
        }

        test("categories that are not watched or not completely listed raise nothing") {
            val previous = history(IntegrityCategory.CONTACTS, 10)
            val notWatched = judge(previous, scan(watched = emptySet()))
            notWatched.missing shouldBe 0
            notWatched.watermark.entries shouldHaveSize 1
            val incomplete = judge(previous, scan(incomplete = setOf(IntegrityCategory.CONTACTS)))
            incomplete.missing shouldBe 0
            incomplete.watermark.entries
                .single()
                .status shouldBe EntryStatus.PRESENT
        }

        test("a file known only to exist is tracked for absence and never compared") {
            val previous = history(IntegrityCategory.CONTACTS, 10)
            val outcome = judge(previous, scan(file(IntegrityCategory.CONTACTS, null)))
            outcome.metadataOnly shouldBe 1
            outcome.older shouldBe 0
            outcome.missing shouldBe 0
        }

        test("the caps count untracked files and bound the remembered deletions") {
            val many =
                (1L..5L).map { ScannedFile(IntegrityCategory.PREKEYS, it, it) }.toTypedArray()
            val outcome = judge(null, scan(*many))
            outcome.untracked shouldBe 1
            outcome.watermark.entries shouldHaveSize IntegrityCategory.PREKEYS.maxEntries

            var watermark =
                judge(null, scan(*(1L..2000L).map { ScannedFile(IntegrityCategory.MAIL_INBOX, it, it) }.toTypedArray()))
                    .watermark
            watermark = RollbackDetector.compare(watermark, scan(), judge = false).watermark
            watermark.entries shouldHaveSize IntegrityCategory.MAIL_INBOX.maxGoneEntries
            // the oldest deletions are the ones forgotten
            watermark.entries.last().nameTag shouldBe 2000L
        }

        test("the ring is as long as the category says") {
            val previous = history(IntegrityCategory.DM_HISTORY, *(1L..10L).toList().toTypedArray())
            previous.entries.single().ring shouldBe listOf(10L, 9L, 8L, 7L)
        }
    })
