package net.lapisphilosophorum.lapisnet.chain

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import java.security.MessageDigest

private fun parsed(
    chain: FakeChain,
    from: Int,
    to: Int,
): List<Header> = (from..to).map { BlockHeaders.parse(chain.headers.getValue(it)) }

private fun dsha(bytes: ByteArray): ByteArray {
    val sha = MessageDigest.getInstance("SHA-256")
    return sha.digest(sha.digest(bytes))
}

class HeaderChainChecksTest :
    FunSpec({
        fun chain(
            from: Int = 100,
            to: Int = 116,
            bitsAt: ((Int) -> Long)? = null,
            timeAt: ((Int) -> Long)? = null,
        ): FakeChain =
            FakeChain().also {
                when {
                    bitsAt != null && timeAt != null -> it.mine(from, to, bitsAt, timeAt)
                    bitsAt != null -> it.mine(from, to, bitsAt)
                    timeAt != null -> it.mine(from, to, timeAt = timeAt)
                    else -> it.mine(from, to)
                }
            }

        test("a linked window of easy headers is accepted, with and without a floor") {
            val headers = parsed(chain(), 100, 116)
            HeaderChainChecks.verifyLinkedWindow(headers, 100, null) shouldBe HeaderWindowResult.Ok
            HeaderChainChecks.verifyLinkedWindow(headers, 100, EASY_FLOOR) shouldBe HeaderWindowResult.Ok
        }

        test("a header that is easier than the floor is below it, one that misses its own target has bad work") {
            val headers = parsed(chain(), 100, 116)
            val harder = BlockHeaders.targetFromBits(0x1f00ffffL)!!
            HeaderChainChecks.verifyLinkedWindow(headers, 100, harder) shouldBe HeaderWindowResult.BelowFloor

            val noWork = parsed(chain(bitsAt = { if (it == 105) 0x1d00ffffL else EASY_BITS }), 100, 116)
            HeaderChainChecks.verifyLinkedWindow(noWork, 100, null) shouldBe HeaderWindowResult.BadPow
        }

        test("a gap or a wrong previous hash breaks the link") {
            val c = chain()
            val headers = parsed(c, 100, 116).toMutableList()
            headers.removeAt(5)
            HeaderChainChecks.verifyLinkedWindow(headers, 100, null) shouldBe HeaderWindowResult.BrokenLink

            val forged = FakeChain(salt = 1).also { it.mine(100, 116) }
            val mixed = parsed(c, 100, 107) + parsed(forged, 108, 116)
            HeaderChainChecks.verifyLinkedWindow(mixed, 100, null) shouldBe HeaderWindowResult.BrokenLink
        }

        test("bits may not change inside an epoch") {
            val headers = parsed(chain(bitsAt = { if (it >= 110) 0x2000ffffL else EASY_BITS }), 100, 116)
            HeaderChainChecks.verifyLinkedWindow(headers, 100, null) shouldBe HeaderWindowResult.BadRetarget
        }

        test("a retarget at an epoch boundary may move the target by at most the factor four") {
            // 2016 is the first block of an epoch: bits 0x2000ffff is a target of 0x00ffff << 232 which is far
            // below a quarter of the easy target 0x7fffff << 232 (a factor of about 128), so it is out of range
            val tooBig = chain(from = 2010, to = 2020, bitsAt = { if (it >= 2016) 0x1f7fffffL else EASY_BITS })
            HeaderChainChecks.verifyLinkedWindow(parsed(tooBig, 2010, 2020), 2010, null) shouldBe
                HeaderWindowResult.BadRetarget

            // a factor of exactly two harder: 0x207fffff -> 0x203fffff
            val fine = chain(from = 2010, to = 2020, bitsAt = { if (it >= 2016) 0x203fffffL else EASY_BITS })
            HeaderChainChecks.verifyLinkedWindow(parsed(fine, 2010, 2020), 2010, null) shouldBe HeaderWindowResult.Ok

            // twice as easy is fine, a hundred and twenty-eight times as easy is not
            val easier = chain(from = 2010, to = 2020, bitsAt = { if (it >= 2016) 0x207fffffL else 0x203fffffL })
            HeaderChainChecks.verifyLinkedWindow(parsed(easier, 2010, 2020), 2010, null) shouldBe HeaderWindowResult.Ok
            val muchEasier = chain(from = 2010, to = 2020, bitsAt = { if (it >= 2016) 0x207fffffL else 0x2000ffffL })
            HeaderChainChecks.verifyLinkedWindow(parsed(muchEasier, 2010, 2020), 2010, null) shouldBe
                HeaderWindowResult.BadRetarget
        }

        test("a window at height zero and a short prefix window are checked like any other") {
            val c = chain(from = 0, to = 5)
            HeaderChainChecks.verifyLinkedWindow(parsed(c, 0, 5), 0, null) shouldBe HeaderWindowResult.Ok
            HeaderChainChecks.verifyLinkedWindow(emptyList(), 0, null) shouldBe HeaderWindowResult.Ok
        }

        test("median time past and the time rule") {
            val c = chain()
            val headers = parsed(c, 100, 116)
            val previous = headers.subList(0, 11)
            HeaderChainChecks.medianTimePast(previous) shouldBe previous[5].time
            HeaderChainChecks.timeAboveMtp(headers[11], previous).shouldBeTrue()
            // a header stamped at the median or earlier is rejected
            val old = chain(timeAt = { if (it == 111) 0 else FAKE_BLOCK_TIME + it * 600L })
            val oldHeaders = parsed(old, 100, 116)
            HeaderChainChecks.timeAboveMtp(oldHeaders[11], oldHeaders.subList(0, 11)).shouldBeFalse()
            // the first block has no predecessors
            HeaderChainChecks.timeAboveMtp(headers[0], emptyList()).shouldBeTrue()
            // a window shorter than eleven uses what is there
            HeaderChainChecks.medianTimePast(headers.subList(0, 3)) shouldBe headers[1].time
            dsha(ByteArray(1)).size shouldBe 32
        }
    })
