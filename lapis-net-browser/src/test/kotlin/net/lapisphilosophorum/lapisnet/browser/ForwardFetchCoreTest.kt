package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.awaitCancellation
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource

private val codes =
    ForwardRefusalCodes(
        tooManyFetches = ForwardRefusal(HttpStatusCode.PayloadTooLarge, "many"),
        timeout = ForwardRefusal(HttpStatusCode.GatewayTimeout, "slow"),
    )

private class FakeAdapter(
    val local: Set<Int> = emptySet(),
    val failObtain: Int? = null,
    val onObtain: suspend (Int) -> Unit = {},
) : ForwardSourceAdapter<Int, String> {
    val obtained = mutableListOf<Int>()
    val remaining = mutableListOf<Duration>()
    val sealed = mutableListOf<Int>()

    override fun precheck(source: Int): ForwardRefusal? =
        if (source < 0) ForwardRefusal(HttpStatusCode.Conflict, "bad") else null

    override fun isLocal(source: Int) = source in local

    override suspend fun obtain(
        source: Int,
        remaining: Duration,
    ): ForwardStep<ByteArray> {
        obtained += source
        this.remaining += remaining
        onObtain(source)
        return if (source == failObtain) {
            ForwardStep.Refused(ForwardRefusal(HttpStatusCode.Conflict, "gone"))
        } else {
            ForwardStep.Ok(ByteArray(1))
        }
    }

    override fun reseal(
        source: Int,
        blob: ByteArray,
    ): ForwardStep<String> {
        sealed += source
        return ForwardStep.Ok("r$source")
    }
}

private fun code(step: ForwardStep<*>): String = (step as ForwardStep.Refused).refusal.code

class ForwardFetchCoreTest :
    FunSpec({
        test("all sources succeed: results in order") {
            val step = ForwardFetchCore().run(listOf(1, 2), FakeAdapter(), codes)
            (step as ForwardStep.Ok).value shouldBe listOf("r1", "r2")
        }

        test("all or nothing: a failing second source yields no results") {
            val adapter = FakeAdapter(failObtain = 2)
            code(ForwardFetchCore().run(listOf(1, 2, 3), adapter, codes)) shouldBe "gone"
            adapter.sealed shouldBe listOf(1)
            adapter.obtained shouldBe listOf(1, 2)
        }

        test("a failing precheck stops before any obtain") {
            val adapter = FakeAdapter()
            code(ForwardFetchCore().run(listOf(1, -1), adapter, codes)) shouldBe "bad"
            adapter.obtained shouldBe emptyList()
        }

        test("4 non-local sources pass, 5 are refused without any obtain; local ones do not count") {
            val ok = ForwardFetchCore().run(listOf(1, 2, 3, 4), FakeAdapter(), codes)
            (ok is ForwardStep.Ok) shouldBe true
            val adapter = FakeAdapter()
            code(ForwardFetchCore().run(listOf(1, 2, 3, 4, 5), adapter, codes)) shouldBe "many"
            adapter.obtained shouldBe emptyList()
            val mixed = ForwardFetchCore().run(listOf(1, 2, 3, 4, 5), FakeAdapter(local = setOf(5)), codes)
            (mixed is ForwardStep.Ok) shouldBe true
        }

        test("one deadline for all sources: a hanging obtain ends in the timeout code") {
            val core = ForwardFetchCore(deadline = 200.milliseconds)
            code(core.run(listOf(1), FakeAdapter(onObtain = { awaitCancellation() }), codes)) shouldBe "slow"
        }

        test("the remaining time shrinks with every source") {
            val time = TestTimeSource()
            val adapter = FakeAdapter(onObtain = { time += 10.seconds })
            ForwardFetchCore(deadline = 60.seconds, timeSource = time).run(listOf(1, 2, 3), adapter, codes)
            adapter.remaining shouldBe listOf(60.seconds, 50.seconds, 40.seconds)
        }

        test("cancellation is passed on, not turned into a refusal") {
            shouldThrow<CancellationException> {
                ForwardFetchCore().run(
                    listOf(1),
                    FakeAdapter(onObtain = { throw CancellationException("stop") }),
                    codes,
                )
            }
        }
    })
