package net.lapisphilosophorum.lapisnet.browser

import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** A fixed, content-free refusal of a forward. */
internal class ForwardRefusal(
    val status: HttpStatusCode,
    val code: String,
)

/** The refusals the core itself raises; each message kind has its own codes. */
internal class ForwardRefusalCodes(
    val tooManyFetches: ForwardRefusal,
    val timeout: ForwardRefusal,
)

/** One source of a forward, adapted per message kind (mail, DM). Nothing here may log a CID, key, peer or name. */
internal interface ForwardSourceAdapter<S, R> {
    /** Cheap, no network: size limits, "can this be fetched at all". `null` = fine. */
    fun precheck(source: S): ForwardRefusal?

    /** Local stores only, no network. */
    fun isLocal(source: S): Boolean

    /** Local bytes, or one fetch bounded by [remaining]; already checked against the CID where fetched. */
    suspend fun obtain(
        source: S,
        remaining: Duration,
    ): ForwardStep<ByteArray>

    /** Decrypt with the original key, check size, seal under a FRESH key, store; the new reference. */
    fun reseal(
        source: S,
        blob: ByteArray,
    ): ForwardStep<R>
}

internal sealed interface ForwardStep<out T> {
    class Ok<T>(
        val value: T,
    ) : ForwardStep<T>

    class Refused(
        val refusal: ForwardRefusal,
    ) : ForwardStep<Nothing>
}

/**
 * Wave Q21-F / Q21-DF: "fetch first, then send once". The shared core of the mail and the DM forward. It never sends:
 * the caller sends only after [run] returned [ForwardStep.Ok] for ALL sources.
 */
internal class ForwardFetchCore(
    private val maxFetches: Int = MAX_FORWARD_FETCHES,
    private val deadline: Duration = FORWARD_FETCH_DEADLINE,
    private val timeSource: TimeSource = TimeSource.Monotonic,
) {
    /**
     * All or nothing: prechecks for all sources (no network), the number of non-local sources at most [maxFetches],
     * then obtain and reseal in order under ONE timeout of [deadline].
     */
    suspend fun <S, R> run(
        sources: List<S>,
        adapter: ForwardSourceAdapter<S, R>,
        codes: ForwardRefusalCodes,
    ): ForwardStep<List<R>> {
        var fetches = 0
        for (source in sources) {
            adapter.precheck(source)?.let { return ForwardStep.Refused(it) }
            if (!adapter.isLocal(source)) fetches++
        }
        if (fetches > maxFetches) return ForwardStep.Refused(codes.tooManyFetches)
        return try {
            withTimeout(deadline) { resolveAll(sources, adapter) }
        } catch (_: TimeoutCancellationException) {
            ForwardStep.Refused(codes.timeout)
        }
    }

    private suspend fun <S, R> resolveAll(
        sources: List<S>,
        adapter: ForwardSourceAdapter<S, R>,
    ): ForwardStep<List<R>> {
        val start = timeSource.markNow()
        val results = ArrayList<R>(sources.size)
        for (source in sources) {
            val blob =
                when (val step = adapter.obtain(source, deadline - start.elapsedNow())) {
                    is ForwardStep.Ok -> step.value
                    is ForwardStep.Refused -> return step
                }
            when (val step = adapter.reseal(source, blob)) {
                is ForwardStep.Ok -> results.add(step.value)
                is ForwardStep.Refused -> return step
            }
        }
        return ForwardStep.Ok(results)
    }

    companion object {
        /** Provisional, not measured: how many attachments of one forward may be fetched. */
        const val MAX_FORWARD_FETCHES = 4

        /** Provisional, not measured: the whole fetch phase of one forward. */
        val FORWARD_FETCH_DEADLINE: Duration = 240.seconds
    }
}
