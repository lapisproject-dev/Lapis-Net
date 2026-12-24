package net.lapisphilosophorum.lapisnet.storage.atrest

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ipfs.cid.Cid
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

private val logger = KotlinLogging.logger {}

private const val DEFAULT_BYTES_PER_SECOND = 4L * 1024 * 1024
private const val DEFAULT_BURST_BYTES = 16L * 1024 * 1024
private const val QUEUE_CAPACITY = 4096
private const val BUDGET_POLL_MILLIS = 25L
private const val IDLE_POLL_MILLIS = 500L
private const val CLOSE_WAIT_MILLIS = 5_000L

/**
 * Rewrites the plaintext blocks that Nabu's `FileBlockstore` left behind as ciphertext, in the background and within a
 * write budget: once per start a sweep over every block of [stores], plus the blocks that [EncryptedFileBlockstore.get]
 * meets as legacy plaintext in the meantime (a bounded queue that drops when full; the sweep finds them anyway).
 *
 * The rewrite is an atomic rename over the old file, so readers see either the old plaintext or the new ciphertext,
 * both readable. It does NOT erase the old plaintext from the disk: it may survive in free space, in SSD wear
 * levelling, in snapshots and in backups.
 *
 * Only counts are logged, once per sweep: never CIDs or paths.
 */
internal class BlockstoreLegacyMigration(
    private val stores: List<EncryptedFileBlockstore>,
    private val bucket: WriteBudgetBucket =
        WriteBudgetBucket(DEFAULT_BYTES_PER_SECOND, DEFAULT_BURST_BYTES, System::nanoTime),
) : AutoCloseable {
    private class Item(
        val store: EncryptedFileBlockstore,
        val cid: Cid,
    )

    private val queue = ArrayBlockingQueue<Item>(QUEUE_CAPACITY)
    private val closed = AtomicBoolean(false)
    private val started = AtomicBoolean(false)
    private val worker =
        Thread(::run, "lapisnet-blockstore-migration").also {
            it.isDaemon = true
        }

    /** `true` once the sweep over all stores is complete. */
    val done = AtomicBoolean(false)

    private val migratedInSweep = AtomicInteger()
    private val unreadableInSweep = AtomicInteger()
    private val failedInSweep = AtomicInteger()

    /** Starts the worker (once) and routes the legacy reads of [stores] into the queue. */
    fun start() {
        if (!started.compareAndSet(false, true)) return
        for (store in stores) store.onLegacyRead = { cid -> enqueue(store, cid) }
        worker.start()
    }

    /** Queues [cid] of [store]; dropped when the queue is full. */
    fun enqueue(
        store: EncryptedFileBlockstore,
        cid: Cid,
    ) {
        if (!closed.get()) queue.offer(Item(store, cid))
    }

    private fun run() {
        try {
            for (store in stores) {
                if (closed.get()) return
                val cids =
                    try {
                        store.refs(false).get()
                    } catch (e: Exception) {
                        logger.warn { "blockstore migration could not list the blocks (${e.javaClass.simpleName})" }
                        continue
                    }
                for (cid in cids) {
                    if (closed.get()) return
                    drainQueue()
                    process(store, cid)
                }
            }
            done.set(true)
            logger.info {
                "blockstore migration sweep done: migrated=${migratedInSweep.get()}, " +
                    "unreadable=${unreadableInSweep.get()}, failed=${failedInSweep.get()}"
            }
            // afterwards only what get() meets lazily
            while (!closed.get()) {
                val item = queue.poll(IDLE_POLL_MILLIS, TimeUnit.MILLISECONDS) ?: continue
                process(item.store, item.cid)
            }
        } catch (_: InterruptedException) {
            // closed
        } catch (e: Throwable) {
            logger.warn { "blockstore migration stopped (${e.javaClass.simpleName})" }
        }
    }

    private fun drainQueue() {
        while (!closed.get()) {
            val item = queue.poll() ?: return
            process(item.store, item.cid)
        }
    }

    private fun process(
        store: EncryptedFileBlockstore,
        cid: Cid,
    ) {
        val cost = store.fileSize(cid).coerceAtLeast(1)
        while (!bucket.tryTake(cost)) {
            if (closed.get()) return
            Thread.sleep(BUDGET_POLL_MILLIS)
        }
        when (store.migrateLegacy(cid)) {
            MigrationOutcome.MIGRATED -> migratedInSweep.incrementAndGet()
            MigrationOutcome.UNREADABLE -> unreadableInSweep.incrementAndGet()
            MigrationOutcome.FAILED -> failedInSweep.incrementAndGet()
            MigrationOutcome.ALREADY_ENCRYPTED, MigrationOutcome.GONE -> Unit
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        for (store in stores) store.onLegacyRead = null
        queue.clear()
        if (started.get()) {
            worker.interrupt()
            try {
                worker.join(CLOSE_WAIT_MILLIS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }
}
