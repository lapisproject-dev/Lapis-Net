package net.lapisphilosophorum.lapisnet.storage

import io.ipfs.cid.Cid
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import java.time.Duration

/** Wave Q18: the late-bound source must pass [RemoteContentSource.resolveIpnsRecord]'s `minSequence` on. */
class DeferredRemoteContentSourceTest :
    FunSpec({
        class Recording : RemoteContentSource {
            var lastMin: Long? = null
            var plainCalls = 0

            override fun fetchBlock(
                cid: Cid,
                maxBytes: Int,
                timeout: Duration,
            ): ByteArray? = null

            override fun resolveIpnsRecord(
                name: ByteArray,
                timeout: Duration,
            ): ByteArray? {
                plainCalls++
                return null
            }

            override fun resolveIpnsRecord(
                name: ByteArray,
                timeout: Duration,
                minSequence: Long,
            ): ByteArray? {
                lastMin = minSequence
                return byteArrayOf(1)
            }
        }

        test("minSequence reaches the bound delegate; the plain overload is not used") {
            val deferred = DeferredRemoteContentSource()
            val target = Recording()
            deferred.bind(target)
            deferred.resolveIpnsRecord(byteArrayOf(0), Duration.ofSeconds(1), 42L) shouldBe byteArrayOf(1)
            target.lastMin shouldBe 42L
            target.plainCalls shouldBe 0
        }

        test("unbound it fails closed, also after unbind") {
            val deferred = DeferredRemoteContentSource()
            deferred.resolveIpnsRecord(byteArrayOf(0), Duration.ofSeconds(1), 3L).shouldBeNull()
            deferred.bind(Recording())
            deferred.unbind()
            deferred.resolveIpnsRecord(byteArrayOf(0), Duration.ofSeconds(1), 3L).shouldBeNull()
        }
    })
