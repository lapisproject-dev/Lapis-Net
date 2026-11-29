package net.lapisphilosophorum.lapisnet.storage

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import java.time.Duration
import java.time.Instant

/** Wave Q18: [RemoteContentVerifier.ipnsRecordSequence] and its relation to [RemoteContentVerifier.ipnsRecordValid]. */
class RemoteContentVerifierTest :
    FunSpec({
        val now = Instant.now()

        test("ipnsRecordSequence returns the sequence of a valid record") {
            val id = IpnsIdentity.generate()
            RemoteContentVerifier.ipnsRecordSequence(id.key, id.record(sequence = 7), now) shouldBe 7L
            RemoteContentVerifier.ipnsRecordSequence(id.key, id.record(sequence = 0), now) shouldBe 0L
        }

        test(
            "ipnsRecordSequence is null for a wrong signature, a foreign name, an expired, an oversized or a garbage record",
        ) {
            val id = IpnsIdentity.generate()
            val other = IpnsIdentity.generate()
            val good = id.record(sequence = 3)
            // signed by another key but offered for id's name
            RemoteContentVerifier.ipnsRecordSequence(id.key, other.record(sequence = 3), now).shouldBeNull()
            // the record of id offered for another name
            RemoteContentVerifier.ipnsRecordSequence(other.key, good, now).shouldBeNull()
            // flipped signature byte
            val bad = good.copyOf()
            bad[bad.size - 1] = (bad[bad.size - 1].toInt() xor 0x01).toByte()
            RemoteContentVerifier.ipnsRecordSequence(id.key, bad, now).shouldBeNull()
            // expired beyond the tolerated clock skew
            val expired = id.record(sequence = 3, notValidAfter = now.minus(Duration.ofHours(1)))
            RemoteContentVerifier.ipnsRecordSequence(id.key, expired, now).shouldBeNull()
            // larger than the record limit
            RemoteContentVerifier
                .ipnsRecordSequence(id.key, ByteArray(DhtLimits().maxIpnsRecordBytes + 1), now)
                .shouldBeNull()
            RemoteContentVerifier.ipnsRecordSequence(id.key, byteArrayOf(1, 2, 3), now).shouldBeNull()
            // a key that is no IPNS name
            RemoteContentVerifier.ipnsRecordSequence(byteArrayOf(1, 2, 3), good, now).shouldBeNull()
        }

        test(
            "a record expired by less than the clock skew still validates (measured behaviour, no manipulation backoff)",
        ) {
            val id = IpnsIdentity.generate()
            val skew = DhtLimits().maxClockSkew
            val justExpired = id.record(sequence = 1, notValidAfter = now.minus(skew.dividedBy(2)))
            RemoteContentVerifier.ipnsRecordSequence(id.key, justExpired, now) shouldBe 1L
        }

        test("ipnsRecordValid agrees with ipnsRecordSequence") {
            val id = IpnsIdentity.generate()
            val other = IpnsIdentity.generate()
            val cases =
                listOf(
                    id.key to id.record(sequence = 2),
                    id.key to other.record(sequence = 2),
                    id.key to id.record(notValidAfter = now.minus(Duration.ofDays(1))),
                    id.key to byteArrayOf(9),
                )
            for ((key, raw) in cases) {
                RemoteContentVerifier.ipnsRecordValid(key, raw, now) shouldBe
                    (RemoteContentVerifier.ipnsRecordSequence(key, raw, now) != null)
            }
        }
    })
