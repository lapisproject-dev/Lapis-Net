package net.lapisphilosophorum.lapisnet.onionwire

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

class OnionWireConfigTest :
    FunSpec({
        test("defaults are valid") {
            OnionWireConfig()
        }

        test("the link reuse cut-off is half the idle timeout and always shorter than it") {
            OnionWireConfig().effectiveLinkReuseMaxIdle shouldBe 15.seconds
            OnionWireConfig().copy(inboundIdleWithoutCircuitTimeout = 2.seconds).effectiveLinkReuseMaxIdle shouldBe
                1.seconds
            OnionWireConfig(linkReuseMaxIdle = 5.seconds).effectiveLinkReuseMaxIdle shouldBe 5.seconds
            shouldThrow<IllegalArgumentException> { OnionWireConfig(linkReuseMaxIdle = 0.seconds) }
            shouldThrow<IllegalArgumentException> { OnionWireConfig(linkReuseMaxIdle = 30.seconds) }
        }

        test("inconsistent or non-positive values are refused") {
            shouldThrow<IllegalArgumentException> { OnionWireConfig(maxLinks = 0) }
            shouldThrow<IllegalArgumentException> { OnionWireConfig(cellsPerSecondPerLink = 0) }
            shouldThrow<IllegalArgumentException> { OnionWireConfig(extendTimeout = 0.seconds) }
            shouldThrow<IllegalArgumentException> {
                OnionWireConfig(
                    onionKeyLifetime = 3.days,
                    onionKeyRotateAfter = 4.days,
                )
            }
            shouldThrow<IllegalArgumentException> { OnionWireConfig(descriptorTtl = 48.hours) }
            shouldThrow<IllegalArgumentException> {
                OnionWireConfig(descriptorTtl = 1.hours, descriptorRepublishInterval = 2.hours)
            }
            shouldThrow<IllegalArgumentException> { OnionWireConfig(dialThreads = 0) }
        }
    })
