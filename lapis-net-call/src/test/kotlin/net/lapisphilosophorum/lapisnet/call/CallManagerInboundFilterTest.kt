package net.lapisphilosophorum.lapisnet.call

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.dm.DmInboundCallSignal
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.security.SecureRandom
import java.util.concurrent.CopyOnWriteArrayList

private class Filtered(
    config: CallConfig = CallConfig(),
    val decide: (Secp256k1PublicKey) -> CallInboundFilter,
) : AutoCloseable {
    val network = FakeCallNetwork()
    val identity = Secp256k1KeyPair.generate().publicKey
    val transport = FakeCallSignalTransport(identity, network)
    val engine = FakeCallMediaEngine()
    val manager = CallManager.attachToTransport(transport, engine, config, inboundFilter = { decide(it) })
    val events = CopyOnWriteArrayList<CallEvent>()

    init {
        network.register(identity, manager)
        manager.addCallListener { events.add(it) }
    }

    fun deliver(
        sender: Secp256k1PublicKey,
        signal: CallSignal,
        quarantined: Boolean = false,
    ) = manager.onInboundCallSignal(
        DmInboundCallSignal(sender, CallSignalCodec.encode(signal), quarantined, System.currentTimeMillis() / 1000),
    )

    fun invite(
        sender: Secp256k1PublicKey,
        quarantined: Boolean = false,
    ): CallSignal {
        val now = System.currentTimeMillis()
        val signal = CallSignal.invite(CallId.random(SecureRandom()), fakeAudioSdp(), now, now + 60_000)
        deliver(sender, signal, quarantined)
        return signal
    }

    /** Waits until everything queued on the state thread has run. */
    fun drain() {
        manager.activeCalls()
    }

    override fun close() = manager.stop()
}

private fun key() = Secp256k1KeyPair.generate().publicKey

class CallManagerInboundFilterTest :
    FunSpec({
        for ((filter, cause) in listOf(
            CallInboundFilter.BLOCK to CallSuppressCause.BLOCKED,
            CallInboundFilter.MUTE to CallSuppressCause.MUTED,
        )) {
            test("$filter: one local event, no signal at all, no ringing, a retransmit is silent") {
                Filtered { filter }.use { node ->
                    val sender = key()
                    val invite = node.invite(sender)
                    node.deliver(sender, invite)
                    node.drain()
                    Thread.sleep(300)
                    node.events shouldHaveSize 1
                    (node.events.single() as CallEvent.IncomingSuppressed).cause shouldBe cause
                    node.transport.sentSignals.shouldBeEmpty()
                    node.engine.sessions.shouldBeEmpty()
                    node.manager.activeCalls().shouldBeEmpty()
                    node.manager.acceptCall(invite.callId)
                    node.manager.rejectCall(invite.callId)
                    node.drain()
                    Thread.sleep(200)
                    node.transport.sentSignals.shouldBeEmpty()
                }
            }

            test("$filter: with the line busy there is still no REJECT(BUSY)") {
                val dropped = key()
                Filtered { if (it == dropped) filter else CallInboundFilter.NONE }.use { node ->
                    node.invite(key())
                    node.drain()
                    node.manager.activeCalls() shouldHaveSize 1
                    node.invite(dropped)
                    node.drain()
                    Thread.sleep(300)
                    node.transport.sentSignals.shouldBeEmpty()
                }
            }

            test("$filter: a quarantined sender is suppressed by the list, not reported as quarantined") {
                for (autoReject in listOf(true, false)) {
                    Filtered(CallConfig(autoRejectQuarantined = autoReject)) { filter }.use { node ->
                        node.invite(key(), quarantined = true)
                        node.drain()
                        (node.events.single() as CallEvent.IncomingSuppressed).cause shouldBe cause
                    }
                }
            }
        }

        test("a throwing filter filters nothing") {
            Filtered { error("boom") }.use { node ->
                node.invite(key())
                node.drain()
                (node.events.single() as CallEvent.IncomingCall).quarantined shouldBe false
            }
        }

        test("the invite rate limit is applied before the filter") {
            val asked = CopyOnWriteArrayList<Secp256k1PublicKey>()
            val config = CallConfig(maxInvitesPerWindow = 2)
            Filtered(config) {
                asked.add(it)
                CallInboundFilter.BLOCK
            }.use { node ->
                val sender = key()
                repeat(5) { node.invite(sender) }
                node.drain()
                asked shouldHaveSize 2
                node.events shouldHaveSize 2
            }
        }

        test("ACCEPT and HANGUP of a blocked peer for the own outgoing call are processed") {
            val peer = key()
            Filtered { CallInboundFilter.BLOCK }.use { node ->
                val callId = node.manager.placeCall(peer)
                awaitCondition { node.transport.sentSignals.any { it.type == CallSignalType.INVITE } }
                val now = System.currentTimeMillis()
                node.deliver(peer, CallSignal.accept(callId, fakeAudioSdp(), now, now + 60_000))
                awaitCondition { node.events.any { it is CallEvent.Active } }
                node.deliver(peer, CallSignal.hangUp(callId, CallEndReason.REMOTE_HANGUP, now, now + 60_000))
                awaitCondition { node.events.any { it is CallEvent.Ended } }
            }
        }
    })
