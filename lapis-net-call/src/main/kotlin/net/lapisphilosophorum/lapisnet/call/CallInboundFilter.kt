package net.lapisphilosophorum.lapisnet.call

/**
 * What the node's owner decided about calls of one sender. [MUTE] and [BLOCK] both drop an inbound INVITE silently:
 * no ringing, no media session and no signal back (not even BUSY or REJECT). They differ only in the
 * [CallSuppressCause] of the local event. ACCEPT, REJECT and HANGUP are never filtered.
 */
enum class CallInboundFilter { NONE, MUTE, BLOCK }
