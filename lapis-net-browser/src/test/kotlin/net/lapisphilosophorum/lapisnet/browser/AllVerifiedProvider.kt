package net.lapisphilosophorum.lapisnet.browser

import net.lapisphilosophorum.lapisnet.virtus.LightningProof
import net.lapisphilosophorum.lapisnet.virtus.LtrProofStatusProvider
import net.lapisphilosophorum.lapisnet.virtus.ProofCheckReason
import net.lapisphilosophorum.lapisnet.virtus.ProofStatus

/** For tests of everything around the chain verifier: every proof counts. */
internal val AllVerifiedProvider =
    LtrProofStatusProvider { record ->
        ProofStatus(
            if (record.proof is LightningProof) ProofCheckReason.LIGHTNING else ProofCheckReason.VERIFIED_ONCHAIN,
        )
    }
