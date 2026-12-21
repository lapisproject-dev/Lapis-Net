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

/** For tests of everything around Karma anchor checking: every anchor counts as verified. */
internal val AllVerifiedKarma =
    net.lapisphilosophorum.lapisnet.karma.KarmaAnchorStatusProvider {
        net.lapisphilosophorum.lapisnet.karma.AnchorVerificationState.VERIFIED
    }
