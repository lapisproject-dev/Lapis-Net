package net.lapisphilosophorum.lapisnet.virtus

/** Whether an [LtrRecord]'s payment proof is known to be good. Only [VERIFIED] records carry weight. */
enum class ProofCheck(
    val wire: String,
) {
    VERIFIED("verified"),
    UNVERIFIED("unverified"),
    NOT_CHECKABLE("not_checkable"),
}

/** Why a record has its [ProofCheck]. [wire] is the stable string used by the API and the local state file. */
enum class ProofCheckReason(
    val wire: String,
    val check: ProofCheck,
) {
    LIGHTNING("lightning", ProofCheck.VERIFIED),
    VERIFIED_ONCHAIN("onchain", ProofCheck.VERIFIED),
    PENDING("pending", ProofCheck.UNVERIFIED),
    UNCONFIRMED("unconfirmed", ProofCheck.UNVERIFIED),
    TX_NOT_FOUND("tx_not_found", ProofCheck.UNVERIFIED),
    WRONG_RECIPIENT("wrong_recipient", ProofCheck.UNVERIFIED),
    AMOUNT_EXCEEDS_PAYMENT("amount_exceeds_payment", ProofCheck.UNVERIFIED),
    BINDING_MISMATCH("binding_mismatch", ProofCheck.UNVERIFIED),
    MISSING_BINDING("missing_binding", ProofCheck.UNVERIFIED),
    BAD_OUTPUT_INDEX("bad_output_index", ProofCheck.UNVERIFIED),
    DUPLICATE_PAYMENT("duplicate_payment", ProofCheck.UNVERIFIED),
    EXPIRED("expired", ProofCheck.UNVERIFIED),
    TIMESTAMP_AFTER_CONFIRMATION("timestamp_after_confirmation", ProofCheck.UNVERIFIED),
    INVALID_TRANSACTION("invalid_transaction", ProofCheck.UNVERIFIED),
    NO_SERVER_CONFIGURED("no_server_configured", ProofCheck.NOT_CHECKABLE),
    ANONYMITY_MODE("anonymity_mode", ProofCheck.NOT_CHECKABLE),
    SERVER_UNREACHABLE("server_unreachable", ProofCheck.NOT_CHECKABLE),
    QUEUE_FULL("queue_full", ProofCheck.NOT_CHECKABLE),
    DIFFICULTY_FLOOR("difficulty_floor", ProofCheck.NOT_CHECKABLE),
    HISTORY_TOO_LARGE("history_too_large", ProofCheck.NOT_CHECKABLE),
}

/** [confirmations] is set where a number of chained proof-of-work headers is known. */
data class ProofStatus(
    val check: ProofCheck,
    val reason: ProofCheckReason,
    val confirmations: Int? = null,
) {
    constructor(reason: ProofCheckReason, confirmations: Int? = null) : this(reason.check, reason, confirmations)
}

/** Answers, without blocking and without any I/O, whether a record's proof is good. */
fun interface LtrProofStatusProvider {
    fun statusOf(record: LtrRecord): ProofStatus

    companion object {
        /** Without a chain verifier only Lightning proofs (checked on receipt) count. */
        val WITHOUT_VERIFIER: LtrProofStatusProvider =
            LtrProofStatusProvider { record ->
                if (record.proof is LightningProof) {
                    ProofStatus(ProofCheckReason.LIGHTNING)
                } else {
                    ProofStatus(ProofCheckReason.NO_SERVER_CONFIGURED)
                }
            }
    }
}
