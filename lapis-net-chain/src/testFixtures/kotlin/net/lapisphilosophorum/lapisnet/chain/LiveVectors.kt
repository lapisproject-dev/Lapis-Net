package net.lapisphilosophorum.lapisnet.chain

/*
 * Fixed, PUBLIC Bitcoin mainnet test vectors of the opt-in live suite. Found once with LiveVectorDiscoverySpec
 * (2026-12-22, block 945506 read from electrum.bitaroo.net), pasted here as constants. Nothing refers to the user:
 * the keys are those of unrelated third parties on the public chain, which is exactly why no vector may ever be
 * replaced by an own address or key. Txids are in DISPLAY order (what explorers and the Electrum wire show); use
 * [LiveTx.txidInternal] for the order ElectrumRpc and the verifiers use.
 */

/** A real mainnet transaction. */
class LiveTx(
    val label: String,
    val height: Int,
    val txidDisplay: String,
    /** Position in its block (0 is the coinbase). */
    val position: Int,
) {
    val txidInternal: ByteArray get() = txidDisplay.liveUnhex().reversedArray()
}

object LiveVectors {
    /** The checkpoint block of [DIFFICULTY_FLOOR_TARGET] (see ChainVerification.kt). */
    const val CHECKPOINT_HASH_DISPLAY = "000000000000000000010b93c9ea1c29fea277383f0f7d1f26de8b5802e885ff"
    const val CHECKPOINT_BITS = 0x17020f79L

    /**
     * Retarget heights (multiples of 2016) near the checkpoint: 945504 (=469 * 2016) and 949536 (=471 * 2016).
     * 944000 and 946016 are NOT multiples of 2016.
     */
    val RETARGET_HEIGHTS = listOf(945_504, 949_536)

    /** The block all transaction vectors below sit in: two blocks after the retarget at 945504. */
    const val VECTOR_BLOCK = 945_506

    /**
     * A native P2WPKH spend (input 0: empty scriptSig, witness `[sig, pubkey]`), 1 input, 2 outputs, SegWit (the txid
     * differs from the hash of the full serialization), in block [VECTOR_BLOCK] at position 4. The voter's own P2WPKH
     * script has a history of exactly two entries (funded at 918419, spent here): a cheap lookup.
     */
    val P2WPKH_SPEND =
        LiveTx(
            "native P2WPKH spend",
            VECTOR_BLOCK,
            "d62473aa90e385ff23af0f40ab43be62768e78fa45023f7ccd59eb28cc2a0049",
            4,
        )
    const val P2WPKH_SPEND_PUBKEY = "03c4c40c2c196fc20fd554bc02d40a65d5be82987e62a50eb78377d91f19313033"
    const val P2WPKH_SPEND_PREV_TXID = "1207f1738c2992f54b437dc6d97d4ac0ab632c2b745e3a09113ae43793c223a9"
    const val P2WPKH_SPEND_PREV_VOUT = 2

    /** Its two outputs (index 0 and 1) pay scripts with a history of 2 and 1 entries: safe to ask for. */
    val P2WPKH_SPEND_OUTPUTS_WITH_SMALL_HISTORY = listOf(0, 1)

    /** Same transaction: a SegWit one, so txid != double SHA-256 of the full serialization (that is the wtxid). */
    val SEGWIT_TX = P2WPKH_SPEND

    /** A pre-SegWit transaction (no witness): txid == double SHA-256 of the raw bytes. 1 input, 1 output. */
    val LEGACY_TX =
        LiveTx(
            "legacy P2PKH-style tx",
            VECTOR_BLOCK,
            "0a880cba8f05a57d1919239e83f523b8f51054f9872bf33c5af234e6d8f41a95",
            35,
        )

    /** A P2WSH spend (witness `[0, sig, sig, sig..., script]`, a multisig); [P2WSH_SPEND_SCRIPT_PUBKEY] is the first key in that script. */
    val P2WSH_SPEND =
        LiveTx(
            "P2WSH multisig spend",
            VECTOR_BLOCK,
            "ba93666a37d21fd6b5fb0a6bc81b451b22a9adc4159289052a2dd4f2e2929267",
            34,
        )
    const val P2WSH_SPEND_SCRIPT_PUBKEY = "02e57a39044545af12e931138a9e6b8d7a0bbdd8318a6e98c7ebbaf7a4e8bfbd01"

    /** P2SH-P2WPKH: scriptSig is not empty (a push of the redeem script), witness `[sig, pubkey]`. */
    val NESTED_P2WPKH =
        LiveTx(
            "nested P2SH-P2WPKH spend",
            VECTOR_BLOCK,
            "60bb5f6c673a2e9cb5c5ba9b8044ca3f05c80b1668aa7c4ec46a8052b25275dc",
            14,
        )
    const val NESTED_P2WPKH_PUBKEY = "02e6e7a8ba40bac6aa758d646a79044f691181227639c8a7a45a7bd98db0266743"

    /** Taproot key-path spends (witness of one 64-byte Schnorr signature, two inputs). */
    val TAPROOT_SPEND =
        LiveTx(
            "taproot key-path spend",
            VECTOR_BLOCK,
            "e5fd22112f39291cf9e2839714278ed79326e356e641e5be4b5e284451ec4a50",
            20,
        )

    /**
     * A transaction with an OP_RETURN output at index 0 (value 0) and normal outputs at 1..3. Output 2 (546 sat) has a
     * small history (6 entries); outputs 1 and 3 belong to address of a very busy service (about 39 700 entries each),
     * which the live suite must NOT ask for.
     */
    val OP_RETURN_TX =
        LiveTx(
            "OP_RETURN transaction",
            VECTOR_BLOCK,
            "a9e4d9fea507ab92a4cfd2533e3f633023469e42c4eff84a7215cf3d54d302a4",
            39,
        )
    const val OP_RETURN_OUTPUT_INDEX = 0
    const val OP_RETURN_SMALL_HISTORY_OUTPUT_INDEX = 2

    /** The tip of the real chain is far above this on 2026-12-22 (about 981 000); a sanity bound, nothing more. */
    const val EXPECTED_MIN_TIP = 981_000
}
