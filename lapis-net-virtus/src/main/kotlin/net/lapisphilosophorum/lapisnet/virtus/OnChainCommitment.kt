package net.lapisphilosophorum.lapisnet.virtus

import io.ipfs.cid.Cid
import net.lapisphilosophorum.lapisnet.chain.BitcoinAddressDerivation
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

private const val NONCE_SIZE = 8
private const val DIGEST_SIZE = 32
private const val OP_RETURN: Byte = 0x6a

/**
 * The on-chain payment format of an [OnChainProof]-backed [LtrRecord]. A wallet needs no code of this project to
 * build it. One transaction with
 *
 *  1. an output to `P2WPKH(HASH160(viewId))`, see [paymentScriptPubKey], holding at least the record's value, and
 *  2. exactly one output `OP_RETURN <36 bytes>` ([opReturnScript]) with the [payload]:
 *
 * ```
 * "LNV1" (4 bytes) || SHA-256( UTF8("LapisNet:virtus-ltr-onchain:v1") || u16be(len(cid)) || cid
 *                              || viewId (33) || payer (33) || nonce (8) )
 * ```
 *
 * `cid` are the binary CID bytes, `viewId`/`payer` compressed secp256k1 public keys. This is a plain SHA-256 with
 * the tag as prefix, deliberately not this project's `domainSeparatedDigest`, so that it can be rebuilt anywhere.
 * The raw `cid || viewId` of the specification note does not fit into the 80 bytes of an `OP_RETURN`.
 */
object OnChainCommitment {
    const val MAGIC = "LNV1"
    const val TAG = "LapisNet:virtus-ltr-onchain:v1"

    fun payload(
        cid: Cid,
        viewId: Secp256k1PublicKey,
        payer: Secp256k1PublicKey,
        nonce: ByteArray,
    ): ByteArray {
        require(nonce.size == NONCE_SIZE) { "nonce must be exactly $NONCE_SIZE bytes" }
        val cidBytes = cid.toBytes()
        require(cidBytes.size in 1..LtrRecordCodec.MAX_CID_BYTES) { "cid too long" }
        val input = ByteArrayOutputStream()
        input.write(TAG.toByteArray(Charsets.UTF_8))
        input.write(cidBytes.size ushr 8)
        input.write(cidBytes.size and 0xFF)
        input.write(cidBytes)
        input.write(viewId.bytes)
        input.write(payer.bytes)
        input.write(nonce)
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray())
        return MAGIC.toByteArray(Charsets.US_ASCII) + digest
    }

    /** `OP_RETURN` and a single push of the 36-byte [payload]: `6a 24 <payload>`. */
    fun opReturnScript(payload: ByteArray): ByteArray {
        require(payload.size == MAGIC.length + DIGEST_SIZE) { "payload must be 36 bytes" }
        return byteArrayOf(OP_RETURN, payload.size.toByte()) + payload
    }

    /** `00 14 HASH160(viewId)`: where a payment for [viewId] has to go. */
    fun paymentScriptPubKey(viewId: Secp256k1PublicKey): ByteArray = BitcoinAddressDerivation.p2wpkhScriptPubKey(viewId)
}
