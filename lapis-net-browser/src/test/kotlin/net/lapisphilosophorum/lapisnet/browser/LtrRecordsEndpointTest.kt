package net.lapisphilosophorum.lapisnet.browser

import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.karma.BitcoinTimeAnchorSource
import net.lapisphilosophorum.lapisnet.karma.KarmaGossip
import net.lapisphilosophorum.lapisnet.karma.TimeAnchorLookupResult
import net.lapisphilosophorum.lapisnet.mail.InboxGossip
import net.lapisphilosophorum.lapisnet.mail.MailSender
import net.lapisphilosophorum.lapisnet.mail.SentFolder
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.trust.VeritasGossip
import net.lapisphilosophorum.lapisnet.virtus.LtrGossip
import net.lapisphilosophorum.lapisnet.virtus.LtrRecord
import net.lapisphilosophorum.lapisnet.virtus.OnChainProof
import java.nio.file.Files

private val json = Json { ignoreUnknownKeys = true }

private object RecordsNoAnchorSource : BitcoinTimeAnchorSource {
    override fun findFirstOutgoingTransaction(pubkey: Secp256k1PublicKey): TimeAnchorLookupResult =
        TimeAnchorLookupResult.NotFound

    override fun currentChainTipHeight(): Int = 0
}

private class RecordsHarness(
    val identity: DualKeyIdentity = DualKeyIdentity.generate(),
) {
    val node: LapisNode = LapisNode.create(identity)
    val storage: NabuStorage
    val pubsub: GossipPubSub
    val veritas: VeritasGossip
    val virtus: LtrGossip
    val karma: KarmaGossip
    val posts: PostAnnouncementGossip
    val karmaAnchorCache: KarmaAnchorCache
    val mailInbox: InboxGossip
    val mailSender: MailSender
    val sentFolder: SentFolder
    val deps: BrowserApiDependencies

    init {
        node.start(bootstrapPeers = emptyList())
        storage = NabuStorage.attach(node, Files.createTempDirectory("ltr-records-endpoint-test"))
        pubsub = GossipPubSub.attach(node)
        veritas = VeritasGossip.attach(pubsub, storage)
        virtus = LtrGossip.attach(pubsub, storage)
        karma = KarmaGossip.attach(pubsub, storage)
        posts = PostAnnouncementGossip.attach(pubsub, storage)
        karmaAnchorCache = KarmaAnchorCache(RecordsNoAnchorSource)
        mailInbox = InboxGossip.attach(pubsub, storage, identity.secp256k1KeyPair.publicKey)
        mailSender = MailSender(pubsub, storage)
        sentFolder = SentFolder()
        deps =
            BrowserApiDependencies(
                TEST_API_TOKEN,
                identity,
                node,
                storage,
                veritas,
                virtus,
                karma,
                posts,
                karmaAnchorCache,
                mailInbox,
                mailSender,
                sentFolder,
            )
    }

    fun stop() {
        mailInbox.stop()
        posts.stop()
        karma.stop()
        virtus.stop()
        veritas.stop()
        pubsub.stop()
        storage.stop()
        runCatching { node.stop() }
    }
}

private fun testCid(seed: Byte): Cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { seed })

private fun onChain(
    payer: Secp256k1KeyPair,
    cid: Cid,
    seed: Int,
): LtrRecord =
    LtrRecord.create(
        payer,
        cid,
        PLACEHOLDER_VIEW_ID,
        initialValueMsat = 5_000,
        proof = OnChainProof(ByteArray(32) { seed.toByte() }, seed % 200),
    )

class LtrRecordsEndpointTest :
    FunSpec({
        test("records and timeline show an unchecked on-chain boost as not counted, without txid or keys") {
            val harness = RecordsHarness()
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }

                    val posted =
                        apiClient.post("/api/posts") {
                            contentType(ContentType.Application.Json)
                            setBody("""{"text":"a post"}""")
                        }
                    posted.status shouldBe HttpStatusCode.OK
                    val cid =
                        harness.posts
                            .currentPosts()
                            .single()
                            .cid
                    harness.virtus.announce(onChain(harness.identity.secp256k1KeyPair, cid, 1))

                    val response =
                        apiClient.get(
                            "/api/ltr/records?cid=$cid",
                        ) { header("Sec-Fetch-Site", "same-origin") }
                    response.status shouldBe HttpStatusCode.OK
                    val text = response.bodyAsText()
                    text shouldNotContain "01".repeat(32)
                    text shouldNotContain "txid"
                    val record =
                        json
                            .parseToJsonElement(text)
                            .jsonArray
                            .single()
                            .jsonObject
                    record.getValue("proofType").jsonPrimitive.content shouldBe "onchain"
                    record.getValue("proofCheck").jsonPrimitive.content shouldBe "not_checkable"
                    record.getValue("proofCheckReason").jsonPrimitive.content shouldBe "no_server_configured"
                    record
                        .getValue("countedWeightMsat")
                        .jsonPrimitive.content
                        .toDouble() shouldBe 0.0

                    val timeline =
                        json.parseToJsonElement(apiClient.get("/api/timeline").bodyAsText()).toString()
                    val entry =
                        Regex("\\{[^{}]*\"ltrRecordCount\"[^{}]*}").find(timeline)!!.value
                    val fields = json.parseToJsonElement(entry).jsonObject
                    fields.getValue("ltrRecordCount").jsonPrimitive.int shouldBe 1
                    fields.getValue("ltrVerifiedCount").jsonPrimitive.int shouldBe 0
                    fields.getValue("ltrNotCheckableCount").jsonPrimitive.int shouldBe 1
                    fields
                        .getValue("ltrWeightMsat")
                        .jsonPrimitive.content
                        .toDouble() shouldBe 0.0
                }
            } finally {
                harness.stop()
            }
        }

        test("at most 200 records, and an invalid CID is refused") {
            val harness = RecordsHarness()
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val cid = testCid(5)
                    repeat(205) { harness.virtus.announce(onChain(harness.identity.secp256k1KeyPair, cid, it)) }

                    val response =
                        apiClient.get(
                            "/api/ltr/records?cid=$cid",
                        ) { header("Sec-Fetch-Site", "same-origin") }
                    json.parseToJsonElement(response.bodyAsText()).jsonArray.size shouldBe 200
                    apiClient
                        .get(
                            "/api/ltr/records?cid=nonsense",
                        ) { header("Sec-Fetch-Site", "same-origin") }
                        .status shouldBe
                        HttpStatusCode.BadRequest
                    apiClient.get("/api/ltr/records") { header("Sec-Fetch-Site", "same-origin") }.status shouldBe
                        HttpStatusCode.BadRequest
                }
            } finally {
                harness.stop()
            }
        }
    })
