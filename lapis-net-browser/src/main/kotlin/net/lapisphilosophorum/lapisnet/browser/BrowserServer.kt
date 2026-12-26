@file:OptIn(ExperimentalOnionApi::class)

package net.lapisphilosophorum.lapisnet.browser

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.netty.NettyApplicationEngine
import io.libp2p.core.multiformats.Multiaddr
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookService
import net.lapisphilosophorum.lapisnet.browser.addressbook.EncryptedFileAddressBookStore
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListService
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockState
import net.lapisphilosophorum.lapisnet.browser.blocklist.EncryptedFileBlockListStore
import net.lapisphilosophorum.lapisnet.call.CallConfig
import net.lapisphilosophorum.lapisnet.call.CallInboundFilter
import net.lapisphilosophorum.lapisnet.call.CallManager
import net.lapisphilosophorum.lapisnet.call.CallMediaEngine
import net.lapisphilosophorum.lapisnet.call.CallMediaPolicy
import net.lapisphilosophorum.lapisnet.call.WebRtcCallMediaEngine
import net.lapisphilosophorum.lapisnet.chain.ElectrumMode
import net.lapisphilosophorum.lapisnet.chain.ElectrumTransport
import net.lapisphilosophorum.lapisnet.chain.ElectrumTransportPolicy
import net.lapisphilosophorum.lapisnet.core.fs.OwnerOnlyFiles
import net.lapisphilosophorum.lapisnet.directory.AnonymousCapability
import net.lapisphilosophorum.lapisnet.directory.AnonymousPeerRecordGossip
import net.lapisphilosophorum.lapisnet.directory.DhtOutbox
import net.lapisphilosophorum.lapisnet.directory.DirectoryAnonymityMode
import net.lapisphilosophorum.lapisnet.directory.DirectoryDht
import net.lapisphilosophorum.lapisnet.directory.DirectoryDhtLimits
import net.lapisphilosophorum.lapisnet.directory.DirectoryModeRetirement
import net.lapisphilosophorum.lapisnet.directory.DirectoryModeTransition
import net.lapisphilosophorum.lapisnet.directory.FileDirectoryModeStore
import net.lapisphilosophorum.lapisnet.directory.OutboxEntryKind
import net.lapisphilosophorum.lapisnet.directory.PeerCapability
import net.lapisphilosophorum.lapisnet.directory.PeerDirectoryGossip
import net.lapisphilosophorum.lapisnet.directory.PeerRecord
import net.lapisphilosophorum.lapisnet.directory.PrekeyBundleGossip
import net.lapisphilosophorum.lapisnet.dm.DmAcceptedContacts
import net.lapisphilosophorum.lapisnet.dm.DmHistoryTimeAnchor
import net.lapisphilosophorum.lapisnet.dm.DmSessionManager
import net.lapisphilosophorum.lapisnet.dm.DmStore
import net.lapisphilosophorum.lapisnet.dm.EncryptedFileDmAcceptedContactsStore
import net.lapisphilosophorum.lapisnet.dm.EncryptedFileDmHistoryStore
import net.lapisphilosophorum.lapisnet.dm.MailboxGossip
import net.lapisphilosophorum.lapisnet.dm.MailboxPoller
import net.lapisphilosophorum.lapisnet.dm.MailboxRedeliveryScheduler
import net.lapisphilosophorum.lapisnet.dmonion.AnonymityRuntimePort
import net.lapisphilosophorum.lapisnet.dmonion.AnonymousMailboxRedelivery
import net.lapisphilosophorum.lapisnet.dmonion.AnonymousMailboxSubscriber
import net.lapisphilosophorum.lapisnet.dmonion.OnionDmInboundHandler
import net.lapisphilosophorum.lapisnet.dmonion.OnionDmTransport
import net.lapisphilosophorum.lapisnet.dmonion.attachment.OnionAttachmentClient
import net.lapisphilosophorum.lapisnet.dmonion.attachment.OnionAttachmentRuntimePortImpl
import net.lapisphilosophorum.lapisnet.dmonion.attachment.OnionAttachmentServer
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Ed25519KeyPair
import net.lapisphilosophorum.lapisnet.identity.PassphraseProvider
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.identity.resolveKeystorePassphrase
import net.lapisphilosophorum.lapisnet.karma.BitcoinTimeAnchorSource
import net.lapisphilosophorum.lapisnet.karma.ElectrumTimeAnchorSource
import net.lapisphilosophorum.lapisnet.karma.KARMA_ANCHOR_STATE_FILE
import net.lapisphilosophorum.lapisnet.karma.KARMA_INDEX_FILE
import net.lapisphilosophorum.lapisnet.karma.KarmaAnchorStatusProvider
import net.lapisphilosophorum.lapisnet.karma.KarmaAnchorVerifier
import net.lapisphilosophorum.lapisnet.karma.KarmaGossip
import net.lapisphilosophorum.lapisnet.madli.CachedVeritasObserverWeight
import net.lapisphilosophorum.lapisnet.madli.DailyRelayReliabilityPublication
import net.lapisphilosophorum.lapisnet.madli.MadliGossip
import net.lapisphilosophorum.lapisnet.madli.MadliRelayRanker
import net.lapisphilosophorum.lapisnet.madli.MadliRelayReliabilityPublisher
import net.lapisphilosophorum.lapisnet.mail.EncryptedFileMailFolderStore
import net.lapisphilosophorum.lapisnet.mail.HybridEcies
import net.lapisphilosophorum.lapisnet.mail.InboxAnonymousSink
import net.lapisphilosophorum.lapisnet.mail.InboxDhtFetcher
import net.lapisphilosophorum.lapisnet.mail.InboxGossip
import net.lapisphilosophorum.lapisnet.mail.InboxPayload
import net.lapisphilosophorum.lapisnet.mail.MailSender
import net.lapisphilosophorum.lapisnet.mail.MailSenderRefusal
import net.lapisphilosophorum.lapisnet.mail.SentFolder
import net.lapisphilosophorum.lapisnet.mailonion.AnonymityRuntimeMailPort
import net.lapisphilosophorum.lapisnet.mailonion.AnonymousMailSubscriber
import net.lapisphilosophorum.lapisnet.mailonion.OnionMailInboundHandler
import net.lapisphilosophorum.lapisnet.mailonion.OnionMailRetryQueue
import net.lapisphilosophorum.lapisnet.mailonion.OnionMailTransport
import net.lapisphilosophorum.lapisnet.networking.GossipAnonymityPolicy
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.networking.config.AnonymityMode
import net.lapisphilosophorum.lapisnet.networking.lifecycle.NodeServiceSupervisor
import net.lapisphilosophorum.lapisnet.networking.relay.AutoRelayConfig
import net.lapisphilosophorum.lapisnet.networking.relay.RelayAutoSelector
import net.lapisphilosophorum.lapisnet.networking.relay.RelayConfig
import net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi
import net.lapisphilosophorum.lapisnet.onionwire.OnionServiceApp
import net.lapisphilosophorum.lapisnet.onionwire.OnionWire
import net.lapisphilosophorum.lapisnet.onionwire.OnionWireConfig
import net.lapisphilosophorum.lapisnet.onionwire.anonymity.AnonymityRuntime
import net.lapisphilosophorum.lapisnet.onionwire.anonymity.AnonymityStatus
import net.lapisphilosophorum.lapisnet.onionwire.anonymity.TrafficPaddingConfig
import net.lapisphilosophorum.lapisnet.onionwire.anonymity.anonymityIncompleteWarning
import net.lapisphilosophorum.lapisnet.onionwire.path.PeerDirectoryRelayNetworkLocator
import net.lapisphilosophorum.lapisnet.onionwire.path.RelayNetworkLocator
import net.lapisphilosophorum.lapisnet.onionwire.path.RelayReputation
import net.lapisphilosophorum.lapisnet.policy.KarmaScoreLookup
import net.lapisphilosophorum.lapisnet.ratchet.PrekeyStore
import net.lapisphilosophorum.lapisnet.storage.BlockProvideConfig
import net.lapisphilosophorum.lapisnet.storage.BlockProvideScheduler
import net.lapisphilosophorum.lapisnet.storage.DeferredRemoteContentSource
import net.lapisphilosophorum.lapisnet.storage.EncryptedFileIpnsHighWaterStore
import net.lapisphilosophorum.lapisnet.storage.IPNS_HIGH_WATER_FILE
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.storage.StorageNetworkMode
import net.lapisphilosophorum.lapisnet.storage.integrity.AnchorState
import net.lapisphilosophorum.lapisnet.storage.integrity.ChainTipSource
import net.lapisphilosophorum.lapisnet.storage.integrity.RollbackWatermarkService
import net.lapisphilosophorum.lapisnet.trust.TrustGraph
import net.lapisphilosophorum.lapisnet.trust.VERITAS_INDEX_FILE
import net.lapisphilosophorum.lapisnet.trust.VeritasGossip
import net.lapisphilosophorum.lapisnet.virtus.LTR_CHAIN_VERIFICATION_FILE
import net.lapisphilosophorum.lapisnet.virtus.LTR_INDEX_FILE
import net.lapisphilosophorum.lapisnet.virtus.LtrGossip
import net.lapisphilosophorum.lapisnet.virtus.OnChainProofVerifier
import java.nio.file.Path
import java.time.Clock
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.toKotlinDuration

private val logger = KotlinLogging.logger {}

/** Creates [dataDirectory] as 0700 and pulls an existing tree down to owner-only; logs counters, never paths. */
internal fun hardenDataDirectory(dataDirectory: Path) {
    OwnerOnlyFiles.createDirectories(dataDirectory)
    val report = OwnerOnlyFiles.tighten(dataDirectory)
    if (!report.posix) return
    if (report.directoriesTightened + report.filesTightened > 0) {
        logger.info {
            "data directory permissions tightened to owner-only " +
                "(${report.directoriesTightened} directories, ${report.filesTightened} files)"
        }
    }
    if (report.notPermitted > 0) {
        logger.warn { "${report.notPermitted} data directory entries could not be restricted to the owner" }
    }
    if (report.truncated) logger.warn { "data directory permission check stopped at its entry limit" }
}

/** V0.10.0-G: connect timeout of a call with exposed media: the ACCEPT crosses a circuit first (assumption). */
private val ANONYMOUS_CALL_CONNECT_TIMEOUT = java.time.Duration.ofSeconds(45)

/** Grace period passed to [EmbeddedServer.stop] - how long Netty waits for in-flight requests to
 * finish before forcefully shutting down. */
private const val HTTP_STOP_GRACE_PERIOD_MILLIS = 1_000L

/** Hard timeout passed to [EmbeddedServer.stop] - how long Netty is allowed to take overall
 * before shutdown is forced regardless of in-flight requests. */
private const val HTTP_STOP_TIMEOUT_MILLIS = 5_000L

/** Default HTTP port for a real (non-test) [BrowserServer.start] call. Tests should pass `0` to
 * get an OS-assigned port and read it back via [BrowserServer.boundPort] instead, to avoid port
 * collisions between concurrently running test servers. */
const val DEFAULT_BROWSER_HTTP_PORT = 7878

/** File names inside the data directory (wave V0.10.0-E). */
private const val DIRECTORY_MODE_FILE = "directory-mode.state"
private const val ONION_KEY_FILE = "onion-relay.onionkeys"

/** Fix wave F7: the wrapper CIDs of the stored posts, so that the timeline survives a restart. */
internal const val POST_INDEX_FILE = "post-index.manifest"

/** The directory of the encrypted DM history inside the data directory. */
internal const val DM_HISTORY_DIRECTORY = "dm-history"

/** The directory of the encrypted accepted-contacts file inside the data directory. */
internal const val DM_ACCEPTED_CONTACTS_DIRECTORY = "dm-accepted-contacts"

/**
 * Whether the accepted contacts are kept on disk (in every mode, including anonymity mode), the same default as the DM
 * history and the mail folders. A single place for a later operator setting; there is none yet.
 */
internal const val PERSIST_ACCEPTED_CONTACTS = true

/** The directory of the encrypted address book inside the data directory. */
internal const val ADDRESS_BOOK_DIRECTORY = "address-book"

/** The file of the address book inside [ADDRESS_BOOK_DIRECTORY]. */
internal const val ADDRESS_BOOK_FILE = "address-book.bin"

/**
 * Whether the local address book is kept on disk: in every mode, including anonymity mode, like the DM history, the
 * mail folders and the accepted contacts. A single place for a later operator setting; there is none yet.
 */
internal const val PERSIST_ADDRESS_BOOK = true

/** The directory of the encrypted mute and block list inside the data directory. */
internal const val BLOCK_LIST_DIRECTORY = "block-list"

/** The file of the mute and block list inside [BLOCK_LIST_DIRECTORY]. */
internal const val BLOCK_LIST_FILE = "block-list.bin"

/**
 * Whether the mute and block list is kept on disk: in every mode, including anonymity mode, like the address book. A
 * single place for a later operator setting; there is none yet.
 */
internal const val PERSIST_BLOCK_LIST = true

/** How long a self [PeerRecord]/prekey-bundle publish stays valid for. Since V0.9.15 [SelfRecordRepublisher]
 * re-publishes it (on address changes and well before this expires), so this is no longer the dialability limit of a
 * long-running session. */
internal const val DM_SELF_RECORD_TTL_SECONDS = 24L * 3600

/**
 * V0.8.7b default for [BrowserServer.start]'s `callMediaEngineFactory`: a [LazyCallMediaEngine] over
 * the real WebRTC engine when the native library loads, else `null` (calls then report "not
 * available" instead of crashing). Only [WebRtcCallMediaEngine.isNativeAvailable] runs at start-up;
 * the audio device is not touched until the first call.
 */
private fun defaultCallMediaEngine(): CallMediaEngine? =
    runCatching {
        if (WebRtcCallMediaEngine.isNativeAvailable()) {
            LazyCallMediaEngine { WebRtcCallMediaEngine.create() }
        } else {
            null
        }
    }.onFailure { logger.warn(it) { "call media engine unavailable - calls are disabled on this node" } }
        .getOrNull()

/**
 * Fallback DM **session**-store passphrase used ONLY when neither `LAPISNET_KEYSTORE_PASSPHRASE`
 * nor an interactive console is available (see [resolveKeystorePassphrase]) - mirrors
 * `BrowserMain.warningPassphraseProvider`'s identical "keep working headless, but loudly warn"
 * policy for identity-keystore encryption, applied here to [DmSessionManager]'s own
 * encryption-at-rest. A headless environment (this project's own CI/demo runs) must not
 * hard-fail DM wiring just because no real passphrase was configured.
 *
 * **[DmSessionManager.attach] has no "unencrypted" mode** - unlike [PrekeyStore] (see
 * [BrowserServer.start]'s `dmPrekeyPassphraseProvider`, which honestly returns `null` - the same
 * v1/unencrypted-but-migratable fallback [FileIdentityRepository]/`BrowserMain` use for the
 * identity keystore - rather than ever touching this placeholder), it always derives an
 * encryption key from whatever [CharArray] it is handed, so a concrete non-null passphrase is
 * unavoidable here when no real one is configured. This is a narrower, already-accepted
 * V0.8.6b trade-off, not something this function's caller can route around the way it can for
 * [PrekeyStore].
 *
 * **A fresh [CharArray] on every call, never a shared instance.** [DmSessionManager.attach] zeroes
 * the passphrase [CharArray] it is handed the instant it is done with it (see its own doc comment
 * - "a caller must not reuse this CharArray after calling attach()") - reusing a single top-level
 * `val` across more than one call would read back as all-NUL bytes on the second and later calls,
 * silently deriving a different (and non-reproducible across process restarts) encryption key.
 */

private fun insecureDefaultDmPassphrase(): CharArray =
    "lapisnet-browser-dm-insecure-default-passphrase"
        .toCharArray()

/**
 * The Minimal-Browser MVP's process wiring: a real [LapisNode] (identity, libp2p host, GossipSub,
 * Nabu storage, Veritas/Virtus/post gossip) plus an embedded, LOOPBACK-ONLY Ktor HTTP server
 * serving [installBrowserApi]'s JSON routes and the static UI, all inside the same JVM process.
 * Mirrors [net.lapisphilosophorum.lapisnet.cli.LapisNetCli]'s node/gossip lifecycle wiring pattern
 * ([LapisNode.create] -> `start()` -> [NabuStorage.attach] -> [GossipPubSub.attach] -> per-domain
 * gossip `attach()` calls) exactly - see [start]'s doc comment.
 *
 * **Binds `127.0.0.1` only, never `0.0.0.0`.** This process holds a real secp256k1 signing key
 * ([identity]) - the HTTP API must never be reachable from anything other than the local machine.
 * Treated as a hard security requirement throughout this module, not a configurable default.
 */
class BrowserServer private constructor(
    private val identity: DualKeyIdentity,
    private val node: LapisNode,
    private val storage: NabuStorage,
    private val pubsub: GossipPubSub,
    private val veritas: VeritasGossip,
    private val virtus: LtrGossip,
    private val karma: KarmaGossip,
    private val karmaAnchorCache: KarmaAnchorCache,
    private val posts: PostAnnouncementGossip,
    private val mailInbox: InboxGossip,
    private val mailFolderStores: MailFolderStores?,
    /** V0.8.6b - see [DmApiDependencies]'s own doc comment; owns [PeerDirectoryGossip]/
     * [PrekeyBundleGossip]/[MailboxGossip]/[DmSessionManager] teardown in [stop]. */
    private val peerDirectory: PeerDirectoryGossip,
    private val prekeyBundleGossip: PrekeyBundleGossip,
    /** `null` in anonymity mode: the own direct mailbox topic is deliberately NOT subscribed (wave V0.10.0-F1). */
    private val mailboxGossip: MailboxGossip?,
    private val dmSessionManager: DmSessionManager,
    private val dmPrekeyStore: PrekeyStore,
    /** The single, once-resolved DM prekey-store passphrase for this server's entire lifetime -
     * see the `dmPrekeyMasterPassphrase` local in [start] for the full reasoning on why this is
     * resolved exactly once rather than per file access. [dmPrekeyPassphraseProvider] there only
     * ever hands out `copyOf()` copies of this array to [PrekeyStore] (which zeroes each copy it
     * receives), so this master array is never mutated during normal operation - it is zeroed
     * exactly once, here in [stop], once no further prekey-store access can occur. `null` when no
     * real passphrase was ever configured (headless, no console) - nothing to zero in that case. */
    private val dmPrekeyMasterPassphrase: CharArray?,
    private val dmStore: DmStore,
    /** Keeps [dmStore] on disk (`dm-history/`); closed in [stop] after [dmSessionManager]. */
    private val dmHistory: EncryptedFileDmHistoryStore,
    private val callManager: CallManager?,
    private val callMediaEngine: CallMediaEngine?,
    private val callEventHub: CallEventHub?,
    private val callToken: CallSessionToken,
    /** V0.9.15 - owns every background job and the stop actions of the optional components (DHT fetcher, Madli,
     * auto-relay); stopped FIRST in [stop] because those jobs use storage and the DM manager. */
    private val supervisor: NodeServiceSupervisor,
    private val config: BrowserConfig,
    private val directoryDht: DirectoryDht?,
    private val dhtOutbox: DhtOutbox?,
    private val acceptance: BrowserAcceptance,
    private val autoRelaySelector: RelayAutoSelector?,
    private val madliGossip: MadliGossip?,
    private val relayReliabilityJob: NodeServiceSupervisor.PeriodicJob?,
    private val inboxDhtFetcher: InboxDhtFetcher?,
    private val selfRecordRepublisher: SelfRecordRepublisher,
    /** V0.10.0-E - `null` unless `anonymity=on`. Stopped by the supervisor, ahead of everything it depends on. */
    private val anonymityRuntime: AnonymityRuntime?,
    private val acceptedContacts: DmAcceptedContacts,
    private val acceptedContactsStore: EncryptedFileDmAcceptedContactsStore?,
    private val addressBook: AddressBookService,
    private val addressBookStore: EncryptedFileAddressBookStore?,
    private val blockList: BlockListService,
    private val blockListStore: EncryptedFileBlockListStore?,
    private val httpEngine: EmbeddedServer<NettyApplicationEngine, NettyApplicationEngine.Configuration>,
    /** The HTTP port actually bound, resolved after [httpEngine] started - may differ from the
     * `httpPort` passed to [start] when that was `0` (OS-assigned). */
    val boundPort: Int,
    /** Wave Q20 - `null` in anonymity mode or with `provide-post-bodies=false`. Closed by the supervisor. */
    private val postBodyProvider: BlockProvideScheduler? = null,
    private val postBodyProviderJob: NodeServiceSupervisor.PeriodicJob? = null,
    /** Wave Q21 - `null` unless `anonymity=on`: the download of attachments over circuits. */
    private val anonymousAttachments: AnonymousAttachmentFetcher? = null,
    /** Wave Q21 - `null` unless `anonymity=on`: this node's ATTACHMENT service. Closed by the supervisor. */
    private val attachmentServer: OnionAttachmentServer? = null,
    /** Rollback detection over the data directory; closed LAST in [stop], after every store has flushed. */
    private val integrity: RollbackWatermarkService,
) {
    internal val integrityForTesting: RollbackWatermarkService get() = integrity

    /** Test seam: the local address book. */
    internal val addressBookForTesting: AddressBookService get() = addressBook

    /** Test seam: the local mute and block list. */
    internal val blockListForTesting: BlockListService get() = blockList

    /** Test seam (wave Q21): `null` outside anonymity mode. */
    internal val anonymousAttachmentsForTesting: AnonymousAttachmentFetcher? get() = anonymousAttachments

    /** Test seam (wave Q21): `null` outside anonymity mode. */
    internal val attachmentServerForTesting: OnionAttachmentServer? get() = attachmentServer

    /** `null` iff post bodies are not announced (anonymity mode or `provide-post-bodies=false`). */
    internal val postBodyProviderForTesting: BlockProvideScheduler? get() = postBodyProvider

    /** Test seam (wave Q20): the post gossip of this server. */
    internal val postsForTesting: PostAnnouncementGossip get() = posts

    /** The supervisor job of [postBodyProviderForTesting]; `null` together with it. */
    internal val postBodyProviderJobForTesting: NodeServiceSupervisor.PeriodicJob? get() = postBodyProviderJob

    /** V0.8.7b - the URL that opens the call remote control, token in the fragment (never sent to a
     * server, never logged by one). Print it to the local console only; do not write it to log files. */
    val callRemoteControlUrl: String get() = "http://127.0.0.1:$boundPort/call.html#t=${callToken.hex}"

    /**
     * The start URL of the UI. The fragment carries the per-start API token (a fragment is never sent to a server and
     * never leaks through `Referer`); `auth.js` moves it into `sessionStorage` and removes it from the address bar. It
     * authorizes the WHOLE local API - print it to the console only, never to a logger.
     */
    val uiUrl: String get() = "http://127.0.0.1:$boundPort/#t=${callToken.hex}"

    /** `true` iff calls are wired (a usable media engine was available at start-up). */
    val callsAvailable: Boolean get() = callEventHub != null

    internal val callManagerForTesting: CallManager? get() = callManager

    internal val callEventHubForTesting: CallEventHub? get() = callEventHub

    internal val callTokenForTesting: CallSessionToken get() = callToken

    /** Test seam: the token of the whole local API - the same instance as [callTokenForTesting]. */
    internal val apiTokenForTesting: CallSessionToken get() = callToken

    internal val supervisorForTesting: NodeServiceSupervisor get() = supervisor

    /** `null` iff `dhtFallback` is off. */
    internal val directoryDhtForTesting: DirectoryDht? get() = directoryDht

    /** `null` iff `dhtFallback` is off - the outbox both [MailSender] and [DmSessionManager] were given. */
    internal val dhtOutboxForTesting: DhtOutbox? get() = dhtOutbox

    internal val acceptanceForTesting: BrowserAcceptance get() = acceptance
    internal val mailInboxForTesting: InboxGossip get() = mailInbox

    /** `null` if the mail folders are not persisted. */
    internal val mailInboxStoreForTesting: EncryptedFileMailFolderStore? get() = mailFolderStores?.inbox

    internal val mailSentStoreForTesting: EncryptedFileMailFolderStore? get() = mailFolderStores?.sent

    internal val autoRelaySelectorForTesting: RelayAutoSelector? get() = autoRelaySelector

    internal val madliGossipForTesting: MadliGossip? get() = madliGossip

    /** `null` unless `publishRelayReliability` is on. */
    internal val relayReliabilityJobForTesting: NodeServiceSupervisor.PeriodicJob? get() = relayReliabilityJob

    internal val inboxDhtFetcherForTesting: InboxDhtFetcher? get() = inboxDhtFetcher

    internal val mailboxGossipForTesting: MailboxGossip get() = checkNotNull(mailboxGossip)

    internal val mailboxGossipOrNullForTesting: MailboxGossip? get() = mailboxGossip

    internal val dmSessionManagerForTesting: DmSessionManager get() = dmSessionManager

    internal val selfRecordRepublisherForTesting: SelfRecordRepublisher get() = selfRecordRepublisher

    /** Mode, guard and circuit counts and the last error code; [AnonymityStatus.OFF] in normal mode. */
    fun anonymityStatus(): AnonymityStatus = anonymityRuntime?.status() ?: AnonymityStatus.OFF

    internal val anonymityRuntimeForTesting: AnonymityRuntime? get() = anonymityRuntime

    internal val configForTesting: BrowserConfig get() = config

    internal fun acceptedContactsForTesting() = acceptedContacts

    /** `null` if the accepted contacts are not persisted. */
    internal val acceptedContactsStoreForTesting: EncryptedFileDmAcceptedContactsStore? get() = acceptedContactsStore

    internal fun identityForTesting() = identity

    internal fun veritasForTesting() = veritas

    /** Test seam: whether the intake standing bound at start-up holds [payer] in good standing. */
    internal fun intakeStandingForTesting(payer: Secp256k1PublicKey): Boolean = virtus.intakeStandingOfForTesting(payer)

    /** Test seam only - exposes the underlying [LapisNode] so tests can read its [LapisNode.peerId]/
     * [LapisNode.listenAddresses] to build a direct-dial multiaddr (e.g. for
     * `POST /api/peers/connect`) without a real discovery mechanism, and exposes the underlying
     * [GossipPubSub] so tests can run [net.lapisphilosophorum.lapisnet.cli.LapisNetCli]'s
     * established warm-up-topic mesh-formation trick before relying on gossip propagation of real
     * content. Not part of the public API surface external callers should use. */
    internal val nodeForTesting: LapisNode get() = node

    /** See [nodeForTesting]'s doc comment. */
    internal val pubsubForTesting: GossipPubSub get() = pubsub

    /** Test seam only - see [nodeForTesting]'s doc comment. Lets a test (e.g. `DmXssRenderingTest`)
     * `put` a blob into this server's own [NabuStorage] directly - e.g. to mint a real [DmAttachmentRef]
     * whose `cid` actually resolves, without needing a second full [BrowserServer]/[LapisNode] just
     * to reach a `NabuStorage` instance. */
    internal val storageForTesting: NabuStorage get() = storage

    /** Test seam only - see [nodeForTesting]'s doc comment. Re-announces this node's
     * [PeerRecord]/prekey bundle on demand, mirroring [DmTestNode.publishSelf]'s own
     * repeat-until-converged pattern (`lapis-net-dm`'s test fixture) - needed because [start]'s
     * own one-shot publish (see [DM_SELF_RECORD_TTL_SECONDS]'s doc comment) happens BEFORE any
     * test has connected two [BrowserServer]s together, so GossipSub's mesh (GRAFT) has not
     * formed yet and that first publish is never replayed to a peer who joins later - exactly
     * [DmTestNode.publishSelf]'s own reasoning, restated here for the browser layer's first DM
     * two-node test. */
    internal fun republishSelfForDmTesting() {
        val notValidAfter = Instant.now().epochSecond + DM_SELF_RECORD_TTL_SECONDS
        peerDirectory.announce(
            PeerRecord.create(
                identity = identity,
                addresses = node.listenAddresses(),
                capabilities = setOf(PeerCapability.DM),
                sequenceNumber = Instant.now().toEpochMilli(),
                notValidAfterEpochSecond = notValidAfter,
            ),
        )
        prekeyBundleGossip.announce(dmPrekeyStore.publishBundle(identity, notValidAfter))
    }

    /** See [nodeForTesting]'s doc comment. */
    internal val peerDirectoryForDmTesting: PeerDirectoryGossip get() = peerDirectory

    /** See [nodeForTesting]'s doc comment. */
    internal val prekeyBundleGossipForDmTesting: PrekeyBundleGossip get() = prekeyBundleGossip

    /** Test seam only - see [nodeForTesting]'s doc comment. Lets a test (e.g. `DmXssRenderingTest`)
     * write a [net.lapisphilosophorum.lapisnet.dm.DmInboundMessage] directly into this server's
     * [DmStore] without a real two-node handshake/gossip round trip - mirrors
     * [MailXssRenderingTest]'s own reasoning for testing rendering against synchronously-populated
     * data rather than adding gossip-round-trip flakiness to a security regression test. */
    internal val dmStoreForTesting: DmStore get() = dmStore

    /**
     * Symmetric teardown, mirroring
     * [net.lapisphilosophorum.lapisnet.cli.LapisNetCli.runMultiNodeTrustPropagationDemo]'s
     * established ordering exactly: the HTTP engine and every gossip/storage layer are stopped in
     * the reverse order they were attached in [start].
     * [mailboxGossip]/[prekeyBundleGossip]/[peerDirectory]/[mailInbox]/[posts]/[karma]/[virtus]/
     * [veritas]/[pubsub]/[storage] are plain, unwrapped calls, since each of those is documented as
     * a genuine no-op (verified: their `stop()` implementations are literal no-ops or trivial
     * flag-sets - unlike [httpEngine]/[dmSessionManager], none of them owns a real socket or thread
     * pool). [httpEngine] (a real Netty socket + thread pool), [dmSessionManager] (owns Ratchet
     * sessions plus its own protocol handler, mailbox poller/redelivery scheduler, and
     * replenishment executor - see the `runCatching` call site's own comment) and [LapisNode.stop]
     * (which tears down the actual bound libp2p socket and event-loop threads) are each the one
     * call in their respective step that can genuinely throw, so all three are individually
     * wrapped in [runCatching] - [httpEngine]'s and [dmSessionManager]'s as the first two
     * statements in the outer `try` (still guaranteeing a throwing shutdown can never skip the
     * rest of teardown, since [runCatching] swallows the failure before execution reaches the next
     * statement), and [LapisNode.stop]'s in the outer `finally` block, so a failure in any earlier
     * step never leaks the underlying host/socket.
     *
     * The DM history writer ([dmHistory]) is closed right after [dmSessionManager], which writes the pending
     * conversations; the `finally` block repeats it (idempotent) so that a throw in between cannot skip it. The
     * accepted-contacts writer ([acceptedContactsStore]) is closed after every source of `accept()` has stopped. The mail
     * folder stores ([mailFolderStores]) are closed the same way after [mailInbox] has stopped.
     *
     * **[karma] does not own an Electrum connection to tear down here.** [KarmaAnchorCache]'s
     * lazily-established Electrum connection (if any was ever made) is a separate, known, documented
     * resource-lifecycle gap for this wave - see [KarmaAnchorCache]'s doc comment.
     * [karma].`stop()` itself is a plain GossipSub unsubscribe, exactly like
     * [virtus]/[veritas]/[posts].
     */
    fun stop() {
        try {
            // V0.9.15 - FIRST: the periodic jobs and the optional components (publisher, auto-relay, DHT fetcher,
            // Madli) use storage and the DM manager, which are torn down below. Bounded by per-component and
            // overall timeouts, never throws.
            // V0.10.0-G: in anonymity mode the CallManager must stop BEFORE the circuit-based DM transport is closed by
            // the supervisor, so no call signal is sent on a closed transport. stop() is idempotent.
            if (anonymityRuntime != null) runCatching { callManager?.stop() }
            runCatching { supervisor.stopAll() }
            runCatching { httpEngine.stop(HTTP_STOP_GRACE_PERIOD_MILLIS, HTTP_STOP_TIMEOUT_MILLIS) }
            // Calls ride on the DM layer: stop the CallManager first, then close the media engine
            // (never under live sessions - native double free, V0.8.7), then the DM manager below.
            // CallManager.stop() already closes the engine; LazyCallMediaEngine.close() is idempotent.
            runCatching { callManager?.stop() }
            runCatching { callMediaEngine?.close() }
            // V0.8.6b - reverse of the attach order in start(): dmSessionManager was attached
            // LAST (after mailInbox/mailSender/sentFolder), so it is stopped FIRST here, mirroring
            // every other layer's reverse-of-attach teardown in this method. Wrapped in runCatching
            // (unlike the plain-no-op calls below) because DmSessionManager.stop() is NOT a no-op -
            // it tears down Ratchet sessions and calls dmProtocol.stop()/mailboxPoller.stop()/
            // mailboxRedeliveryScheduler.stop()/replenishmentExecutor.shutdownNow(), any of which can
            // throw. Without this wrapper, a throw here would skip every subsequent teardown line
            // (mailboxGossip/prekeyBundleGossip/peerDirectory/.../storage), leaking their
            // subscriptions/handles - exactly the failure mode this method's own doc comment
            // describes for httpEngine/node.stop().
            runCatching { dmSessionManager.stop() }
            // HTTP and the DM manager are stopped, so nothing records any more: write what is still pending.
            runCatching { dmHistory.close() }
            mailboxGossip?.stop()
            prekeyBundleGossip.stop()
            peerDirectory.stop()
            mailInbox.stop()
            // HTTP, the supervisor's components and the subscription are stopped: write what is still pending.
            runCatching { mailFolderStores?.close() }
            // Every source of accept() (HTTP, calls, DM manager, mail sender) is stopped: write what is pending.
            runCatching { acceptedContactsStore?.close() }
            // HTTP is stopped, so no change is in flight; zeroes the key.
            runCatching { addressBookStore?.close() }
            runCatching { blockListStore?.close() }
            posts.stop()
            karma.stop()
            virtus.stop()
            veritas.stop()
            pubsub.stop()
            storage.stop()
        } finally {
            // Zeroed exactly once, here, now that no further dmPrekeyPassphraseProvider.get() call
            // can occur (dmSessionManager/mailboxGossip/prekeyBundleGossip/peerDirectory are all
            // already stopped above) - see [dmPrekeyMasterPassphrase]'s own doc comment.
            dmPrekeyMasterPassphrase?.fill('\u0000')
            // idempotent; a throw above must not skip the final write of the DM history
            runCatching { dmHistory.close() }
            runCatching { mailFolderStores?.close() }
            runCatching { acceptedContactsStore?.close() }
            runCatching { addressBookStore?.close() }
            runCatching { blockListStore?.close() }
            runCatching { node.stop() }
            // the final checkpoint: only now has everything been written
            runCatching { integrity.close() }
        }
    }

    companion object {
        /**
         * Builds and starts a full [BrowserServer]: a real [LapisNode] (identity, GossipSub, Nabu
         * storage, Veritas/Virtus/Karma/post gossip - in that attach order, mirroring
         * [net.lapisphilosophorum.lapisnet.cli.LapisNetCli]'s established wiring pattern exactly)
         * plus the embedded HTTP server. [httpHost] MUST stay `127.0.0.1` - see this class's doc
         * comment. [httpPort] `0` requests an OS-assigned port, read back via the returned
         * server's [boundPort]. [listenAddress] is the *libp2p* listen address (separate from
         * [httpHost]/[httpPort], which is the loopback-only HTTP admin bind) - defaults to loopback
         * with an OS-assigned port, matching [LapisNode.create]'s own default, so a node is not
         * reachable from other machines unless an operator explicitly configures otherwise (V0.4,
         * see [net.lapisphilosophorum.lapisnet.networking.BootstrapConfig.resolveListenAddress]).
         *
         * [KarmaAnchorCache] is built here over [karmaAnchorSource]. By default that is an
         * [ElectrumTimeAnchorSource] over the servers of [BrowserConfig.electrum], under the same transport
         * policy as the on-chain proof check; with no server, or in anonymity mode without SOCKS or the opt-in,
         * it gets an empty list and never connects. Constructing it does no network I/O.
         * [karmaAnchorSource] is overridable purely as a test seam (mirroring
         * [nodeForTesting]/[pubsubForTesting]'s established reasoning) - without a server,
         * every real `POST /api/karma` call fails with a clean 502 in any environment without a
         * configured, reachable Electrum server (see `BrowserApi`'s `/api/karma` route), which would
         * make a real end-to-end test of Karma vote propagation impossible without this override.
         */
        fun start(
            identity: DualKeyIdentity,
            httpHost: String = "127.0.0.1",
            httpPort: Int = DEFAULT_BROWSER_HTTP_PORT,
            bootstrapPeers: List<Multiaddr> = emptyList(),
            listenAddress: Multiaddr = Multiaddr("/ip4/127.0.0.1/tcp/0"),
            dataDirectory: Path,
            karmaAnchorSource: BitcoinTimeAnchorSource? = null,
            /** Test seam only - mirrors [karmaAnchorSource]'s established reasoning. Defaults to
             * [resolveKeystorePassphrase] (env var, else interactive console, else `null`), exactly
             * the real production behavior. Overriding this lets a test exercise the
             * `configuredDmPassphrase != null` production path deterministically - across a real
             * stop()/start() restart - WITHOUT depending on `LAPISNET_KEYSTORE_PASSPHRASE` actually
             * being set in the test process's environment (see `BrowserServerRestartTest`'s restart
             * test using this). Called potentially many times per [start] (PrekeyStore invokes the
             * provider built over this on every exclusive file access), so an override must return
             * an independent, fresh [CharArray] copy on every call, never the same shared instance -
             * both [PrekeyStore] and [DmSessionManager] zero the array they are handed once done
             * with it.
             */
            dmKeystorePassphraseSource: () -> CharArray? = ::resolveKeystorePassphrase,
            /** V0.8.7b - source of the call media engine; may return `null` (calls disabled). Pass
             * `null` to skip call wiring entirely. */
            callMediaEngineFactory: (() -> CallMediaEngine?)? = ::defaultCallMediaEngine,
            callConfig: CallConfig = CallConfig(),
            callToken: CallSessionToken = CallSessionToken.generate(),
            callHeartbeatInterval: Duration = 15.seconds,
            /** Test seam: replaces the [CallManager]-backed remote (e.g. with a fake). */
            callRemoteOverride: CallRemote? = null,
            /** V0.9.15 - the operator's wiring and acceptance configuration, see [BrowserConfig.load]. The default
             * is the pre-0.9.15 behavior plus the library defaults (DHT fallback on, everything else off). */
            config: BrowserConfig = BrowserConfig.DEFAULT,
            /** Test seam: the library throttles (publish/discovery/resolve intervals) are never overridden in production. */
            directoryDhtLimits: DirectoryDhtLimits = DirectoryDhtLimits(),
            /** Test seam: interval of the DHT maintenance job (`discoverInbox`/`refreshStale`/`catchUp`). */
            dhtMaintenanceInterval: Duration = 60.seconds,
            /** Test seam: first DHT maintenance run, never earlier than the mesh needs to form (attach before connect). */
            dhtMaintenanceInitialDelay: Duration = 5.seconds,
            /** Test seam: runs before each DHT maintenance pass (e.g. to block it and prove a prompt stop). */
            dhtMaintenanceHook: (() -> Unit)? = null,
            /** Test seam: how often [SelfRecordRepublisher] looks for changed addresses. */
            selfRecordCheckInterval: Duration = 30.seconds,
            /** Test seam: a high value keeps gossip redelivery from masking the DHT path in tests. */
            mailboxRedeliverIntervalSeconds: Long = MailboxRedeliveryScheduler.DEFAULT_REDELIVER_INTERVAL_SECONDS,
            /** Test seam: how often the mailbox poller fetches the blobs of pending pointers. */
            mailboxPollIntervalSeconds: Long = MailboxPoller.DEFAULT_POLL_INTERVAL_SECONDS,
            /** Test seam: how often the acceptance check is rebuilt after a trust graph change. */
            acceptanceRefreshInterval: Duration = 60.seconds,
            /** Test seam: tests need `allowNonPublicCandidateAddresses = true` (loopback relays); production never sets it. */
            autoRelayConfig: AutoRelayConfig = AutoRelayConfig(),
            /** Test seam: replaces the Karma-per-identity adapter. */
            karmaLookupOverride: KarmaScoreLookup? = null,
            /** Test seam: replaces the verification state of foreign Karma anchors (e.g. everything verified). */
            karmaAnchorStatusOverride: KarmaAnchorStatusProvider? = null,
            /**
             * Test seam: replaces the peer-directory network locator of the path selection (loopback relays have no
             * public address). Must return a `RelayNetworkLocator`; typed `Any` so that the experimental onion type does
             * not leak into every caller of this function.
             */
            anonymityLocator: ((PeerDirectoryGossip) -> Any)? = null,
            /** Test seam (wave Q20): limits of the post body provide scheduler; production keeps the defaults. */
            postBodyProvideConfig: BlockProvideConfig = BlockProvideConfig(),
            /** Test seam: see [PERSIST_MAIL_FOLDERS]. */
            persistMailFolders: Boolean = PERSIST_MAIL_FOLDERS,
            /** Test seam: see [PERSIST_ACCEPTED_CONTACTS]. */
            persistAcceptedContacts: Boolean = PERSIST_ACCEPTED_CONTACTS,
            /** Test seam: see [PERSIST_ADDRESS_BOOK]. */
            persistAddressBook: Boolean = PERSIST_ADDRESS_BOOK,
            /** Test seam: see [PERSIST_BLOCK_LIST]. */
            persistBlockList: Boolean = PERSIST_BLOCK_LIST,
            /** Test seam: the wall clock of the DM history retention, in epoch seconds. */
            dmHistoryWallClock: () -> Long = {
                java.time.Instant
                    .now()
                    .epochSecond
            },
            /** Test seam: the monotonic clock of the DM history retention, in nanoseconds. */
            dmHistoryMonoClock: () -> Long = System::nanoTime,
        ): BrowserServer {
            require(httpHost == "127.0.0.1") {
                "BrowserServer must bind 127.0.0.1 only - refusing to start on '$httpHost' " +
                    "(this process holds a real signing key and must never be network-reachable)"
            }

            // V0.9.4 - rollback guard: everything from LapisNode.create() through the final
            // `return BrowserServer(...)` below can throw (a Netty port conflict, a keystore
            // decryption failure via the passphrase providers above, ...). Without this guard a
            // throw here would leak whatever was already attached (libp2p host, Nabu file
            // handles, GossipSub subscriptions, DmSessionManager coroutines/scheduler) - fatal
            // under a crash-looping supervisor (systemd Restart=always, Docker
            // restart: unless-stopped), which would keep leaking sockets/handles every restart
            // until the process fails on an unrelated resource-exhaustion error instead of the
            // real cause. cleanupOnFailure records one rollback action immediately after each
            // resource is successfully attached/started, and on any exception they are all run,
            // in reverse (most-recently-attached first), before the exception is rethrown - the
            // same reverse-of-attach-order contract this class's own stop() documents for the
            // ordinary (non-failure) shutdown path.
            val cleanupOnFailure = mutableListOf<() -> Unit>()
            // Local-API hardening: the data directory (and everything already in it) is owner-only before any store
            // opens. Counters only in the log, never a path.
            hardenDataDirectory(dataDirectory)
            // Rollback detection: compares BEFORE any store opens, because loading a store can rewrite files.
            val integrity = RollbackWatermarkService(dataDirectory, identity)
            // first entry = last rollback action: the final checkpoint follows every store's close
            cleanupOnFailure += { integrity.close() }
            integrity.checkBeforeOpen()
            try {
                // V0.10.0-J1a: effective values (anonymity mode switches DHT, auto-relay and publishing off)
                val wiring = config.wiring.effective()
                // V0.10.0-J1b: in anonymity mode bootstrap addresses must name their peer id (start refused otherwise)
                wiring.validateBootstrapPeers(bootstrapPeers)
                val confinement = wiring.connectionConfinement()
                val node =
                    LapisNode.create(
                        identity,
                        listenAddress,
                        relayConfig = wiring.relayConfig(RelayConfig.CLIENT_ONLY.copy(autoRelay = autoRelayConfig)),
                        holePunchConfig = wiring.holePunchConfig(),
                        // V0.10.0-J1a: per-run transport key and no mDNS in anonymity mode
                        transportKey = wiring.transportKeyPolicy(),
                        mdnsEnabled = wiring.mdnsEnabled(),
                        // V0.10.0-J1b: no listener, dials only to the guards (and bootstrap peers while needed)
                        confinement = confinement,
                    )
                // V0.10.0-J1b: a confined node's bootstrap peers are dialled by the anonymity controller
                node.start(bootstrapPeers = if (confinement != null) emptyList() else bootstrapPeers)
                cleanupOnFailure += { runCatching { node.stop() } }
                if (wiring.dhtFallback) {
                    logger.info {
                        "DHT fallback active: DHT lookups for inbox, prekeys and directory reveal query timing and " +
                            "key interest to DHT peers - disable with --dht-fallback=false"
                    }
                }
                if (wiring.declaredPrivateWithoutAutoRelay) {
                    logger.info {
                        "reachability=private declared but auto-relay is off: no relay reservations will be made " +
                            "(set --auto-relay=true to enable them)"
                    }
                }

                val anonymousNode = wiring.anonymity == AnonymityMode.ON
                // V0.10.0-J1a: in anonymity mode the node neither serves the DHT and content nor queries them directly;
                // V0.10.0-J2: its misses go through circuits to LOOKUP relays (the source is bound after the runtime runs)
                val remoteContent = if (anonymousNode) DeferredRemoteContentSource() else null
                // Wave Q18-E: only in anonymity mode the IPNS high-water marks are persisted (encrypted, next to the
                // guard state); the storage owns the store and closes it in stop().
                val ipnsHighWater =
                    if (anonymousNode) {
                        EncryptedFileIpnsHighWaterStore(
                            dataDirectory.resolve("onion").resolve(IPNS_HIGH_WATER_FILE),
                            identity,
                        )
                    } else {
                        null
                    }
                val storage =
                    try {
                        NabuStorage.attach(
                            node,
                            dataDirectory,
                            networkMode =
                                if (anonymousNode) StorageNetworkMode.LOCAL_ONLY else StorageNetworkMode.NETWORK,
                            remote = remoteContent,
                            ipnsHighWaterStore = ipnsHighWater,
                            atRestIdentity = identity,
                        )
                    } catch (e: Throwable) {
                        ipnsHighWater?.close()
                        throw e
                    }
                cleanupOnFailure += { runCatching { storage.stop() } }
                // GossipPubSub must attach before any LapisNode.connect() call - see
                // GossipPubSub.attach's doc comment. BrowserServer.start() never calls connect()
                // itself (that happens later, via POST /api/peers/connect), so this ordering
                // constraint is satisfied by construction, not by caller discipline.
                val pubsub = GossipPubSub.attach(node, if (anonymousNode) GossipAnonymityPolicy() else null)
                cleanupOnFailure += { runCatching { pubsub.stop() } }
                val veritas = VeritasGossip.attach(pubsub, storage, dataDirectory.resolve(VERITAS_INDEX_FILE))
                cleanupOnFailure += { runCatching { veritas.stop() } }
                val electrum = config.electrum
                val electrumMode =
                    ElectrumTransportPolicy.resolveMode(
                        electrum.servers,
                        electrum.socksProxy,
                        anonymousNode,
                        electrum.allowClearnetInAnonymity,
                    )
                if (electrumMode == ElectrumMode.NONE) {
                    logger.info {
                        "no Electrum server configured: on-chain LTR boosts are not checked and do not count"
                    }
                } else if (electrumMode == ElectrumMode.BLOCKED_BY_ANONYMITY) {
                    logger.info {
                        "anonymity mode: no direct Electrum connection, on-chain LTR boosts are not checked " +
                            "(use --electrum-socks-proxy)"
                    }
                }
                if (electrum.servers.isNotEmpty()) {
                    val tls = electrum.servers.count { it.transport == ElectrumTransport.SSL }
                    logger.info { "Electrum servers: $tls over TLS, ${electrum.servers.size - tls} over plain TCP" }
                    if (electrum.socksProxy != null &&
                        electrum.servers.any { it.transport == ElectrumTransport.TCP && !it.isOnion }
                    ) {
                        logger.warn {
                            "plain TCP Electrum server(s) through SOCKS: the proxy exit can read and alter " +
                                "the traffic (use ssl:// or a .onion address)"
                        }
                    }
                }
                val chainVerifier =
                    OnChainProofVerifier.create(
                        electrum.servers,
                        electrum.socksProxy,
                        anonymousNode,
                        electrum.allowClearnetInAnonymity,
                        dataDirectory.resolve(LTR_CHAIN_VERIFICATION_FILE),
                    )
                cleanupOnFailure += { runCatching { chainVerifier.close() } }
                val virtus =
                    LtrGossip.attach(
                        pubsub,
                        storage,
                        dataDirectory.resolve(LTR_INDEX_FILE),
                        chainVerifier,
                        chainVerifier::enqueue,
                    )
                cleanupOnFailure += { runCatching { virtus.stop() } }
                chainVerifier.start { virtus.allOnChainRecords() }
                // Foreign Karma only counts once its time anchor is checked against Bitcoin block headers by at
                // least two distinct servers; the verifier is created first so the gossip can hand it every vote.
                val karmaVerifier =
                    KarmaAnchorVerifier.create(
                        electrum.servers,
                        electrum.socksProxy,
                        anonymousNode,
                        electrum.allowClearnetInAnonymity,
                        dataDirectory.resolve(KARMA_ANCHOR_STATE_FILE),
                    )
                cleanupOnFailure += { runCatching { karmaVerifier.close() } }
                val karmaStatus: KarmaAnchorStatusProvider = karmaAnchorStatusOverride ?: karmaVerifier
                val karma =
                    KarmaGossip.attach(
                        pubsub,
                        storage,
                        dataDirectory.resolve(KARMA_INDEX_FILE),
                        karmaVerifier::enqueue,
                    )
                cleanupOnFailure += { runCatching { karma.stop() } }
                karmaVerifier.start { karma.allAnchoredVotes() }
                if (electrumMode == ElectrumMode.NONE || electrumMode == ElectrumMode.BLOCKED_BY_ANONYMITY) {
                    logger.info { "Karma anchors cannot be checked in this Electrum mode: foreign Karma counts as 0" }
                } else if (karmaVerifier.snapshot().serverCount < 2) {
                    logger.info {
                        "only one distinct Electrum server: Karma needs a second one and counts as 0 until then"
                    }
                }
                // Wave Q20: announce the newest post bodies this node holds (own and gossiped alike) in the DHT. Never in
                // anonymity mode (wiring.effective() and anonymousNode both say so): no object, no job.
                val postBodyProvider =
                    if (!anonymousNode && wiring.providePostBodies) {
                        BlockProvideScheduler(storage.asProvideTarget(), postBodyProvideConfig)
                    } else {
                        null
                    }
                cleanupOnFailure += { runCatching { postBodyProvider?.close() } }
                val posts =
                    PostAnnouncementGossip.attach(
                        pubsub,
                        storage,
                        dataDirectory.resolve(POST_INDEX_FILE),
                        postBodyProvider?.let { p ->
                            { cid -> p.track(cid) }
                        },
                    )
                cleanupOnFailure += { runCatching { posts.stop() } }
                val anchorSource =
                    karmaAnchorSource ?: run {
                        val usable = electrumMode == ElectrumMode.CLEARNET || electrumMode == ElectrumMode.SOCKS
                        // one client per distinct server (the own tip is the lowest of them, minus a margin)
                        ElectrumTimeAnchorSource(
                            servers = if (usable) electrum.servers else emptyList(),
                            socks = electrum.socksProxy,
                        )
                    }
                if (karmaAnchorSource == null) {
                    cleanupOnFailure += { runCatching { (anchorSource as? AutoCloseable)?.close() } }
                }
                val karmaAnchorCache = KarmaAnchorCache(anchorSource, karmaVerifier)
                // the data age anchor uses the same source, and only where Electrum connections are allowed at all
                when (electrumMode) {
                    ElectrumMode.CLEARNET, ElectrumMode.SOCKS ->
                        integrity.attachTipSource(ChainTipSource { anchorSource.currentChainTipHeight() })
                    ElectrumMode.BLOCKED_BY_ANONYMITY ->
                        integrity.attachTipSource(null, AnchorState.BLOCKED_BY_ANONYMITY)
                    ElectrumMode.NONE -> integrity.attachTipSource(null)
                }
                // V0.9.3 - InboxGossip.attach subscribes this identity's own inbox topic immediately,
                // same "attach = subscribe now" contract as veritas/virtus/karma/posts above.
                // MailSender/SentFolder are plain, resource-free objects - constructed here purely so
                // every BrowserServer has its own instance, never shared across servers in a
                // multi-node test.
                // Created BEFORE mailInbox and mailboxGossip (V0.9.17: the mail check must exist before InboxGossip subscribes,
                // otherwise there is a window without a filter; updateAcceptanceCheck afterwards is no substitute): the acceptance check's isAcceptedContact needs it (and the
                // accept button and outbound sends mark contacts in the same instance).
                val dmAcceptedContacts = DmAcceptedContacts()
                // Restored here, BEFORE BrowserAcceptance, InboxGossip, MailboxGossip and DmSessionManager exist, i.e.
                // before the first inbound mail or DM is classified. Restored contacts bypass the gates, so the only
                // source is this node's own authenticated file.
                val acceptedContactsStore =
                    if (persistAcceptedContacts) {
                        EncryptedFileDmAcceptedContactsStore.openAndRestore(
                            dataDirectory.resolve(DM_ACCEPTED_CONTACTS_DIRECTORY),
                            identity,
                            dmAcceptedContacts,
                        )
                    } else {
                        null
                    }
                cleanupOnFailure += { runCatching { acceptedContactsStore?.close() } }
                // The local petnames; read after checkBeforeOpen like every store, never sent anywhere.
                val addressBookStore =
                    if (persistAddressBook) {
                        EncryptedFileAddressBookStore(dataDirectory.resolve(ADDRESS_BOOK_DIRECTORY), identity)
                    } else {
                        null
                    }
                cleanupOnFailure += { runCatching { addressBookStore?.close() } }
                val addressBook = AddressBookService(identity.secp256k1KeyPair.publicKey, addressBookStore)
                // The mute and block list, read BEFORE anything that receives (inbox, mailbox, DM manager, calls)
                // exists, so that there is no window in which a blocked key gets through.
                val blockListStore =
                    if (persistBlockList) {
                        EncryptedFileBlockListStore(dataDirectory.resolve(BLOCK_LIST_DIRECTORY), identity)
                    } else {
                        null
                    }
                cleanupOnFailure += { runCatching { blockListStore?.close() } }
                val blockList = BlockListService(identity.secp256k1KeyPair.publicKey, blockListStore)
                val karmaLookupFactory: (TrustGraph) -> KarmaScoreLookup = { graph ->
                    karmaLookupOverride
                        ?: PostKarmaScoreLookup(
                            posts,
                            karma,
                            graph,
                            identity.secp256k1KeyPair.publicKey,
                            karmaStatus,
                        )
                }
                // Reserved share of the on-chain LTR gossip intake: only payers with positive verified Karma at this
                // node may use it. Bound here because it needs the Karma and post gossip, which come after the LTR
                // gossip subscribes; until now nobody has standing (fail closed).
                virtus.bindIntakeStanding(
                    LtrIntakeStanding(identity.secp256k1KeyPair.publicKey, veritas, karmaLookupFactory),
                )
                // The ONE acceptance instance: handed to MailboxGossip (offline pre-check, gossip AND DHT path)
                // and to DmSessionManager (post-decrypt classification, also what makes calls "blocked").
                val acceptance =
                    BrowserAcceptance(
                        settings = config.acceptance,
                        mailSettings = config.mailAcceptance,
                        localIdentity = identity.secp256k1KeyPair.publicKey,
                        veritas = veritas,
                        karmaLookupFactory = karmaLookupFactory,
                        acceptedContacts = dmAcceptedContacts,
                    )
                val acceptanceChecks = acceptance.buildChecks()
                val acceptanceCheck = acceptanceChecks.dm
                // Anonymity mode (wave V0.10.0-F2): mail is neither published to a per-recipient topic nor announced
                // in the DHT, so the inbox does not subscribe, the sender gets no outbox and no DHT fetcher exists.
                val anonymousMail = wiring.anonymity == AnonymityMode.ON
                // Mail folders on disk: the inbox is restored inside attach, BEFORE it subscribes. Registered for
                // rollback first, so that it is closed after the inbox has stopped.
                val mailFolderStores =
                    if (persistMailFolders) MailFolderStores(dataDirectory, identity.secp256k1KeyPair) else null
                cleanupOnFailure += { runCatching { mailFolderStores?.close() } }
                val restoreInbox = mailFolderStores?.let { stores -> stores::restoreInbox }
                // counted per delivery attempt (gossip and DHT count twice, like the other mail blocks)
                val senderRefusal =
                    MailSenderRefusal { sender ->
                        val refused = blockList.isBlocked(sender)
                        if (refused) {
                            blockList.recordRefusedMail()
                            acceptance.mailBlocks.record(MailBlockReason.BLOCK_LIST)
                        }
                        refused
                    }
                val mailInbox =
                    if (anonymousMail) {
                        InboxGossip.attachAnonymous(
                            pubsub,
                            storage,
                            identity.secp256k1KeyPair.publicKey,
                            acceptanceChecks.mail,
                            senderRefusal,
                            restoreInbox,
                        )
                    } else {
                        InboxGossip.attach(
                            pubsub,
                            storage,
                            identity.secp256k1KeyPair.publicKey,
                            acceptanceChecks.mail,
                            senderRefusal,
                            restoreInbox,
                        )
                    }
                cleanupOnFailure += { runCatching { mailInbox.stop() } }
                // V0.9.15 - the outbox through which mail and DM pointers reach the DHT (no outbox = gossip only).
                val dhtOutbox = if (wiring.dhtFallback) DhtOutbox() else null
                val mailSender =
                    MailSender(
                        pubsub,
                        storage,
                        outbox = if (anonymousMail) null else dhtOutbox,
                        anonymous = anonymousMail,
                    )
                val sentFolder = SentFolder()
                // restored BEFORE HTTP starts
                mailFolderStores?.restoreSent(sentFolder)

                // V0.8.6b - DM browser wiring. Mirrors DmTestNode/buildDmTestNode's established
                // attach order exactly (peerDirectory -> prekeyBundleGossip -> mailboxGossip ->
                // prekeyStore -> DmSessionManager.attach), the first production (non-test) call site
                // for any of this.
                val peerDirectory = PeerDirectoryGossip.attach(pubsub, storage)
                cleanupOnFailure += { runCatching { peerDirectory.stop() } }
                val prekeyBundleGossip = PrekeyBundleGossip.attach(pubsub, storage)
                cleanupOnFailure += { runCatching { prekeyBundleGossip.stop() } }
                val ownPublicKey = identity.secp256k1KeyPair.publicKey
                // Anonymity mode (wave V0.10.0-F1): subscribing to the own mailbox topic would tie identity and IP
                // together for every gossip neighbour, so it does not exist; offline items arrive on the shared topic.
                val anonymousDm = wiring.anonymity == AnonymityMode.ON
                val mailboxGossip =
                    if (anonymousDm) null else MailboxGossip.attach(pubsub, storage, ownPublicKey, acceptanceCheck)
                cleanupOnFailure += { runCatching { mailboxGossip?.stop() } }
                // Resolved EXACTLY ONCE per start() call - not once per PrekeyStore file access. A
                // prior revision of this code re-resolved via dmKeystorePassphraseSource() on every
                // single provider.get() call, on the theory that a captured-then-zeroed local was
                // the only danger to guard against. That is unsafe: resolveKeystorePassphrase() is
                // NOT idempotent when LAPISNET_KEYSTORE_PASSPHRASE is unset - with an attached
                // console it calls System.console().readPassword() again on every invocation, and
                // on EOF/a detached console it returns null. Re-resolving per call therefore risked
                // (a) a LATER call returning null while an EARLIER one returned the real passphrase,
                // silently downgrading an already-v2-encrypted prekey store to plaintext v1 the next
                // time persistAtomically ran (see its `if (passphrase != null) encodeEncrypted else
                // encode` branch below), (b) the same later-null case inside
                // withExclusiveFileAccess throwing KeystoreDecryptionException and hard-aborting
                // start()/a runtime prekey operation while the exclusive OS file lock was held
                // (self-DoS for every other prekey operation), and (c) an interactive operator being
                // prompted many times per start() (plus twice more per consumeOneTimePrekey at
                // runtime) with every prompt a chance to type a DIFFERENT passphrase than the one
                // the store was actually encrypted with, silently re-encrypting it and permanently
                // locking the operator out on the next start(). Resolving once here and handing out
                // `copyOf()` copies below avoids all of that while still avoiding the ORIGINAL
                // zeroed-shared-array bug this was meant to fix: PrekeyStore/DmSessionManager only
                // ever zero the copy they were handed, never this master, and this master itself is
                // zeroed exactly once, in [stop] (see [dmPrekeyMasterPassphrase]'s doc comment
                // there).
                val dmPrekeyMasterPassphrase = dmKeystorePassphraseSource()
                // Zeroed on a rollback too, not just on a successful stop() - without this, a
                // failure anywhere between here and the final `return BrowserServer(...)` (Netty
                // port conflict, a later step throwing, ...) would leak this master passphrase for
                // the remainder of the JVM process's lifetime instead of it ever being zeroed.
                cleanupOnFailure += { dmPrekeyMasterPassphrase?.fill('\u0000') }
                if (dmPrekeyMasterPassphrase == null) {
                    logger.warn {
                        "no keystore passphrase available for the DM prekey/session stores (set " +
                            "LAPISNET_KEYSTORE_PASSPHRASE, or run with an interactive console) - " +
                            "DM prekeys will be stored UNENCRYPTED on disk (legacy v1 keystore " +
                            "format, protected only by POSIX file permissions, exactly like " +
                            "BrowserMain's identity-keystore fallback) and DM sessions will be " +
                            "encrypted at rest under a fixed, publicly-known placeholder " +
                            "passphrase instead of a real secret"
                    }
                }
                // Hands PrekeyStore an INDEPENDENT copy on every get(), never the master array
                // itself. PrekeyStore zeroes whatever CharArray its provider returns the instant it
                // is done with it (see withExclusiveFileAccess/persistAtomically below) - handing it
                // dmPrekeyMasterPassphrase directly would leave the master all-NUL after the very
                // first file access, permanently breaking decryption of a store that was correctly
                // encrypted with the real passphrase at creation/open time. `null` here (when
                // dmPrekeyMasterPassphrase is null) is honest, not a lie-then-placeholder: PrekeyStore
                // treats a null-returning provider exactly like FileIdentityRepository does for the
                // identity keystore - v1, unencrypted, POSIX-permission-only, and auto-migrated to v2
                // the moment a real passphrase shows up (see PrekeyStore.open's own doc comment).
                val dmPrekeyPassphraseProvider =
                    PassphraseProvider { dmPrekeyMasterPassphrase?.copyOf() }
                // Open-first: PrekeyStore.create refuses to overwrite an existing file (a silent
                // overwrite would destroy one-time-prekey consumption tombstones and re-enable reuse),
                // so every BrowserServer.start() call after the very first one on the same
                // dataDirectory MUST go through open(), never unconditionally through create() - see
                // PrekeyStore.create's own doc comment for the `check(!file.exists())` this would
                // otherwise trip on a second process start.
                val prekeyStoreDirectory = dataDirectory.resolve("dm-prekeystore")
                val prekeyStore =
                    PrekeyStore.open(prekeyStoreDirectory, passphraseProvider = dmPrekeyPassphraseProvider)
                        ?: PrekeyStore.create(
                            prekeyStoreDirectory,
                            identity,
                            passphraseProvider = dmPrekeyPassphraseProvider,
                        )
                // Another independent copy for the DM session store, which - unlike PrekeyStore -
                // has no unencrypted mode and therefore still needs insecureDefaultDmPassphrase()'s
                // placeholder when no real passphrase is configured (see that function's own doc
                // comment for why this is a narrower, separately-accepted trade-off). Must be a copy,
                // not dmPrekeyMasterPassphrase itself: DmSessionManager.attach zeroes the exact
                // CharArray instance it is handed once during attach() (see its own doc comment),
                // which would zero the master here too if passed directly.
                val dmPassphrase = dmPrekeyMasterPassphrase?.copyOf() ?: insecureDefaultDmPassphrase()
                val dmStore = DmStore()
                // restored BEFORE the inbound listener is attached and before HTTP starts
                val dmHistory =
                    EncryptedFileDmHistoryStore.openAndRestore(
                        dataDirectory.resolve(DM_HISTORY_DIRECTORY),
                        identity,
                        dmStore,
                        config.dmHistory.retention,
                        // no anchor without Electrum, in particular none in anonymity mode unless allowed
                        when (electrumMode) {
                            ElectrumMode.CLEARNET, ElectrumMode.SOCKS ->
                                DmHistoryTimeAnchor { anchorSource.currentChainTipEpochSecond() }
                            ElectrumMode.BLOCKED_BY_ANONYMITY, ElectrumMode.NONE -> null
                        },
                        dmHistoryWallClock,
                        dmHistoryMonoClock,
                    )
                cleanupOnFailure += { runCatching { dmHistory.close() } }
                val dmSessionManager =
                    DmSessionManager.attach(
                        identity,
                        prekeyStore,
                        node,
                        peerDirectory,
                        prekeyBundleGossip,
                        mailboxGossip,
                        storage,
                        pubsub,
                        dataDirectory.resolve("dm-sessions"),
                        dmPassphrase,
                        // acceptedContacts wired so an outbound send (DmApi.kt's `POST /api/dm/{peerHex}`)
                        // marks the recipient accepted - see DmAcceptedContacts's own doc comment for
                        // "this node itself sent that peer a message" being one of the two ways a peer
                        // becomes accepted.
                        mailboxRedeliverIntervalSeconds = mailboxRedeliverIntervalSeconds,
                        mailboxPollIntervalSeconds = mailboxPollIntervalSeconds,
                        // V0.9.15: the SAME DmAcceptanceCheck instance as MailboxGossip above (null while no gate is on).
                        acceptance = acceptanceCheck,
                        acceptedContacts = dmAcceptedContacts,
                        dhtOutbox = if (anonymousDm) null else dhtOutbox,
                        anonymous = anonymousDm,
                    )
                cleanupOnFailure += { runCatching { dmSessionManager.stop() } }
                // A blocked sender's message was decrypted (the ratchet moves on, so the session stays usable after an
                // unblock) and is dropped here: never stored, never shown.
                dmSessionManager.addInboundListener { message ->
                    if (blockList.isBlocked(message.sender)) {
                        blockList.recordRefusedDm()
                    } else {
                        dmStore.recordInbound(message)
                    }
                }
                // V0.9.15 - everything with a lifetime of its own hangs off ONE supervisor, so a stop (or a failed
                // start) leaves no thread behind. Registered first, so the rollback stops it LAST of the
                // supervised parts but BEFORE the earlier-attached layers they depend on (reverse attach order).
                val supervisor = NodeServiceSupervisor("lapis-browser")
                // stopped by the supervisor, ahead of the storage
                supervisor.register("chain-verifier") { chainVerifier.close() }
                supervisor.register("karma-verifier") { karmaVerifier.close() }
                if (karmaAnchorSource == null) {
                    supervisor.register("karma-anchor") { (anchorSource as? AutoCloseable)?.close() }
                }
                cleanupOnFailure += { supervisor.stopAll() }

                // DHT fallback (default on). Order matters: the DHT is attached over the already attached
                // directory gossips; both outbox consumers are registered BEFORE the first resolve can dispatch.
                var directoryDht: DirectoryDht? = null
                var inboxDhtFetcher: InboxDhtFetcher? = null
                if (wiring.dhtFallback) {
                    val dht =
                        DirectoryDht.attach(
                            storage,
                            peerDirectory,
                            prekeyBundleGossip,
                            directoryDhtLimits,
                            localIdentity = ownPublicKey,
                            outbox = dhtOutbox,
                        )
                    directoryDht = dht
                    // DirectoryDht has no stop of its own: this entry only documents the position in the
                    // (reverse-start) stop order. The ONE DM-pointer entrance of the DHT path is
                    // mailboxGossip.dhtConsumer(), i.e. the very same acceptance as the gossip validator;
                    // registerOutboxConsumer rejects a second registration, so there is no other way in.
                    supervisor.register("directory-dht") { logger.debug { "directory DHT detached" } }
                    // no direct mailbox pointers exist in anonymity mode, hence no consumer for them
                    mailboxGossip?.let {
                        dht.registerOutboxConsumer(
                            OutboxEntryKind.DM_MAILBOX_POINTER,
                            it.dhtConsumer(),
                        )
                    }
                    // Anonymity mode: the fetcher would pull envelope and body from the sender over Nabu/Bitswap, which
                    // dials the sender; no mail pointer exists in this mode, so there is nothing to fetch either.
                    if (!anonymousMail) {
                        val fetcher = InboxDhtFetcher.attach(mailInbox, storage, peerDirectory, dht, ownPublicKey)
                        inboxDhtFetcher = fetcher
                        supervisor.register("inbox-dht-fetcher") { fetcher.stop() }
                    }
                    supervisor.launchPeriodic(
                        "dht-maintenance",
                        interval = dhtMaintenanceInterval,
                        jitter = (dhtMaintenanceInterval.inWholeMilliseconds / 6).milliseconds,
                        initialDelay = dhtMaintenanceInitialDelay,
                    ) {
                        dhtMaintenanceHook?.invoke()
                        // The library throttles (300 s for discovery) apply; calling more often is harmless.
                        runCatching { dht.discoverInbox() }
                            .onFailure { if (it is InterruptedException) throw it }
                        runCatching { dht.refreshStale() }
                            .onFailure { if (it is InterruptedException) throw it }
                        val contacts = dmAcceptedContacts.snapshot()
                        if (contacts.isNotEmpty()) {
                            runCatching { dht.catchUp(contacts, directoryDhtLimits.defaultTimeout) }
                                .onFailure { if (it is InterruptedException) throw it }
                        }
                    }
                }

                // The persisted publication mode (wave V0.10.0-D/E). A start in normal mode retires the anonymous record
                // of an earlier anonymity run (a revocation sent from this node, then OFF is persisted); the sequence
                // numbers of the own records come from it, so a later tombstone lies above everything ever published.
                // In normal mode no OnionWire is built and no new gossip topic is subscribed (the revocation topic only
                // for the one send, and only if the previous run was in anonymity mode).
                val anonymous = wiring.anonymity == AnonymityMode.ON
                // V0.10.0-G: signals follow the DM route (circuits in anonymity mode); media is direct, so calls are
                // off unless --anonymity-allow-call-media=true. The connect timeout grows because the ACCEPT crosses a
                // circuit (up to the 15 s signal deadline) before the media connection can even start.
                val callMediaPolicy = CallMediaPolicy.of(anonymous, wiring.anonymityAllowCallMedia)
                val anonymityWarning =
                    anonymityIncompleteWarning(callMediaPolicy == CallMediaPolicy.EXPOSED, wiring.anonymityPadding)
                val effectiveCallConfig =
                    callConfig.copy(
                        mediaPolicy = callMediaPolicy,
                        connectTimeout =
                            if (callMediaPolicy == CallMediaPolicy.EXPOSED) {
                                maxOf(callConfig.connectTimeout, ANONYMOUS_CALL_CONNECT_TIMEOUT)
                            } else {
                                callConfig.connectTimeout
                            },
                    )
                val modeStore = FileDirectoryModeStore(dataDirectory.resolve(DIRECTORY_MODE_FILE))
                val modeTransition = DirectoryModeTransition(identity, modeStore)
                var sequenceSource: () -> Long = { System.currentTimeMillis() }
                var onionWire: OnionWire? = null
                if (anonymous) {
                    val wire =
                        OnionWire.attach(
                            node,
                            identity,
                            OnionWireConfig(relayMode = false),
                            pubsub,
                            peerDirectory,
                            supervisor,
                            dataDirectory.resolve(ONION_KEY_FILE),
                            null,
                            directoryMode = DirectoryAnonymityMode.ON,
                            prekeys = prekeyBundleGossip,
                        )
                    onionWire = wire
                    cleanupOnFailure += { runCatching { wire.close() } }
                    // registered before the runtime, so the supervisor stops the runtime first and the wire second
                    supervisor.register("onion-wire") { wire.close() }
                } else {
                    val retired =
                        DirectoryModeRetirement.onNormalStart(modeTransition) { revocation ->
                            if (modeTransition.previousMode() == DirectoryAnonymityMode.ON) {
                                val gossip =
                                    AnonymousPeerRecordGossip.attach(
                                        pubsub,
                                        peerDirectory.anonymousRecords,
                                        Clock.systemUTC(),
                                    )
                                try {
                                    gossip.announceDelivered(revocation)
                                } finally {
                                    gossip.stop()
                                }
                            }
                        }
                    val mode = if (retired) DirectoryAnonymityMode.OFF else DirectoryAnonymityMode.ON
                    sequenceSource = { modeTransition.nextSequence(mode) }
                }

                // Own record + prekey bundle: published at once, then kept current (a private node learns its
                // /p2p-circuit addresses only after the reservations exist). In anonymity mode this class publishes
                // NOTHING itself; the AnonymityRuntime does it through circuits.
                val selfRecordRepublisher =
                    SelfRecordRepublisher(
                        identity = identity,
                        addresses = node::listenAddresses,
                        peerDirectory = peerDirectory,
                        prekeyBundleGossip = prekeyBundleGossip,
                        prekeyStore = prekeyStore,
                        directoryDht = directoryDht,
                        outbox = dhtOutbox,
                        minDhtAttemptInterval = directoryDhtLimits.minRepublishInterval.toKotlinDuration(),
                        directoryMode = if (anonymous) DirectoryAnonymityMode.ON else DirectoryAnonymityMode.OFF,
                        sequenceSource = sequenceSource,
                    )
                // Gossip only at start: a DHT publication may block for seconds and must not delay the start.
                selfRecordRepublisher.tick(includeDht = false)
                supervisor.launchPeriodic(
                    "self-record-republisher",
                    interval = selfRecordCheckInterval,
                    jitter = (selfRecordCheckInterval.inWholeMilliseconds / 10).milliseconds,
                    initialDelay = selfRecordCheckInterval,
                ) { selfRecordRepublisher.tick() }
                var postBodyProviderJob: NodeServiceSupervisor.PeriodicJob? = null
                if (postBodyProvider != null) {
                    // stopAll cancels (interrupts) this job first, then runs the stop actions - before storage.stop()
                    supervisor.register("post-body-provider") { postBodyProvider.close() }
                    val cfg = postBodyProvider.config
                    postBodyProviderJob =
                        supervisor.launchPeriodic(
                            "post-body-provider",
                            interval = cfg.cycleInterval,
                            jitter = cfg.cycleJitter,
                            initialDelay = cfg.initialDelay,
                        ) { postBodyProvider.runCycle() }
                }

                // Madli: needed to rank relay candidates (read) and/or to publish relay reliability (write).
                var madliGossip: MadliGossip? = null
                var autoRelaySelector: RelayAutoSelector? = null
                var relayReliabilityJob: NodeServiceSupervisor.PeriodicJob? = null
                var relayRanker: MadliRelayRanker? = null
                if (wiring.autoRelay || wiring.publishRelayReliability || anonymous) {
                    val madli = MadliGossip.attach(pubsub, storage)
                    madliGossip = madli
                    supervisor.register("madli-gossip") { madli.stop() }
                    if (wiring.autoRelay || anonymous) {
                        val weights = CachedVeritasObserverWeight.startSupervised(veritas, ownPublicKey, supervisor)
                        relayRanker =
                            MadliRelayRanker(
                                vectorsFor = madli::currentVectorsForObservedPeer,
                                observerWeight = weights::weightOf,
                            )
                    }
                    if (wiring.autoRelay) {
                        val ranker = checkNotNull(relayRanker)
                        val selector = node.startAutoRelay({ peerDirectory.relayCandidates() }, ranker)
                        autoRelaySelector = selector
                        supervisor.register("auto-relay") { selector.stop() }
                    }
                    if (wiring.publishRelayReliability) {
                        val publisher =
                            MadliRelayReliabilityPublisher(
                                madli,
                                identity.secp256k1KeyPair,
                                node::relayReliabilityCounts,
                                enabled = true,
                            )
                        val daily = DailyRelayReliabilityPublication(publisher)
                        // Last to be started = first to be stopped.
                        relayReliabilityJob =
                            supervisor.launchPeriodic(
                                "madli-relay-publisher",
                                interval = 6.hours,
                                jitter = 10.minutes,
                                initialDelay = 1.minutes,
                            ) { daily.runOnce() }
                    }
                }

                // Anonymity mode: path selection with persistent guards and the circuit-based directory publication.
                var anonymityRuntime: AnonymityRuntime? = null
                var anonymousAttachments: AnonymousAttachmentFetcher? = null
                var attachmentServer: OnionAttachmentServer? = null
                if (anonymous) {
                    val ranker = checkNotNull(relayRanker)
                    val started =
                        AnonymityRuntime.start(
                            checkNotNull(onionWire),
                            identity,
                            dataDirectory,
                            RelayReputation { ranker.relayReliability(it) },
                            (anonymityLocator?.invoke(peerDirectory) as RelayNetworkLocator?)
                                ?: PeerDirectoryRelayNetworkLocator(peerDirectory),
                            modeStore,
                            prekeyStore,
                            Ed25519KeyPair.generate(),
                            // V0.10.0-J1a: no tombstonePublisher - the tombstone goes through a circuit (relay publishes)
                            supervisor = supervisor,
                            capabilities = setOf(AnonymousCapability.DM, AnonymousCapability.MAIL),
                            incompleteWarning = anonymityWarning,
                            padding = TrafficPaddingConfig.of(wiring.anonymityPadding),
                            confinement = confinement,
                            bootstrapPeers = bootstrapPeers,
                        )
                    anonymityRuntime = started
                    cleanupOnFailure += { runCatching { started.close() } }
                    supervisor.register("anonymity") { started.close() }
                    // V0.10.0-J2: bound after the start; unbound BEFORE the runtime closes (reverse order of both lists)
                    val deferred = checkNotNull(remoteContent)
                    deferred.bind(started.remoteContentSource())
                    cleanupOnFailure += { deferred.unbind() }
                    supervisor.register("anonymity-remote-content") { deferred.unbind() }
                    // Direct messages over circuits (wave V0.10.0-F1). The DM manager was attached before the runtime
                    // existed and refuses every send (anonymity-not-ready, no fallback) until the transport is
                    // installed here. Registered after the runtime, so the supervisor stops it FIRST.
                    val redelivery = AnonymousMailboxRedelivery(AnonymityRuntimePort(started))
                    val dmTransport =
                        OnionDmTransport(
                            AnonymityRuntimePort(started),
                            { id -> prekeyBundleGossip.lookup(id) },
                            redelivery,
                        )
                    dmSessionManager.installAnonymousTransport(dmTransport)
                    val dmInbound = OnionDmInboundHandler(dmSessionManager.inboundSink())
                    started.serviceRouter().register(OnionServiceApp.DM, dmInbound::handle)
                    val mailboxSubscriber =
                        AnonymousMailboxSubscriber.attach(
                            checkNotNull(started.mailboxGossip()),
                            dmSessionManager.inboundSink(),
                        )
                    val stopDm = {
                        runCatching { mailboxSubscriber.close() }
                        runCatching { dmInbound.close() }
                        runCatching { dmTransport.close() }
                        Unit
                    }
                    cleanupOnFailure += stopDm
                    supervisor.register("anonymity-dm") { stopDm() }
                    // Mail over circuits (wave V0.10.0-F2), registered after the DM parts so the supervisor stops it
                    // first. One shared redelivery queue (direct messages and mail), one inbound sink for both of the
                    // mail paths (rendezvous stream and sealed item).
                    val mailRetryQueue = OnionMailRetryQueue()
                    val mailTransport =
                        OnionMailTransport(
                            AnonymityRuntimeMailPort(started),
                            ownPublicKey,
                            { id -> prekeyBundleGossip.lookup(id) },
                            redelivery,
                            mailRetryQueue,
                        )
                    mailSender.installAnonymousTransport(mailTransport)
                    val mailSink =
                        InboxAnonymousSink(mailInbox, storage) { message ->
                            // decrypting needs the identity key; it stays inside this lambda, never in the sink
                            val sealed = (message.payload as? InboxPayload.Sealed)?.sealedBody
                            if (sealed == null) {
                                null
                            } else {
                                runCatching {
                                    HybridEcies
                                        .open(message.envelope, sealed, identity.secp256k1KeyPair)
                                        .attachments
                                        .map { it.cid }
                                        .toSet()
                                }.getOrNull()
                            }
                        }
                    val mailInboundHandler = OnionMailInboundHandler(mailSink)
                    started.serviceRouter().register(OnionServiceApp.MAIL, mailInboundHandler::handle)
                    val anonymousMailSubscriber =
                        AnonymousMailSubscriber.attach(
                            checkNotNull(started.mailboxGossip()),
                            { prekeyStore.x25519IdentityPrivateKey() },
                            mailSink,
                        )
                    val stopMail = {
                        runCatching { anonymousMailSubscriber.close() }
                        runCatching { mailInboundHandler.close() }
                        runCatching { mailTransport.close() }
                        Unit
                    }
                    cleanupOnFailure += stopMail
                    supervisor.register("anonymity-mail") { stopMail() }
                    // Attachments over circuits (wave Q21, v0.13.0): this node hands out ONLY attachments it sent
                    // itself, over its onion service; a recipient fetches over a rendezvous stream, never directly.
                    // Registered after mail, so the supervisor stops it first.
                    val server =
                        OnionAttachmentServer(
                            BrowserOutboundAttachmentSource(dmStore, sentFolder, { cid ->
                                runCatching { storage.getLocal(cid) }.getOrNull()
                            }),
                        )
                    attachmentServer = server
                    started.serviceRouter().register(OnionServiceApp.ATTACHMENT, server::handle)
                    val attachmentClient = OnionAttachmentClient(OnionAttachmentRuntimePortImpl(started))
                    anonymousAttachments =
                        AnonymousAttachmentFetcher(
                            NabuAttachmentBlobStore(storage),
                            { attachmentClient.takeIf { started.ready() } },
                        )
                    val stopAttachments = {
                        runCatching { attachmentClient.close() }
                        runCatching { server.close() }
                        Unit
                    }
                    cleanupOnFailure += stopAttachments
                    supervisor.register("anonymity-attachments") { stopAttachments() }
                    logger.warn { anonymityWarning }
                }

                if (acceptance.anyEnabled) {
                    supervisor.launchPeriodic(
                        "acceptance-refresh",
                        interval = acceptanceRefreshInterval,
                        jitter = (acceptanceRefreshInterval.inWholeMilliseconds / 6).milliseconds,
                        initialDelay = acceptanceRefreshInterval,
                    ) {
                        // One new DM instance handed to BOTH DM consumers (the single acceptance point stays
                        // single); the mail check goes to the inbox, which feeds gossip AND the DHT fetcher.
                        acceptance.refresh(
                            applyDm = { check ->
                                mailboxGossip?.updateAcceptanceCheck(check)
                                dmSessionManager.updateAcceptanceCheck(check)
                            },
                            applyMail = { check -> mailInbox.updateAcceptanceCheck(check) },
                        )
                    }
                }

                val callMediaEngine = callMediaEngineFactory?.invoke()
                cleanupOnFailure += { runCatching { callMediaEngine?.close() } }
                val callManager =
                    callMediaEngine?.let {
                        CallManager.attach(dmSessionManager, it, effectiveCallConfig, inboundFilter = { sender ->
                            when (blockList.stateOf(sender)) {
                                BlockState.BLOCK -> CallInboundFilter.BLOCK
                                BlockState.MUTE -> CallInboundFilter.MUTE
                                null -> CallInboundFilter.NONE
                            }
                        })
                    }
                // callManager.stop() must run BEFORE callMediaEngine.close() (registered above, so
                // reversed cleanup order gives exactly that).
                cleanupOnFailure += { runCatching { callManager?.stop() } }
                val callRemote = callRemoteOverride ?: callManager?.let { CallManagerRemote(it) }
                val callEventHub =
                    callRemote?.let {
                        CallEventHub(
                            it,
                            callConfig.autoRejectQuarantined,
                            blockReasonOf = acceptance::blockReasonOf,
                            onBlockListRefusal = blockList::recordRefusedCall,
                        )
                    }
                val portRef = AtomicInteger(0)
                val callDeps =
                    CallApiDependencies(
                        remote = callRemote,
                        hub = callEventHub,
                        ownPublicKey = identity.secp256k1KeyPair.publicKey,
                        sessionToken = callToken,
                        expectedPort = { portRef.get() },
                        heartbeatInterval = callHeartbeatInterval,
                        callMedia = callMediaPolicy,
                    )

                val nodeStatus: () -> NodeStatusResponse = {
                    // V0.10.0-J3: mode off has no runtime, so every lookup number is 0
                    val lookup = anonymityRuntime?.status() ?: AnonymityStatus.OFF
                    NodeStatusResponse(
                        reachability = wiring.reachability.name.lowercase(),
                        autoRelay = wiring.autoRelay,
                        autoRelayRunning = autoRelaySelector?.isRunning() == true,
                        relayReservations = node.relayClient.reservations().size,
                        dhtFallback = wiring.dhtFallback,
                        publishRelayReliability = wiring.publishRelayReliability,
                        acceptanceGates = acceptance.gateNames(),
                        mailAcceptanceGates = acceptance.mailGateNames(),
                        mailBlocked = acceptance.mailBlocks.toStatus(),
                        configFile = BrowserConfig.FILE_NAME,
                        electrum =
                            chainVerifier.snapshot().let {
                                ElectrumStatusResponse(
                                    serverCount = it.serverCount,
                                    mode = it.mode.name.lowercase(),
                                    queueLength = it.queueLength,
                                    lastErrorClass = it.lastErrorClass ?: "none",
                                    anchorQueueLength = karmaVerifier.snapshot().queueLength,
                                    anchorVerifiedCount = karmaVerifier.snapshot().verifiedGenesisCount,
                                )
                            },
                        holePunching =
                            node.holePunching.let { punch ->
                                val status = punch?.status()
                                HolePunchingStatus(
                                    mode = wiring.holePunching.name.lowercase(),
                                    active = punch != null,
                                    attempts = status?.attemptsStarted ?: 0,
                                    succeeded = status?.succeeded ?: 0,
                                    failed = status?.failed ?: 0,
                                    lastFailure = status?.lastFailure,
                                )
                            },
                        anonymityMode = anonymityRuntime?.status()?.mode ?: "off",
                        anonymityIncomplete = anonymityRuntime != null,
                        guards = anonymityRuntime?.status()?.guards ?: 0,
                        activeCircuits = anonymityRuntime?.status()?.activeCircuits ?: 0,
                        lastAnonymityError = anonymityRuntime?.status()?.lastError?.wire ?: "none",
                        lastAnonymityErrorAgeSeconds = anonymityRuntime?.status()?.lastErrorAgeSeconds,
                        recipientUnreachableCount = anonymityRuntime?.status()?.recipientUnreachableCount ?: 0,
                        anonymityPadding = anonymityRuntime?.status()?.padding ?: "off",
                        anonymityWarmCircuits = anonymityRuntime?.status()?.warmCircuits ?: 0,
                        anonymityCoverSent = anonymityRuntime?.status()?.coverCellsSent ?: 0,
                        anonymityCoverBudgetExhausted = anonymityRuntime?.status()?.coverBudgetExhausted ?: 0,
                        anonymityConnectionState = anonymityRuntime?.status()?.connectionState ?: "off",
                        anonymityGuardConnections = anonymityRuntime?.status()?.guardConnections ?: 0,
                        anonymityNoBootstrapPeers = anonymityRuntime?.status()?.noBootstrapPeers ?: false,
                        anonymityGossipOnlyRelayView = anonymityRuntime?.status()?.gossipOnlyRelayView ?: false,
                        anonymityLookupRequested = lookup.lookupRequested,
                        anonymityLookupFound = lookup.lookupFound,
                        anonymityLookupNotFound = lookup.lookupNotFound,
                        anonymityLookupNotFoundUnconfirmed = lookup.lookupNotFoundUnconfirmed,
                        anonymityLookupFailed = lookup.lookupFailed,
                        anonymityLookupRejected = lookup.lookupRejected,
                        anonymityLookupRelaysAvailable = lookup.lookupRelaysAvailable,
                        anonymityLookupRelaysKnown = lookup.lookupRelaysKnown,
                        anonymityLookupRelaysOnBackoff = lookup.lookupRelaysOnBackoff,
                        callMedia = callMediaPolicy.wire,
                        storageIntegrity = integrity.status().toResponse(),
                    )
                }
                val deps =
                    BrowserApiDependencies(
                        callToken,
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
                        dm =
                            DmApiDependencies(
                                peerDirectory,
                                dmSessionManager,
                                dmStore,
                                dmAcceptedContacts,
                                anonymousAttachments = anonymousAttachments,
                                historyRetention =
                                    DmHistoryRetentionEndpoints(
                                        dmHistory::retentionStatus,
                                        dmHistory::acknowledgeNotice,
                                    ),
                            ),
                        call = callDeps,
                        nodeStatus = nodeStatus,
                        acknowledgeIntegrity = { integrity.acknowledge().toResponse() },
                        acceptedContacts = dmAcceptedContacts,
                        anonymityActive = anonymous,
                        anonymousAttachments = anonymousAttachments,
                        karmaStatus = karmaStatus,
                    ).also {
                        it.addressBook = addressBook
                        it.blockList = blockList
                    }
                val httpEngine =
                    embeddedServer(Netty, port = httpPort, host = httpHost) {
                        installBrowserApi(deps)
                    }
                // wait = false: this factory function must return promptly with a running server, not
                // block the calling thread until shutdown - BrowserMain.kt is what blocks the process,
                // and tests need start() to return so they can run further setup (e.g. connecting a
                // second BrowserServer) and eventually call stop().
                httpEngine.start(wait = false)
                cleanupOnFailure += {
                    runCatching { httpEngine.stop(HTTP_STOP_GRACE_PERIOD_MILLIS, HTTP_STOP_TIMEOUT_MILLIS) }
                }
                val boundPort =
                    runBlocking {
                        httpEngine.engine
                            .resolvedConnectors()
                            .first()
                            .port
                    }
                portRef.set(boundPort)
                integrity.start()

                logger.info {
                    "BrowserServer listening on http://$httpHost:$boundPort (peer ${node.peerId.toBase58()})"
                }
                return BrowserServer(
                    identity,
                    node,
                    storage,
                    pubsub,
                    veritas,
                    virtus,
                    karma,
                    karmaAnchorCache,
                    posts,
                    mailInbox,
                    mailFolderStores,
                    peerDirectory,
                    prekeyBundleGossip,
                    mailboxGossip,
                    dmSessionManager,
                    prekeyStore,
                    dmPrekeyMasterPassphrase,
                    dmStore,
                    dmHistory,
                    callManager,
                    callMediaEngine,
                    callEventHub,
                    callToken,
                    supervisor,
                    config,
                    directoryDht,
                    dhtOutbox,
                    acceptance,
                    autoRelaySelector,
                    madliGossip,
                    relayReliabilityJob,
                    inboxDhtFetcher,
                    selfRecordRepublisher,
                    anonymityRuntime,
                    dmAcceptedContacts,
                    acceptedContactsStore,
                    addressBook,
                    addressBookStore,
                    blockList,
                    blockListStore,
                    httpEngine,
                    boundPort,
                    postBodyProvider = postBodyProvider,
                    postBodyProviderJob = postBodyProviderJob,
                    anonymousAttachments = anonymousAttachments,
                    attachmentServer = attachmentServer,
                    integrity = integrity,
                )
            } catch (e: Exception) {
                cleanupOnFailure.asReversed().forEach { action -> runCatching(action) }
                throw e
            }
        }
    }
}
