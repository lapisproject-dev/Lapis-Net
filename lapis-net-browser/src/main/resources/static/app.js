// Lapis Net Minimal-Browser MVP client. Plain vanilla JS, no framework, no build step - fetch()
// against the JSON routes installed by BrowserApi.kt. XSS hygiene: every place that renders
// author/text/comment content into the DOM MUST use textContent, never innerHTML - untrusted post
// text and comments must never be interpreted as markup.

// Mirrors TimelineBuilder.DEFAULT_CREDIBILITY_FILTER_THRESHOLD_MICROS on the server - used here
// only to choose a badge color, not to decide filtering (the server already decided filteredOut
// via /api/timeline's own visible() call before this client ever sees the response).
const RESOLVED_HIGH_THRESHOLD_MICROS = 250000;

// Mirrors MAX_POST_BODY_BYTES on the server (PostAnnouncement.kt) - the server enforces this as
// UTF-8 *bytes*, not JS string .length (UTF-16 code units), so non-ASCII text must be measured via
// TextEncoder here too. Using .length instead would let a user type up to this many *characters*
// of e.g. multi-byte emoji/CJK text and still get rejected by the server with a confusing 400.
const MAX_POST_BODY_BYTES = 2048;

function utf8ByteLength(text) {
  return new TextEncoder().encode(text).length;
}

const identityFingerprintEl = document.getElementById("identity-fingerprint");
const peerCountEl = document.getElementById("peer-count");
const connectForm = document.getElementById("connect-form");
const connectMultiaddrInput = document.getElementById("connect-multiaddr");
const connectStatusEl = document.getElementById("connect-status");

// V0.4 connect panel (QR / deep-link key exchange, Part B) + self-trust-linking (Part C).
const connectUriDisplayEl = document.getElementById("connect-uri-display");
const connectUriCopyButton = document.getElementById("connect-uri-copy");
const connectUriCopyStatusEl = document.getElementById("connect-uri-copy-status");
const connectUriForm = document.getElementById("connect-uri-form");
const connectUriInputEl = document.getElementById("connect-uri-input");
const connectUriStatusEl = document.getElementById("connect-uri-status");
const connectUriResultEl = document.getElementById("connect-uri-result");
const connectUriResultPeerEl = document.getElementById("connect-uri-result-peer");
const connectUriRateButton = document.getElementById("connect-uri-rate-button");
const connectUriSelfLinkButton = document.getElementById("connect-uri-self-link-button");
const connectUriActionStatusEl = document.getElementById("connect-uri-action-status");
const connectUriRateForm = document.getElementById("connect-uri-rate-form");
const connectUriRateTargetInput = document.getElementById("connect-uri-rate-target");
const connectUriRateSlider = document.getElementById("connect-uri-rate-slider");
const connectUriRateSliderValueEl = document.getElementById("connect-uri-rate-slider-value");
const connectUriRateCommentInput = document.getElementById("connect-uri-rate-comment");
const connectUriRateStatusEl = document.getElementById("connect-uri-rate-status");

const composeTextEl = document.getElementById("compose-text");
const composeCountEl = document.getElementById("compose-count");
const composeSubmitButton = document.getElementById("compose-submit");
const composeStatusEl = document.getElementById("compose-status");
const includeFilteredCheckbox = document.getElementById("include-filtered");
const refreshButton = document.getElementById("refresh-button");
const timelineListEl = document.getElementById("timeline-list");
const timelineItemTemplate = document.getElementById("timeline-item-template");

async function fetchJson(url, options) {
  const response = await LapisAuth.apiFetch(url, options);
  const contentType = response.headers.get("content-type") || "";
  const body = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) {
    const message = body && body.error ? body.error : `request failed: ${response.status}`;
    throw new Error(message);
  }
  return body;
}

function formatRelativeTime(epochSeconds) {
  const deltaSeconds = Math.floor(Date.now() / 1000) - epochSeconds;
  if (deltaSeconds < 5) return "just now";
  if (deltaSeconds < 60) return `${deltaSeconds}s ago`;
  const minutes = Math.floor(deltaSeconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

const shortFingerprint = window.LapisAddressBook.shortFingerprint;

function credibilityBadgeText(post) {
  if (post.credibilityLevel === "NO_PATH") return "Unrated";
  const percent = Math.round((post.credibilityScoreMicros / 1000000) * 100);
  return post.credibilityScoreMicros >= RESOLVED_HIGH_THRESHOLD_MICROS
    ? `Trusted · ${percent}%`
    : `Low trust · ${percent}%`;
}

function credibilityBadgeClass(post) {
  // NO_PATH must always be visually distinct from a low RESOLVED score - never conflate "unknown"
  // with "distrusted". See CredibilityLevel's server-side doc comment for the full reasoning.
  if (post.credibilityLevel === "NO_PATH") return "no-path";
  return post.credibilityScoreMicros >= RESOLVED_HIGH_THRESHOLD_MICROS ? "resolved-high" : "resolved-low";
}

// Only proofs this node has verified carry weight; the others are shown by the proof badge.
function ltrWeightText(post) {
  if (post.ltrVerifiedCount === 0 || post.ltrWeightMsat <= 0) return "No boosts yet";
  const sats = (post.ltrWeightMsat / 1000).toFixed(2);
  return `Boosted ${sats} sats by ${post.ltrVerifiedCount} supporter${post.ltrVerifiedCount === 1 ? "" : "s"}`;
}

// Fixed texts per reason code; an unknown code falls back to a generic one. Never shows server text.
const PROOF_REASON_TEXT = {
  lightning: "verified (Lightning)",
  onchain: "verified on chain",
  pending: "not verified yet – waiting for the check",
  unconfirmed: "not verified – waiting for confirmations",
  tx_not_found: "not verified – transaction not found",
  wrong_recipient: "not verified – pays a different recipient",
  amount_exceeds_payment: "not verified – claims more than was paid",
  binding_mismatch: "not verified – payment belongs to another boost",
  missing_binding: "not verified – payment does not name a boost",
  bad_output_index: "not verified – named output does not exist",
  duplicate_payment: "not verified – payment already used",
  expired: "not verified – gave up waiting",
  timestamp_after_confirmation: "not verified – dated after the payment",
  invalid_transaction: "not verified – transaction cannot be proven",
  no_server_configured: "not checkable – no Electrum server configured",
  anonymity_mode: "not checkable – anonymity mode, no Electrum proxy",
  server_unreachable: "not checkable – Electrum server unreachable",
  queue_full: "not checkable – too many proofs waiting",
  difficulty_floor: "not checkable – block difficulty too low",
  history_too_large: "not checkable – address history too large",
};

let electrumMode = null;
let electrumServerCount = 0;

function proofReasonText(record) {
  const known = Object.prototype.hasOwnProperty.call(PROOF_REASON_TEXT, record.proofCheckReason);
  const text = known ? PROOF_REASON_TEXT[record.proofCheckReason] : "not verified";
  return record.proofCheckReason === "unconfirmed" && typeof record.confirmations === "number"
    ? `${text} (${record.confirmations}/6)`
    : text;
}

function proofBadgeText(post) {
  const notCounted = post.ltrUnverifiedCount + post.ltrNotCheckableCount;
  if (notCounted === 0) return "✓ Boosts verified";
  let text = `⚠ ${notCounted} boost proof${notCounted === 1 ? "" : "s"} not counted`;
  if (post.ltrNotCheckableCount > 0 && electrumMode === "none") text += " – no Electrum server configured";
  if (post.ltrNotCheckableCount > 0 && electrumMode === "blocked_by_anonymity") text += " – anonymity mode";
  return text;
}

async function showProofRecords(cid, badge, container) {
  if (badge.getAttribute("aria-expanded") === "true") {
    badge.setAttribute("aria-expanded", "false");
    container.hidden = true;
    return;
  }
  badge.setAttribute("aria-expanded", "true");
  container.hidden = false;
  container.textContent = "loading…";
  try {
    const records = await fetchJson("/api/ltr/records?cid=" + encodeURIComponent(cid));
    const table = document.createElement("table");
    table.className = "proof-table";
    const caption = document.createElement("caption");
    caption.textContent = "Boost proofs for this post";
    table.appendChild(caption);
    const head = table.createTHead().insertRow();
    for (const title of ["Type", "Sats", "Date", "Payer", "Status"]) {
      const th = document.createElement("th");
      th.scope = "col";
      th.textContent = title;
      head.appendChild(th);
    }
    const body = table.createTBody();
    for (const record of records) {
      const row = body.insertRow();
      for (const value of [
        record.proofType === "lightning" ? "Lightning" : "On-chain",
        (record.initialValueMsat / 1000).toFixed(2),
        new Date(record.timestampSeconds * 1000).toLocaleDateString("en"),
        shortFingerprint(record.payerFingerprint),
        proofReasonText(record),
      ]) {
        row.insertCell().textContent = value;
      }
    }
    container.textContent = "";
    container.appendChild(table);
  } catch (error) {
    container.textContent = "Boost proofs unavailable.";
  }
}

function renderProofBadge(li, post) {
  const badge = li.querySelector(".timeline-proof-badge");
  const container = li.querySelector(".timeline-proof-records");
  if (!post.ltrRecordCount) return;
  const text = proofBadgeText(post);
  badge.hidden = false;
  badge.textContent = text;
  badge.setAttribute("aria-label", `${text.replace(/^[✓⚠] /, "")}. Show boost proofs`);
  badge.classList.add(post.ltrUnverifiedCount + post.ltrNotCheckableCount === 0 ? "proof-ok" : "proof-warn");
  badge.addEventListener("click", () => showProofRecords(post.cid, badge, container));
}

// Pairs the raw number with a plain word, matching ltrWeightText()'s/credibilityBadgeText()'s
// established convention (e.g. "Trusted · 62%", "Boosted 2.50 sats by 3 supporters") - never a
// bare float. karmaScore is a personalized, Veritas-weighted number (see the server-side
// KarmaScoring doc comment) - it can legitimately be 0 even with real likes (e.g. from voters you
// have no trust path to), so it is shown alongside the raw like count, not instead of it.
function karmaText(post) {
  if (post.karmaVoteCount === 0) return "No likes yet";
  const likeWord = post.karmaVoteCount === 1 ? "like" : "likes";
  let text = `♥ ${post.karmaVoteCount} ${likeWord} · Karma ${post.karmaScore.toFixed(2)}`;
  // Only verified likes make up the Karma number; say what the others are, in words (no state by colour alone).
  const parts = [];
  if (post.karmaVerifiedCount > 0) parts.push(`${post.karmaVerifiedCount} verified`);
  if (post.karmaPendingCount > 0) parts.push(`${post.karmaPendingCount} being checked`);
  if (post.karmaNotCheckableCount > 0) parts.push(`${post.karmaNotCheckableCount} not checkable`);
  if (post.karmaRejectedCount > 0) parts.push(`${post.karmaRejectedCount} rejected`);
  if (post.karmaVerifiedCount !== post.karmaVoteCount && parts.length > 0) text += ` (${parts.join(", ")})`;
  if (post.karmaNotCheckableCount > 0 && electrumMode === "none") text += " – no Electrum server configured";
  if (post.karmaNotCheckableCount > 0 && electrumMode === "blocked_by_anonymity") text += " – anonymity mode";
  if (post.karmaNotCheckableCount > 0 && electrumServerCount === 1) text += " – Karma needs a second Electrum server";
  return text;
}

// Flashes [element] briefly to give felt confirmation that an action (posting, rating)
// succeeded, instead of a silent state swap - see the UI/UX design review's "Duarte" note.
function flashItem(element) {
  if (!element) return;
  element.classList.add("lapis-flash");
  element.addEventListener("animationend", () => element.classList.remove("lapis-flash"), { once: true });
}

async function loadIdentity() {
  try {
    const identity = await fetchJson("/api/identity");
    identityFingerprintEl.textContent = identity.fingerprint;
    ownFingerprint = identity.fingerprint;
  } catch (error) {
    identityFingerprintEl.textContent = "identity unavailable";
  }
}

// V0.10.0-E anonymity status. The warning is a fixed text (never taken from the server), shown whenever the mode is on,
// not dismissible. Everything is written through textContent; the node only sends enums and numbers here.
const ANONYMITY_WARNING_TEXT =
  "Anonymity mode is experimental and incomplete, and it has had no external security review. Direct messages, mail and call signals travel over circuits, padded to size classes with cover cells towards the guard; this does not hide traffic from an observer who sees both ends. Calls are off because call media would reveal your IP address. The transport key is fresh per run. The node connects only to its two guards, which see your address, when you are online and which topics you receive. At every start, and while it lacks relays or a guard connection, it also connects to its bootstrap peers, which see your address. Missing posts are looked up through circuits: the last relay of a circuit sees what is asked and when, but not by whom, and up to four post lookups on one circuit are linked to each other; such lookups find a post only if a node in normal mode announces it in the DHT, which nodes do for the newest posts they hold. Attachments are fetched from the sender's onion service while the sender is online (up to 4 MiB each); inbox rendezvous records are not reachable in this mode. Posting, votes and trust grants are unavailable.";
// Used instead when calls are allowed (--anonymity-allow-call-media=true), and for an unknown/missing callMedia value
// (fail safe: show the more alarming text).
const ANONYMITY_WARNING_TEXT_CALL_MEDIA_EXPOSED =
  "Anonymity mode is experimental and incomplete, and it has had no external security review. Direct messages, mail and call signals travel over circuits, padded to size classes with cover cells towards the guard; this does not hide traffic from an observer who sees both ends. Calls are allowed (--anonymity-allow-call-media=true) and call media connects directly: every call reveals your IP address to the other party and to network observers. The transport key is fresh per run. The node connects only to its two guards, which see your address, when you are online and which topics you receive. At every start, and while it lacks relays or a guard connection, it also connects to its bootstrap peers, which see your address. Missing posts are looked up through circuits: the last relay of a circuit sees what is asked and when, but not by whom, and up to four post lookups on one circuit are linked to each other; such lookups find a post only if a node in normal mode announces it in the DHT, which nodes do for the newest posts they hold. Attachments are fetched from the sender's onion service while the sender is online (up to 4 MiB each); inbox rendezvous records are not reachable in this mode. Posting, votes and trust grants are unavailable.";
// V0.10.0-H: the same two texts for --anonymity-padding=off (also the fail-safe for an unknown/missing padding value).
const ANONYMITY_WARNING_TEXT_PADDING_OFF =
  "Anonymity mode is experimental and incomplete, and it has had no external security review. Direct messages, mail and call signals travel over circuits. Padding is off (--anonymity-padding=off), so message sizes and timing are visible to an observer of your connection. Calls are off because call media would reveal your IP address. The transport key is fresh per run. The node connects only to its two guards, which see your address, when you are online and which topics you receive. At every start, and while it lacks relays or a guard connection, it also connects to its bootstrap peers, which see your address. Missing posts are looked up through circuits: the last relay of a circuit sees what is asked and when, but not by whom, and up to four post lookups on one circuit are linked to each other; such lookups find a post only if a node in normal mode announces it in the DHT, which nodes do for the newest posts they hold. Attachments are fetched from the sender's onion service while the sender is online (up to 4 MiB each); inbox rendezvous records are not reachable in this mode. Posting, votes and trust grants are unavailable.";
const ANONYMITY_WARNING_TEXT_PADDING_OFF_CALL_MEDIA_EXPOSED =
  "Anonymity mode is experimental and incomplete, and it has had no external security review. Direct messages, mail and call signals travel over circuits. Padding is off (--anonymity-padding=off), so message sizes and timing are visible to an observer of your connection. Calls are allowed (--anonymity-allow-call-media=true) and call media connects directly: every call reveals your IP address to the other party and to network observers. The transport key is fresh per run. The node connects only to its two guards, which see your address, when you are online and which topics you receive. At every start, and while it lacks relays or a guard connection, it also connects to its bootstrap peers, which see your address. Missing posts are looked up through circuits: the last relay of a circuit sees what is asked and when, but not by whom, and up to four post lookups on one circuit are linked to each other; such lookups find a post only if a node in normal mode announces it in the DHT, which nodes do for the newest posts they hold. Attachments are fetched from the sender's onion service while the sender is online (up to 4 MiB each); inbox rendezvous records are not reachable in this mode. Posting, votes and trust grants are unavailable.";
const ANONYMITY_ERROR_LABELS = {
  "insufficient-relays": "not enough different relays known yet",
  "build-failed": "a circuit could not be built",
  "build-timeout": "a circuit build timed out",
  "rate-limited": "circuit builds are being rate limited",
  "guard-state-reset": "the saved guards were lost and new ones were chosen",
  "publish-failed": "the directory entry could not be published",
  "recipient-unreachable": "a recipient could not be reached anonymously",
};
// The seven fixed lines of the anonymity status (wave V0.10.0-F1). Fixed text only; the two counts are numbers.
const ANONYMITY_STATUS_LINES = [
  "Directory entries: published through circuits",
  "Direct messages: over circuits (no attachments)",
  "Mail: over circuits (small mail also offline; up to 1 MiB with attachments only while both are online)",
  "Call signals: through circuits",
  "Network mesh: guards only (they see your address); missing posts are looked up through circuits",
];

// The call media line depends on the node's callMedia status (V0.10.0-G); fixed texts only, never server text.
const ANONYMITY_CALL_MEDIA_LINE_DISABLED = "Call media: off (would reveal your IP address)";
const ANONYMITY_CALL_MEDIA_LINE_EXPOSED =
  "Call media: direct connection, your IP address is visible to the other party and to network observers";

// The four warning texts, selected by two fixed switches; nothing of the text comes from the server.
function anonymityWarningText(callMediaDisabled, paddingStandard) {
  if (paddingStandard) {
    return callMediaDisabled ? ANONYMITY_WARNING_TEXT : ANONYMITY_WARNING_TEXT_CALL_MEDIA_EXPOSED;
  }
  return callMediaDisabled ? ANONYMITY_WARNING_TEXT_PADDING_OFF : ANONYMITY_WARNING_TEXT_PADDING_OFF_CALL_MEDIA_EXPOSED;
}

// The eighth fixed line (V0.10.0-H): fixed text plus three numbers.
const ANONYMITY_PADDING_LINE_STANDARD = "Padding: standard (sizes padded to classes, cover cells, 50 ms time slices)";
const ANONYMITY_PADDING_LINE_OFF = "Padding: off (message sizes and timing are visible to an observer of your connection)";

function anonymityPaddingLine(status) {
  if (status.anonymityPadding !== "standard") return ANONYMITY_PADDING_LINE_OFF;
  return (
    ANONYMITY_PADDING_LINE_STANDARD + ": " + status.anonymityWarmCircuits + " warm circuit(s), " +
    status.anonymityCoverSent + " cover cell(s) sent, budget spent " + status.anonymityCoverBudgetExhausted + " time(s)"
  );
}

// V0.10.0-J1b: the connection line; fixed texts and a number only, the state comes as an enum-like string
const ANONYMITY_CONNECTION_LABELS = {
  "bootstrapping": "contacting bootstrap peers (they see your address)",
  "guards-only": "guards only",
  "unconfined": "not confined",
};

function anonymityConnectionLine(status) {
  const label = ANONYMITY_CONNECTION_LABELS[status.anonymityConnectionState] || "unknown";
  let line = "Connections: " + label + ", " + status.anonymityGuardConnections + " guard connection(s)";
  if (status.anonymityNoBootstrapPeers === true) {
    line += "; no bootstrap peer configured, no relay can be reached";
  }
  if (status.anonymityGossipOnlyRelayView === true) {
    line += "; no bootstrap peer serves relay snapshots, guards are chosen from gossip only";
  }
  return line;
}

// V0.10.0-J3: the lookup line; fixed text and numbers only (never a relay identity)
function lookupNumber(value) {
  return Number.isFinite(value) ? value : 0;
}

function anonymityLookupLine(status) {
  return (
    "Lookups: " + lookupNumber(status.anonymityLookupRequested) + " asked, " +
    lookupNumber(status.anonymityLookupFound) + " found, " +
    lookupNumber(status.anonymityLookupNotFound) + " not found (" +
    lookupNumber(status.anonymityLookupNotFoundUnconfirmed) + " unconfirmed), " +
    lookupNumber(status.anonymityLookupFailed) + " failed, " +
    lookupNumber(status.anonymityLookupRejected) + " rejected; " +
    lookupNumber(status.anonymityLookupRelaysAvailable) + " of " +
    lookupNumber(status.anonymityLookupRelaysKnown) + " lookup relay(s) available, " +
    lookupNumber(status.anonymityLookupRelaysOnBackoff) + " on backoff"
  );
}

function renderAnonymityStatus(status) {
  const warning = document.getElementById("anonymity-warning");
  const line = document.getElementById("node-status-anonymity");
  const errorLine = document.getElementById("node-status-anonymity-error");
  const on = status.anonymityMode === "on";
  warning.hidden = !on;
  const callMediaDisabled = status.callMedia === "disabled";
  const paddingStandard = status.anonymityPadding === "standard";
  warning.textContent = on ? anonymityWarningText(callMediaDisabled, paddingStandard) : "";
  line.textContent = "";
  const lines = on
    ? ANONYMITY_STATUS_LINES.slice(0, 4)
        .concat([callMediaDisabled ? ANONYMITY_CALL_MEDIA_LINE_DISABLED : ANONYMITY_CALL_MEDIA_LINE_EXPOSED])
        .concat(ANONYMITY_STATUS_LINES.slice(4))
        .concat([
        "On (experimental): " + status.guards + " guard(s), " + status.activeCircuits + " active circuit(s)",
        anonymityPaddingLine(status),
        anonymityConnectionLine(status),
        anonymityLookupLine(status),
      ])
    : ["off"];
  for (const text of lines) {
    const item = document.createElement("li");
    item.textContent = text;
    line.appendChild(item);
  }
  const code = status.lastAnonymityError;
  errorLine.textContent =
    on && code && code !== "none"
      ? "Last problem: " + (ANONYMITY_ERROR_LABELS[code] || "other") +
        (typeof status.lastAnonymityErrorAgeSeconds === "number" ? " (" + status.lastAnonymityErrorAgeSeconds + " s ago)" : "")
      : "";
}

function renderElectrumStatus(electrum) {
  const target = document.getElementById("node-status-electrum");
  if (!electrum) {
    target.textContent = "unavailable";
    return;
  }
  electrumMode = electrum.mode;
  electrumServerCount = electrum.serverCount;
  const modes = {
    clearnet: "direct connection",
    socks: "through a SOCKS proxy",
    blocked_by_anonymity: "off – anonymity mode without a SOCKS proxy",
    none: "off – no Electrum server configured, on-chain boosts do not count",
  };
  let text = Object.prototype.hasOwnProperty.call(modes, electrum.mode) ? modes[electrum.mode] : "unknown";
  if (electrum.mode === "clearnet" || electrum.mode === "socks") {
    text += ` (${electrum.serverCount} server(s), ${electrum.queueLength} waiting`;
    if (electrum.serverCount === 1) text += ", Karma needs a second server";
    text += `, Karma anchors: ${electrum.anchorQueueLength} waiting, ${electrum.anchorVerifiedCount} verified`;
    if (electrum.lastErrorClass !== "none") text += `, last problem: ${electrum.lastErrorClass}`;
    text += ")";
  }
  target.textContent = text;
}

// Rollback check of the data directory. Fixed texts only: the node sends numbers and fixed identifiers, the
// identifiers are mapped to the labels below, and everything is written through textContent.
// Fixed texts; the server only sends numbers, dates and identifiers.
function dmHistorySummary(retention) {
  const state = retention && retention.state;
  if (state === "keys-unreadable" || state === "keys-missing" || state === "keys-newer-format") {
    return "not saved, see the DM page";
  }
  if (state === "paused-clock") return "deletion paused, see the DM page";
  const days = Number.isInteger(retention.retentionDays) ? retention.retentionDays : null;
  const kept = days === null ? "not deleted by age" : "deleted " + days + " days after the end of its month";
  return state === "deferred-change" ? kept + " (shorter time not yet in effect)" : kept;
}

function refreshDmHistoryStatus() {
  const target = document.getElementById("node-status-dm-history-text");
  fetchJson("/api/dm/history-retention")
    .then((retention) => {
      target.textContent = dmHistorySummary(retention);
    })
    .catch(() => {
      target.textContent = "status not available";
    });
}
refreshDmHistoryStatus();

const INTEGRITY_CATEGORY_LABELS = {
  "contacts": "accepted contacts",
  "address-book": "address book",
  "block-list": "mute and block list",
  "dm-history": "message history",
  "dm-history-keys": "message history keys",
  "dm-sessions": "message sessions",
  "dm-handshake": "message handshakes",
  "prekeys": "prekeys",
  "mail-inbox": "mail inbox",
  "mail-sent": "sent mail",
  "veritas-index": "trust ratings",
  "ltr-index": "boost records",
  "karma-index": "karma votes",
  "post-index": "post index",
  "ltr-chain": "boost checks",
  "karma-anchors": "karma checks",
  "ipns-high-water": "name records",
  "guards": "guards",
  "onion-keys": "relay keys",
  "directory-mode": "publication mode",
};

function integrityNumber(value) {
  return Number.isInteger(value) && value >= 0 ? value : 0;
}

function integrityAlertText(integrity) {
  const categories = (integrity.categories || [])
    .map((id) => INTEGRITY_CATEGORY_LABELS[id] || "other")
    .join(", ");
  return "Possible rollback detected: " + integrityNumber(integrity.older) + " file(s) match an older state, " +
    integrityNumber(integrity.missing) + " are missing, " + integrityNumber(integrity.reappeared) +
    " deleted file(s) reappeared (" + categories + "). Nothing was deleted.";
}

function integrityAgeLine(integrity) {
  if (integrity.anchor === "none") return "No time anchor configured, data age unknown.";
  if (integrity.anchor === "blocked-by-anonymity") {
    return "Time anchor blocked in anonymity mode, data age unknown.";
  }
  if (integrity.anchor === "pending") return "Time anchor check running; reload to see the data age.";
  if (integrity.anchor === "failed") return "Time anchor not available, data age unknown.";
  if (!Number.isInteger(integrity.ageBlocks)) return "Data age unknown: no earlier block height is recorded.";
  const line = "Data last confirmed at block " + integrityNumber(integrity.confirmedHeight) + ", block " +
    integrityNumber(integrity.currentHeight) + " at this start (\u2248 " +
    Math.round(integrityNumber(integrity.ageBlocks) / 144) + " days).";
  return integrity.longOffline
    ? line + " Long offline or restored from a backup; these cannot be told apart."
    : line;
}

function integrityStatusLine(integrity) {
  if (integrity.state === "disabled") return "Rollback check is off: its file could not be used.";
  if (integrity.state === "watermark-newer-format") {
    return "Rollback check is off: its file was written by a newer version.";
  }
  const parts = [];
  if (integrity.state === "baseline-new") parts.push("Rollback check started new; earlier changes cannot be seen.");
  if (integrity.state === "watermark-unreadable") {
    parts.push("Rollback check file was unreadable and was set aside; the check started new.");
  }
  if (integrityNumber(integrity.uncertain) > 0) {
    parts.push(integrityNumber(integrity.uncertain) + " change(s) after an unclean stop could not be judged.");
  }
  parts.push(integrityAgeLine(integrity));
  return parts.join(" ");
}

function renderStorageIntegrity(integrity) {
  const alertEl = document.getElementById("integrity-alert");
  const statusEl = document.getElementById("integrity-status");
  if (!integrity) {
    alertEl.hidden = true;
    statusEl.textContent = "";
    return;
  }
  const finding = integrity.state === "finding";
  document.getElementById("integrity-alert-text").textContent = finding ? integrityAlertText(integrity) : "";
  alertEl.hidden = !finding;
  statusEl.textContent = integrityStatusLine(integrity);
}

document.getElementById("integrity-acknowledge").addEventListener("click", async () => {
  try {
    renderStorageIntegrity(await fetchJson("/api/node/integrity/acknowledge", { method: "POST" }));
  } catch (error) {
    document.getElementById("integrity-status").textContent = "Acknowledging failed; try again.";
  }
});

// V0.9.15 status panel. Every value is written through textContent; the node only ever sends enum-like strings,
// booleans and numbers here, never absolute paths.
async function loadNodeStatus() {
  try {
    const status = await fetchJson("/api/node/status");
    document.getElementById("node-status-dht").textContent = status.dhtFallback ? "active" : "off";
    document.getElementById("node-status-dht-note").textContent = status.dhtFallback
      ? "(DHT lookups reveal query timing and key interest to DHT peers; disable with --dht-fallback=false)"
      : "";
    document.getElementById("node-status-reachability").textContent = status.reachability;
    document.getElementById("node-status-relay").textContent = status.autoRelay
      ? (status.autoRelayRunning ? "running" : "enabled, not running") + " - " + status.relayReservations + " reservation(s)"
      : "off";
    document.getElementById("node-status-publish").textContent = status.publishRelayReliability ? "on" : "off";
    renderStorageIntegrity(status.storageIntegrity);
    renderAnonymityStatus(status);
    renderElectrumStatus(status.electrum);
    document.getElementById("node-status-acceptance-text").textContent =
      status.acceptanceGates.length === 0
        ? "No rule active: everybody is accepted."
        : "Active: " + status.acceptanceGates.join(", ");
    document.getElementById("node-status-mail-acceptance-text").textContent =
      status.mailAcceptanceGates.length === 0
        ? "No rule active: all mail is accepted."
        : "Active: " + status.mailAcceptanceGates.join(", ");
    const blocked = status.mailBlocked;
    const labels = {
      "veritas-below-threshold": "no Veritas path",
      "karma-below-threshold": "Karma too low",
      "all-active-gates-failed": "several rules",
      "policy": "other",
      "block-list": "blocked keys",
    };
    document.getElementById("node-status-mail-blocked").textContent =
      !blocked || blocked.total === 0
        ? "Blocked deliveries so far: 0"
        : "Blocked deliveries so far: " + blocked.total + " (" +
          Object.entries(blocked.byReason).map(([k, v]) => (labels[k] || "other") + ": " + v).join(", ") + ")";
    document.getElementById("node-status-config-file").textContent = status.configFile;
  } catch (error) {
    document.getElementById("node-status-dht").textContent = "unavailable";
  }
}

async function loadPeers() {
  try {
    const peers = await fetchJson("/api/peers");
    peerCountEl.textContent = `${peers.peers.length} peer${peers.peers.length === 1 ? "" : "s"}`;
  } catch (error) {
    peerCountEl.textContent = "peers unavailable";
  }
}

// V0.10.0-J3: two fixed placeholders for a body that is not here in anonymity mode (never server text). No animation,
// no automatic reload, no re-sorting.
const TIMELINE_TEXT_FETCHING = "Fetching through circuits; reload to see it.";
const TIMELINE_TEXT_NOT_FOUND = "Not found through two relays.";

function timelineBodyText(post) {
  if (post.contentState === "fetching") return TIMELINE_TEXT_FETCHING;
  if (post.contentState === "not-found") return TIMELINE_TEXT_NOT_FOUND;
  return post.text;
}

// Posts of muted and blocked keys are not rendered. "Show them" (undone by "Hide again") holds for this view only and is stored nowhere.
let showMutedPosts = false;
let ownFingerprint = null;
const timelineMutedNoteEl = document.getElementById("timeline-muted-note");
const timelineBlockStatusEl = document.getElementById("bl-timeline-status");

function renderTimelineItem(post) {
  const fragment = timelineItemTemplate.content.cloneNode(true);
  const li = fragment.querySelector(".timeline-item");

  window.LapisAddressBook.renderKeyLabel(li.querySelector(".timeline-author"), post.authorPublicKeyHex, post.author);
  li.querySelector(".timeline-timestamp").textContent = formatRelativeTime(post.publishedAtEpochSeconds);
  window.LapisBlockList.markBadge(li.querySelector(".timeline-block-badge"), post.authorPublicKeyHex);
  const muteButton = li.querySelector(".timeline-mute-button");
  // the own key can not be muted
  muteButton.hidden = ownFingerprint === null || post.author === ownFingerprint;
  window.LapisAddressBook.renderAriaLabel(muteButton, "Mute or block ", post.authorPublicKeyHex, post.author, "");
  window.LapisBlockList.bindTrigger(muteButton, () => ({
    hex: post.authorPublicKeyHex,
    fp: post.author,
    statusEl: timelineBlockStatusEl,
    focusFallbackEl: timelineBlockStatusEl,
    onChange: loadTimeline,
  }));
  li.querySelector(".timeline-text").textContent = timelineBodyText(post);
  li.querySelector(".timeline-ltr").textContent = ltrWeightText(post);
  renderProofBadge(li, post);

  // Karma is visually and structurally its own row, separate from the credibility badge above -
  // it never implies sort order or truth, only a personalized like count/score (see the
  // server-side KarmaScoring doc comment). Kept as a persistently-visible one-click control
  // (never behind a collapsed <details>, unlike the trust-rating form below), matching the
  // fach-spec's "one click" design for a like.
  const karmaEl = li.querySelector(".timeline-karma");
  const likeButton = li.querySelector(".timeline-like-button");
  const likeStatus = li.querySelector(".timeline-like-status");
  karmaEl.textContent = karmaText(post);

  likeButton.addEventListener("click", async () => {
    likeButton.disabled = true;
    likeStatus.textContent = "liking…";
    try {
      await fetchJson("/api/karma", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetCid: post.cid }),
      });
      likeStatus.textContent = "liked";
      // Reuses the same flashItem/lapis-flash animation as posting/rating, for felt confirmation -
      // see flashItem's doc comment. loadTimeline() wipes and rebuilds the whole list immediately
      // after, so the pause below keeps the flash from being cut off.
      flashItem(li);
      await new Promise((resolve) => setTimeout(resolve, 500));
      await loadTimeline();
    } catch (error) {
      likeStatus.textContent = `failed: ${error.message}`;
      likeButton.disabled = false;
    }
  });

  const badge = li.querySelector(".timeline-credibility-badge");
  badge.textContent = credibilityBadgeText(post);
  badge.classList.add("credibility-badge", credibilityBadgeClass(post));
  // Static, developer-authored strings only - never user/peer content - so a plain title
  // assignment (not innerHTML) keeps the file's textContent-only XSS discipline intact.
  badge.title = post.credibilityLevel === "NO_PATH"
    ? "You have no trust path to this author yet - this is not a bad rating, just unknown."
    : "How much people you trust, directly or transitively, vouch for this author, from your point of view.";

  const trustForm = li.querySelector(".trust-form");
  const trustTargetInput = li.querySelector(".trust-target");
  const trustSlider = li.querySelector(".trust-slider");
  const trustSliderValue = li.querySelector(".trust-slider-value");
  const trustComment = li.querySelector(".trust-comment");
  const trustStatus = li.querySelector(".trust-status");

  trustTargetInput.value = post.authorPublicKeyHex;
  trustSlider.addEventListener("input", () => {
    trustSliderValue.textContent = `${trustSlider.value}%`;
  });

  trustForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    trustStatus.textContent = "submitting…";
    try {
      const trustMicros = Math.round((Number(trustSlider.value) / 100) * 1000000);
      await fetchJson("/api/trust", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetPublicKeyHex: trustTargetInput.value,
          trustMicros,
          comment: trustComment.value,
        }),
      });
      trustStatus.textContent = "saved";
      // loadTimeline() wipes and rebuilds the whole list immediately after - without this
      // pause the flash animation would be cut off almost as soon as it starts.
      flashItem(li);
      await new Promise((resolve) => setTimeout(resolve, 500));
      await loadTimeline();
    } catch (error) {
      trustStatus.textContent = `failed: ${error.message}`;
    }
  });

  return fragment;
}

// the posts of the last load and the listed keys they were split by, to split them again when the list changes
let lastPosts = null;
let splitKeys = "";

function renderTimelinePosts(posts) {
  splitKeys = window.LapisBlockList.listedKeys();
  const split = window.LapisBlockList.splitHidden(posts, (post) => post.authorPublicKeyHex, showMutedPosts);
  timelineListEl.textContent = "";
  window.LapisBlockList.paintMutedNote(timelineMutedNoteEl, split.hidden, showMutedPosts, () => {
    showMutedPosts = !showMutedPosts;
    loadTimeline();
  });
  if (posts.length === 0) {
    const empty = document.createElement("li");
    empty.textContent = "No posts yet.";
    timelineListEl.appendChild(empty);
    return;
  }
  for (const post of split.visible) {
    timelineListEl.appendChild(renderTimelineItem(post));
  }
}

window.LapisBlockList.subscribe(() => {
  if (lastPosts !== null && window.LapisBlockList.listedKeys() !== splitKeys) renderTimelinePosts(lastPosts);
});

async function loadTimeline() {
  const includeFiltered = includeFilteredCheckbox.checked;
  timelineListEl.textContent = "";
  lastPosts = null;
  try {
    const posts = await fetchJson(`/api/timeline?includeFiltered=${includeFiltered}`);
    // read anew: the list may have been changed on another page
    await window.LapisBlockList.refresh();
    await identityLoaded;
    lastPosts = posts;
    // clears the list again: a second load may have run while this one waited
    renderTimelinePosts(posts);
  } catch (error) {
    const errorItem = document.createElement("li");
    errorItem.textContent = `failed to load timeline: ${error.message}`;
    timelineListEl.appendChild(errorItem);
  }
}

composeTextEl.addEventListener("input", () => {
  composeCountEl.textContent = `${utf8ByteLength(composeTextEl.value)} / ${MAX_POST_BODY_BYTES}`;
});

composeSubmitButton.addEventListener("click", async () => {
  const text = composeTextEl.value.trim();
  if (text.length === 0) return;
  if (utf8ByteLength(text) > MAX_POST_BODY_BYTES) {
    composeStatusEl.textContent = `failed: text must be at most ${MAX_POST_BODY_BYTES} UTF-8 bytes`;
    return;
  }
  composeStatusEl.textContent = "posting…";
  try {
    await fetchJson("/api/posts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    composeTextEl.value = "";
    composeCountEl.textContent = `0 / ${MAX_POST_BODY_BYTES}`;
    composeStatusEl.textContent = "posted";
    await loadTimeline();
    flashItem(timelineListEl.querySelector(".timeline-item"));
  } catch (error) {
    composeStatusEl.textContent = `failed: ${error.message}`;
  }
});

connectForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const multiaddr = connectMultiaddrInput.value.trim();
  if (multiaddr.length === 0) return;
  connectStatusEl.textContent = "connecting…";
  try {
    await fetchJson("/api/peers/connect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ multiaddr }),
    });
    connectStatusEl.textContent = "connected";
    connectMultiaddrInput.value = "";
    await loadPeers();
  } catch (error) {
    connectStatusEl.textContent = `failed: ${error.message}`;
  }
});

includeFilteredCheckbox.addEventListener("change", loadTimeline);
refreshButton.addEventListener("click", () => {
  loadTimeline();
  loadPeers();
});

// --- V0.4 connect panel: QR / deep-link key exchange (Part B) + self-trust-linking (Part C) ---

// The QR image cannot carry the API token header as a plain <img src>, so it is fetched and shown as a blob URL. A refusal
// (409 in anonymity mode, no token) leaves the image empty, as the broken image did before.
async function loadConnectQr() {
  try {
    const response = await LapisAuth.apiFetch("/api/connect/qr.svg");
    if (!response.ok) return;
    const blob = await response.blob();
    document.getElementById("connect-qr").src = URL.createObjectURL(blob);
  } catch (error) {
    // no QR code: the connect link below still works
  }
}

async function loadConnectInfo() {
  loadConnectQr();
  try {
    const info = await fetchJson("/api/connect/info");
    connectUriDisplayEl.value = info.uri;
  } catch (error) {
    connectUriDisplayEl.value = "";
    connectUriDisplayEl.placeholder = `connect link unavailable: ${error.message}`;
  }
}

connectUriCopyButton.addEventListener("click", async () => {
  if (!connectUriDisplayEl.value) return;
  try {
    await navigator.clipboard.writeText(connectUriDisplayEl.value);
    connectUriCopyStatusEl.textContent = "copied";
  } catch (error) {
    // Clipboard API can be unavailable (no secure context, no permission) - fall back to a
    // plain text-selection so the user can still copy manually via keyboard/right-click.
    connectUriDisplayEl.select();
    connectUriCopyStatusEl.textContent = "select-to-copy (clipboard unavailable)";
  }
});

// Resets the connect-uri-result panel back to its pre-connect state - shared by every path that
// starts a fresh "paste a link" attempt, so a previous connect's peer/rate-form never lingers
// stale on screen.
function resetConnectUriResult() {
  connectUriResultEl.hidden = true;
  connectUriResultPeerEl.textContent = "";
  connectUriActionStatusEl.textContent = "";
  connectUriRateForm.hidden = true;
  connectUriRateStatusEl.textContent = "";
}

connectUriForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const uri = connectUriInputEl.value.trim();
  if (uri.length === 0) return;
  connectUriStatusEl.textContent = "connecting…";
  resetConnectUriResult();
  try {
    const result = await fetchJson("/api/connect/uri", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ uri }),
    });
    connectUriStatusEl.textContent = "connected";
    connectUriInputEl.value = "";
    await loadPeers();

    connectUriResultPeerEl.textContent = `Connected to ${shortFingerprint(result.peerId)}`;
    connectUriResultEl.hidden = false;
    connectUriResultEl.dataset.publicKeyHex = result.publicKeyHex;
    flashItem(connectUriResultEl);
  } catch (error) {
    connectUriStatusEl.textContent = `failed: ${error.message}`;
  }
});

connectUriRateButton.addEventListener("click", () => {
  const publicKeyHex = connectUriResultEl.dataset.publicKeyHex;
  if (!publicKeyHex) return;
  connectUriRateTargetInput.value = publicKeyHex;
  connectUriRateForm.hidden = !connectUriRateForm.hidden;
});

connectUriRateSlider.addEventListener("input", () => {
  connectUriRateSliderValueEl.textContent = `${connectUriRateSlider.value}%`;
});

connectUriRateForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  connectUriRateStatusEl.textContent = "submitting…";
  try {
    const trustMicros = Math.round((Number(connectUriRateSlider.value) / 100) * 1000000);
    await fetchJson("/api/trust", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        targetPublicKeyHex: connectUriRateTargetInput.value,
        trustMicros,
        comment: connectUriRateCommentInput.value,
      }),
    });
    connectUriRateStatusEl.textContent = "saved";
    flashItem(connectUriResultEl);
  } catch (error) {
    connectUriRateStatusEl.textContent = `failed: ${error.message}`;
  }
});

connectUriSelfLinkButton.addEventListener("click", async () => {
  const publicKeyHex = connectUriResultEl.dataset.publicKeyHex;
  if (!publicKeyHex) return;
  connectUriSelfLinkButton.disabled = true;
  connectUriActionStatusEl.textContent = "linking…";
  try {
    await fetchJson("/api/self-link", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targetPublicKeyHex: publicKeyHex, label: "device" }),
    });
    connectUriActionStatusEl.textContent = "linked";
    flashItem(connectUriResultEl);
    await loadTimeline();
  } catch (error) {
    connectUriActionStatusEl.textContent = `failed: ${error.message}`;
    connectUriSelfLinkButton.disabled = false;
  }
});

const identityLoaded = loadIdentity();
loadNodeStatus();
loadPeers();
loadTimeline();
loadConnectInfo();
