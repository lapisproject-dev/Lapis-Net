// Lapis Net DM client (V0.8.6b). Plain vanilla JS, no framework, no build step - fetch() against
// the JSON routes installed by DmApi.kt (installDmRoutes). Mirrors mail.js's established
// conventions in this module (see that file's own header comment for the reasoning behind each
// one, restated briefly here):
//
// - Promise/.then()-based, NEVER async/await - MailXssRenderingTest.kt's headless-browser test
//   engine cannot parse `async function` syntax at all; the same constraint applies to any future
//   DmXssRenderingTest.kt written against this file.
// - XSS hygiene (CRITICAL, non-negotiable - see DmApi.kt's file-header doc comment): every place
//   that renders body/attachment-name/peer-derived content into the DOM MUST use textContent,
//   never innerHTML. Every such assignment in this file goes through the single setText() helper
//   below - there is no other DOM-insertion path for sender-controlled content anywhere in this
//   file. Message bodies are shown as their VERBATIM plaintext inside a <pre> element with CSS
//   white-space: pre-wrap, so line breaks are preserved without any HTML interpretation.

const MAX_DM_BODY_BYTES = 32768;

// V0.10.0-F1 anonymity mode. Every text below is fixed in this file; nothing from the server response is ever shown
// for an error (only the code is looked up here), and everything is written through setText()/textContent.
const DM_ANONYMITY_NOTICE =
  "Anonymity mode: messages travel over circuits. The recipient sees who you are. Only people who are in anonymity mode as well can be reached. Attachments (at most 4 MiB each) are fetched from the sender's node through circuits, only while the sender is online.";
const DM_ATTACHMENT_NOTE =
  "Attachments: at most 4 MiB each. The recipient fetches them from your node through circuits while you are online.";
const DM_ERROR_TEXTS = {
  "recipient-not-reachable-anonymously":
    "This person cannot be reached anonymously. Nothing was sent.",
  "anonymity-not-ready": "Anonymity mode is not ready yet. Nothing was sent, please try again shortly.",
  "rate-limited": "Circuit builds are being rate limited. Nothing was sent, please try again later.",
  "message-too-large-anonymous": "This message is too long for anonymity mode (about 5 KB). Nothing was sent.",
  "attachments-unavailable-anonymous": "An attachment is not available on this node. Nothing was sent.",
  "attachment-too-large-anonymous": "An attachment is too large for anonymity mode (at most 4 MiB each). Nothing was sent.",
  "dm-send-failed": "The message could not be sent.",
};
// Wave Q21: downloads in anonymity mode go through fetch(); a refusal shows one of these fixed texts, never the
// server's text.
const DM_ATTACHMENT_DOWNLOAD_TEXTS = {
  "attachments-unavailable-anonymous": "This attachment is not available: the sender is offline or no longer has it.",
  "attachment-too-large-anonymous": "This attachment is too large for anonymity mode (at most 4 MiB).",
  "attachment-fetch-timeout-anonymous": "Fetching the attachment through circuits took too long. Please try again.",
  "anonymity-not-ready": "Anonymity mode is not ready yet. Please try again shortly.",
  "rate-limited": "Too many attachment fetches right now. Please try again shortly.",
};
const DM_ATTACHMENT_DOWNLOAD_FALLBACK = "The attachment could not be fetched.";
const DM_ATTACHMENT_DOWNLOAD_REFUSED =
  "The download was refused: this node could not verify where the request came from. Please use a current browser.";
const DM_ATTACHMENT_DOWNLOAD_PENDING = "fetching through circuits…";
const DM_ERROR_FALLBACK = "The message could not be sent.";

// Expiry of the stored history. Fixed texts; only numbers and dates from the server are inserted.
const DM_HISTORY_KEY_TEXTS = {
  "keys-unreadable":
    "Not saved: the stored message history of this node cannot be read. Nothing is deleted, but new messages are lost when the node stops.",
  "keys-missing":
    "Not saved: the key file of the message history is missing. Nothing is deleted, but new messages are lost when the node stops. Restore keys.bin from a backup. Only if you have none: stop the node and delete the dm-history directory. This permanently deletes the stored history.",
  "keys-newer-format":
    "Not saved: the message history was written by a newer version of Lapis Net. Nothing is deleted, but new messages are lost when the node stops.",
};
const DM_HISTORY_NOT_REACHED = " Attachments, backups and the other side's copy are not deleted.";
// the caps of DmStore, which apply independently of the retention time
const DM_HISTORY_LIMITS = "Only the newest 500 messages (at most 4 MiB) of each conversation are kept.";
const DM_HISTORY_UNAVAILABLE = "The retention status of the message history is not available.";
const DM_HISTORY_ACKNOWLEDGE_FAILED = "Acknowledging failed; try again.";
const DM_DELIVERY_TEXTS = {
  direct: { SENT: "SENT", QUEUED_FOR_PICKUP: "QUEUED_FOR_PICKUP" },
  circuit: {
    SENT: "delivered through circuits",
    QUEUED_FOR_PICKUP: "queued: announced through relays until the recipient picks it up (up to 48 hours)",
  },
};
let anonymousMode = false;

// Wave Q21-DF: forwarding a received message. Fixed texts; "Nothing was sent" only for codes the server raises before it
// sends. Anything unknown, a lost answer or "Stop waiting" says that the message may still arrive.
const DM_FORWARD_ERROR_TEXTS = {
  "forward-source-not-found":
    "The message to forward is no longer on this node (messages are kept only until it restarts). Nothing was sent.",
  "forward-source-quarantined": "Accept this contact before forwarding its messages. Nothing was sent.",
  "recipient-not-reachable-anonymously":
    "This person cannot be reached anonymously. Nothing was sent and no attachment was fetched.",
  "forward-recipient-lost":
    "The recipient could no longer be reached after the attachments were fetched. Nothing was sent.",
  "attachment-too-large-anonymous":
    "A forwarded attachment is larger than 4 MiB, the limit in anonymity mode. Remove it and try again. Nothing was sent.",
  "message-too-large-anonymous": DM_ERROR_TEXTS["message-too-large-anonymous"],
  "attachments-too-large":
    "The forwarded attachments exceed the size limit (16 MiB each, 32 MiB in total). Nothing was sent.",
  "too-many-attachments": "At most 4 attachments can be forwarded. Nothing was sent.",
  "attachments-unavailable":
    "An attachment could not be fetched: the original sender is offline or no longer has it. Nothing was sent.",
  "attachment-fetch-timeout": "Fetching the attachments took too long. Nothing was sent, please try again later.",
  "attachment-verification-failed": "A fetched attachment did not match the original. Nothing was sent.",
  "anonymity-not-ready": DM_ERROR_TEXTS["anonymity-not-ready"],
  "rate-limited": DM_ERROR_TEXTS["rate-limited"],
  "dm-send-failed":
    "Forwarding failed while sending. The message may still arrive; check this conversation before trying again.",
};
const DM_FORWARD_FALLBACK =
  "Forwarding did not finish. The node may still forward the message; check this conversation before trying again.";
const DM_FORWARD_STOPPED =
  "Stopped waiting. The node may still forward the message; check this conversation before trying again.";
const DM_FORWARD_PENDING_DIRECT = "Fetching the attachments from the original sender (up to 4 minutes)…";
const DM_FORWARD_PENDING_CIRCUIT =
  "Fetching the attachments from the original sender through circuits (up to 4 minutes)…";
const DM_FORWARD_NOTE =
  "Attachments that are not on this node are fetched from the original sender first. The original sender can notice the fetch.";
const DM_FORWARD_NOTE_CIRCUIT =
  "Attachments that are not on this node are fetched from the original sender through circuits first. The original sender can notice the fetch.";
const DM_FORWARD_CLIENT_TIMEOUT_MS = 300000;
const DM_FORWARD_MARKER = "---------- Forwarded message ----------";

/** "7 January 2027" for "2027-01-07"; "" for anything else. */
function dmHistoryDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return "";
  return new Date(value + "T00:00:00Z").toLocaleDateString("en-GB", {
    day: "numeric",
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  });
}

/** "December 2026" for "2026-12"; "" for anything else. */
function dmHistoryMonth(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}$/.test(value)) return "";
  return new Date(value + "-01T00:00:00Z").toLocaleDateString("en-GB", {
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  });
}

function dmHistoryDays(value) {
  return Number.isInteger(value) ? value + " days" : "";
}

function dmHistoryPausedText(retention) {
  const ahead = Number.isInteger(retention.clockAheadDays) ? retention.clockAheadDays : 0;
  if (retention.pauseReason === "clock-implausible") {
    return "Paused: the system clock shows a date before this version of Lapis Net existed. Nothing is deleted until the clock is correct.";
  }
  if (retention.pauseReason === "anchor-mismatch") {
    return "Paused: the system clock differs from the Bitcoin chain time by " + ahead +
      " days. Nothing is deleted while they disagree. Correct the clock if it is wrong.";
  }
  return "Paused: the clock is " + ahead +
    " days ahead of the last time this node ran. Deletion is paused for 72 hours of run time. After that the clock is taken as correct and messages that are expired by it are permanently deleted. Correct a wrong clock before then.";
}

function dmHistoryStatusText(retention) {
  if (retention.state === "paused-clock") return dmHistoryPausedText(retention);
  const next = retention.nextDeletionMonth
    ? " Next: messages stored in " + dmHistoryMonth(retention.nextDeletionMonth) + " are deleted on " +
      dmHistoryDate(retention.nextDeletionDate) + " (or at the next start after that day)."
    : "";
  if (retention.state === "never") return "Messages are not deleted because of their age. " + DM_HISTORY_LIMITS;
  if (retention.state === "deferred-change") {
    const value = Number.isInteger(retention.retentionDays) ? dmHistoryDays(retention.retentionDays) : "";
    return "The shorter retention time of " + value + " applies from " +
      dmHistoryDate(retention.deferredUntilDate) + ". Until then the previous one applies." + next + DM_HISTORY_NOT_REACHED;
  }
  return "Messages on this node are deleted " + dmHistoryDays(retention.retentionDays) +
    " after the end of the month they were stored in." + next + DM_HISTORY_NOT_REACHED;
}

function dmHistoryNoticeText(retention) {
  const month = dmHistoryMonth(retention.migrationMonth);
  const stored = "Your existing message history now counts as stored in " + month + ".";
  if (!Number.isInteger(retention.retentionDays)) return stored + " It is not deleted because of its age.";
  return stored + " Messages are now deleted " + dmHistoryDays(retention.retentionDays) +
    " after the end of their month. To stop deletion by age, set dmHistory.retentionDays=never in browser.properties " +
    "(or --dm-history-retention-days=never) and restart the node. Deletion does not reach backups, attachments or the other side.";
}

// unchanged texts are left alone, so that a refresh does not announce the alert again
function setTextIfChanged(el, value) {
  if (el.textContent !== value) el.textContent = value;
}

function renderDmHistoryRetention(retention) {
  const alertEl = document.getElementById("dm-history-alert");
  const noticeEl = document.getElementById("dm-history-notice");
  const statusEl = document.getElementById("dm-history-retention");
  const unusable = Object.prototype.hasOwnProperty.call(DM_HISTORY_KEY_TEXTS, retention.state);
  setTextIfChanged(document.getElementById("dm-history-alert-text"), unusable ? DM_HISTORY_KEY_TEXTS[retention.state] : "");
  alertEl.hidden = !unusable;
  setTextIfChanged(statusEl, unusable ? "" : dmHistoryStatusText(retention));
  const notice = !unusable && retention.showNotice === true;
  setTextIfChanged(document.getElementById("dm-history-notice-text"), notice ? dmHistoryNoticeText(retention) : "");
  noticeEl.hidden = !notice;
}

function loadDmHistoryRetention() {
  LapisAuth.apiFetch("/api/dm/history-retention")
    .then((response) => {
      if (!response.ok) throw new Error("status");
      return response.json();
    })
    .then(renderDmHistoryRetention)
    .catch(() => setText(document.getElementById("dm-history-retention"), DM_HISTORY_UNAVAILABLE));
}

document.getElementById("dm-history-acknowledge").addEventListener("click", () => {
  const errorEl = document.getElementById("dm-history-notice-error");
  setText(errorEl, "");
  LapisAuth.apiFetch("/api/dm/history-retention/acknowledge", { method: "POST" })
    .then((response) => {
      if (!response.ok) throw new Error("acknowledge");
      return response.json();
    })
    .then((retention) => {
      renderDmHistoryRetention(retention);
      // the focused button is gone now
      const statusEl = document.getElementById("dm-history-retention");
      statusEl.tabIndex = -1;
      statusEl.focus();
    })
    .catch(() => setText(errorEl, DM_HISTORY_ACKNOWLEDGE_FAILED));
});

function dmForwardErrorText(error) {
  const code = error && error.message;
  return Object.prototype.hasOwnProperty.call(DM_FORWARD_ERROR_TEXTS, code)
    ? DM_FORWARD_ERROR_TEXTS[code]
    : DM_FORWARD_FALLBACK;
}

/** "512 B", "2.0 KiB", "3.0 MiB"; an unknown size gives "". */
function formatBytes(size) {
  if (typeof size !== "number" || !isFinite(size) || size < 0) return "";
  if (size < 1024) return `${size} B`;
  const kib = (size / 1024).toFixed(1);
  if (size < 1048576 && kib !== "1024.0") return `${kib} KiB`;
  return `${(size / 1048576).toFixed(1)} MiB`;
}

function dmErrorText(error) {
  const code = error && error.message;
  return Object.prototype.hasOwnProperty.call(DM_ERROR_TEXTS, code) ? DM_ERROR_TEXTS[code] : DM_ERROR_FALLBACK;
}

function attachmentDownloadText(code) {
  return Object.prototype.hasOwnProperty.call(DM_ATTACHMENT_DOWNLOAD_TEXTS, code)
    ? DM_ATTACHMENT_DOWNLOAD_TEXTS[code]
    : DM_ATTACHMENT_DOWNLOAD_FALLBACK;
}

/** Fetches an attachment with the API token (in anonymity mode through circuits, which may take a while) and saves
 * it; errors as fixed text. A plain link could not carry the token header. */
function downloadAttachment(url, fileName, statusEl) {
  setText(statusEl, anonymousMode ? DM_ATTACHMENT_DOWNLOAD_PENDING : "downloading…");
  LapisAuth.apiFetch(url)
    .then((response) => {
      if (response.ok) {
        return response.blob().then((blob) => {
          const href = URL.createObjectURL(blob);
          const anchor = document.createElement("a");
          anchor.href = href;
          anchor.download = fileName;
          document.body.appendChild(anchor);
          anchor.click();
          anchor.remove();
          setTimeout(() => URL.revokeObjectURL(href), 60000);
          setText(statusEl, "");
        });
      }
      // fix wave F7: the request guard refused the download
      if (response.status === 403) return setText(statusEl, DM_ATTACHMENT_DOWNLOAD_REFUSED);
      const contentType = response.headers.get("content-type") || "";
      const bodyPromise = contentType.includes("application/json") ? response.json() : Promise.resolve(null);
      return bodyPromise.then((body) => setText(statusEl, attachmentDownloadText(body && body.error)));
    })
    .catch(() => setText(statusEl, DM_ATTACHMENT_DOWNLOAD_FALLBACK));
}

function deliveryText(message) {
  const route = message.route === "circuit" ? "circuit" : "direct";
  const table = DM_DELIVERY_TEXTS[route];
  return Object.prototype.hasOwnProperty.call(table, message.deliveryState) ? table[message.deliveryState] : message.deliveryState;
}

function utf8ByteLength(text) {
  return new TextEncoder().encode(text).length;
}

/** The ONE place any sender-controlled string is written into the DOM. Always textContent, never
 * innerHTML - see this file's header comment. */
function setText(el, value) {
  el.textContent = value == null ? "" : value;
}

function fetchJson(url, options) {
  return LapisAuth.apiFetch(url, options).then((response) => {
    const contentType = response.headers.get("content-type") || "";
    const bodyPromise = contentType.includes("application/json") ? response.json() : Promise.resolve(null);
    return bodyPromise.then((body) => {
      if (!response.ok) {
        const message = body && body.error ? body.error : `request failed: ${response.status}`;
        throw new Error(message);
      }
      return body;
    });
  });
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

function arrayBufferToBase64(buffer) {
  let binary = "";
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

const identityFingerprintEl = document.getElementById("identity-fingerprint");

const openForm = document.getElementById("dm-open-form");
const openPeerEl = document.getElementById("dm-open-peer");

const refreshButton = document.getElementById("dm-refresh-button");
const conversationListEl = document.getElementById("dm-conversation-list");
const conversationItemTemplate = document.getElementById("dm-conversation-item-template");

const threadPanel = document.getElementById("dm-thread-panel");
const threadPeerEl = document.getElementById("dm-thread-peer");
const contactStatusTextEl = document.getElementById("dm-contact-status-text");
const acceptButton = document.getElementById("dm-accept-button");
const removeButton = document.getElementById("dm-remove-button");
const removeConfirmEl = document.getElementById("dm-remove-confirm");
const removeCancelButton = document.getElementById("dm-remove-cancel");
const removeConfirmButton = document.getElementById("dm-remove-confirm-button");
const messageListEl = document.getElementById("dm-message-list");
const messageItemTemplate = document.getElementById("dm-message-item-template");
const messageAttachmentItemTemplate = document.getElementById("dm-message-attachment-item-template");

const composeForm = document.getElementById("dm-compose-form");
const composeBodyEl = document.getElementById("dm-compose-body");
const composeStatusEl = document.getElementById("dm-compose-status");
const composeAttachmentRowsEl = document.getElementById("dm-compose-attachment-rows");
const addAttachmentButton = document.getElementById("dm-add-attachment");
const attachmentRowTemplate = document.getElementById("dm-attachment-row-template");

const composeSubmitButton = document.getElementById("dm-compose-submit");
const forwardPickerTemplate = document.getElementById("dm-forward-picker-template");
const forwardedRowTemplate = document.getElementById("dm-forwarded-row-template");
const forwardBannerEl = document.getElementById("dm-forward-banner");
const forwardBannerTextEl = document.getElementById("dm-forward-banner-text");
const forwardCancelButton = document.getElementById("dm-forward-cancel");
const forwardedEl = document.getElementById("dm-forwarded");
const forwardedRowsEl = document.getElementById("dm-forwarded-rows");
const forwardNoteEl = document.getElementById("dm-forward-note");
const addAttachmentForwardNoteEl = document.getElementById("dm-add-attachment-forward-note");
const stopWaitingButton = document.getElementById("dm-stop-waiting");

let currentPeerHex = null;
/** null, or {targetPeerHex, sourcePeerHex, sourceEpochSecond, senderLabel, attachments: [{cid,name,size}], insertedText} */
let forwardDraft = null;
// the one open "Forward to" row
let openPicker = null;
// non-null while a forward request is in flight; calling it stops waiting
let stopForward = null;
const fingerprintByPeer = new Map();
// contact state of the open conversation: peerAccepted comes from GET /api/dm/{peer}/status (also right for peers
// without history), threadQuarantined from the history
let contactStatusSeq = 0;
let peerAccepted = false;
let threadQuarantined = false;
// true while a plain send is in flight; the forward flow has its own state (forwardDraft / stopForward)
let sendInFlight = false;
let removeInFlight = false;

// What may leave this node inside a quoted message: never a local name, see addressbook.js.
function wireSafeLabel(peerHex) {
  return window.LapisAddressBook.wireSafeLabel(peerHex, fingerprintByPeer.get(peerHex) || peerHex);
}

function loadIdentity() {
  fetchJson("/api/identity")
    .then((identity) => setText(identityFingerprintEl, identity.fingerprint))
    .catch(() => setText(identityFingerprintEl, "identity unavailable"));
}

// --- conversation list ---

function renderConversationItem(conversation) {
  const fragment = conversationItemTemplate.content.cloneNode(true);
  const li = fragment.querySelector(".dm-conversation-item");
  window.LapisAddressBook.renderKeyLabel(
    li.querySelector(".dm-conversation-peer"),
    conversation.peerPublicKeyHex,
    conversation.peerFingerprint,
  );
  setText(li.querySelector(".dm-conversation-time"), formatRelativeTime(conversation.lastMessage.epochSecond));
  const directionPrefix = conversation.lastMessage.direction === "outbound" ? "you: " : "";
  setText(li.querySelector(".dm-conversation-preview"), directionPrefix + conversation.lastMessage.body);
  window.LapisBlockList.markPreview(li.querySelector(".dm-conversation-preview"), conversation.peerPublicKeyHex);
  const badge = li.querySelector(".dm-quarantine-badge");
  badge.hidden = !(conversation.lastMessage.quarantined && !conversation.accepted);
  li.classList.toggle("active", conversation.peerPublicKeyHex === currentPeerHex);
  li.addEventListener("click", () => openConversation(conversation.peerPublicKeyHex));
  return fragment;
}

// --- contact status (accept / remove) ---

function updateRemoveButtonState() {
  removeButton.disabled = sendInFlight || removeInFlight || forwardDraft !== null || stopForward !== null;
}

function renderContactStatus() {
  if (peerAccepted) {
    setText(contactStatusTextEl, "Accepted contact");
  } else if (threadQuarantined) {
    setText(contactStatusTextEl, "Not a contact - inbound messages are quarantined.");
  } else {
    setText(contactStatusTextEl, "Not a contact - new messages from this person go through the request check.");
  }
  acceptButton.hidden = peerAccepted;
  removeButton.hidden = !peerAccepted;
  if (!peerAccepted) removeConfirmEl.hidden = true;
  updateRemoveButtonState();
}

function closeRemoveConfirm(focusTarget) {
  removeConfirmEl.hidden = true;
  removeCancelButton.disabled = false;
  removeConfirmButton.disabled = false;
  if (focusTarget) focusTarget.focus();
}

// Reads the acceptance state of the open peer from the server. A response that belongs to an older request, an older
// peer, or that started before the last accept/remove is ignored (see invalidateContactStatus).
function refreshContactStatus() {
  if (!currentPeerHex) return;
  const peerHex = currentPeerHex;
  const seq = ++contactStatusSeq;
  fetchJson(`/api/dm/${encodeURIComponent(peerHex)}/status`)
    .then((status) => {
      if (seq !== contactStatusSeq || peerHex !== currentPeerHex) return;
      peerAccepted = !!status.accepted;
      renderContactStatus();
    })
    .catch(() => {
      // keep the state shown so far
    });
}

function invalidateContactStatus() {
  contactStatusSeq++;
}

function loadConversationList() {
  window.LapisBlockList.sync();
  conversationListEl.textContent = "";
  fetchJson("/api/dm")
    .then((conversations) => {
      for (const c of conversations) fingerprintByPeer.set(c.peerPublicKeyHex, c.peerFingerprint);
      refreshContactStatus();
      if (conversations.length === 0) {
        const empty = document.createElement("li");
        setText(empty, "No conversations yet.");
        conversationListEl.appendChild(empty);
        return;
      }
      for (const conversation of conversations) {
        conversationListEl.appendChild(renderConversationItem(conversation));
      }
    })
    .catch((error) => {
      const errorItem = document.createElement("li");
      setText(errorItem, `failed to load conversations: ${error.message}`);
      conversationListEl.appendChild(errorItem);
    });
}

// --- thread / message list ---

function attachmentDownloadHref(peerHex, cid) {
  return `/api/dm/attachment/${encodeURIComponent(peerHex)}/${encodeURIComponent(cid)}`;
}

function renderMessageAttachmentsInto(container, peerHex, attachments) {
  container.textContent = "";
  for (const attachment of attachments) {
    const fragment = messageAttachmentItemTemplate.content.cloneNode(true);
    const linkEl = fragment.querySelector(".dm-message-attachment-link");
    const metaEl = fragment.querySelector(".dm-message-attachment-meta");
    setText(linkEl, attachment.name);
    // A plain link cannot carry the API token header, so every click goes through fetch() + a blob download. In
    // anonymity mode there is no automatic fetch; a click fetches through circuits (from the sender's onion service)
    // and shows a fixed text if that fails.
    const statusEl = fragment.querySelector(".dm-message-attachment-status");
    const url = attachmentDownloadHref(peerHex, attachment.cid);
    // DOM property assignment, never string-concatenated into markup (see mail.js's header comment, rule 3).
    linkEl.href = url;
    linkEl.addEventListener("click", (event) => {
      event.preventDefault();
      downloadAttachment(url, attachment.name, statusEl);
    });
    setText(metaEl, anonymousMode ? `${attachment.size} bytes` : `${attachment.mime}, ${attachment.size} bytes`);
    container.appendChild(fragment);
  }
}

function renderMessageItem(peerHex, message) {
  const fragment = messageItemTemplate.content.cloneNode(true);
  const li = fragment.querySelector(".dm-message-item");
  li.classList.add(message.direction);
  setText(li.querySelector(".dm-message-direction"), message.direction === "outbound" ? "You" : "Them");
  setText(li.querySelector(".dm-message-time"), formatRelativeTime(message.epochSecond));
  const statusEl = li.querySelector(".dm-message-status");
  if (message.direction === "outbound") {
    setText(statusEl, deliveryText(message));
  } else {
    setText(statusEl, message.quarantined ? "quarantined" : "");
  }
  setText(li.querySelector(".dm-message-body"), message.body);
  renderMessageAttachmentsInto(li.querySelector(".dm-message-attachments"), peerHex, message.attachments);
  wireForwardButton(li, peerHex, message);
  return fragment;
}

// --- wave Q21-DF: forwarding ---

function wireForwardButton(li, peerHex, message) {
  const button = li.querySelector(".dm-forward-button");
  // never for own or quarantined messages (the server refuses a quarantined source as well)
  if (message.direction !== "inbound" || message.quarantined) {
    button.remove();
    return;
  }
  button.hidden = false;
  window.LapisAddressBook.renderAriaLabel(
    button,
    "Forward message from ",
    peerHex,
    fingerprintByPeer.get(peerHex) || peerHex,
    ` (${formatRelativeTime(message.epochSecond)})`,
  );
  button.addEventListener("click", () => openForwardPicker(li, peerHex, message));
}

function closeForwardPicker() {
  if (openPicker) openPicker.remove();
  openPicker = null;
}

function openForwardPicker(li, sourcePeerHex, message) {
  if (stopForward) return;
  closeForwardPicker();
  const fragment = forwardPickerTemplate.content.cloneNode(true);
  const picker = fragment.querySelector(".dm-forward-picker");
  const select = picker.querySelector(".dm-forward-target");
  const continueButton = picker.querySelector(".dm-forward-continue");
  const label = picker.querySelector("label");
  select.id = "dm-forward-target-select";
  label.setAttribute("for", select.id);
  continueButton.disabled = true;
  picker.querySelector(".dm-forward-picker-cancel").addEventListener("click", () => closeForwardPicker());
  continueButton.addEventListener("click", () => {
    const target = select.value;
    if (!target || stopForward) return;
    const senderLabel = wireSafeLabel(sourcePeerHex);
    closeForwardPicker();
    cancelForward();
    openConversation(target);
    beginForward(target, sourcePeerHex, senderLabel, message);
  });
  openPicker = picker;
  li.appendChild(fragment);
  fetchJson("/api/dm")
    .then((conversations) => {
      if (openPicker !== picker) return;
      const targets = conversations.filter(
        (c) => c.accepted && c.peerPublicKeyHex !== sourcePeerHex,
      );
      for (const conversation of targets) {
        fingerprintByPeer.set(conversation.peerPublicKeyHex, conversation.peerFingerprint);
        const option = document.createElement("option");
        option.value = conversation.peerPublicKeyHex;
        window.LapisAddressBook.renderKeyLabel(option, conversation.peerPublicKeyHex, conversation.peerFingerprint);
        select.appendChild(option);
      }
      const empty = targets.length === 0;
      picker.querySelector(".dm-forward-empty").hidden = !empty;
      select.hidden = empty;
      continueButton.hidden = empty;
      continueButton.disabled = empty;
    })
    .catch(() => {
      if (openPicker !== picker) return;
      closeForwardPicker();
      setText(composeStatusEl, "failed to load conversations");
    });
}

function renderForwardState() {
  const active = forwardDraft !== null;
  updateRemoveButtonState();
  forwardBannerEl.hidden = !active;
  forwardNoteEl.hidden = !active;
  addAttachmentForwardNoteEl.hidden = !active;
  addAttachmentButton.disabled = active;
  forwardedRowsEl.textContent = "";
  forwardedEl.hidden = !active || forwardDraft.attachments.length === 0;
  if (!active) return;
  setText(
    forwardBannerTextEl,
    `Forwarding a message from ${forwardDraft.senderLabel} with ${forwardDraft.attachments.length} attachment(s). ` +
      "The quote names the sender; you can edit it.",
  );
  setText(forwardNoteEl, anonymousMode ? DM_FORWARD_NOTE_CIRCUIT : DM_FORWARD_NOTE);
  for (const attachment of forwardDraft.attachments) {
    const fragment = forwardedRowTemplate.content.cloneNode(true);
    setText(fragment.querySelector(".dm-forwarded-name"), attachment.name);
    setText(fragment.querySelector(".dm-forwarded-size"), formatBytes(attachment.size));
    const removeButton = fragment.querySelector(".dm-forwarded-remove");
    removeButton.setAttribute("aria-label", "Remove " + attachment.name);
    removeButton.addEventListener("click", () => {
      if (stopForward || !forwardDraft) return;
      forwardDraft.attachments = forwardDraft.attachments.filter((other) => other !== attachment);
      renderForwardState();
    });
    forwardedRowsEl.appendChild(fragment);
  }
}

function beginForward(targetPeerHex, sourcePeerHex, senderLabel, message) {
  // a textarea normalises line breaks; do it first so that "Cancel forward" finds the inserted text again
  const body = String(message.body).replace(/\r\n?/g, "\n");
  const insertedText = `\n\n${DM_FORWARD_MARKER}\nFrom: ${senderLabel}\n\n${body}`;
  composeBodyEl.value = composeBodyEl.value + insertedText;
  composeAttachmentRowsEl.textContent = "";
  setText(composeStatusEl, "");
  forwardDraft = {
    targetPeerHex,
    sourcePeerHex,
    sourceEpochSecond: message.epochSecond,
    senderLabel,
    attachments: message.attachments.map((a) => ({ cid: a.cid, name: a.name, size: a.size })),
    insertedText,
  };
  renderForwardState();
}

/** Drops the forward and only the text it inserted; text the user changed or wrote stays. */
function cancelForward() {
  if (!forwardDraft || stopForward) return;
  const inserted = forwardDraft.insertedText;
  if (composeBodyEl.value.endsWith(inserted)) {
    composeBodyEl.value = composeBodyEl.value.slice(0, composeBodyEl.value.length - inserted.length);
  }
  forwardDraft = null;
  renderForwardState();
}

function setForwardSending(on) {
  composeSubmitButton.disabled = on;
  forwardCancelButton.disabled = on;
  Array.prototype.forEach.call(forwardedRowsEl.querySelectorAll(".dm-forwarded-remove"), (button) => {
    button.disabled = on;
  });
  stopWaitingButton.hidden = !on;
}

function submitForward() {
  const draft = forwardDraft;
  setText(
    composeStatusEl,
    draft.attachments.length === 0
      ? "Sending…"
      : anonymousMode
        ? DM_FORWARD_PENDING_CIRCUIT
        : DM_FORWARD_PENDING_DIRECT,
  );
  // per send: the late answer of a stopped request is ignored
  let aborted = false;
  let timer = null;
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const finish = () => {
    clearTimeout(timer);
    stopForward = null;
    setForwardSending(false);
    updateRemoveButtonState();
  };
  stopForward = () => {
    aborted = true;
    if (controller) controller.abort();
    setText(composeStatusEl, DM_FORWARD_STOPPED);
    finish();
  };
  setForwardSending(true);
  updateRemoveButtonState();
  // window.__dmForwardTimeoutMs is read by tests only
  timer = setTimeout(
    () => {
      if (!aborted && stopForward) stopForward();
    },
    window.__dmForwardTimeoutMs || DM_FORWARD_CLIENT_TIMEOUT_MS,
  );
  const options = {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      body: composeBodyEl.value,
      sourcePeerHex: draft.sourcePeerHex,
      sourceEpochSecond: draft.sourceEpochSecond,
      sourceAttachmentCids: draft.attachments.map((a) => a.cid),
    }),
  };
  if (controller) options.signal = controller.signal;
  fetchJson(`/api/dm/${encodeURIComponent(draft.targetPeerHex)}/forward`, options).then(
    (result) => {
      if (aborted) return;
      finish();
      forwardDraft = null;
      composeBodyEl.value = "";
      renderForwardState();
      setText(composeStatusEl, `Forwarded. ${deliveryText(result)}`);
      loadThread(currentPeerHex);
      loadConversationList();
    },
    (error) => {
      if (aborted) return;
      finish();
      setText(composeStatusEl, dmForwardErrorText(error));
    },
  );
}

forwardCancelButton.addEventListener("click", () => cancelForward());
stopWaitingButton.addEventListener("click", () => {
  if (stopForward) stopForward();
});

function loadThread(peerHex) {
  openPicker = null;
  messageListEl.textContent = "";
  fetchJson(`/api/dm/${encodeURIComponent(peerHex)}`)
    .then((messages) => {
      threadQuarantined = messages.some((m) => m.direction === "inbound" && m.quarantined);
      renderContactStatus();
      for (const message of messages) {
        messageListEl.appendChild(renderMessageItem(peerHex, message));
      }
      messageListEl.scrollTop = messageListEl.scrollHeight;
    })
    .catch((error) => {
      const errorEl = document.createElement("li");
      setText(errorEl, `failed to load conversation: ${error.message}`);
      messageListEl.appendChild(errorEl);
    });
}

function openConversation(rawPeerHex) {
  // the server answers with lowercase hex, and the list/active comparisons rely on that
  const peerHex = rawPeerHex.toLowerCase();
  // while a forward is in flight the page stays on its conversation ("Stop waiting" frees it)
  if (stopForward && peerHex !== currentPeerHex) return;
  // a forward belongs to its target conversation only
  if (forwardDraft && forwardDraft.targetPeerHex !== peerHex) cancelForward();
  if (peerHex !== currentPeerHex) {
    // a peer change closes an open confirmation and forgets the old peer's contact state
    removeConfirmEl.hidden = true;
    removeCancelButton.disabled = false;
    removeConfirmButton.disabled = false;
    peerAccepted = false;
    threadQuarantined = false;
    invalidateContactStatus();
    renderContactStatus();
  }
  if (peerHex !== currentPeerHex) setText(document.getElementById("dm-block-status"), "");
  currentPeerHex = peerHex;
  window.LapisBlockList.sync();
  const fingerprint = fingerprintByPeer.get(peerHex) || peerHex;
  window.LapisAddressBook.renderKeyLabel(threadPeerEl, peerHex, fingerprint);
  window.LapisAddressBook.renderKeyLink(document.getElementById("dm-thread-name-link"), peerHex);
  window.LapisBlockList.closeActions(false);
  window.LapisBlockList.markBadge(document.getElementById("dm-block-badge"), peerHex);
  window.LapisBlockList.markBanner(document.getElementById("dm-block-banner"), peerHex);
  window.LapisAddressBook.renderAriaLabel(muteButton, "Mute or block ", peerHex, fingerprint, "");
  threadPanel.hidden = false;
  loadThread(peerHex);
  loadConversationList();
  threadPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

const muteButton = document.getElementById("dm-mute-button");
const blockStatusEl = document.getElementById("dm-block-status");
window.LapisBlockList.bindTrigger(muteButton, () => ({
  hex: currentPeerHex,
  fp: fingerprintByPeer.get(currentPeerHex) || currentPeerHex,
  statusEl: blockStatusEl,
  focusFallbackEl: blockStatusEl,
  // the contact state changes when "also remove from contacts" was chosen
  onChange: () => {
    invalidateContactStatus();
    refreshContactStatus();
  },
}));

openForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const peerHex = openPeerEl.value.trim();
  if (peerHex.length === 0) return;
  openConversation(peerHex);
});

refreshButton.addEventListener("click", () => {
  loadConversationList();
  loadDmHistoryRetention();
  if (currentPeerHex) loadThread(currentPeerHex);
});

acceptButton.addEventListener("click", () => {
  if (!currentPeerHex) return;
  fetchJson(`/api/dm/${encodeURIComponent(currentPeerHex)}/accept`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  })
    .then(() => {
      invalidateContactStatus();
      peerAccepted = true;
      renderContactStatus();
      removeButton.focus();
      setText(composeStatusEl, "Contact accepted.");
      // reload: the messages of an accepted contact are no longer quarantined and can be forwarded
      loadThread(currentPeerHex);
      loadConversationList();
    })
    .catch((error) => {
      setText(composeStatusEl, `failed to accept: ${error.message}`);
    });
});

removeButton.addEventListener("click", () => {
  if (!currentPeerHex || removeButton.disabled) return;
  removeConfirmEl.hidden = false;
  removeCancelButton.focus();
});

removeCancelButton.addEventListener("click", () => {
  if (removeInFlight) return;
  closeRemoveConfirm(removeButton);
});

removeConfirmEl.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !removeInFlight) {
    event.preventDefault();
    closeRemoveConfirm(removeButton);
  }
});

removeConfirmButton.addEventListener("click", () => {
  if (!currentPeerHex || removeInFlight) return;
  const peerHex = currentPeerHex;
  removeInFlight = true;
  removeCancelButton.disabled = true;
  removeConfirmButton.disabled = true;
  updateRemoveButtonState();
  fetchJson(`/api/dm/${encodeURIComponent(peerHex)}/remove`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  })
    .then(() => {
      removeInFlight = false;
      if (peerHex !== currentPeerHex) return;
      invalidateContactStatus();
      peerAccepted = false;
      closeRemoveConfirm(null);
      renderContactStatus();
      acceptButton.focus();
      setText(composeStatusEl, "Contact removed.");
      loadThread(peerHex);
      loadConversationList();
    })
    .catch((error) => {
      removeInFlight = false;
      removeCancelButton.disabled = false;
      removeConfirmButton.disabled = false;
      updateRemoveButtonState();
      setText(composeStatusEl, `failed to remove contact: ${error.message}`);
      removeCancelButton.focus();
    });
});

// --- compose ---

function addAttachmentRow() {
  const fragment = attachmentRowTemplate.content.cloneNode(true);
  const row = fragment.querySelector(".dm-attachment-row");
  row.querySelector(".dm-attachment-remove").addEventListener("click", () => row.remove());
  composeAttachmentRowsEl.appendChild(fragment);
}

addAttachmentButton.addEventListener("click", () => addAttachmentRow());

function collectAttachments() {
  const rows = Array.prototype.slice.call(composeAttachmentRowsEl.querySelectorAll(".dm-attachment-row"));
  const readPromises = rows.map((row) => {
    const fileInput = row.querySelector(".dm-attachment-file");
    const file = fileInput.files && fileInput.files[0];
    if (!file) return Promise.resolve(null);
    const mimeOverride = row.querySelector(".dm-attachment-mime").value.trim();
    return file.arrayBuffer().then((buffer) => ({
      name: file.name,
      mime: mimeOverride || file.type || "application/octet-stream",
      contentBase64: arrayBufferToBase64(buffer),
    }));
  });
  return Promise.all(readPromises).then((results) => results.filter((r) => r !== null));
}

composeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (stopForward) return;
  if (!currentPeerHex) {
    setText(composeStatusEl, "failed: open a conversation first");
    return;
  }
  if (utf8ByteLength(composeBodyEl.value) > MAX_DM_BODY_BYTES) {
    setText(composeStatusEl, `failed: body exceeds ${MAX_DM_BODY_BYTES} bytes`);
    return;
  }
  if (forwardDraft) {
    submitForward();
    return;
  }
  setText(composeStatusEl, "sending…");
  sendInFlight = true;
  updateRemoveButtonState();
  collectAttachments()
    .then((attachments) =>
      fetchJson(`/api/dm/${encodeURIComponent(currentPeerHex)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ body: composeBodyEl.value, attachments }),
      }),
    )
    .then(() => {
      sendInFlight = false;
      updateRemoveButtonState();
      setText(composeStatusEl, "sent");
      composeBodyEl.value = "";
      composeAttachmentRowsEl.textContent = "";
      loadThread(currentPeerHex);
      loadConversationList();
    })
    .catch((error) => {
      sendInFlight = false;
      updateRemoveButtonState();
      setText(composeStatusEl, anonymousMode ? dmErrorText(error) : `failed: ${error.message}`);
    });
});

// Anonymity mode is read once; the notice is fixed text and can not be dismissed. Since wave Q21 attachments can be
// added in anonymity mode as well (at most 4 MiB each, checked by the server).
function applyAnonymityMode() {
  return fetchJson("/api/node/status")
    .then((status) => {
      anonymousMode = status.anonymityMode === "on";
      const notice = document.getElementById("dm-anonymity-notice");
      const note = document.getElementById("dm-attachment-note");
      notice.hidden = !anonymousMode;
      note.hidden = !anonymousMode;
      if (anonymousMode) {
        setText(notice, DM_ANONYMITY_NOTICE);
        setText(note, DM_ATTACHMENT_NOTE);
      }
    })
    .catch(() => {});
}

loadIdentity();
applyAnonymityMode().then(() => loadConversationList());

loadDmHistoryRetention();
