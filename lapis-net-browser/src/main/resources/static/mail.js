// Lapis Net Mail client (V0.9.3). Plain vanilla JS, no framework, no build step - fetch() against
// the JSON routes installed by MailApi.kt (installMailRoutes).
//
// Deliberately Promise/.then()-based, NOT async/await: this codebase's headless-browser test
// (MailXssRenderingTest.kt, HtmlUnit) runs on an embedded Rhino-derived JS engine that parses
// Promises/fetch/arrow functions/template literals fine but does not parse `async function`/`await`
// syntax at all (confirmed empirically - `async function` fails with a parse error on that engine,
// even though the same engine's runtime fully supports the Promise type an async function would
// have returned anyway). Every network call below is therefore a plain Promise chain.
//
// XSS hygiene (CRITICAL, non-negotiable - see MailApi.kt's file-header doc comment and
// MailXssRenderingTest.kt, which tests this against the ACTUAL rendering code below, not a
// description of intent): every place that renders subject/body/attachment-name/sender-derived
// content into the DOM MUST use textContent, never innerHTML - untrusted mail content must never
// be interpreted as markup. Every such assignment in this file goes through the single setText()
// helper below - there is no other DOM-insertion path for user-controlled content anywhere in this
// file. Bodies are shown as their VERBATIM Markdown source (a deliberate V0.9.3 scope cut - no
// Markdown-to-HTML rendering yet, see MessageBody.kt's doc comment) inside a <pre> element with
// CSS white-space: pre-wrap, so line breaks are preserved without any HTML interpretation.

const MAX_MARKDOWN_BYTES = 32768;

function utf8ByteLength(text) {
  return new TextEncoder().encode(text).length;
}

/** The ONE place any user-controlled (or sender-derived) string is written into the DOM. Always
 * textContent, never innerHTML - see this file's header comment. */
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


const identityFingerprintEl = document.getElementById("identity-fingerprint");

const composeForm = document.getElementById("compose-form");
const composeRecipientsEl = document.getElementById("compose-recipients");
const composeSubjectEl = document.getElementById("compose-subject");
const composeBodyEl = document.getElementById("compose-body");
const composeCountEl = document.getElementById("compose-count");
const composeEncryptionEl = document.getElementById("compose-encryption");
const composeAttachmentRowsEl = document.getElementById("compose-attachment-rows");
const composeAddAttachmentButton = document.getElementById("compose-add-attachment");
const composeReplyToEl = document.getElementById("compose-reply-to");
const composeThreadRootEl = document.getElementById("compose-thread-root");
const composeReplyBannerEl = document.getElementById("compose-reply-banner");
const composeReplyTargetEl = document.getElementById("compose-reply-target");
const composeReplyClearButton = document.getElementById("compose-reply-clear");
const composeForwardedEl = document.getElementById("compose-forwarded");
const composeForwardedRowsEl = document.getElementById("compose-forwarded-rows");
const forwardedRowTemplate = document.getElementById("mail-forwarded-row-template");
const composeStatusEl = document.getElementById("compose-status");
const composeForwardBannerEl = document.getElementById("compose-forward-banner");
const composeForwardTargetEl = document.getElementById("compose-forward-target");
const composeForwardClearButton = document.getElementById("compose-forward-clear");
const composeStopWaitingButton = document.getElementById("compose-stop-waiting");
const composeSubmitButton = document.getElementById("compose-submit");

// V0.10.0-F2 anonymity mode. Every text below is fixed in this file; nothing from the server response is ever shown
// in this mode except through the code table (an unknown code becomes the generic text).
const MAIL_ANONYMITY_NOTICE =
  "Anonymity mode: mail travels over circuits. The recipient sees who you are. Only people who are in anonymity mode as well can be reached. A mail with attachments can be at most 1 MiB in total and is delivered only while you and the recipient are online at the same time. Smaller mail without attachments is also delivered while the recipient is offline. Forwarding is available only in anonymity mode.";
const MAIL_ANONYMITY_ERROR_TEXTS = {
  "recipient-not-reachable-anonymously": "At least one recipient cannot be reached anonymously. Nothing was sent.",
  "anonymity-not-ready": "Anonymity mode is not ready yet. Nothing was sent, please try again shortly.",
  "mail-too-large-anonymous":
    "This mail is too large for anonymity mode. The whole mail can be at most 1 MiB, attachments included. Nothing was sent.",
  "attachments-unavailable-anonymous":
    "An attachment could not be fetched: it is not encrypted, or the original sender is offline or no longer has it. Nothing was sent.",
  // wave Q21-F: forwarding fetches a missing attachment through circuits before anything is sent
  "attachment-too-large-anonymous": "A forwarded attachment is too large for anonymity mode. Nothing was sent.",
  "attachment-fetch-timeout-anonymous": "Fetching a forwarded attachment through circuits took too long. Nothing was sent, please try again later.",
  "rate-limited": "Too many attachment fetches right now. Nothing was sent, please try again shortly.",
};
// an unknown failure (dropped connection, server error): the node may have sent the mail, so no "Nothing was sent"
const MAIL_UNKNOWN_SEND_ERROR =
  "The mail could not be sent, or the answer was lost. It may or may not have been delivered; check the Sent folder before you try again.";
const MAIL_FORWARD_PENDING = "Fetching the attachments through circuits. This can take a while…";
const MAIL_STOPPED_TEXT = "Stopped waiting. The node may still send this mail. Check Sent before sending it again.";
// Wave Q21: downloads in anonymity mode go through fetch(); a refusal shows one of these fixed texts, never the
// server's text.
const MAIL_ATTACHMENT_DOWNLOAD_TEXTS = {
  "attachments-unavailable-anonymous":
    "This attachment is not available: it is not encrypted, or the sender is offline or no longer has it.",
  "attachment-too-large-anonymous": "This attachment is too large for anonymity mode (at most 4 MiB).",
  "attachment-fetch-timeout-anonymous": "Fetching the attachment through circuits took too long. Please try again later.",
  "anonymity-not-ready": "Anonymity mode is not ready yet. Please try again shortly.",
  "rate-limited": "Too many attachment fetches right now. Please try again shortly.",
};
const MAIL_ATTACHMENT_DOWNLOAD_FALLBACK = "The attachment could not be fetched.";
const MAIL_ATTACHMENT_DOWNLOAD_REFUSED =
  "The download was refused: this node could not verify where the request came from. Please use a current browser.";
const MAIL_ATTACHMENT_DOWNLOAD_PENDING = "fetching through circuits…";
let anonymousMode = false;

function attachmentDownloadText(code) {
  return Object.prototype.hasOwnProperty.call(MAIL_ATTACHMENT_DOWNLOAD_TEXTS, code)
    ? MAIL_ATTACHMENT_DOWNLOAD_TEXTS[code]
    : MAIL_ATTACHMENT_DOWNLOAD_FALLBACK;
}

/** Fetches an attachment with the API token (in anonymity mode through circuits, which may take a while) and saves
 * it; errors as fixed text. A plain link could not carry the token header. */
function downloadAttachment(url, fileName, statusEl) {
  setText(statusEl, anonymousMode ? MAIL_ATTACHMENT_DOWNLOAD_PENDING : "downloading…");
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
      if (response.status === 403) return setText(statusEl, MAIL_ATTACHMENT_DOWNLOAD_REFUSED);
      const contentType = response.headers.get("content-type") || "";
      const bodyPromise = contentType.includes("application/json") ? response.json() : Promise.resolve(null);
      return bodyPromise.then((body) => setText(statusEl, attachmentDownloadText(body && body.error)));
    })
    .catch(() => setText(statusEl, MAIL_ATTACHMENT_DOWNLOAD_FALLBACK));
}

function mailErrorText(error) {
  if (!anonymousMode) return `Sending failed: ${error.message}.`;
  return MAIL_ANONYMITY_ERROR_TEXTS[error.message] || MAIL_UNKNOWN_SEND_ERROR;
}

function applyAnonymityMode() {
  return fetchJson("/api/node/status")
    .then((status) => {
      anonymousMode = status.anonymityMode === "on";
      const notice = document.getElementById("mail-anonymity-notice");
      notice.hidden = !anonymousMode;
      if (anonymousMode) setText(notice, MAIL_ANONYMITY_NOTICE);
    })
    .catch(() => {});
}

const folderInboxButton = document.getElementById("folder-inbox-button");
const folderSentButton = document.getElementById("folder-sent-button");
const mailRefreshButton = document.getElementById("mail-refresh-button");
const mailListEl = document.getElementById("mail-list");
const mailItemTemplate = document.getElementById("mail-item-template");
const attachmentItemTemplate = document.getElementById("mail-attachment-item-template");
const attachmentRowTemplate = document.getElementById("mail-attachment-row-template");
const threadNodeTemplate = document.getElementById("thread-node-template");

const threadPanel = document.getElementById("thread-panel");
const threadViewEl = document.getElementById("thread-view");

let currentFolder = "inbox";

// the own fingerprint, or null if it is unavailable; a thread may be rendered before it has arrived
let ownFingerprint = Promise.resolve(null);

function loadIdentity() {
  ownFingerprint = fetchJson("/api/identity")
    .then((identity) => {
      setText(identityFingerprintEl, identity.fingerprint);
      return identity.fingerprint;
    })
    .catch(() => {
      setText(identityFingerprintEl, "identity unavailable");
      return null;
    });
}

// --- compose attachment rows ---

function addAttachmentRow() {
  const fragment = attachmentRowTemplate.content.cloneNode(true);
  const row = fragment.querySelector(".mail-attachment-row");
  row.querySelector(".mail-attachment-remove").addEventListener("click", () => row.remove());
  composeAttachmentRowsEl.appendChild(fragment);
}

composeAddAttachmentButton.addEventListener("click", () => addAttachmentRow());

function arrayBufferToBase64(buffer) {
  let binary = "";
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

/** Resolves with the full [{name, mime, contentBase64, encrypt}, ...] array once every selected
 * file's bytes have been read - a `Promise.all` over one `arrayBuffer()` promise per attachment
 * row that actually has a file selected (see this file's header comment on why this is a Promise
 * chain, not `async`/`await`). */
function collectAttachments() {
  const rows = Array.prototype.slice.call(composeAttachmentRowsEl.querySelectorAll(".mail-attachment-row"));
  const readPromises = rows.map((row) => {
    const fileInput = row.querySelector(".mail-attachment-file");
    const file = fileInput.files && fileInput.files[0];
    if (!file) return Promise.resolve(null);
    const mimeOverride = row.querySelector(".mail-attachment-mime").value.trim();
    const encrypt = row.querySelector(".mail-attachment-encrypt").checked;
    return file.arrayBuffer().then((buffer) => ({
      name: file.name,
      mime: mimeOverride || file.type || "application/octet-stream",
      contentBase64: arrayBufferToBase64(buffer),
      encrypt,
    }));
  });
  return Promise.all(readPromises).then((results) => results.filter((r) => r !== null));
}

// --- rendering: shared by inbox/sent list items and thread nodes ---

function attachmentDownloadHref(cid) {
  return "/api/mail/attachment/" + encodeURIComponent(cid);
}

function renderAttachmentsInto(container, attachments) {
  container.textContent = "";
  for (const attachment of attachments) {
    const fragment = attachmentItemTemplate.content.cloneNode(true);
    const lockEl = fragment.querySelector(".mail-attachment-lock");
    const linkEl = fragment.querySelector(".mail-attachment-link");
    const metaEl = fragment.querySelector(".mail-attachment-meta");
    setText(lockEl, attachment.encrypted ? "🔒" : "");
    setText(linkEl, attachment.name);
    // DOM property assignment, never string-concatenated into markup - the value itself (cid) is
    // server-generated/CID-validated, not raw user text, so this is defense-in-depth on top of an
    // already-safe value (see this file's header comment, rule 3).
    linkEl.href = attachmentDownloadHref(attachment.cid);
    // A plain link cannot carry the API token header, so every click goes through fetch() + a blob download. In
    // anonymity mode that fetch runs through circuits (from the sender's onion service) and shows a fixed text on failure.
    const statusEl = fragment.querySelector(".mail-attachment-status");
    const url = linkEl.href;
    linkEl.addEventListener("click", (event) => {
      event.preventDefault();
      downloadAttachment(url, attachment.name, statusEl);
    });
    setText(metaEl, `${attachment.mime}, ${attachment.size} bytes`);
    container.appendChild(fragment);
  }
}

function fillSummaryInto(root, summary) {
  window.LapisAddressBook.renderKeyLabel(
    root.querySelector(".mail-item-sender"),
    summary.senderPublicKeyHex,
    summary.sender,
  );
  setText(root.querySelector(".mail-item-time"), formatRelativeTime(summary.sentAtEpochSeconds));
  setText(root.querySelector(".mail-item-encryption"), summary.encryption);
  const subjectEl = root.querySelector(".mail-subject");
  const bodyEl = root.querySelector(".mail-body-preview");
  setText(subjectEl, summary.subject);
  setText(bodyEl, summary.bodyPreview);
  if (summary.decryptionFailed) {
    subjectEl.classList.add("mail-decryption-failed");
    bodyEl.classList.add("mail-decryption-failed");
  }
  renderAttachmentsInto(root.querySelector(".mail-attachments"), summary.attachments);
}

// --- wave Q21-F: forwarding (anonymity mode only) ---

/** [{messageCid, attachmentCid, name, size}]: only the two CIDs are ever sent; key, size and sender are looked up server side. */
let forwardedAttachments = [];
// what the last forward inserted, so "Cancel forward" removes only that and never text the user wrote
let forwardInsertedBody = "";
let forwardInsertedSubject = null;
// true while a send request is in flight; the page locks everything that could change the mail meanwhile
let sending = false;
// stops waiting for the request of the current send (null when nothing is in flight)
let stopCurrentSend = null;

/** "512 B", "2.0 KiB", "3.0 MiB"; an unknown size gives "". */
function formatBytes(size) {
  if (typeof size !== "number" || !isFinite(size) || size < 0) return "";
  if (size < 1024) return `${size} B`;
  const kib = (size / 1024).toFixed(1);
  if (size < 1048576 && kib !== "1024.0") return `${kib} KiB`;
  return `${(size / 1048576).toFixed(1)} MiB`;
}

function renderForwardedRows() {
  composeForwardedRowsEl.textContent = "";
  composeForwardedEl.hidden = forwardedAttachments.length === 0;
  forwardedAttachments.forEach((entry) => {
    const fragment = forwardedRowTemplate.content.cloneNode(true);
    setText(fragment.querySelector(".mail-forwarded-name"), entry.name);
    setText(fragment.querySelector(".mail-forwarded-size"), formatBytes(entry.size));
    const removeButton = fragment.querySelector(".mail-forwarded-remove");
    removeButton.setAttribute("aria-label", "Remove " + entry.name);
    removeButton.disabled = sending;
    removeButton.addEventListener("click", () => {
      if (sending) return;
      forwardedAttachments = forwardedAttachments.filter((other) => other !== entry);
      renderForwardedRows();
    });
    composeForwardedRowsEl.appendChild(fragment);
  });
}

function updateComposeCount() {
  setText(composeCountEl, `${utf8ByteLength(composeBodyEl.value)} / ${MAX_MARKDOWN_BYTES}`);
}

function setSendingState(on) {
  sending = on;
  composeSubmitButton.disabled = on;
  composeForwardClearButton.disabled = on;
  composeReplyClearButton.disabled = on;
  Array.prototype.forEach.call(composeForwardedRowsEl.querySelectorAll(".mail-forwarded-remove"), (button) => {
    button.disabled = on;
  });
  if (on) composeForm.setAttribute("aria-busy", "true");
  else composeForm.removeAttribute("aria-busy");
  composeStopWaitingButton.hidden = !(on && forwardedAttachments.length > 0);
}

/** Forgets the forward bookkeeping without touching subject or body (used after a send, which empties them anyway). */
function resetForwardState() {
  forwardedAttachments = [];
  forwardInsertedBody = "";
  forwardInsertedSubject = null;
  composeForwardBannerEl.hidden = true;
  renderForwardedRows();
}

/** Removes the forwarded attachments and only the text the forward inserted; text the user changed or wrote stays. */
function cancelForward() {
  if (sending) return;
  forwardedAttachments = [];
  renderForwardedRows();
  if (forwardInsertedBody !== "" && composeBodyEl.value.endsWith(forwardInsertedBody)) {
    composeBodyEl.value = composeBodyEl.value.slice(0, composeBodyEl.value.length - forwardInsertedBody.length);
  }
  if (forwardInsertedSubject !== null && composeSubjectEl.value === forwardInsertedSubject) {
    composeSubjectEl.value = "";
  }
  forwardInsertedBody = "";
  forwardInsertedSubject = null;
  composeForwardBannerEl.hidden = true;
  updateComposeCount();
  composeSubjectEl.focus();
}

const FORWARD_TRUNCATION_MARKER = "\n[… the quoted text is shortened; the original message is longer]";
const FORWARD_PREVIEW_CHARS = 280; // the server cuts bodyPreview here (MAIL_BODY_PREVIEW_CHARS)

function clearReplyState() {
  composeReplyToEl.value = "";
  composeThreadRootEl.value = "";
  composeReplyBannerEl.hidden = true;
}

function subjectLabel(summary) {
  return summary.subject || "(no subject)";
}

function wireForwardButton(button, summary) {
  // there is no forward without anonymity mode: the server refuses the field there
  if (!anonymousMode) {
    button.hidden = true;
    return;
  }
  button.setAttribute("aria-label", "Forward: " + subjectLabel(summary));
  button.addEventListener("click", () => {
    if (sending) return;
    // a second forward replaces the first one instead of stacking two quotes
    if (!composeForwardBannerEl.hidden) cancelForward();
    // a forward is never threaded as a reply to a mail chosen earlier
    clearReplyState();
    forwardedAttachments = summary.attachments.map((attachment) => ({
      messageCid: summary.cid,
      attachmentCid: attachment.cid,
      name: attachment.name,
      size: attachment.size,
    }));
    renderForwardedRows();
    const quote =
      // sent to other people: the fingerprint only, never a local name
      `---------- Forwarded message ----------\nFrom: ${window.LapisAddressBook.wireSafeLabel(summary.senderPublicKeyHex, summary.sender)}\n` +
      `Subject: ${summary.subject}\n\n${summary.bodyPreview}` +
      // the preview is cut by the server: say so instead of silently sending an incomplete forward
      (Array.from(summary.bodyPreview).length >= FORWARD_PREVIEW_CHARS ? FORWARD_TRUNCATION_MARKER : "");
    forwardInsertedBody = "\n\n" + quote;
    composeBodyEl.value =
      composeBodyEl.value.trim() === ""
        ? forwardInsertedBody
        : composeBodyEl.value.replace(/\s+$/, "") + forwardInsertedBody;
    // the subject is only filled when the user has not written one
    if (composeSubjectEl.value.trim() === "") {
      composeSubjectEl.value = summary.subject.startsWith("Fwd: ") ? summary.subject : `Fwd: ${summary.subject}`;
      forwardInsertedSubject = composeSubjectEl.value;
    } else {
      forwardInsertedSubject = null;
    }
    setText(composeForwardTargetEl, subjectLabel(summary));
    composeForwardBannerEl.hidden = false;
    updateComposeCount();
    composeRecipientsEl.focus();
  });
}

function wireReplyButton(button, summary) {
  button.setAttribute("aria-label", "Reply: " + subjectLabel(summary));
  button.addEventListener("click", () => {
    if (sending) return;
    // a reply never carries attachments or a quote chosen for an earlier forward
    cancelForward();
    composeReplyToEl.value = summary.cid;
    composeThreadRootEl.value = summary.threadRootCid || summary.cid;
    setText(composeReplyTargetEl, summary.subject);
    composeReplyBannerEl.hidden = false;
    composeSubjectEl.value = summary.subject.startsWith("Re: ") ? summary.subject : `Re: ${summary.subject}`;
    composeSubjectEl.focus();
  });
}

function renderMailItem(summary) {
  const fragment = mailItemTemplate.content.cloneNode(true);
  const li = fragment.querySelector(".mail-item");
  fillSummaryInto(li, summary);
  if (currentFolder !== "sent") {
    window.LapisBlockList.markPreview(li.querySelector(".mail-body-preview"), summary.senderPublicKeyHex);
  }
  li.querySelector(".mail-view-thread-button").addEventListener("click", () => loadThread(summary.cid));
  wireReplyButton(li.querySelector(".mail-reply-button"), summary);
  wireForwardButton(li.querySelector(".mail-forward-button"), summary);
  return fragment;
}

function loadMailList() {
  window.LapisBlockList.sync();
  mailListEl.textContent = "";
  const url = currentFolder === "sent" ? "/api/mail/sent" : "/api/mail";
  fetchJson(url)
    .then((items) => {
      if (items.length === 0) {
        const empty = document.createElement("li");
        setText(empty, currentFolder === "sent" ? "No sent mail yet." : "No mail yet.");
        mailListEl.appendChild(empty);
        return;
      }
      for (const item of items) {
        mailListEl.appendChild(renderMailItem(item));
      }
    })
    .catch((error) => {
      const errorItem = document.createElement("li");
      setText(errorItem, `failed to load mail: ${error.message}`);
      mailListEl.appendChild(errorItem);
    });
}

function renderThreadNode(node) {
  const fragment = threadNodeTemplate.content.cloneNode(true);
  const root = fragment.querySelector(".thread-node");
  fillSummaryInto(root, node.summary);
  // no link for the own mails: the own key cannot be named
  // taken now: the children appended below have links of their own
  const senderLink = root.querySelector(".mail-sender-link");
  const muteButton = root.querySelector(".mail-mute-button");
  const badgeEl = root.querySelector(".mail-block-badge");
  const bannerEl = root.querySelector(".mail-block-banner");
  ownFingerprint.then((own) => {
    if (node.summary.sender !== own) {
      const hex = node.summary.senderPublicKeyHex;
      const blockStatusEl = document.getElementById("mail-block-status");
      window.LapisAddressBook.renderKeyLink(senderLink, hex);
      window.LapisBlockList.markBadge(badgeEl, hex);
      window.LapisBlockList.markBanner(bannerEl, hex);
      muteButton.hidden = false;
      window.LapisAddressBook.renderAriaLabel(muteButton, "Mute or block ", hex, node.summary.sender, "");
      window.LapisBlockList.bindTrigger(muteButton, () => ({
        hex: hex,
        fp: node.summary.sender,
        statusEl: blockStatusEl,
        focusFallbackEl: blockStatusEl,
      }));
    }
  });
  wireReplyButton(root.querySelector(".mail-reply-button"), node.summary);
  wireForwardButton(root.querySelector(".mail-forward-button"), node.summary);
  const childrenEl = root.querySelector(".thread-node-children");
  for (const child of node.children) {
    childrenEl.appendChild(renderThreadNode(child));
  }
  return fragment;
}

function loadThread(cid) {
  window.LapisBlockList.sync();
  threadViewEl.textContent = "";
  threadViewEl.classList.add("visible");
  fetchJson(`/api/mail/thread/${encodeURIComponent(cid)}`)
    .then((root) => {
      threadViewEl.appendChild(renderThreadNode(root));
      threadPanel.scrollIntoView({ behavior: "smooth", block: "start" });
    })
    .catch((error) => {
      const errorEl = document.createElement("p");
      setText(errorEl, `failed to load thread: ${error.message}`);
      threadViewEl.appendChild(errorEl);
    });
}

// --- folder toggle ---

function setFolder(folder) {
  currentFolder = folder;
  folderInboxButton.classList.toggle("active", folder === "inbox");
  folderSentButton.classList.toggle("active", folder === "sent");
  loadMailList();
}

folderInboxButton.addEventListener("click", () => setFolder("inbox"));
folderSentButton.addEventListener("click", () => setFolder("sent"));
mailRefreshButton.addEventListener("click", () => loadMailList());

// --- compose ---

composeBodyEl.addEventListener("input", () => updateComposeCount());

composeReplyClearButton.addEventListener("click", () => {
  if (sending) return;
  clearReplyState();
});

composeForwardClearButton.addEventListener("click", () => cancelForward());

composeStopWaitingButton.addEventListener("click", () => {
  if (stopCurrentSend) stopCurrentSend();
});

function parseRecipients(raw) {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

composeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (sending) return;
  const recipientsHex = parseRecipients(composeRecipientsEl.value);
  if (recipientsHex.length === 0) {
    composeStatusEl.textContent = "At least one recipient is required.";
    return;
  }
  const wasForward = forwardedAttachments.length > 0;
  composeStatusEl.textContent = wasForward ? MAIL_FORWARD_PENDING : "Sending…";
  // per send, never global: the late answer of a stopped request must not be mistaken for the one of a newer send
  let aborted = false;
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  stopCurrentSend = () => {
    aborted = true;
    if (controller) controller.abort();
    stopCurrentSend = null;
    composeStatusEl.textContent = MAIL_STOPPED_TEXT;
    setSendingState(false);
  };
  setSendingState(true);
  const finish = () => {
    if (aborted) return;
    stopCurrentSend = null;
    setSendingState(false);
  };
  collectAttachments()
    .then((attachments) => {
      const options = {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          recipientsHex,
          subject: composeSubjectEl.value,
          body: composeBodyEl.value,
          attachments,
          encryption: composeEncryptionEl.value,
          replyToCid: composeReplyToEl.value || null,
          threadRootCid: composeThreadRootEl.value || null,
          forwardAttachments: forwardedAttachments.map((entry) => ({
            messageCid: entry.messageCid,
            attachmentCid: entry.attachmentCid,
          })),
        }),
      };
      if (controller) options.signal = controller.signal;
      return fetchJson("/api/mail", options);
    })
    .then(
      () => {
        if (aborted) return;
        composeStatusEl.textContent = wasForward ? "Forwarded." : "Sent.";
        composeSubjectEl.value = "";
        composeBodyEl.value = "";
        composeAttachmentRowsEl.textContent = "";
        resetForwardState();
        clearReplyState();
        updateComposeCount();
        finish();
        if (currentFolder === "sent") {
          loadMailList();
        }
      },
      (error) => {
        // after "Stop waiting" the stopped text stays, whatever the request ends with
        if (!aborted) composeStatusEl.textContent = mailErrorText(error);
        finish();
      },
    );
});

loadIdentity();
applyAnonymityMode().then(() => loadMailList());
