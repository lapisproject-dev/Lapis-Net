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
  return fetch(url, options).then((response) => {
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

function shortFingerprint(fingerprint) {
  if (!fingerprint || fingerprint.length <= 16) return fingerprint || "";
  return `${fingerprint.slice(0, 8)}…${fingerprint.slice(-6)}`;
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

// V0.10.0-F2 anonymity mode. Every text below is fixed in this file; nothing from the server response is ever shown
// in this mode except through the code table (an unknown code becomes the generic text).
const MAIL_ANONYMITY_NOTICE =
  "Anonymity mode: mail travels over circuits. The recipient sees who you are. Only people who are in anonymity mode as well can be reached. A mail with attachments can be at most 1 MiB in total and is delivered only while you and the recipient are online at the same time. Smaller mail without attachments is also delivered while the recipient is offline.";
const MAIL_ANONYMITY_ERROR_TEXTS = {
  "recipient-not-reachable-anonymously": "At least one recipient cannot be reached anonymously. Nothing was sent.",
  "anonymity-not-ready": "Anonymity mode is not ready yet. Nothing was sent, please try again shortly.",
  "mail-too-large-anonymous": "This mail is too large for anonymity mode (at most 1 MiB including attachments). Nothing was sent.",
  "attachments-unavailable-anonymous":
    "An attachment could not be fetched: it is not encrypted, or the original sender is offline or no longer has it. Nothing was sent.",
  // wave Q21-F: forwarding fetches a missing attachment through circuits before anything is sent
  "attachment-too-large-anonymous": "A forwarded attachment is too large for anonymity mode. Nothing was sent.",
  "attachment-fetch-timeout-anonymous": "Fetching a forwarded attachment through circuits took too long. Nothing was sent.",
  "rate-limited": "Too many attachment fetches right now. Nothing was sent, please try again shortly.",
};
const MAIL_FORWARD_PENDING = "fetching attachments through circuits…";
// Wave Q21: downloads in anonymity mode go through fetch(); a refusal shows one of these fixed texts, never the
// server's text.
const MAIL_ATTACHMENT_DOWNLOAD_TEXTS = {
  "attachments-unavailable-anonymous":
    "This attachment is not available: it is not encrypted, or the sender is offline or no longer has it.",
  "attachment-too-large-anonymous": "This attachment is too large for anonymity mode (at most 4 MiB).",
  "attachment-fetch-timeout-anonymous": "Fetching the attachment through circuits took too long. Please try again.",
  "anonymity-not-ready": "Anonymity mode is not ready yet. Please try again shortly.",
  "rate-limited": "Too many attachment fetches right now. Please try again shortly.",
};
const MAIL_ATTACHMENT_DOWNLOAD_FALLBACK = "The attachment could not be fetched.";
const MAIL_ATTACHMENT_DOWNLOAD_PENDING = "fetching through circuits…";
let anonymousMode = false;

function attachmentDownloadText(code) {
  return Object.prototype.hasOwnProperty.call(MAIL_ATTACHMENT_DOWNLOAD_TEXTS, code)
    ? MAIL_ATTACHMENT_DOWNLOAD_TEXTS[code]
    : MAIL_ATTACHMENT_DOWNLOAD_FALLBACK;
}

/** Wave Q21: fetches an attachment in anonymity mode (it may take a while) and saves it; errors as fixed text. */
function downloadAttachmentAnonymously(url, fileName, statusEl) {
  setText(statusEl, MAIL_ATTACHMENT_DOWNLOAD_PENDING);
  fetch(url)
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
      const contentType = response.headers.get("content-type") || "";
      const bodyPromise = contentType.includes("application/json") ? response.json() : Promise.resolve(null);
      return bodyPromise.then((body) => setText(statusEl, attachmentDownloadText(body && body.error)));
    })
    .catch(() => setText(statusEl, MAIL_ATTACHMENT_DOWNLOAD_FALLBACK));
}

function mailErrorText(error) {
  if (!anonymousMode) return `failed: ${error.message}`;
  return MAIL_ANONYMITY_ERROR_TEXTS[error.message] || "The mail could not be sent. Nothing was sent.";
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

function loadIdentity() {
  fetchJson("/api/identity")
    .then((identity) => setText(identityFingerprintEl, identity.fingerprint))
    .catch(() => setText(identityFingerprintEl, "identity unavailable"));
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
    if (anonymousMode) {
      // wave Q21: a click fetches through circuits (from the sender's onion service) and shows a fixed text on failure
      const statusEl = fragment.querySelector(".mail-attachment-status");
      const url = linkEl.href;
      linkEl.addEventListener("click", (event) => {
        event.preventDefault();
        downloadAttachmentAnonymously(url, attachment.name, statusEl);
      });
    }
    setText(metaEl, `${attachment.mime}, ${attachment.size} bytes`);
    container.appendChild(fragment);
  }
}

function fillSummaryInto(root, summary) {
  setText(root.querySelector(".mail-item-sender"), shortFingerprint(summary.sender));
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

/** [{messageCid, attachmentCid, name}]: only the two CIDs are ever sent; key, size and sender are looked up server side. */
let forwardedAttachments = [];

function renderForwardedRows() {
  composeForwardedRowsEl.textContent = "";
  composeForwardedEl.hidden = forwardedAttachments.length === 0;
  forwardedAttachments.forEach((entry) => {
    const fragment = forwardedRowTemplate.content.cloneNode(true);
    setText(fragment.querySelector(".mail-forwarded-name"), entry.name);
    fragment.querySelector(".mail-forwarded-remove").addEventListener("click", () => {
      forwardedAttachments = forwardedAttachments.filter((other) => other !== entry);
      renderForwardedRows();
    });
    composeForwardedRowsEl.appendChild(fragment);
  });
}

const FORWARD_TRUNCATION_MARKER = "\n[… the quoted text is shortened; the original message is longer]";
const FORWARD_PREVIEW_CHARS = 280; // the server cuts bodyPreview here (MAIL_BODY_PREVIEW_CHARS)

function clearReplyState() {
  composeReplyToEl.value = "";
  composeThreadRootEl.value = "";
  composeReplyBannerEl.hidden = true;
}

function wireForwardButton(button, summary) {
  // there is no forward without anonymity mode: the server refuses the field there
  if (!anonymousMode) {
    button.hidden = true;
    return;
  }
  button.addEventListener("click", () => {
    // a forward is never threaded as a reply to a mail chosen earlier
    clearReplyState();
    forwardedAttachments = summary.attachments.map((attachment) => ({
      messageCid: summary.cid,
      attachmentCid: attachment.cid,
      name: attachment.name,
    }));
    renderForwardedRows();
    composeSubjectEl.value = summary.subject.startsWith("Fwd: ") ? summary.subject : `Fwd: ${summary.subject}`;
    composeBodyEl.value =
      `\n\n---------- Forwarded message ----------\nFrom: ${shortFingerprint(summary.sender)}\n` +
      `Subject: ${summary.subject}\n\n${summary.bodyPreview}` +
      // the preview is cut by the server: say so instead of silently sending an incomplete forward
      (Array.from(summary.bodyPreview).length >= FORWARD_PREVIEW_CHARS ? FORWARD_TRUNCATION_MARKER : "");
    setText(composeCountEl, `${utf8ByteLength(composeBodyEl.value)} / ${MAX_MARKDOWN_BYTES}`);
    composeRecipientsEl.focus();
  });
}

function wireReplyButton(button, summary) {
  button.addEventListener("click", () => {
    // a reply never carries attachments chosen for an earlier forward
    forwardedAttachments = [];
    renderForwardedRows();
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
  li.querySelector(".mail-view-thread-button").addEventListener("click", () => loadThread(summary.cid));
  wireReplyButton(li.querySelector(".mail-reply-button"), summary);
  wireForwardButton(li.querySelector(".mail-forward-button"), summary);
  return fragment;
}

function loadMailList() {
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
  wireReplyButton(root.querySelector(".mail-reply-button"), node.summary);
  wireForwardButton(root.querySelector(".mail-forward-button"), node.summary);
  const childrenEl = root.querySelector(".thread-node-children");
  for (const child of node.children) {
    childrenEl.appendChild(renderThreadNode(child));
  }
  return fragment;
}

function loadThread(cid) {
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

composeBodyEl.addEventListener("input", () => {
  setText(composeCountEl, `${utf8ByteLength(composeBodyEl.value)} / ${MAX_MARKDOWN_BYTES}`);
});

composeReplyClearButton.addEventListener("click", () => {
  composeReplyToEl.value = "";
  composeThreadRootEl.value = "";
  composeReplyBannerEl.hidden = true;
});

function parseRecipients(raw) {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

composeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const recipientsHex = parseRecipients(composeRecipientsEl.value);
  if (recipientsHex.length === 0) {
    composeStatusEl.textContent = "failed: at least one recipient is required";
    return;
  }
  composeStatusEl.textContent = forwardedAttachments.length > 0 ? MAIL_FORWARD_PENDING : "sending…";
  collectAttachments()
    .then((attachments) =>
      fetchJson("/api/mail", {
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
      }),
    )
    .then(() => {
      composeStatusEl.textContent = "sent";
      composeSubjectEl.value = "";
      composeBodyEl.value = "";
      composeAttachmentRowsEl.textContent = "";
      forwardedAttachments = [];
      renderForwardedRows();
      composeReplyToEl.value = "";
      composeThreadRootEl.value = "";
      composeReplyBannerEl.hidden = true;
      setText(composeCountEl, `0 / ${MAX_MARKDOWN_BYTES}`);
      if (currentFolder === "sent") {
        loadMailList();
      }
    })
    .catch((error) => {
      composeStatusEl.textContent = mailErrorText(error);
    });
});

loadIdentity();
applyAnonymityMode().then(() => loadMailList());
