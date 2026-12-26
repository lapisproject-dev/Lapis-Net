// Local address book: the shared helper of every page. Plain vanilla JS, loaded AFTER auth.js and BEFORE the page
// script.
//
// Rules:
//  1. A name is looked up by the FULL public key (66 hex characters) only, never by a fingerprint.
//  2. A name is always shown together with the full fingerprint of its key.
//  3. A name never leaves this page: whatever is sent to another node uses wireSafeLabel().
//  4. Every string goes into the DOM through textContent.
(function () {
  "use strict";

  const KEY_PATTERN = /^[0-9a-f]{66}$/;
  const WARNINGS = {
    SAME_NAME: "Same name as another key",
    MIXED_SCRIPTS: "Mixed scripts – check the fingerprint",
  };

  const entries = new Map();
  let loading = null;

  function shortFingerprint(fingerprint) {
    if (!fingerprint || fingerprint.length <= 16) return fingerprint || "";
    return fingerprint.slice(0, 8) + "…" + fingerprint.slice(-6);
  }

  function entryFor(publicKeyHex) {
    return entries.get(String(publicKeyHex || "").toLowerCase()) || null;
  }

  function span(className, text) {
    const element = document.createElement("span");
    element.className = className;
    element.textContent = text;
    return element;
  }

  function warningText(entry) {
    return entry.ambiguous ? WARNINGS[entry.ambiguityReason] || WARNINGS.SAME_NAME : "";
  }

  /**
   * A name in quotation marks for plain text. The first-strong isolate (U+2068 ... U+2069) keeps a right-to-left name
   * from reordering the marks and the fingerprint around it.
   */
  function quotedName(name) {
    return "\u201c\u2068" + name + "\u2069\u201d";
  }

  /** A key without a name: the node's fingerprint, or, if only the public key is at hand, one that says so. */
  function unnamedLabel(fallback) {
    const text = String(fallback || "");
    if (KEY_PATTERN.test(text.toLowerCase())) return "public key " + shortFingerprint(text);
    return shortFingerprint(text);
  }

  /** One line of plain text, for places that cannot hold markup (aria-label). */
  function textLabel(publicKeyHex, fallbackFingerprint) {
    const entry = entryFor(publicKeyHex);
    if (!entry) return unnamedLabel(fallbackFingerprint);
    const warning = warningText(entry);
    return quotedName(entry.name) + " " + entry.fingerprint + (warning ? " ⚠ " + warning : "");
  }

  /** The text of an option element: the fingerprint first, so that a narrow select can not cut it off. */
  function optionLabel(publicKeyHex, fallbackFingerprint) {
    const entry = entryFor(publicKeyHex);
    if (!entry) return unnamedLabel(fallbackFingerprint);
    const warning = warningText(entry);
    return entry.fingerprint + " " + quotedName(entry.name) + (warning ? " ⚠ " + warning : "");
  }

  /** For anything that is SENT (quoted in a forwarded message): the fingerprint only, never a name. */
  function wireSafeLabel(publicKeyHex, fingerprint) {
    return shortFingerprint(fingerprint || publicKeyHex);
  }

  function paintLabel(container) {
    const publicKeyHex = container.dataset.lnKey;
    const fallback = container.dataset.lnFp;
    const entry = entryFor(publicKeyHex);
    if (container.tagName === "OPTION") {
      container.textContent = optionLabel(publicKeyHex, fallback);
      return;
    }
    if (!entry) {
      container.textContent = textLabel(publicKeyHex, fallback);
      return;
    }
    container.textContent = "";
    container.appendChild(span("petname", "“" + entry.name + "”"));
    container.appendChild(span("sr-only", " (your local name)"));
    container.appendChild(document.createTextNode(" "));
    container.appendChild(span("fp", entry.fingerprint));
    const warning = warningText(entry);
    if (warning) {
      container.appendChild(document.createTextNode(" "));
      container.appendChild(span("petname-warn", "⚠ " + warning));
    }
  }

  /** Writes the label of a key into [container]; it is repainted once the address book has arrived. */
  function renderKeyLabel(container, publicKeyHex, fallbackFingerprint) {
    container.dataset.lnKey = publicKeyHex || "";
    container.dataset.lnFp = fallbackFingerprint || "";
    paintLabel(container);
  }

  function paintLink(anchor) {
    anchor.textContent = entryFor(anchor.dataset.lnLink) ? "Edit name" : "Name this key";
  }

  /** The link to the address book page. The URL carries the public key only (in the fragment), never a name. */
  function renderKeyLink(anchor, publicKeyHex) {
    const key = String(publicKeyHex || "").toLowerCase();
    anchor.hidden = !KEY_PATTERN.test(key);
    if (anchor.hidden) {
      delete anchor.dataset.lnLink;
      anchor.removeAttribute("href");
      return;
    }
    anchor.dataset.lnLink = key;
    anchor.setAttribute("href", "/address-book.html#key=" + key);
    paintLink(anchor);
  }

  /** An aria-label that names a key: [prefix] + label + [suffix]. */
  function renderAriaLabel(element, prefix, publicKeyHex, fallbackFingerprint, suffix) {
    element.dataset.lnAriaKey = publicKeyHex || "";
    element.dataset.lnAriaFp = fallbackFingerprint || "";
    element.dataset.lnAriaPrefix = prefix;
    element.dataset.lnAriaSuffix = suffix;
    paintAria(element);
  }

  function paintAria(element) {
    const data = element.dataset;
    element.setAttribute(
      "aria-label",
      data.lnAriaPrefix + textLabel(data.lnAriaKey, data.lnAriaFp) + data.lnAriaSuffix,
    );
  }

  function repaint() {
    document.querySelectorAll("[data-ln-key]").forEach(paintLabel);
    document.querySelectorAll("[data-ln-link]").forEach(paintLink);
    document.querySelectorAll("[data-ln-aria-key]").forEach(paintAria);
  }

  /** Reads the address book once per page. Without a token or on any error it stays empty, without a message. */
  function load() {
    if (loading !== null) return loading;
    if (window.LapisAuth.token() === null) {
      loading = Promise.resolve();
      return loading;
    }
    loading = window.LapisAuth.apiFetch("/api/address-book")
      .then((response) => (response.ok ? response.json() : []))
      .then((list) => {
        if (!Array.isArray(list)) return;
        list.forEach((entry) => entries.set(entry.publicKeyHex, entry));
        repaint();
      })
      .catch(() => {});
    return loading;
  }

  window.LapisAddressBook = {
    load: load,
    shortFingerprint: shortFingerprint,
    renderKeyLabel: renderKeyLabel,
    renderKeyLink: renderKeyLink,
    renderAriaLabel: renderAriaLabel,
    textLabel: textLabel,
    quotedName: quotedName,
    wireSafeLabel: wireSafeLabel,
  };

  load();
})();

// Local mute and block list: the shared helper of every page. It lives in this file so that no page needs another
// script. Plain vanilla JS without async functions (the headless test engine does not parse them).
//
// Rules:
//  1. A state is looked up by the FULL public key only.
//  2. Every string goes into the DOM through textContent; names come from LapisAddressBook.
//  3. Elements that are painted here carry a data-bl-* attribute and are repainted after every change.
(function () {
  "use strict";

  const BADGE_TEXT = { MUTE: "Muted", BLOCK: "Blocked" };
  const PAST = { MUTE: "muted", BLOCK: "blocked" };
  const BANNER_TEXT = "You blocked this key. Earlier messages are kept.";
  const ERRORS = {
    READ_ONLY: "Not changed: the list could not be read. Open Muted & blocked to start a new list.",
    LIMIT_REACHED: "Not changed: the list is full.",
    NOT_SAVED: "Not changed: the file could not be written.",
    OWN_KEY: "Not changed: this is your own key.",
    INVALID_KEY: "Not changed: this is not a valid public key.",
  };
  const UNKNOWN_TEXT = "Mute and block state unknown. Reload.";
  const UNKNOWN_BANNER =
    "Mute and block state unknown. This key was blocked when the list was last read. Reload.";
  // a read that takes longer counts as failed
  const READ_TIMEOUT_MS = 8000;
  const MUTE_HINT =
    "Mute: messages and mail are still stored and readable, calls do not ring, posts are hidden.";
  // every load state but OK: the saved list is not in use, or changes to it do not reach the disk
  const LOAD_CAUSES = {
    DAMAGED_SET_ASIDE: "Your mute and block list could not be read and was set aside.",
    DAMAGED_KEPT: "Your mute and block list could not be read.",
    FOREIGN_FILE:
      "Your mute and block list file cannot be used (for example, it is from a newer version) and was left alone.",
    FOREIGN_DIRECTORY:
      "The folder of your mute and block list belongs to another identity or format, or is not a folder. " +
      "It was left alone.",
    UNREADABLE: "Your mute and block list could not be read from disk.",
  };

  let entries = new Map();
  let info = null;
  let loading = null;
  let inFlight = null;
  let fetchSeq = 0;
  // true after a failed read: what is shown is the last known state and nothing may be changed
  let unknown = false;
  const listeners = [];
  let busy = false;
  let openGroup = null;
  let groupCounter = 0;

  function api(path, options) {
    return window.LapisAuth.apiFetch(path, options);
  }

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function button(text, onClick) {
    const node = element("button", "btn-secondary", text);
    node.type = "button";
    node.addEventListener("click", onClick);
    return node;
  }

  function keyOf(hex) {
    return String(hex || "").toLowerCase();
  }

  function stateOf(hex) {
    const entry = entries.get(keyOf(hex));
    return entry ? entry.state : null;
  }

  function renderBadge(container, state) {
    container.textContent = "";
    if (BADGE_TEXT[state]) {
      const kind = state === "BLOCK" ? "blocked" : "muted";
      const text = BADGE_TEXT[state] + (unknown ? " (unconfirmed)" : "");
      container.appendChild(element("span", "bl-badge bl-badge--" + kind, text));
    }
  }

  function paintPreview(preview) {
    const state = stateOf(preview.dataset.blPreview);
    if (state) {
      renderBadge(preview, state);
    } else {
      preview.textContent = preview.blText;
    }
  }

  function paintBanner(banner) {
    const blocked = stateOf(banner.dataset.blBanner) === "BLOCK";
    const text = blocked ? (unknown ? UNKNOWN_BANNER : BANNER_TEXT) : "";
    if (banner.textContent !== text) banner.textContent = text;
  }

  /** A badge for [hex] in [container], empty while the key is neither muted nor blocked. */
  function markBadge(container, hex) {
    container.dataset.blBadge = keyOf(hex);
    renderBadge(container, stateOf(hex));
  }

  /** Replaces the preview text of a muted or blocked key by its badge. */
  function markPreview(preview, hex) {
    preview.blText = preview.textContent;
    preview.dataset.blPreview = keyOf(hex);
    paintPreview(preview);
  }

  function markBanner(banner, hex) {
    banner.dataset.blBanner = keyOf(hex);
    paintBanner(banner);
  }

  /**
   * What a page has to warn about, empty if the list is in order. [cause] replaces the first sentence. The second
   * one is worded by the number of entries in use: some states arise at write time, with entries still in memory.
   */
  function warningText(cause) {
    if (unknown) return UNKNOWN_TEXT;
    if (!info || info.loadState === "OK") return "";
    const first = cause || LOAD_CAUSES[info.loadState] || "Your saved mute and block list is not in use.";
    const count = entries.size;
    if (count === 0) {
      return first + " Right now nobody is muted or blocked." + (info.readOnly ? "" : " Changes are not saved.");
    }
    return (
      first +
      (count === 1 ? " 1 key is" : " " + count + " keys are") +
      " muted or blocked for now. " +
      (info.readOnly ? "Changes are disabled." : "Changes are not saved.")
    );
  }

  function paintPageNotice(notice) {
    const text = warningText();
    // a live region: rewritten only when the text changes, so that it is not announced again
    if ((notice.blText || "") === text) return;
    notice.blText = text;
    notice.textContent = "";
    if (!text) return;
    notice.appendChild(element("span", "", text + " "));
    const link = element("a", "bl-notice-link", "Open Muted & blocked");
    link.setAttribute("href", "/block-list.html");
    notice.appendChild(link);
  }

  function repaint() {
    document.querySelectorAll("[data-bl-badge]").forEach((n) => renderBadge(n, stateOf(n.dataset.blBadge)));
    document.querySelectorAll("[data-bl-preview]").forEach(paintPreview);
    document.querySelectorAll("[data-bl-banner]").forEach(paintBanner);
    const notice = document.getElementById("bl-page-notice");
    if (notice) paintPageNotice(notice);
    listeners.forEach((listener) => listener());
  }

  /** The body of the list, or null if it could not be read or did not arrive in time. */
  function readList() {
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        resolve(null);
        if (controller) controller.abort();
      }, READ_TIMEOUT_MS);
      const done = (body) => {
        clearTimeout(timer);
        resolve(body);
      };
      api("/api/block-list", controller ? { signal: controller.signal } : {})
        .then((response) => (response.ok ? response.json() : null))
        .then(done, () => done(null));
    });
  }

  function fetchList() {
    if (window.LapisAuth.token() === null) return Promise.resolve(null);
    fetchSeq += 1;
    const seq = fetchSeq;
    const request = readList().then((body) => {
      // an older answer must not overwrite the one of a later request
      if (seq !== fetchSeq) return loading;
      inFlight = null;
      if (!body || !Array.isArray(body.entries)) {
        unknown = true;
        repaint();
        return null;
      }
      const next = new Map();
      body.entries.forEach((entry) => next.set(entry.publicKeyHex, entry));
      entries = next;
      info = body;
      unknown = false;
      repaint();
      return body;
    });
    inFlight = request;
    return request;
  }

  /** One shared load per page; resolves to the answer of the node or null. */
  function load() {
    if (loading === null) loading = fetchList();
    return loading;
  }

  /** A new request in any case: for use after a change. */
  function refresh() {
    loading = fetchList();
    return loading;
  }

  /** For "it may have changed elsewhere": joins a request that is already running. */
  function sync() {
    return inFlight !== null ? inFlight : refresh();
  }

  function label(target) {
    return window.LapisAddressBook.textLabel(target.hex, target.fp);
  }

  function show(statusEl, text) {
    if (statusEl) statusEl.textContent = text;
  }

  function send(hex, state, restoreSince) {
    const url = "/api/block-list/" + encodeURIComponent(keyOf(hex));
    if (state === null) return api(url, { method: "DELETE" });
    const payload = { state: state };
    if (restoreSince) payload.restoreSince = restoreSince;
    return api(url, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  }

  /** "removed", "absent" (it was no contact) or "failed". */
  function removeContact(hex) {
    return api("/api/dm/" + encodeURIComponent(keyOf(hex)) + "/remove", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    })
      .then((response) => {
        if (!response.ok) return "failed";
        return response.json().then((body) => (body && body.removed === true ? "removed" : "absent"));
      })
      .catch(() => "failed");
  }

  /** Runs the page's own update, then puts the focus back on the trigger or, if that is gone, on the fallback. */
  function finish(target) {
    return Promise.resolve(target.onChange ? target.onChange() : null).then(() => {
      const anchor = target.anchor;
      if (anchor && document.body.contains(anchor) && !anchor.hidden && !anchor.disabled) {
        anchor.focus();
      } else if (target.focusFallbackEl) {
        target.focusFallbackEl.focus();
      }
    });
  }

  function statusText(target, state) {
    if (state === null) return label(target) + " is no longer muted or blocked.";
    return label(target) + " " + PAST[state] + ".";
  }

  /** Says below the buttons of [statusEl], which stay, that nothing can be changed. */
  function showUnknown(statusEl) {
    if (!statusEl || statusEl.querySelector(".bl-unknown")) return;
    statusEl.appendChild(element("span", "bl-unknown", " " + UNKNOWN_TEXT));
  }

  function change(target, state, opts) {
    const before = entries.get(keyOf(target.hex));
    const previous = before ? { state: before.state, since: before.sinceEpochSecond } : { state: null, since: null };
    return send(target.hex, state, opts.restoreSince).then((response) =>
      response
        .json()
        .catch(() => null)
        .then((body) => {
          // an entry that is already gone is what was asked for
          if (!response.ok && !(state === null && response.status === 404)) {
            show(target.statusEl, (body && ERRORS[body.code]) || "Not changed.");
            return refresh().then(() => false);
          }
          const contact = opts.alsoRemoveContact ? removeContact(target.hex) : Promise.resolve(null);
          return contact.then((removed) =>
            refresh().then(() => {
              let text = (opts.undone ? "Undone: " : "") + statusText(target, state);
              if (body && body.persisted === false) text += " Kept only until the node stops.";
              if (removed === "removed") text += " Removed from contacts (Undo does not restore the contact).";
              if (removed === "absent") text += " It was not in your contacts.";
              if (removed === "failed") text += " Could not be removed from contacts.";
              // the change was accepted, but the list could not be read back
              if (unknown) text += " State unconfirmed.";
              show(target.statusEl, text);
              if (!opts.undone && target.statusEl) {
                target.statusEl.appendChild(document.createTextNode(" "));
                const undo = button("Undo", () =>
                  apply(target, previous.state, { restoreSince: previous.since, undone: true }),
                );
                undo.className = "btn-secondary bl-undo";
                target.statusEl.appendChild(undo);
              }
              return finish(target).then(() => true);
            }),
          );
        }),
    );
  }

  /**
   * Sets the state of target.hex to [state] (null removes the entry) and offers Undo in target.statusEl. [options]:
   * alsoRemoveContact, restoreSince, undone (this is the Undo itself).
   */
  function apply(target, state, options) {
    const opts = options || {};
    if (busy) return Promise.resolve(false);
    busy = true;
    // a page must not take this line away while the change is under way
    if (target.statusEl) target.statusEl.dataset.blPending = "1";
    return (unknown ? sync() : Promise.resolve())
      .then(() => {
        if (unknown) {
          showUnknown(target.statusEl);
          return false;
        }
        return change(target, state, opts);
      })
      .catch(() => {
        show(target.statusEl, "Not changed.");
        return false;
      })
      .then((result) => {
        busy = false;
        if (target.statusEl) delete target.statusEl.dataset.blPending;
        return result;
      });
  }

  function closeActions(focusAnchor) {
    if (openGroup === null) return;
    const group = openGroup.node;
    const anchor = openGroup.anchor;
    openGroup = null;
    if (group.parentNode) group.parentNode.removeChild(group);
    anchor.setAttribute("aria-expanded", "false");
    if (focusAnchor) anchor.focus();
  }

  function insertGroup(anchor) {
    closeActions(false);
    const group = element("div", "bl-actions");
    group.setAttribute("role", "group");
    group.addEventListener("click", (event) => event.stopPropagation());
    group.addEventListener("keydown", (event) => {
      event.stopPropagation();
      if (event.key === "Escape") {
        event.preventDefault();
        closeActions(true);
      }
    });
    anchor.parentNode.insertBefore(group, anchor.nextSibling);
    anchor.setAttribute("aria-expanded", "true");
    openGroup = { node: group, anchor: anchor };
    return group;
  }

  /** The focused button is about to go: keeps the focus in the status line instead of losing it to the page. */
  function holdFocus(target) {
    if (target.statusEl && target.statusEl.hasAttribute("tabindex")) target.statusEl.focus();
  }

  function showUnknownGroup(group) {
    group.textContent = "";
    group.setAttribute("aria-label", "Mute or block");
    group.appendChild(element("p", "bl-confirm-text", UNKNOWN_TEXT));
    const buttons = element("div", "bl-buttons");
    const close = button("Close", () => closeActions(true));
    buttons.appendChild(close);
    group.appendChild(buttons);
    close.focus();
  }

  function showBlockConfirm(group, target) {
    if (unknown) {
      showUnknownGroup(group);
      return;
    }
    group.textContent = "";
    groupCounter += 1;
    const text = element(
      "p",
      "bl-confirm-text",
      "Block " +
        label(target) +
        "? New direct messages, mail and calls from this key are dropped without telling them. Earlier messages " +
        "are kept. Posts are only hidden. A blocked person can write from a new key. Messages refused while " +
        "blocked may be lost for good, even after Undo.",
    );
    text.id = "bl-confirm-text-" + groupCounter;
    group.setAttribute("aria-labelledby", text.id);
    const check = element("label", "bl-check");
    const box = element("input", "bl-remove-contact");
    box.type = "checkbox";
    check.appendChild(box);
    check.appendChild(element("span", "", " Also remove from contacts (cannot be undone)"));
    const buttons = element("div", "bl-buttons bl-confirm-buttons");
    const cancel = button("Cancel", () => closeActions(true));
    cancel.className = "btn-secondary bl-cancel";
    const confirm = button("Block", () => {
      const remove = box.checked;
      closeActions(false);
      holdFocus(target);
      apply(target, "BLOCK", { alsoRemoveContact: remove });
    });
    confirm.className = "btn-secondary bl-confirm-block";
    buttons.appendChild(cancel);
    buttons.appendChild(confirm);
    group.appendChild(text);
    group.appendChild(check);
    group.appendChild(buttons);
    cancel.focus();
  }

  /** Opens the confirmation for blocking directly below [target.anchor]. */
  function confirmBlock(target) {
    const open = () => {
      if (document.body.contains(target.anchor)) showBlockConfirm(insertGroup(target.anchor), target);
    };
    if (unknown) {
      sync().then(open);
    } else {
      open();
    }
  }

  /** The inline actions of one key: { anchor, hex, fp, onChange, statusEl, focusFallbackEl }. */
  function openActions(target) {
    if (openGroup !== null && openGroup.anchor === target.anchor) {
      closeActions(true);
      return;
    }
    sync().then(() => {
      if (!document.body.contains(target.anchor)) return;
      const group = insertGroup(target.anchor);
      if (unknown) {
        showUnknownGroup(group);
        return;
      }
      group.setAttribute("aria-label", "Mute or block " + label(target));
      const state = stateOf(target.hex);
      const buttons = element("div", "bl-buttons");
      const act = (text, next) =>
        buttons.appendChild(
          button(text, () => {
            closeActions(false);
            holdFocus(target);
            apply(target, next);
          }),
        );
      if (state === null) act("Mute", "MUTE");
      if (state === "MUTE") act("Unmute", null);
      if (state === "BLOCK") {
        act("Unblock", null);
        act("Change to mute", "MUTE");
      } else {
        const block = button(state === "MUTE" ? "Change to block…" : "Block…", () =>
          showBlockConfirm(group, target),
        );
        block.className = "btn-secondary bl-block";
        buttons.appendChild(block);
      }
      buttons.appendChild(button("Close", () => closeActions(true)));
      if (state !== "BLOCK") group.appendChild(element("p", "bl-confirm-text bl-mute-hint", MUTE_HINT));
      group.appendChild(buttons);
      buttons.firstChild.focus();
    });
  }

  /**
   * Makes [trigger] open the actions of the key returned by getTarget() (an object as for openActions, without the
   * anchor).
   */
  function bindTrigger(trigger, getTarget) {
    trigger.setAttribute("aria-expanded", "false");
    trigger.addEventListener("click", (event) => {
      event.stopPropagation();
      const target = getTarget();
      target.anchor = trigger;
      openActions(target);
    });
  }

  /** [items] without those of a muted or blocked key, unless [showAll]; "hidden" counts them either way. */
  function splitHidden(items, hexOf, showAll) {
    const listed = items.filter((item) => stateOf(hexOf(item)) !== null).length;
    const visible = showAll ? items : items.filter((item) => stateOf(hexOf(item)) === null);
    return { visible: visible, hidden: listed };
  }

  /**
   * The counter line of the timeline; [note] stays in the page and is empty while there is nothing to say. Its button
   * shows and hides again and is kept, so that it does not lose the focus.
   */
  function paintMutedNote(note, hidden, showing, onToggle) {
    if (hidden === 0) {
      note.textContent = "";
      return;
    }
    let text = note.querySelector("span");
    let toggle = note.querySelector("button");
    if (!toggle) {
      note.textContent = "";
      text = element("span", "");
      toggle = button("", () => toggle.blToggle());
      note.appendChild(text);
      note.appendChild(toggle);
    }
    toggle.blToggle = onToggle;
    const posts = hidden === 1 ? "1 post from a muted or blocked key is " : hidden + " posts from muted or blocked keys are ";
    const line = posts + (showing ? "shown. " : "hidden. ");
    const action = showing ? "Hide again" : "Show them";
    if (text.textContent !== line) text.textContent = line;
    if (toggle.textContent !== action) toggle.textContent = action;
  }

  window.LapisBlockList = {
    load: load,
    refresh: refresh,
    sync: sync,
    info: () => info,
    isUnknown: () => unknown,
    warningText: warningText,
    subscribe: (listener) => listeners.push(listener),
    unknownText: UNKNOWN_TEXT,
    stateOf: stateOf,
    listedKeys: () => Array.from(entries.keys()).sort().join(),
    apply: apply,
    renderBadge: renderBadge,
    markBadge: markBadge,
    markPreview: markPreview,
    markBanner: markBanner,
    paintPageNotice: paintPageNotice,
    openActions: openActions,
    confirmBlock: confirmBlock,
    closeActions: closeActions,
    bindTrigger: bindTrigger,
    splitHidden: splitHidden,
    paintMutedNote: paintMutedNote,
  };

  // the list may have been changed in another tab while this one was in the background
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && loading !== null) sync();
  });

  load();
})();
