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

  /** One line of plain text, for places that cannot hold markup (aria-label). */
  function textLabel(publicKeyHex, fallbackFingerprint) {
    const entry = entryFor(publicKeyHex);
    if (!entry) return shortFingerprint(fallbackFingerprint);
    const warning = warningText(entry);
    return quotedName(entry.name) + " " + entry.fingerprint + (warning ? " ⚠ " + warning : "");
  }

  /** The text of an option element: the fingerprint first, so that a narrow select can not cut it off. */
  function optionLabel(publicKeyHex, fallbackFingerprint) {
    const entry = entryFor(publicKeyHex);
    if (!entry) return shortFingerprint(fallbackFingerprint);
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
  const DAMAGED_NOTICE = {
    DAMAGED_SET_ASIDE:
      "Your mute and block list could not be read and was set aside. Right now nobody is muted or blocked.",
    DAMAGED_KEPT: "Your mute and block list could not be read. Right now nobody is muted or blocked.",
  };

  let entries = new Map();
  let info = null;
  let loading = null;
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
      container.appendChild(element("span", "bl-badge bl-badge--" + kind, BADGE_TEXT[state]));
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
    const text = stateOf(banner.dataset.blBanner) === "BLOCK" ? BANNER_TEXT : "";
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

  function paintPageNotice(notice) {
    const text = info && DAMAGED_NOTICE[info.loadState];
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
  }

  function fetchList() {
    if (window.LapisAuth.token() === null) return Promise.resolve(null);
    return api("/api/block-list")
      .then((response) => (response.ok ? response.json() : null))
      .then((body) => {
        if (!body || !Array.isArray(body.entries)) return null;
        const next = new Map();
        body.entries.forEach((entry) => next.set(entry.publicKeyHex, entry));
        entries = next;
        info = body;
        repaint();
        return body;
      })
      .catch(() => null);
  }

  /** One shared load per page; resolves to the answer of the node or null. */
  function load() {
    if (loading === null) loading = fetchList();
    return loading;
  }

  function refresh() {
    loading = fetchList();
    return loading;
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

  function removeContact(hex) {
    return api("/api/dm/" + encodeURIComponent(keyOf(hex)) + "/remove", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    })
      .then((response) => response.ok)
      .catch(() => false);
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

  /**
   * Sets the state of target.hex to [state] (null removes the entry) and offers Undo in target.statusEl. [options]:
   * alsoRemoveContact, restoreSince, undone (this is the Undo itself).
   */
  function apply(target, state, options) {
    const opts = options || {};
    if (busy) return Promise.resolve(false);
    busy = true;
    const before = entries.get(keyOf(target.hex));
    const previous = before ? { state: before.state, since: before.sinceEpochSecond } : { state: null, since: null };
    return send(target.hex, state, opts.restoreSince)
      .then((response) =>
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
                if (removed === true) text += " Removed from contacts (Undo does not restore the contact).";
                if (removed === false) text += " Could not be removed from contacts.";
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
      )
      .catch(() => {
        show(target.statusEl, "Not changed.");
        return false;
      })
      .then((result) => {
        busy = false;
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

  function showBlockConfirm(group, target) {
    group.textContent = "";
    groupCounter += 1;
    const text = element(
      "p",
      "bl-confirm-text",
      "Block " +
        label(target) +
        "? New direct messages, mail and calls from this key are dropped without telling them. Earlier messages " +
        "are kept. Posts are only hidden. A blocked person can write from a new key. Messages refused while " +
        "blocked cannot be recovered, not even by Undo.",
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
    showBlockConfirm(insertGroup(target.anchor), target);
  }

  /** The inline actions of one key: { anchor, hex, fp, onChange, statusEl, focusFallbackEl }. */
  function openActions(target) {
    if (openGroup !== null && openGroup.anchor === target.anchor) {
      closeActions(true);
      return;
    }
    load().then(() => {
      const group = insertGroup(target.anchor);
      group.setAttribute("aria-label", "Mute or block " + label(target));
      const state = stateOf(target.hex);
      const buttons = element("div", "bl-buttons");
      const act = (text, next) =>
        buttons.appendChild(
          button(text, () => {
            closeActions(false);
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

  /** The counter line of the timeline; [note] stays in the page and is empty while there is nothing to say. */
  function paintMutedNote(note, hidden, showing, onShow) {
    note.textContent = "";
    if (hidden === 0 || showing) return;
    const text = hidden === 1 ? "1 post from a muted key is hidden." : hidden + " posts from muted keys are hidden.";
    note.appendChild(element("span", "", text + " "));
    note.appendChild(button("Show them", onShow));
  }

  window.LapisBlockList = {
    load: load,
    refresh: refresh,
    stateOf: stateOf,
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

  load();
})();
