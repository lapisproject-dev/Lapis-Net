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
