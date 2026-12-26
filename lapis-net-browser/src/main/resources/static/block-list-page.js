// The "Muted & blocked" page. The list and every change go through LapisBlockList (addressbook.js); everything is
// written through textContent.
(function () {
  "use strict";

  const blockList = window.LapisBlockList;
  const el = (id) => document.getElementById(id);
  const statusEl = el("bl-status");
  const keyInput = el("bl-key");
  const keyError = el("bl-key-error");
  const saveButton = el("bl-save");
  const resetButton = el("bl-reset");

  const SECTIONS = {
    BLOCK: { list: el("bl-blocked-list"), empty: el("bl-blocked-empty"), heading: el("bl-blocked-heading") },
    MUTE: { list: el("bl-muted-list"), empty: el("bl-muted-empty"), heading: el("bl-muted-heading") },
  };
  // more detail than the other pages give; the other states use the shared text
  const DAMAGED_CAUSES = {
    DAMAGED_SET_ASIDE:
      "Your mute and block list could not be read. It was renamed to a file ending in .unreadable " +
      "(block-list.bin.unreadable, possibly with a number).",
    DAMAGED_KEPT: "Your mute and block list could not be read and could not be renamed; it is left in place.",
  };

  let readOnly = false;
  let painted = null;

  function setIfChanged(node, text) {
    if (node.textContent !== text) node.textContent = text;
  }

  function loadStateText(info) {
    if (info.readOnly) {
      const where = info.loadState === "DAMAGED_KEPT" ? "left in place" : "set aside";
      const effect = info.entries.length === 0 ? "nobody is muted or blocked" : "changes are disabled";
      return "Could not be read – " + where + ", " + effect;
    }
    if (info.loadState !== "OK") return "Storage unavailable – changes are not saved";
    return "Loaded";
  }

  function target(entry, anchor, state) {
    return {
      anchor: anchor,
      hex: entry.publicKeyHex,
      fp: entry.fingerprint,
      statusEl: statusEl,
      onChange: render,
      focusFallbackEl: SECTIONS[state].heading,
    };
  }

  function itemButton(entry, text, action) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn-secondary";
    button.textContent = text;
    button.disabled = readOnly || blockList.isUnknown();
    window.LapisAddressBook.renderAriaLabel(button, text + " ", entry.publicKeyHex, entry.fingerprint, "");
    button.addEventListener("click", () => action(button));
    return button;
  }

  function renderItem(entry) {
    const item = el("bl-item-template").content.firstElementChild.cloneNode(true);
    window.LapisAddressBook.renderKeyLabel(
      item.querySelector(".bl-item-label"),
      entry.publicKeyHex,
      entry.fingerprint,
    );
    blockList.renderBadge(item.querySelector(".bl-item-badge"), entry.state);
    item.querySelector(".bl-item-since").textContent =
      "since " + new Date(entry.sinceEpochSecond * 1000).toISOString().slice(0, 10);
    const buttons = item.querySelector(".bl-buttons");
    const state = entry.state;
    if (state === "BLOCK") {
      buttons.appendChild(
        itemButton(entry, "Unblock", (b) => blockList.apply(target(entry, b, state), null)),
      );
      buttons.appendChild(
        itemButton(entry, "Change to mute", (b) => blockList.apply(target(entry, b, state), "MUTE")),
      );
    } else {
      buttons.appendChild(itemButton(entry, "Unmute", (b) => blockList.apply(target(entry, b, state), null)));
      buttons.appendChild(
        itemButton(entry, "Change to block…", (b) => blockList.confirmBlock(target(entry, b, state))),
      );
    }
    return item;
  }

  function emptyText(state, info) {
    if (info.loadState !== "OK") return "None in use. The saved list could not be used.";
    return state === "BLOCK" ? "Nobody blocked." : "Nobody muted.";
  }

  function paint(info) {
    const unknown = blockList.isUnknown();
    if (!info && !unknown) {
      setIfChanged(el("bl-load-state"), "The list could not be loaded.");
      return;
    }
    if (unknown) {
      setIfChanged(el("bl-load-state"), "The list could not be loaded.");
    } else {
      readOnly = info.readOnly;
      setIfChanged(el("bl-load-state"), loadStateText(info));
    }
    setIfChanged(el("bl-load-alert"), blockList.warningText(info && DAMAGED_CAUSES[info.loadState]));
    saveButton.disabled = unknown || readOnly;
    resetButton.disabled = unknown;
    if (unknown) {
      // without a current answer an empty section would look like a reassurance
      Object.keys(SECTIONS).forEach((state) => {
        SECTIONS[state].empty.hidden = true;
        SECTIONS[state].list.querySelectorAll("button").forEach((b) => (b.disabled = true));
      });
      return;
    }
    resetButton.hidden = !info.readOnly;
    el("bl-reset-reason").hidden = !info.readOnly;
    // the lists are rebuilt only when something changed: a rebuild loses the focus and an open confirmation
    const signature = JSON.stringify([info.loadState, info.readOnly, info.entries]);
    if (signature !== painted) {
      painted = signature;
      Object.keys(SECTIONS).forEach((state) => {
        const section = SECTIONS[state];
        section.list.textContent = "";
        const own = info.entries.filter((entry) => entry.state === state);
        own.forEach((entry) => section.list.appendChild(renderItem(entry)));
      });
    }
    Object.keys(SECTIONS).forEach((state) => {
      const section = SECTIONS[state];
      setIfChanged(section.empty, emptyText(state, info));
      section.empty.hidden = info.entries.some((entry) => entry.state === state);
      section.list.querySelectorAll("button").forEach((b) => (b.disabled = readOnly));
    });
    setIfChanged(
      el("bl-counter"),
      "Refused delivery attempts since start: " +
        info.refused.dm +
        " direct messages, " +
        info.refused.mail +
        " mails, " +
        info.refused.call +
        " calls",
    );
  }

  /** Paints the page from the last answer of the node. */
  function render() {
    return blockList.load().then(() => paint(blockList.info()));
  }

  function showKeyError(text) {
    keyError.textContent = text;
    if (text) {
      keyInput.setAttribute("aria-invalid", "true");
      keyInput.setAttribute("aria-describedby", "bl-key-error");
      keyInput.focus();
    } else {
      keyInput.removeAttribute("aria-invalid");
      keyInput.removeAttribute("aria-describedby");
    }
  }

  el("bl-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (readOnly || blockList.isUnknown()) return;
    showKeyError("");
    const key = keyInput.value.trim().toLowerCase();
    if (!/^0[23][0-9a-f]{64}$/.test(key)) {
      showKeyError("Enter a valid public key: 66 hex characters starting with 02 or 03.");
      return;
    }
    const state = el("bl-state-block").checked ? "BLOCK" : "MUTE";
    const request = {
      anchor: saveButton,
      hex: key,
      fp: key,
      statusEl: statusEl,
      focusFallbackEl: SECTIONS[state].heading,
      onChange: () => {
        keyInput.value = "";
        return render();
      },
    };
    if (state === "BLOCK") {
      blockList.confirmBlock(request);
    } else {
      blockList.apply(request, state);
    }
  });

  resetButton.addEventListener("click", () => {
    resetButton.disabled = true;
    window.LapisAuth.apiFetch("/api/block-list/reset", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    })
      .then((response) => {
        statusEl.textContent = response.ok ? "A new empty list was started." : "Not reset: the file could not be written.";
        return blockList.refresh().then(render).then(() => statusEl.focus());
      })
      .catch(() => {
        statusEl.textContent = "Not reset.";
      })
      .then(() => {
        resetButton.disabled = blockList.isUnknown();
      });
  });

  window.LapisAuth.apiFetch("/api/identity")
    .then((response) => response.json())
    .then((identity) => {
      el("identity-fingerprint").textContent = identity.fingerprint;
    })
    .catch(() => {
      el("identity-fingerprint").textContent = "identity unavailable";
    });

  blockList.subscribe(() => paint(blockList.info()));
  render();
})();
