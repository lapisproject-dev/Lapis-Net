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
  const DAMAGED_ALERTS = {
    DAMAGED_SET_ASIDE:
      "Your mute and block list could not be read. It was renamed to a file ending in .unreadable " +
      "(block-list.bin.unreadable, possibly with a number). Right now nobody is muted or blocked.",
    DAMAGED_KEPT:
      "Your mute and block list could not be read and could not be renamed; it is left in place. " +
      "Right now nobody is muted or blocked.",
  };

  let readOnly = false;

  function setIfChanged(node, text) {
    if (node.textContent !== text) node.textContent = text;
  }

  function loadStateText(info) {
    if (info.readOnly) return "Could not be read – set aside, nobody is muted or blocked";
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
    button.disabled = readOnly;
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

  /** Paints the page from the last answer of the node. */
  function render() {
    return blockList.load().then((info) => {
      if (!info) {
        setIfChanged(el("bl-load-state"), "The list could not be loaded.");
        return;
      }
      readOnly = info.readOnly;
      setIfChanged(el("bl-load-state"), loadStateText(info));
      setIfChanged(el("bl-load-alert"), DAMAGED_ALERTS[info.loadState] || "");
      resetButton.hidden = !info.readOnly;
      el("bl-reset-reason").hidden = !info.readOnly;
      saveButton.disabled = info.readOnly;
      Object.keys(SECTIONS).forEach((state) => {
        const section = SECTIONS[state];
        section.list.textContent = "";
        const own = info.entries.filter((entry) => entry.state === state);
        own.forEach((entry) => section.list.appendChild(renderItem(entry)));
        section.empty.hidden = own.length !== 0;
      });
      el("bl-counter").textContent =
        "Refused since start: " +
        info.refused.dm +
        " direct messages, " +
        info.refused.mail +
        " mails, " +
        info.refused.call +
        " calls";
    });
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
    if (readOnly) return;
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
        resetButton.disabled = false;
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

  render();
})();
