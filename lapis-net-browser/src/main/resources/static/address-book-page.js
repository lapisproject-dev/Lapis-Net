// The address book page. Everything that came from the node or the user goes into the DOM through textContent or an
// input value, never as markup. All messages are fixed texts chosen by the machine code of the answer.
(function () {
  "use strict";

  const WARNINGS = {
    SAME_NAME: "⚠ Same name as another key",
    MIXED_SCRIPTS: "⚠ Mixed scripts – check the fingerprint",
  };

  const FIELD_ERRORS = {
    INVALID_KEY: "Enter a valid public key: 66 hex characters starting with 02 or 03.",
    OWN_KEY: "This is your own key. It cannot be added.",
    NAME_EMPTY: "Enter a name.",
    NAME_TOO_LONG: "The name can have at most 40 characters.",
    NOTE_TOO_LONG: "The note can have at most 500 characters and 20 lines.",
    NAME_LOOKS_LIKE_FINGERPRINT: "The name looks like a fingerprint. Choose a different name.",
  };

  const FORBIDDEN_TEXT = {
    name: "The name contains a character that is not allowed (quotation mark, invisible or control character).",
    note: "The note contains a character that is not allowed (invisible or control character, or tab).",
  };

  const PAGE_ERRORS = {
    LIMIT_REACHED: "Not saved: the address book is full.",
    NOT_SAVED: "Not saved: the file could not be written. Nothing was changed.",
    BODY_TOO_LARGE: "Not saved: the entry is too large.",
  };

  const MEMORY_ONLY_TEXT = "Kept only until the node stops (storage unavailable).";
  const SAVED_TEXT = "Saved. Shown only on this device.";
  const SAVED_IN_MEMORY_TEXT = "Saved in memory only.";

  // Fixed texts for the load states of /api/address-book/status: no path beyond the file name, no contents.
  const LOAD_ALERTS = {
    DAMAGED_SET_ASIDE:
      "The saved address book was damaged and could not be read. It was renamed to a file ending in .unreadable " +
      "(address-book.bin.unreadable, possibly with a number), and the list started empty.",
    DAMAGED_KEPT:
      "The saved address book is damaged and could not be renamed. The file address-book.bin is left as it is, " +
      "and its names are not shown.",
    FOREIGN_FILE:
      "The file address-book.bin has a newer format, is not a regular file or could not be moved aside. " +
      "It is left untouched, and its names are not shown.",
    FOREIGN_DIRECTORY:
      "The address book directory belongs to another identity or a newer version, its owner file is damaged, " +
      "or it is not a directory. It is left untouched, and its names are not shown.",
    UNREADABLE:
      "The saved address book could not be read, for example because of missing permissions. " +
      "It is left untouched, and its names are not shown.",
  };
  // in these states there may well be names on disk: "No names yet." would be false
  const NAMES_NOT_SHOWN = ["DAMAGED_KEPT", "FOREIGN_FILE", "FOREIGN_DIRECTORY", "UNREADABLE"];

  function el(id) {
    return document.getElementById(id);
  }

  const form = el("ab-form");
  const keyInput = el("ab-key");
  const nameInput = el("ab-name");
  const noteInput = el("ab-note");
  const statusEl = el("ab-status");
  const saveAnyway = el("ab-save-anyway");
  const cancelEdit = el("ab-cancel-edit");
  const list = el("ab-list");
  const fields = { key: keyInput, name: nameInput, note: noteInput };

  let entries = [];
  let persisted = true;
  let namesNotShown = false;
  let busy = false;

  function api(path, options) {
    return window.LapisAuth.apiFetch(path, options);
  }

  function updateEmptyHint() {
    el("ab-empty").hidden = entries.length !== 0 || namesNotShown;
  }

  function setStatus(text) {
    statusEl.textContent = text;
  }

  // Both have their own elements, so that no later status message can remove them.
  function setPersisted(value) {
    persisted = value;
    const text = value ? "" : MEMORY_ONLY_TEXT;
    const warning = el("ab-memory-warning");
    if (warning.textContent !== text) warning.textContent = text;
  }

  function refreshStatus() {
    return api("/api/address-book/status")
      .then((response) => response.json())
      .then((status) => {
        setPersisted(status.persisted !== false);
        const known = Object.prototype.hasOwnProperty.call(LOAD_ALERTS, status.loadState);
        const text = known ? LOAD_ALERTS[status.loadState] : "";
        const alert = el("ab-load-alert");
        if (alert.textContent !== text) alert.textContent = text;
        namesNotShown = NAMES_NOT_SHOWN.indexOf(status.loadState) !== -1;
        updateEmptyHint();
      })
      .catch(() => {});
  }

  function clearErrors() {
    Object.keys(fields).forEach((field) => {
      const error = el("ab-" + field + "-error");
      error.textContent = "";
      fields[field].removeAttribute("aria-invalid");
      fields[field].setAttribute("aria-describedby", "ab-hint");
    });
  }

  function showFieldError(field, text) {
    const error = el("ab-" + field + "-error");
    error.textContent = text;
    fields[field].setAttribute("aria-invalid", "true");
    fields[field].setAttribute("aria-describedby", "ab-" + field + "-error ab-hint");
    fields[field].focus();
  }

  function setEditing(editing) {
    keyInput.readOnly = editing;
    cancelEdit.hidden = !editing;
    el("ab-form-heading").textContent = editing ? "Edit name" : "Name a key";
  }

  function resetForm() {
    keyInput.value = "";
    nameInput.value = "";
    noteInput.value = "";
    setEditing(false);
    clearErrors();
    saveAnyway.hidden = true;
  }

  function startEdit(entry) {
    clearErrors();
    saveAnyway.hidden = true;
    setStatus("");
    keyInput.value = entry.publicKeyHex;
    nameInput.value = entry.name;
    noteInput.value = entry.note;
    setEditing(true);
    nameInput.focus();
  }

  function renderItem(entry, index) {
    const item = el("ab-item-template").content.firstElementChild.cloneNode(true);
    item.querySelector(".ab-item-name").textContent = "“" + entry.name + "”"; // isolated by CSS
    item.querySelector(".ab-item-title .fp").textContent = entry.fingerprint;
    const warning = item.querySelector(".ab-item-warn");
    warning.hidden = !entry.ambiguous;
    warning.textContent = entry.ambiguous ? WARNINGS[entry.ambiguityReason] || WARNINGS.SAME_NAME : "";
    const note = item.querySelector(".ab-item-note");
    note.textContent = entry.note;
    note.hidden = entry.note === "";

    const actions = item.querySelector(".ab-item-actions");
    const edit = item.querySelector(".ab-edit");
    const remove = item.querySelector(".ab-remove");
    const spoken = window.LapisAddressBook.quotedName(entry.name) + " " + entry.fingerprint;
    edit.setAttribute("aria-label", "Edit " + spoken);
    remove.setAttribute("aria-label", "Remove " + spoken);
    const confirm = item.querySelector(".ab-confirm");
    const confirmText = item.querySelector(".ab-confirm-text");
    confirmText.id = "ab-confirm-text-" + index;
    confirmText.textContent =
      "Remove your name and note for " +
      entry.fingerprint +
      "? Messages and contacts are not affected. This cannot be undone.";
    confirm.setAttribute("aria-labelledby", confirmText.id);
    const cancel = item.querySelector(".ab-confirm-cancel");
    const confirmed = item.querySelector(".ab-confirm-remove");

    function close() {
      confirm.hidden = true;
      actions.hidden = false;
      remove.focus();
    }

    window.LapisBlockList.markBadge(item.querySelector(".ab-item-block"), entry.publicKeyHex);
    const mute = item.querySelector(".ab-mute");
    mute.setAttribute("aria-label", "Mute or block " + spoken);
    window.LapisBlockList.bindTrigger(mute, () => ({
      hex: entry.publicKeyHex,
      fp: entry.fingerprint,
      statusEl: el("ab-block-status"),
      focusFallbackEl: el("ab-list-heading"),
    }));
    edit.addEventListener("click", () => startEdit(entry));
    remove.addEventListener("click", () => {
      actions.hidden = true;
      confirm.hidden = false;
      cancel.focus();
    });
    cancel.addEventListener("click", close);
    confirm.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        close();
      }
    });
    confirmed.addEventListener("click", () => removeEntry(entry, confirmed));
    return item;
  }

  function renderList() {
    list.textContent = "";
    entries.sort((a, b) => a.name.localeCompare(b.name) || a.fingerprint.localeCompare(b.fingerprint));
    entries.forEach((entry, index) => list.appendChild(renderItem(entry, index)));
    updateEmptyHint();
  }

  function loadList() {
    return api("/api/address-book")
      .then((response) => {
        if (!response.ok) throw new Error("load failed");
        return response.json();
      })
      .then((result) => {
        entries = result;
        renderList();
      })
      .catch(() => setStatus("The address book could not be loaded."));
  }

  function removeEntry(entry, button) {
    if (busy) return;
    busy = true;
    button.disabled = true;
    api("/api/address-book/" + encodeURIComponent(entry.publicKeyHex), { method: "DELETE" })
      .then((response) => {
        if (!response.ok && response.status !== 404) {
          button.disabled = false;
          setStatus("Not removed: the file could not be written. Nothing was changed.");
          refreshStatus();
          return undefined;
        }
        if (keyInput.value.toLowerCase() === entry.publicKeyHex) resetForm();
        setStatus(persisted ? "Removed." : "Removed from memory.");
        return loadList().then(() => el("ab-list-heading").focus());
      })
      .catch(() => {
        button.disabled = false;
        setStatus("Not removed.");
      })
      .then(() => {
        busy = false;
      });
  }

  function handleRefusal(status, body) {
    const code = body && body.code;
    if (code === "SIMILAR_NAME") {
      const similar = (body.similarTo || []).join(", ");
      const parts = [];
      if (similar) parts.push("This name looks like the name of " + similar + ".");
      if (body.mixedScripts) parts.push("This name mixes scripts.");
      setStatus("Not saved yet. " + parts.join(" ") + " Check the fingerprint.");
      saveAnyway.hidden = false;
      return;
    }
    if (code === "FORBIDDEN_CHARACTER") {
      const field = body.field === "note" ? "note" : "name";
      showFieldError(field, FORBIDDEN_TEXT[field]);
      return;
    }
    if (FIELD_ERRORS[code]) {
      showFieldError(body.field === "note" ? "note" : body.field === "key" ? "key" : "name", FIELD_ERRORS[code]);
      return;
    }
    setStatus(PAGE_ERRORS[code] || "Not saved.");
    if (code === "NOT_SAVED") refreshStatus();
  }

  function save(confirmSimilar) {
    if (busy) return;
    clearErrors();
    saveAnyway.hidden = true;
    setStatus("");
    const key = keyInput.value.trim().toLowerCase();
    if (!/^0[23][0-9a-f]{64}$/.test(key)) {
      showFieldError("key", FIELD_ERRORS.INVALID_KEY);
      return;
    }
    if (nameInput.value.trim() === "") {
      showFieldError("name", FIELD_ERRORS.NAME_EMPTY);
      return;
    }
    busy = true;
    api("/api/address-book/" + encodeURIComponent(key), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: nameInput.value, note: noteInput.value, confirmSimilar: confirmSimilar }),
    })
      .then((response) =>
        response
          .json()
          .catch(() => null)
          .then((body) => {
            if (!response.ok) {
              handleRefusal(response.status, body);
              return undefined;
            }
            setPersisted(body.persisted);
            resetForm();
            setStatus(body.persisted ? SAVED_TEXT : SAVED_IN_MEMORY_TEXT);
            keyInput.focus();
            return loadList();
          }),
      )
      .catch(() => setStatus("Not saved."))
      .then(() => {
        busy = false;
      });
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    save(false);
  });
  saveAnyway.addEventListener("click", () => {
    el("ab-save").focus(); // save() hides this button, the focus must not get lost with it
    save(true);
  });
  cancelEdit.addEventListener("click", () => {
    resetForm();
    setStatus("");
    keyInput.focus();
  });
  [keyInput, nameInput, noteInput].forEach((input) =>
    input.addEventListener("input", () => {
      saveAnyway.hidden = true;
    }),
  );

  // "#key=<66 hex>" comes from the "Name this key" links. It is read once and removed from the address bar.
  function takeKeyFragment() {
    const match = /^#key=([0-9a-fA-F]{66})$/.exec(window.location.hash);
    if (window.location.hash.indexOf("#key=") === 0) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    return match ? match[1].toLowerCase() : null;
  }

  const requestedKey = takeKeyFragment();

  api("/api/identity")
    .then((response) => response.json())
    .then((identity) => {
      el("identity-fingerprint").textContent = identity.fingerprint;
    })
    .catch(() => {
      el("identity-fingerprint").textContent = "identity unavailable";
    });

  refreshStatus();

  loadList().then(() => {
    if (requestedKey === null) return;
    const known = entries.find((entry) => entry.publicKeyHex === requestedKey);
    if (known) {
      startEdit(known);
    } else {
      keyInput.value = requestedKey;
      nameInput.focus();
    }
  });
})();
