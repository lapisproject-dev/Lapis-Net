// Lapis Net local-API token handling. Plain vanilla JS, no framework, no build step. Loaded BEFORE every page script.
//
// The start link printed to the node console is `http://127.0.0.1:PORT/#t=<64 hex>`. The fragment is never sent to a
// server, never logged by one and never leaks through Referer. This script moves it into sessionStorage (per tab,
// gone when the tab closes), strips it from the address bar and history, and offers apiFetch(), which adds it as the
// X-Lapis-Token header to every request. A header (not a cookie) on purpose: the browser never attaches it on its own,
// so no other page and no other server on 127.0.0.1 can ride on it.
//
// The token never goes into the DOM, a URL, console output or an error text.
(function () {
  "use strict";

  const STORAGE_KEY = "lapis-api-token";
  const TOKEN_PATTERN = /^[0-9a-f]{64}$/;
  const MISSING_TOKEN_TEXT = "Bitte den Link aus der Knoten-Konsole öffnen.";

  let token = null;
  let arrivedWithFragment = false;

  try {
    const stored = window.sessionStorage.getItem(STORAGE_KEY);
    if (stored !== null && TOKEN_PATTERN.test(stored)) token = stored;
  } catch (e) {
    // no storage: the start link is needed again after a reload, nothing else breaks
  }

  if (window.location.hash.indexOf("#t=") === 0) {
    const candidate = window.location.hash.slice(3);
    if (TOKEN_PATTERN.test(candidate)) {
      token = candidate;
      arrivedWithFragment = true;
      try {
        window.sessionStorage.setItem(STORAGE_KEY, candidate);
      } catch (e) {
        // see above
      }
    }
    // Drop the secret from the address bar and the history BEFORE anything else happens.
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  }

  /** fetch() with the token header. Without a token nothing is added (and nothing blocked). A 401 never shows the server text. */
  function apiFetch(url, options) {
    const init = {};
    const source = options || {};
    for (const key in source) {
      if (Object.prototype.hasOwnProperty.call(source, key)) init[key] = source[key];
    }
    if (token !== null) {
      // plain-object headers (every caller in these pages passes a plain object, never a Headers instance)
      const headers = {};
      const given = source.headers || {};
      for (const name in given) {
        if (Object.prototype.hasOwnProperty.call(given, name)) headers[name] = given[name];
      }
      headers["X-Lapis-Token"] = token;
      init.headers = headers;
    }
    return fetch(url, init).then((response) => {
      if (response.status === 401) {
        const error = new Error(MISSING_TOKEN_TEXT);
        error.status = 401; // keeps the callers' own `error.status === 401` branches (e.g. the call-cookie hint) alive
        throw error;
      }
      return response;
    });
  }

  /** Shows the fixed "open the link from the console" hint in [el]; creates a banner at the top of the page if [el] is missing. */
  function showMissingToken(el) {
    let target = el;
    if (!target) {
      target = document.createElement("p");
      target.id = "auth-missing";
      target.setAttribute("role", "alert");
      document.body.insertBefore(target, document.body.firstChild);
    }
    target.textContent = MISSING_TOKEN_TEXT;
    target.hidden = false;
  }

  window.LapisAuth = {
    token: function () {
      return token;
    },
    arrivedWithFragment: function () {
      return arrivedWithFragment;
    },
    apiFetch: apiFetch,
    showMissingToken: showMissingToken,
    MISSING_TOKEN_TEXT: MISSING_TOKEN_TEXT,
  };

  if (token === null) {
    document.addEventListener("DOMContentLoaded", function () {
      showMissingToken(null);
    });
  }
})();
