// Client side of the WebAuthn passkey ceremonies: registering a new passkey
// from the account page, and logging in with one from the login page. The
// server (see internal/web/webauthn.go) only ever speaks the standard
// WebAuthn JSON shapes -- this file's job is converting between those
// (base64url strings) and the ArrayBuffers navigator.credentials expects,
// and driving the two-step start/finish exchange with fetch.
window.DeclarativeAuthPasskeys = (function () {
  "use strict";

  // Translations embedded by the page, see internal/i18n.
  function t(key) {
    return (window.daMessages || {})[key] || key;
  }

  function supported() {
    return !!(window.PublicKeyCredential && navigator.credentials);
  }

  function base64urlToBuffer(value) {
    var padded = value.replace(/-/g, "+").replace(/_/g, "/");
    while (padded.length % 4) padded += "=";
    var binary = atob(padded);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  function bufferToBase64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    for (var i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // decodeCreationOptions/decodeRequestOptions turn the server's JSON
  // (base64url strings for challenge/id fields) into the ArrayBuffer-based
  // shape navigator.credentials.create()/get() require.
  function decodeCreationOptions(publicKey) {
    publicKey.challenge = base64urlToBuffer(publicKey.challenge);
    publicKey.user.id = base64urlToBuffer(publicKey.user.id);
    (publicKey.excludeCredentials || []).forEach(function (c) {
      c.id = base64urlToBuffer(c.id);
    });
    return publicKey;
  }

  function decodeRequestOptions(publicKey) {
    publicKey.challenge = base64urlToBuffer(publicKey.challenge);
    (publicKey.allowCredentials || []).forEach(function (c) {
      c.id = base64urlToBuffer(c.id);
    });
    return publicKey;
  }

  // encodeCredential converts the browser's PublicKeyCredential result back
  // into the plain JSON object the server expects. The native toJSON throws
  // on the look-alike objects some password-manager extensions return, hence
  // the manual conversion as a fallback.
  function encodeCredential(credential) {
    if (typeof credential.toJSON === "function") {
      try {
        return credential.toJSON();
      } catch (e) {
        // fall through
      }
    }
    var response = credential.response;
    var out = {
      id: credential.id,
      rawId: bufferToBase64url(credential.rawId),
      type: credential.type,
      clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {},
    };
    if (credential.authenticatorAttachment) {
      out.authenticatorAttachment = credential.authenticatorAttachment;
    }
    if (response.attestationObject) {
      out.response = {
        clientDataJSON: bufferToBase64url(response.clientDataJSON),
        attestationObject: bufferToBase64url(response.attestationObject),
        transports: response.getTransports ? response.getTransports() : [],
      };
    } else {
      out.response = {
        clientDataJSON: bufferToBase64url(response.clientDataJSON),
        authenticatorData: bufferToBase64url(response.authenticatorData),
        signature: bufferToBase64url(response.signature),
        userHandle: response.userHandle ? bufferToBase64url(response.userHandle) : null,
      };
    }
    return out;
  }

  function setStatus(el, message, isError) {
    if (!el) return;
    el.textContent = message || "";
    el.className = isError ? "error" : "muted";
  }

  // An error whose message is already meant for the user, unlike the
  // browser's own, which describe() below replaces.
  function userError(key) {
    var err = new Error(t(key));
    err.forUser = true;
    return err;
  }

  function describe(err, fallbackKey) {
    if (err.forUser) return err.message;
    if (err.name === "NotAllowedError" || err.name === "AbortError") return t("js.passkey.cancelled");
    return t(fallbackKey);
  }

  // The server remembers one ceremony per browser (in a cookie), so starting
  // one replaces whatever another tab had started. The marker lets a tab
  // notice that; see outdated in initLogin.
  var CEREMONY_KEY = "da_passkey_ceremony";
  var ceremony = "";

  function startCeremony(url, init, errorKey) {
    return fetch(url, init).then(function (resp) {
      if (!resp.ok) throw userError(errorKey);
      ceremony = Date.now() + "-" + Math.random();
      try {
        localStorage.setItem(CEREMONY_KEY, ceremony);
      } catch (e) {
        // Storage disabled: only the several-tabs case is affected.
      }
      return resp.json();
    });
  }

  function ceremonyReplaced() {
    if (!ceremony) return false; // our first one is still starting
    try {
      return localStorage.getItem(CEREMONY_KEY) !== ceremony;
    } catch (e) {
      return false;
    }
  }

  function register(csrfToken, statusEl, onDone) {
    setStatus(statusEl, t("js.passkey.create_prompt"), false);
    startCeremony("/webauthn/register/start", { method: "POST", headers: { "X-CSRF-Token": csrfToken } }, "js.passkey.add_failed")
      .then(function (options) {
        return navigator.credentials.create({ publicKey: decodeCreationOptions(options.publicKey) });
      })
      .then(function (credential) {
        var fallback = t("js.passkey.default_name");
        var name = (window.prompt(t("js.passkey.name_prompt"), fallback) || fallback).slice(0, 100);
        return fetch("/webauthn/register/finish?name=" + encodeURIComponent(name), {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
          body: JSON.stringify(encodeCredential(credential)),
        });
      })
      .then(function (resp) {
        if (!resp.ok) throw userError("js.passkey.add_failed");
        setStatus(statusEl, t("js.passkey.added"), false);
        if (onDone) onDone();
      })
      .catch(function (err) {
        if (err.name === "InvalidStateError") err = userError("js.passkey.already_added");
        setStatus(statusEl, describe(err, "js.passkey.add_failed"), true);
      });
  }

  // getAssertion asks for any passkey of this site. extra carries the
  // navigator.credentials.get options that differ between button and autofill.
  function getAssertion(extra) {
    return startCeremony("/webauthn/login/start", { method: "POST", signal: extra.signal }, "js.passkey.login_failed").then(function (options) {
      return navigator.credentials.get(Object.assign({ publicKey: decodeRequestOptions(options.publicKey) }, extra));
    }).then(function (credential) {
      // Bitwarden answers with null when its prompt is dismissed.
      if (!credential) throw new DOMException("no passkey picked", "NotAllowedError");
      return credential;
    });
  }

  function finishLogin(credential, returnTo) {
    return fetch("/webauthn/login/finish?return_to=" + encodeURIComponent(returnTo || "/"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(encodeCredential(credential)),
    })
      .then(function (resp) {
        if (!resp.ok) throw userError("js.passkey.login_failed");
        return resp.json();
      })
      .then(function (result) {
        window.location.href = result.redirect || "/";
      });
  }

  // Shorter than the server's login ceremony lifetime (webauthnLoginTTL).
  var CEREMONY_REFRESH_MS = 55 * 60 * 1000;

  // initLogin sets up both ways to log in with a passkey: the button, and
  // autofill ("conditional mediation"), where the request waits in the
  // background and passkeys are suggested in the username field, whose
  // autocomplete attribute must include "webauthn".
  // opts: {container, button, field, status, returnTo}
  function initLogin(opts) {
    if (!supported()) return;
    var waiting = null; // AbortController of the background autofill request
    var armedAt = 0;
    var busy = false; // a passkey was picked, or the button's prompt is open

    function stopAutofill() {
      if (waiting) waiting.abort();
      waiting = null;
    }

    // Some browsers and password managers answer the autofill request with a
    // visible prompt. So once a request has ended, for whatever reason, only
    // the user clicking the field may start another: doing it automatically
    // brings the prompt back every time it is closed.
    function armAutofill() {
      stopAutofill();
      var controller = new AbortController();
      waiting = controller;
      armedAt = Date.now();
      getAssertion({ mediation: "conditional", signal: controller.signal })
        .then(function (credential) {
          if (controller.signal.aborted) return;
          busy = true;
          setStatus(opts.status, "", false);
          return finishLogin(credential, opts.returnTo);
        })
        .catch(function (err) {
          if (controller.signal.aborted) return; // replaced or stopped by us
          waiting = null;
          if (busy) setStatus(opts.status, describe(err, "js.passkey.login_failed"), true);
          busy = false;
        });
    }

    function outdated() {
      return ceremonyReplaced() || Date.now() - armedAt > CEREMONY_REFRESH_MS;
    }

    function startAutofill() {
      // Electron (VS Code's integrated browser, desktop apps) has no passkey
      // suggestions and opens the system's passkey dialog instead.
      if (/\bElectron\//.test(navigator.userAgent)) return;
      if (!PublicKeyCredential.isConditionalMediationAvailable) return;
      PublicKeyCredential.isConditionalMediationAvailable().then(function (available) {
        if (!available) return;
        if (!busy) armAutofill();
        // Not "focus": that also fires when a closing prompt gives the focus back.
        opts.field.addEventListener("click", function () {
          if (!busy && (!waiting || outdated())) armAutofill();
        });
        document.addEventListener("visibilitychange", function () {
          if (!document.hidden && !busy && waiting && outdated()) armAutofill();
        });
      });
    }

    opts.container.hidden = false;
    opts.button.addEventListener("click", function () {
      if (busy) return;
      // Only one request can be pending at a time.
      stopAutofill();
      busy = true;
      setStatus(opts.status, t("js.passkey.use_prompt"), false);
      getAssertion({})
        .then(function (credential) {
          return finishLogin(credential, opts.returnTo);
        })
        .catch(function (err) {
          busy = false;
          setStatus(opts.status, describe(err, "js.passkey.login_failed"), true);
        });
    });

    startAutofill();
  }

  function initRegisterButton(button, statusEl, csrfToken) {
    if (!button) return;
    if (!supported()) {
      setStatus(statusEl, t("js.passkey.unsupported"), true);
      return;
    }
    button.hidden = false;
    button.addEventListener("click", function () {
      register(csrfToken, statusEl, function () {
        window.location.reload();
      });
    });
  }

  return { initLogin: initLogin, initRegisterButton: initRegisterButton };
})();
