// Opens a user's page (see admin's user.html) in a dialog on top of the user
// list. Its links and forms work without this too, as pages of their own.
(function () {
  "use strict";

  var dialog = document.getElementById("user-dialog");
  if (!dialog || !dialog.showModal) return;
  var body = dialog.querySelector(".dialog-body");

  function t(key) {
    return (window.daMessages || {})[key] || key;
  }

  // Fetches a fragment, or returns null once the page is being left: whoever is
  // logged out, or no longer an administrator, gets a page meant for them.
  async function load(url, form) {
    var resp = await fetch(url, {
      method: form ? "POST" : "GET",
      headers: { "X-Requested-With": "fetch" },
      body: form && new URLSearchParams(new FormData(form)),
    });
    if (resp.redirected || resp.status === 403) {
      location.reload();
      return null;
    }
    if (!resp.ok) throw new Error(await resp.text());
    var part = document.createElement("template");
    part.innerHTML = await resp.text();
    daLocalTimes(part.content);
    return part.content;
  }

  function showError() {
    var p = document.createElement("p");
    p.className = "error";
    p.textContent = t("js.users.failed");
    body.querySelectorAll(":scope > .error, :scope > .success").forEach(function (el) { el.remove(); });
    body.prepend(p);
    dialog.scrollTop = 0;
  }

  // One request at a time, so that a double click doesn't do things twice.
  var busy = false;
  async function run(task) {
    if (busy) return;
    busy = true;
    dialog.setAttribute("aria-busy", "true");
    try {
      await task();
    } catch (e) {
      console.error(e);
      showError();
    } finally {
      busy = false;
      dialog.removeAttribute("aria-busy");
    }
  }

  document.addEventListener("click", function (e) {
    var open = e.target.closest("[data-user]");
    if (!open || e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault();
    body.replaceChildren();
    dialog.showModal();
    run(async function () {
      var page = await load(open.href);
      if (page) body.replaceChildren(page);
      dialog.scrollTop = 0;
    });
  });

  dialog.addEventListener("submit", function (e) {
    if (e.defaultPrevented) return; // see secure-guard.js
    e.preventDefault();
    run(async function () {
      // Not .action, which is the field of that name.
      var page = await load(e.target.getAttribute("action"), e.target);
      if (!page) return;
      body.replaceChildren(page);
      dialog.scrollTop = 0;
    });
  });

  dialog.addEventListener("click", function (e) {
    // The dialog's own box is all covered by its content: a click on the dialog
    // itself is one on the backdrop.
    if (e.target === dialog || e.target.closest("[data-close]")) dialog.close();
    var older = e.target.closest("[data-older]");
    if (older) {
      e.preventDefault();
      run(async function () {
        var page = await load(older.href);
        if (!page) return;
        body.querySelector(".log tbody").append(...page.querySelectorAll(".log tbody tr"));
        var next = page.querySelector("[data-older]");
        if (next) older.replaceWith(next);
        else older.remove();
      });
    }
  });

  // Nothing of it, a new link in particular, should stay behind.
  dialog.addEventListener("close", function () { body.replaceChildren(); });
})();

document.addEventListener("click", function (e) {
  var button = e.target.closest("[data-copy]");
  if (!button) return;
  var field = document.getElementById(button.dataset.copy);
  field.select();
  // Only available over HTTPS or on localhost; otherwise the link is selected,
  // ready for Ctrl+C.
  if (navigator.clipboard) {
    navigator.clipboard.writeText(field.value).then(function () {
      button.querySelector("span").textContent = (window.daMessages || {})["js.users.copied"];
    }, function () {});
  }
});
