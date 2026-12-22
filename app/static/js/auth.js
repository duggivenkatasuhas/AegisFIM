(function () {
  "use strict";

  const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function isSameOrigin(input) {
    try {
      const rawUrl =
        typeof Request !== "undefined" && input instanceof Request
          ? input.url
          : input instanceof URL
            ? input.href
            : String(input);
      return new URL(rawUrl, window.location.origin).origin === window.location.origin;
    } catch (_err) {
      return false;
    }
  }

  const nativeFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    const opts = init ? Object.assign({}, init) : {};
    const method = (
      opts.method ||
      (typeof Request !== "undefined" && input instanceof Request ? input.method : "GET")
    ).toUpperCase();

    if (MUTATING_METHODS.has(method) && isSameOrigin(input)) {
      const headers = new Headers(
        opts.headers ||
          (typeof Request !== "undefined" && input instanceof Request ? input.headers : undefined)
      );
      const token = getCsrfToken();
      if (token && !headers.has("X-CSRF-Token")) {
        headers.set("X-CSRF-Token", token);
      }
      opts.headers = headers;
    }
    return nativeFetch(input, opts);
  };

  document.addEventListener("DOMContentLoaded", () => {
    const logoutBtn = document.getElementById("aegis-logout-btn");
    if (!logoutBtn) return;
    logoutBtn.addEventListener("click", async () => {
      logoutBtn.disabled = true;
      try {
        const resp = await window.fetch("/api/auth/logout", { method: "POST" });
        if (resp.ok || resp.status === 401) {
          window.location.href = "/login";
          return;
        }
      } catch (_err) {
        // Keep user on page if logout failed
      }
      logoutBtn.disabled = false;
    });
  });
})();
