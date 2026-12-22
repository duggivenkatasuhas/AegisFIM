(function () {
  "use strict";

  const bellBtn = document.getElementById("aegis-notif-bell-btn");
  const badgeEl = document.getElementById("aegis-notif-badge");
  const drawerEl = document.getElementById("aegis-notif-drawer");
  const backdropEl = document.getElementById("aegis-notif-backdrop");
  const closeBtn = document.getElementById("aegis-notif-close");
  const markAllBtn = document.getElementById("aegis-notif-mark-all");
  const testBtn = document.getElementById("aegis-notif-test-btn");
  const listEl = document.getElementById("aegis-notif-list");
  const subtitleEl = document.getElementById("aegis-notif-subtitle");
  const feedbackEl = document.getElementById("aegis-notif-feedback");
  const ssePillEl = document.getElementById("aegis-notif-sse-pill");

  if (!bellBtn || !drawerEl || !listEl) {
    return;
  }

  let itemsCache = [];
  let unreadCount = 0;
  let feedbackTimer = null;
  let sseSource = null;

  function severityBadgeClasses(severity) {
    const sev = String(severity || "INFO").toUpperCase();
    if (sev === "CRITICAL") {
      return "bg-tamper-tint text-on-tamper-tint";
    }
    if (sev === "HIGH" || sev === "MEDIUM") {
      return "bg-drift-tint text-on-drift-tint";
    }
    if (sev === "LOW") {
      return "bg-verified-tint text-on-verified-tint";
    }
    return "bg-canvas text-on-surface-muted";
  }

  function formatUtc(isoStr) {
    if (!isoStr) return "";
    const s = String(isoStr);
    return s.length >= 19 ? s.slice(0, 10) + " " + s.slice(11, 19) + " UTC" : s;
  }

  function updateUnreadBadge(count) {
    unreadCount = Math.max(0, Number(count) || 0);
    if (badgeEl) {
      if (unreadCount > 0) {
        badgeEl.textContent = unreadCount > 99 ? "99+" : String(unreadCount);
        badgeEl.hidden = false;
      } else {
        badgeEl.textContent = "";
        badgeEl.hidden = true;
      }
    }
    bellBtn.setAttribute("aria-label", `Notifications: ${unreadCount} unread alerts`);
    bellBtn.setAttribute("aria-expanded", drawerEl.hidden ? "false" : "true");
    if (subtitleEl) {
      subtitleEl.textContent = `${unreadCount} unread alert${unreadCount === 1 ? "" : "s"}`;
    }
  }

  function showFeedback(text, isError) {
    if (!feedbackEl) return;
    if (feedbackTimer) window.clearTimeout(feedbackTimer);
    feedbackEl.textContent = text;
    feedbackEl.className = isError
      ? "mx-xl mt-md px-md py-xs rounded-md bg-tamper-tint text-on-tamper-tint font-body text-body-sm"
      : "mx-xl mt-md px-md py-xs rounded-md bg-mint-soft text-on-mint font-body text-body-sm";
    feedbackEl.hidden = false;
    feedbackTimer = window.setTimeout(() => {
      feedbackEl.hidden = true;
    }, 4000);
  }

  function renderNotifications() {
    listEl.replaceChildren();
    if (!itemsCache.length) {
      const empty = document.createElement("p");
      empty.className = "font-body text-body-sm text-on-surface-muted text-center py-xl";
      empty.textContent = "No security notifications yet.";
      listEl.appendChild(empty);
      return;
    }

    for (const item of itemsCache) {
      const card = document.createElement("article");
      card.className = item.is_read
        ? "p-md rounded-lg border border-border bg-surface-subtle flex flex-col gap-xs"
        : "p-md rounded-lg border border-border-strong bg-surface flex flex-col gap-xs";

      const topRow = document.createElement("div");
      topRow.className = "flex items-center justify-between gap-sm";

      const sevPill = document.createElement("span");
      sevPill.className =
        "px-sm py-0.5 rounded-full font-label text-label-sm " +
        severityBadgeClasses(item.severity);
      sevPill.textContent = String(item.severity || "INFO");

      const timeEl = document.createElement("span");
      timeEl.className = "font-mono text-mono-sm text-on-surface-muted";
      timeEl.textContent = formatUtc(item.created_at_utc);

      topRow.appendChild(sevPill);
      topRow.appendChild(timeEl);

      const titleEl = document.createElement("h3");
      titleEl.className = "font-title text-title-md text-on-surface";
      titleEl.textContent = String(item.title || item.event_type || "Alert");

      const msgEl = document.createElement("p");
      msgEl.className = "font-body text-body-sm text-on-surface-muted";
      msgEl.textContent = String(item.message || "");

      card.appendChild(topRow);
      card.appendChild(titleEl);
      card.appendChild(msgEl);

      if (item.object_key) {
        const keyEl = document.createElement("p");
        keyEl.className = "font-mono text-mono-sm text-on-surface truncate";
        keyEl.textContent = String(item.object_key);
        card.appendChild(keyEl);
      }

      if (!item.is_read) {
        const actionsRow = document.createElement("div");
        actionsRow.className = "pt-xs flex justify-end";
        const readBtn = document.createElement("button");
        readBtn.type = "button";
        readBtn.className =
          "px-md py-0.5 rounded-full bg-canvas border border-border hover:bg-surface font-label text-label-sm text-on-surface";
        readBtn.textContent = "Mark as read";
        readBtn.addEventListener("click", async () => {
          readBtn.disabled = true;
          try {
            const resp = await fetch(`/api/notifications/${encodeURIComponent(item.id)}/read`, {
              method: "POST",
            });
            if (resp.ok) {
              const payload = await resp.json();
              item.is_read = 1;
              updateUnreadBadge(payload.unread_count);
              renderNotifications();
            } else {
              showFeedback("Failed to mark notification as read.", true);
            }
          } catch (_err) {
            showFeedback("Network error marking notification as read.", true);
          } finally {
            readBtn.disabled = false;
          }
        });
        actionsRow.appendChild(readBtn);
        card.appendChild(actionsRow);
      }

      listEl.appendChild(card);
    }
  }

  async function loadNotifications() {
    try {
      const resp = await fetch("/api/notifications?limit=30");
      if (!resp.ok) return;
      const data = await resp.json();
      itemsCache = Array.isArray(data.items) ? data.items : [];
      updateUnreadBadge(data.unread_count);
      renderNotifications();
    } catch (_err) {
      // Non-fatal network error
    }
  }

  function openDrawer() {
    drawerEl.hidden = false;
    if (backdropEl) backdropEl.hidden = false;
    bellBtn.setAttribute("aria-expanded", "true");
    loadNotifications();
  }

  function closeDrawer() {
    drawerEl.hidden = true;
    if (backdropEl) backdropEl.hidden = true;
    bellBtn.setAttribute("aria-expanded", "false");
  }

  bellBtn.addEventListener("click", openDrawer);
  if (closeBtn) closeBtn.addEventListener("click", closeDrawer);
  if (backdropEl) backdropEl.addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape" && !drawerEl.hidden) {
      closeDrawer();
      bellBtn.focus();
    }
  });

  if (markAllBtn) {
    markAllBtn.addEventListener("click", async () => {
      markAllBtn.disabled = true;
      try {
        const resp = await fetch("/api/notifications/read-all", { method: "POST" });
        if (resp.ok) {
          itemsCache = itemsCache.map((it) => ({ ...it, is_read: 1 }));
          updateUnreadBadge(0);
          renderNotifications();
          showFeedback("All notifications marked as read.", false);
        } else {
          showFeedback("Failed to mark all notifications as read.", true);
        }
      } catch (_err) {
        showFeedback("Network error marking notifications as read.", true);
      } finally {
        markAllBtn.disabled = false;
      }
    });
  }

  if (testBtn) {
    testBtn.addEventListener("click", async () => {
      testBtn.disabled = true;
      try {
        const resp = await fetch("/api/notifications/test", { method: "POST" });
        if (resp.ok) {
          const data = await resp.json();
          const wh = data.webhook_delivery || {};
          showFeedback(
            `Test alert sent (webhook: ${wh.status || "SKIPPED"}).`,
            wh.status === "FAILED"
          );
          await loadNotifications();
        } else {
          showFeedback("Failed to send test notification.", true);
        }
      } catch (_err) {
        showFeedback("Network error sending test notification.", true);
      } finally {
        testBtn.disabled = false;
      }
    });
  }

  function connectSse() {
    if (typeof EventSource === "undefined") return;
    sseSource = new EventSource("/api/notifications/stream");

    sseSource.addEventListener("connected", (evt) => {
      try {
        const data = JSON.parse(evt.data);
        if (typeof data.unread_count === "number") {
          updateUnreadBadge(data.unread_count);
        }
      } catch (_err) {}
      if (ssePillEl) ssePillEl.classList.remove("opacity-60");
      if (!drawerEl.hidden) {
        loadNotifications();
      }
    });

    sseSource.addEventListener("badge_update", (evt) => {
      try {
        const data = JSON.parse(evt.data);
        if (typeof data.unread_count === "number") {
          updateUnreadBadge(data.unread_count);
        }
      } catch (_err) {}
    });

    sseSource.addEventListener("notification", (evt) => {
      try {
        const item = JSON.parse(evt.data);
        if (typeof item.unread_count === "number") {
          updateUnreadBadge(item.unread_count);
        } else {
          updateUnreadBadge(unreadCount + 1);
        }
        itemsCache = [item, ...itemsCache.filter((existing) => existing.id !== item.id)].slice(0, 50);
        renderNotifications();
      } catch (_err) {}
    });

    sseSource.onerror = () => {
      if (ssePillEl) ssePillEl.classList.add("opacity-60");
    };
  }

  window.addEventListener("pagehide", () => {
    if (sseSource) {
      sseSource.close();
      sseSource = null;
    }
  });

  loadNotifications();
  connectSse();
})();
