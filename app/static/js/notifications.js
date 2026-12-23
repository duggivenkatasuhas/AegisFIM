(function () {
  "use strict";

  const bellBtn = document.getElementById("aegis-notif-bell-btn");
  const badgeEl = document.getElementById("aegis-notif-badge");
  const drawerEl = document.getElementById("aegis-notif-drawer");
  const backdropEl = document.getElementById("aegis-notif-backdrop");
  const closeBtn = document.getElementById("aegis-notif-close");
  const markAllBtn = document.getElementById("aegis-notif-mark-all");
  const testBtn = document.getElementById("aegis-notif-test-btn");
  const desktopBtn = document.getElementById("aegis-desktop-notif-btn");
  const desktopLabelEl = document.getElementById("aegis-desktop-notif-label");
  const listEl = document.getElementById("aegis-notif-list");
  const subtitleEl = document.getElementById("aegis-notif-subtitle");
  const feedbackEl = document.getElementById("aegis-notif-feedback");
  const ssePillEl = document.getElementById("aegis-notif-sse-pill");

  if (!bellBtn || !drawerEl || !listEl) {
    return;
  }

  const DESKTOP_PREF_KEY = "aegisfim_desktop_alerts";
  let itemsCache = [];
  let unreadCount = 0;
  let feedbackTimer = null;
  let sseSource = null;

  function isDesktopAlertsEnabled() {
    try {
      return window.localStorage.getItem(DESKTOP_PREF_KEY) === "enabled";
    } catch (_err) {
      return false;
    }
  }

  function setDesktopAlertsEnabled(enabled) {
    try {
      window.localStorage.setItem(DESKTOP_PREF_KEY, enabled ? "enabled" : "disabled");
    } catch (_err) {}
  }

  function syncDesktopButton() {
    if (!desktopBtn || !desktopLabelEl) return;
    if (typeof Notification === "undefined") {
      desktopBtn.disabled = true;
      desktopLabelEl.textContent = "Desktop Alerts Unsupported";
      return;
    }
    if (Notification.permission === "denied") {
      desktopLabelEl.textContent = "Desktop Alerts Blocked";
      desktopBtn.className =
        "inline-flex items-center gap-xs px-md py-xs rounded-full bg-tamper-tint border border-border text-on-tamper-tint font-label text-label-sm";
      return;
    }
    if (Notification.permission === "granted" && isDesktopAlertsEnabled()) {
      desktopLabelEl.textContent = "Desktop Alerts On";
      desktopBtn.className =
        "inline-flex items-center gap-xs px-md py-xs rounded-full bg-mint-soft border border-mint text-on-mint font-label text-label-sm hover:opacity-90 transition-opacity";
      return;
    }
    desktopLabelEl.textContent = "Enable Desktop Alerts";
    desktopBtn.className =
      "inline-flex items-center gap-xs px-md py-xs rounded-full bg-surface border border-border-strong text-on-surface font-label text-label-sm hover:bg-canvas transition-colors";
  }

  function maybeFireDesktopNotification(item) {
    if (typeof Notification === "undefined") return;
    if (Notification.permission !== "granted" || !isDesktopAlertsEnabled()) return;
    const sev = String(item.severity || "").toUpperCase();
    if (sev !== "CRITICAL" && sev !== "HIGH") return;
    try {
      const osNotif = new Notification(String(item.title || "AegisFIM Security Alert"), {
        body: String(item.message || ""),
        tag: String(item.id || ""),
      });
      osNotif.onclick = () => {
        try {
          window.focus();
        } catch (_err) {}
        openDrawer();
        osNotif.close();
      };
    } catch (_err) {}
  }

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

      const leftMeta = document.createElement("div");
      leftMeta.className = "flex items-center gap-xs flex-wrap";

      const sevPill = document.createElement("span");
      sevPill.className =
        "px-sm py-0.5 rounded-full font-label text-label-sm " +
        severityBadgeClasses(item.severity);
      sevPill.textContent = String(item.severity || "INFO");
      leftMeta.appendChild(sevPill);

      let parsedMeta = {};
      try {
        parsedMeta =
          typeof item.metadata_json === "string"
            ? JSON.parse(item.metadata_json || "{}")
            : item.metadata_json || {};
      } catch (_err) {
        parsedMeta = {};
      }

      if (item.event_type === "BURST_ALERT" || parsedMeta.is_burst) {
        const burstPill = document.createElement("span");
        burstPill.className =
          "px-sm py-0.5 rounded-full bg-amber-100 text-amber-800 border border-amber-300 font-label text-label-sm";
        burstPill.textContent = "BURST";
        leftMeta.appendChild(burstPill);
      }

      if (parsedMeta.maintenance_tag === "approved_maintenance") {
        const maintPill = document.createElement("span");
        maintPill.className =
          "px-sm py-0.5 rounded-full bg-slate-100 text-slate-700 border border-slate-300 font-label text-label-sm";
        maintPill.textContent = parsedMeta.ticket_id
          ? `MAINTENANCE (${parsedMeta.ticket_id})`
          : "MAINTENANCE";
        leftMeta.appendChild(maintPill);
      }

      const timeEl = document.createElement("span");
      timeEl.className = "font-mono text-mono-sm text-on-surface-muted";
      timeEl.textContent = formatUtc(item.created_at_utc);

      topRow.appendChild(leftMeta);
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

  if (desktopBtn) {
    desktopBtn.addEventListener("click", async () => {
      if (typeof Notification === "undefined") return;
      if (Notification.permission === "granted" && isDesktopAlertsEnabled()) {
        setDesktopAlertsEnabled(false);
        syncDesktopButton();
        showFeedback("Desktop alerts disabled.", false);
        return;
      }
      try {
        const permission = await Notification.requestPermission();
        if (permission === "granted") {
          setDesktopAlertsEnabled(true);
          showFeedback("Desktop alerts enabled for CRITICAL and HIGH events.", false);
        } else {
          setDesktopAlertsEnabled(false);
          showFeedback("Desktop alert permission was not granted.", true);
        }
      } catch (_err) {
        showFeedback("Unable to request desktop alert permission.", true);
      }
      syncDesktopButton();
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
        maybeFireDesktopNotification(item);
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

  syncDesktopButton();
  loadNotifications();
  connectSse();
})();
