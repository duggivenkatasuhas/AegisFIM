/**
 * AegisFIM UI Polish:
 *  - 550ms count-up animation for [data-countup] KPI metrics
 *  - showToast(message, type) bottom-right pill notifications
 *  - Copy-to-clipboard checkmark feedback
 */
(function () {
  const prefersReducedMotion =
    typeof window !== "undefined" &&
    window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // 1. Bottom-right toast notification system
  let toastContainer = null;
  function ensureToastContainer() {
    if (toastContainer && document.body.contains(toastContainer)) {
      return toastContainer;
    }
    toastContainer = document.createElement("div");
    toastContainer.id = "aegis-toast-container";
    toastContainer.setAttribute("aria-live", "polite");
    toastContainer.className =
      "fixed bottom-20 right-6 z-50 flex flex-col items-end gap-2 pointer-events-none";
    document.body.appendChild(toastContainer);
    return toastContainer;
  }

  window.showToast = function showToast(message, type) {
    const container = ensureToastContainer();
    const kind = String(type || "info").toLowerCase();
    const pill = document.createElement("div");

    let toneClasses = "bg-black text-white border border-neutral-800";
    let dotColor = "#76FB91";
    if (kind === "success") {
      toneClasses = "bg-emerald-50 text-emerald-900 border border-emerald-300";
      dotColor = "#10B981";
    } else if (kind === "warn" || kind === "warning") {
      toneClasses = "bg-amber-50 text-amber-900 border border-amber-300";
      dotColor = "#F59E0B";
    } else if (kind === "error" || kind === "danger") {
      toneClasses = "bg-red-50 text-red-900 border border-red-300";
      dotColor = "#EF4444";
    }

    pill.className =
      "pointer-events-auto inline-flex items-center gap-2 px-4 py-2 rounded-full shadow-lg font-label text-xs font-medium " +
      toneClasses;
    pill.style.transition = prefersReducedMotion
      ? "none"
      : "opacity 220ms ease, transform 220ms cubic-bezier(0.22, 1, 0.36, 1)";
    pill.style.opacity = prefersReducedMotion ? "1" : "0";
    pill.style.transform = prefersReducedMotion ? "none" : "translateY(8px)";

    const dot = document.createElement("span");
    dot.className = "w-2 h-2 rounded-full shrink-0";
    dot.style.backgroundColor = dotColor;

    const textNode = document.createElement("span");
    textNode.textContent = String(message || "");

    pill.appendChild(dot);
    pill.appendChild(textNode);
    container.appendChild(pill);

    if (!prefersReducedMotion) {
      requestAnimationFrame(() => {
        pill.style.opacity = "1";
        pill.style.transform = "translateY(0)";
      });
    }

    window.setTimeout(() => {
      if (!prefersReducedMotion) {
        pill.style.opacity = "0";
        pill.style.transform = "translateY(8px)";
        window.setTimeout(() => pill.remove(), 240);
      } else {
        pill.remove();
      }
    }, 3200);
  };

  // 2. Smooth 550ms count-up animation for [data-countup] elements
  function animateCountUps() {
    if (prefersReducedMotion) return;
    const nodes = document.querySelectorAll("[data-countup]");
    if (!nodes.length) return;

    const durationMs = 550;
    nodes.forEach((el) => {
      const rawText = (el.textContent || "").trim();
      const match = rawText.match(/^([^0-9.-]*)(-?\d+(?:\.\d+)?)(.*)$/);
      if (!match) return;

      const prefix = match[1] || "";
      const targetNum = parseFloat(match[2]);
      const suffix = match[3] || "";
      if (!Number.isFinite(targetNum) || targetNum === 0) return;

      const decimals = match[2].includes(".") ? match[2].split(".")[1].length : 0;
      const startTime = performance.now();

      function tick(now) {
        const progress = Math.min(1, (now - startTime) / durationMs);
        const eased = 1 - Math.pow(1 - progress, 3);
        const current = targetNum * eased;
        el.textContent = prefix + current.toFixed(decimals) + suffix;
        if (progress < 1) {
          requestAnimationFrame(tick);
        } else {
          el.textContent = rawText;
        }
      }
      requestAnimationFrame(tick);
    });
  }

  // 3. Copy-to-clipboard checkmark + toast feedback on [data-copy] buttons
  function bindCopyButtons() {
    document.addEventListener("click", async (ev) => {
      const btn = ev.target.closest("[data-copy]");
      if (!btn) return;
      const value = btn.getAttribute("data-copy") || "";
      if (!value) return;

      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(value);
        }
      } catch (_err) {}

      const icon = btn.querySelector(".material-symbols-outlined");
      if (icon && icon.textContent !== "check") {
        const prev = icon.textContent;
        icon.textContent = "check";
        btn.classList.add("text-emerald-600");
        window.setTimeout(() => {
          icon.textContent = prev;
          btn.classList.remove("text-emerald-600");
        }, 1400);
      }
      if (typeof window.showToast === "function") {
        window.showToast("Copied digest to clipboard", "success");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    animateCountUps();
    bindCopyButtons();
  });
})();
