/**
 * AegisFIM UI Polish:
 *  - Subtle GPU-composited ambient parallax (--px, --py) on scroll/pointer move
 *  - Card spotlight follow (--mx, --my) inside .card-hover
 *  - Snappy 380ms/550ms count-up animation for [data-countup] KPI metrics
 *  - showToast(message, type) bottom-right pill notifications (190ms in / 130ms out)
 *  - Copy-to-clipboard checkmark feedback
 */
(function () {
  const prefersReducedMotion =
    typeof window !== "undefined" &&
    window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // 1. Subtle ambient dot-matrix parallax (--px, --py) via rAF
  if (!prefersReducedMotion) {
    let targetPx = 0;
    let targetPy = 0;
    let rafPending = false;

    function flushParallax() {
      rafPending = false;
      const root = document.documentElement;
      root.style.setProperty("--px", targetPx.toFixed(1) + "px");
      root.style.setProperty("--py", targetPy.toFixed(1) + "px");
    }

    window.addEventListener(
      "pointermove",
      (ev) => {
        const nx = ev.clientX / Math.max(1, window.innerWidth) - 0.5;
        const ny = ev.clientY / Math.max(1, window.innerHeight) - 0.5;
        targetPx = -nx * 10;
        targetPy = -ny * 10 - (window.scrollY % 24) * 0.25;
        if (!rafPending) {
          rafPending = true;
          requestAnimationFrame(flushParallax);
        }
      },
      { passive: true }
    );

    window.addEventListener(
      "scroll",
      () => {
        targetPy = -((window.scrollY % 48) * 0.25);
        if (!rafPending) {
          rafPending = true;
          requestAnimationFrame(flushParallax);
        }
      },
      { passive: true }
    );

    // 2. Card spotlight follow (--mx, --my)
    document.addEventListener(
      "pointermove",
      (ev) => {
        const card = ev.target && ev.target.closest ? ev.target.closest(".card-hover") : null;
        if (!card) return;
        const rect = card.getBoundingClientRect();
        card.style.setProperty("--mx", Math.round(ev.clientX - rect.left) + "px");
        card.style.setProperty("--my", Math.round(ev.clientY - rect.top) + "px");
      },
      { passive: true }
    );
  }

  // 3. Bottom-right toast notification system (190ms in / 130ms out)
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
      : "opacity 190ms cubic-bezier(0.16, 1, 0.3, 1), transform 190ms cubic-bezier(0.16, 1, 0.3, 1)";
    pill.style.opacity = prefersReducedMotion ? "1" : "0";
    pill.style.transform = prefersReducedMotion ? "none" : "translate3d(0, 8px, 0) scale(0.97)";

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
        pill.style.transform = "translate3d(0, 0, 0) scale(1)";
      });
    }

    window.setTimeout(() => {
      if (!prefersReducedMotion) {
        pill.style.transition = "opacity 130ms ease, transform 130ms ease";
        pill.style.opacity = "0";
        pill.style.transform = "translate3d(0, 6px, 0) scale(0.97)";
        window.setTimeout(() => pill.remove(), 140);
      } else {
        pill.remove();
      }
    }, 3000);
  };

  // 4. Snappy 420ms count-up animation for [data-countup] elements
  function animateCountUps() {
    if (prefersReducedMotion) return;
    const nodes = document.querySelectorAll("[data-countup]");
    if (!nodes.length) return;

    const durationMs = 420;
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

  // 5. Copy-to-clipboard checkmark + toast feedback on [data-copy] buttons
  function bindCopyButtons() {
    document.addEventListener("click", async (ev) => {
      const btn = ev.target && ev.target.closest ? ev.target.closest("[data-copy]") : null;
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
        }, 1200);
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
