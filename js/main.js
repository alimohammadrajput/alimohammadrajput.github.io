/* ==========================================================================
   AMRajput / BLACKSTROKE - Core Site Runtime & Shared UI Engine
   File: js/main.js | Version: 3.2 | Encoding: UTF-8 (no BOM)
   Shared by: index.html, tools.html, labs.html, games.html, login.html, recruit.html
   ========================================================================== */
(function () {
  "use strict";

  var THEMES = ["emerald", "cobalt", "crimson", "amber", "light"];
  var THEME_KEY = "amrajput_theme";
  var LEGACY_THEME_KEYS = ["amr_theme", "theme", "site-theme"];
  var AUTH_KEY = "amrajput_ctf_auth";
  var REDUCED_MOTION = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  var PROFILE = {
    name: "Ali Mohammad Rajput",
    handle: "AMRajput",
    team: "BLACKSTROKE",
    role: "BS Cybersecurity Student | CTF Player & Team Lead",
    org: "DHA Suffa University, Karachi",
    links: {
      portfolio: "https://alimohammadrajput.github.io",
      github: "https://github.com/alimohammadrajput",
      techbizRepo: "https://github.com/alimohammadrajput/techbiz-cybersecurity-internship",
      writeupsRepo: "https://github.com/alimohammadrajput/ctf-writeups",
      linkedin: "https://www.linkedin.com/in/ali-mohammad-rajput/",
      x: "https://x.com/_AMRajput_",
      instagram: "https://www.instagram.com/_amrajput_/"
    },
    handles: {
      tryhackme: "AMRajput",
      ctftime: "alimohammadrajput",
      discord: "_amrajput_"
    }
  };

  function qs(sel, root) { return (root || document).querySelector(sel); }
  function qsa(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeGet(store, key) { try { return store.getItem(key); } catch (e) { return null; } }
  function safeSet(store, key, val) { try { store.setItem(key, val); } catch (e) {} }
  function safeRemove(store, key) { try { store.removeItem(key); } catch (e) {} }

  function getCssVar(name, fallback) {
    var v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return v || fallback;
  }

  /* ---------- Toast Stack ---------- */
  function ensureToastStack() {
    var stack = qs(".toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.className = "toast-stack";
      stack.setAttribute("aria-live", "polite");
      stack.setAttribute("aria-atomic", "true");
      document.body.appendChild(stack);
    }
    return stack;
  }

  function toast(message, isError) {
    var stack = ensureToastStack();
    var el = document.createElement("div");
    el.className = "toast" + (isError ? " err" : "");
    el.textContent = String(message);
    stack.appendChild(el);
    window.setTimeout(function () {
      el.style.opacity = "0";
      el.style.transform = "translateY(6px)";
      el.style.transition = "opacity 0.2s ease, transform 0.2s ease";
      window.setTimeout(function () {
        if (el.parentNode) el.parentNode.removeChild(el);
      }, 220);
    }, 2400);
  }

  /* ---------- Clipboard Helper (supports element `this` OR string label!) ---------- */
  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }

  function flashButton(btn) {
    if (!btn || btn.nodeType !== 1) return;
    if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent;
    btn.textContent = "Copied!";
    window.clearTimeout(btn._copyTimer);
    btn._copyTimer = window.setTimeout(function () {
      btn.textContent = btn.dataset.origLabel;
    }, 1250);
  }

  function copyText(text, btnOrLabel) {
    var val = String(text == null ? "" : text);
    var isEl = btnOrLabel && btnOrLabel.nodeType === 1;
    var msg = (!isEl && btnOrLabel) ? ("Copied: " + btnOrLabel) : "Copied to clipboard";
    function done(ok) {
      if (ok && isEl) flashButton(btnOrLabel);
      toast(ok ? msg : "Copy failed - select text manually", !ok);
      return ok;
    }
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(val).then(function () { return done(true); })
        .catch(function () { return done(fallbackCopy(val)); });
    }
    return Promise.resolve(done(fallbackCopy(val)));
  }

  /* ---------- Unified Theme Engine (syncs all legacy keys!) ---------- */
  function normalizeTheme(name) {
    if (name === "cyber") return "cobalt";
    return THEMES.indexOf(name) >= 0 ? name : "emerald";
  }

  function readSavedTheme() {
    var v = safeGet(window.localStorage, THEME_KEY);
    if (v) return normalizeTheme(v);
    for (var i = 0; i < LEGACY_THEME_KEYS.length; i++) {
      var lv = safeGet(window.localStorage, LEGACY_THEME_KEYS[i]);
      if (lv) return normalizeTheme(lv);
    }
    return null;
  }

  function applyTheme(name, notify) {
    var theme = normalizeTheme(name);
    document.documentElement.setAttribute("data-theme", theme);
    safeSet(window.localStorage, THEME_KEY, theme);
    safeSet(window.localStorage, "amr_theme", theme);
    safeSet(window.localStorage, "theme", theme);
    qsa("[data-theme-btn], [data-tk-theme], .theme-opt").forEach(function (btn) {
      var t = btn.getAttribute("data-theme-btn") || btn.getAttribute("data-tk-theme") || btn.getAttribute("data-theme");
      var active = normalizeTheme(t) === theme;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
    if (notify) toast("Theme set to " + theme, false);
    if (window.dispatchEvent) {
      window.dispatchEvent(new CustomEvent("amr:themechange", { detail: { theme: theme } }));
    }
  }

  function initTheme() {
    var saved = readSavedTheme();
    var current = document.documentElement.getAttribute("data-theme");
    applyTheme(saved || current || "emerald", false);

    qsa("[data-theme-btn], [data-tk-theme], .theme-opt").forEach(function (btn) {
      if (btn.dataset.themeBound) return;
      btn.dataset.themeBound = "1";
      if (!btn.getAttribute("onclick")) {
        btn.addEventListener("click", function () {
          var t = btn.getAttribute("data-theme-btn") || btn.getAttribute("data-tk-theme") || btn.getAttribute("data-theme");
          applyTheme(t, true);
        });
      }
    });
  }

  /* ---------- Navbar & Mobile Drawer ---------- */
  function initNav() {
    var page = (window.location.pathname.split("/").pop() || "index.html").toLowerCase();
    qsa(".nav-links a, .mobile-panel a").forEach(function (a) {
      var href = (a.getAttribute("href") || "").split("#")[0].split("?")[0].toLowerCase();
      if (!href) return;
      var norm = href === "./" ? "index.html" : href;
      if (norm === page || (page === "tools.html" && norm === "login.html")) {
        a.classList.add("active");
        a.setAttribute("aria-current", "page");
      }
    });

    var drawer = qs("#mobileDrawer, .mobile-drawer");
    var openers = qsa("[data-menu-open], .menu-toggle");
    var closers = qsa("[data-menu-close]");

    function setDrawer(open) {
      if (!drawer) return;
      drawer.classList.toggle("open", open);
      drawer.setAttribute("aria-hidden", open ? "false" : "true");
      openers.forEach(function (b) { b.setAttribute("aria-expanded", open ? "true" : "false"); });
      document.body.style.overflow = open ? "hidden" : "";
    }

    openers.forEach(function (btn) { btn.addEventListener("click", function () { setDrawer(true); }); });
    closers.forEach(function (btn) { btn.addEventListener("click", function () { setDrawer(false); }); });
    if (drawer) {
      drawer.addEventListener("click", function (e) { if (e.target === drawer) setDrawer(false); });
      qsa("a", drawer).forEach(function (a) { a.addEventListener("click", function () { setDrawer(false); }); });
    }
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") setDrawer(false);
    });
  }

  /* ---------- Scroll Progress & Reveal ---------- */
  function initScrollChrome() {
    var bar = qs(".scroll-progress");
    function update() {
      var doc = document.documentElement;
      var max = Math.max(1, doc.scrollHeight - window.innerHeight);
      var pct = Math.min(1, Math.max(0, window.scrollY / max));
      if (bar) bar.style.width = (pct * 100).toFixed(2) + "%";
    }
    window.addEventListener("scroll", update, { passive: true });
    window.addEventListener("resize", update, { passive: true });
    update();
  }

  function initReveal() {
    var targets = qsa(".reveal");
    if (!targets.length) return;
    if (REDUCED_MOTION || !("IntersectionObserver" in window)) {
      targets.forEach(function (el) { el.classList.add("in"); });
      return;
    }
    document.body.classList.add("js-anim");
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); }
      });
    }, { rootMargin: "0px 0px -4% 0px", threshold: 0.02 });
    targets.forEach(function (el) { io.observe(el); });
    window.setTimeout(function () {
      targets.forEach(function (el) {
        var r = el.getBoundingClientRect();
        if (r.top < window.innerHeight + 120) el.classList.add("in");
      });
    }, 300);
  }

  /* ---------- Modals & Command Palette ---------- */
  function openModal(id) {
    var el = typeof id === "string" ? qs("#" + id) : id;
    if (!el) return;
    el.classList.add("open");
    el.setAttribute("aria-hidden", "false");
    document.body.style.overflow = "hidden";
    var focusEl = qs("input, button", el);
    if (focusEl) window.setTimeout(function () { focusEl.focus(); }, 25);
  }

  function closeModal(id) {
    var el = typeof id === "string" ? qs("#" + id) : id;
    if (!el) return;
    el.classList.remove("open");
    el.setAttribute("aria-hidden", "true");
    if (!qs(".overlay.open")) document.body.style.overflow = "";
  }

  function initModals() {
    qsa(".overlay").forEach(function (ov) {
      ov.addEventListener("click", function (e) { if (e.target === ov) closeModal(ov); });
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") qsa(".overlay.open").forEach(function (ov) { closeModal(ov); });
    });
  }

  function initCopyButtons() {
    document.addEventListener("click", function (e) {
      var btn = e.target.closest("[data-copy], [data-copy-target]");
      if (!btn) return;
      var val = btn.getAttribute("data-copy");
      if (val != null) { copyText(val, btn.getAttribute("data-copy-label") || btn); return; }
      var src = qs(btn.getAttribute("data-copy-target"));
      if (src) copyText(("value" in src ? src.value : src.textContent).trim(), btn);
    });
  }

  /* ---------- Matrix Rain Easter Egg ---------- */
  var matrixTimer = 0, matrixStopTimer = 0;
  function stopMatrix() {
    var canvas = qs("#matrix-canvas");
    if (canvas) canvas.classList.remove("active");
    if (matrixTimer) { window.clearInterval(matrixTimer); matrixTimer = 0; }
    if (matrixStopTimer) { window.clearTimeout(matrixStopTimer); matrixStopTimer = 0; }
  }

  function runMatrix(durationMs) {
    var canvas = qs("#matrix-canvas");
    if (!canvas) {
      canvas = document.createElement("canvas");
      canvas.id = "matrix-canvas";
      canvas.setAttribute("aria-hidden", "true");
      document.body.appendChild(canvas);
    }
    var ctx = canvas.getContext("2d");
    if (!ctx) return;
    stopMatrix();
    var w = window.innerWidth, h = window.innerHeight;
    canvas.width = w; canvas.height = h;
    canvas.classList.add("active");
    var fontSize = 15, cols = Math.floor(w / fontSize), drops = [];
    for (var c = 0; c < cols; c++) drops[c] = Math.floor(Math.random() * -24);
    var glyphs = "01AMRAJPUTBLACKSTROKE$#@%<>[]/\\";
    var accent = getCssVar("--accent", "#10b981");
    matrixTimer = window.setInterval(function () {
      ctx.fillStyle = "rgba(5, 8, 15, 0.14)";
      ctx.fillRect(0, 0, w, h);
      ctx.fillStyle = accent;
      ctx.font = fontSize + "px monospace";
      for (var i = 0; i < drops.length; i++) {
        ctx.fillText(glyphs.charAt(Math.floor(Math.random() * glyphs.length)), i * fontSize, drops[i] * fontSize);
        if (drops[i] * fontSize > h && Math.random() > 0.975) drops[i] = 0;
        drops[i]++;
      }
    }, 45);
    matrixStopTimer = window.setTimeout(stopMatrix, durationMs || 4500);
    toast("Matrix mode engaged", false);
  }

  function initKonami() {
    var seq = ["ArrowUp","ArrowUp","ArrowDown","ArrowDown","ArrowLeft","ArrowRight","ArrowLeft","ArrowRight","b","a"];
    var idx = 0;
    document.addEventListener("keydown", function (e) {
      var key = e.key.length === 1 ? e.key.toLowerCase() : e.key;
      if (key === seq[idx]) {
        idx++;
        if (idx === seq.length) { idx = 0; runMatrix(5200); }
      } else {
        idx = key === seq[0] ? 1 : 0;
      }
    });
  }

  /* ---------- Command Palette (Ctrl+K) ---------- */
  function buildCommands() {
    return [
      { label: "Open Pop-up Terminal (Ctrl+`)", group: "Action", run: function () { if (window.openTerminalModal) window.openTerminalModal(); } },
      { label: "Home / Portfolio", group: "Navigate", run: function () { window.location.href = "index.html"; } },
      { label: "Labs & CCNA", group: "Navigate", run: function () { window.location.href = "labs.html"; } },
      { label: "Mini Games Arcade", group: "Navigate", run: function () { window.location.href = "games.html"; } },
      { label: "Recruitment Brief", group: "Navigate", run: function () { window.location.href = "recruit.html"; } },
      { label: "CTF Tools (Login / Workbench)", group: "Navigate", run: function () { window.location.href = auth.isAuthed() ? "tools.html" : "login.html"; } },
      { label: "Open GitHub (@alimohammadrajput)", group: "External", run: function () { window.open(PROFILE.links.github, "_blank", "noopener"); } },
      { label: "Open LinkedIn", group: "External", run: function () { window.open(PROFILE.links.linkedin, "_blank", "noopener"); } },
      { label: "Open X (@_AMRajput_)", group: "External", run: function () { window.open(PROFILE.links.x, "_blank", "noopener"); } },
      { label: "Copy Portfolio URL", group: "Action", run: function () { copyText(PROFILE.links.portfolio, "Portfolio URL"); } },
      { label: "Copy TryHackMe Handle (AMRajput)", group: "Action", run: function () { copyText(PROFILE.handles.tryhackme, "TryHackMe handle"); } },
      { label: "Copy Discord Handle (_amrajput_)", group: "Action", run: function () { copyText(PROFILE.handles.discord, "Discord handle"); } },
      { label: "Theme: Emerald", group: "Theme", run: function () { applyTheme("emerald", true); } },
      { label: "Theme: Cobalt", group: "Theme", run: function () { applyTheme("cobalt", true); } },
      { label: "Theme: Crimson", group: "Theme", run: function () { applyTheme("crimson", true); } },
      { label: "Theme: Amber", group: "Theme", run: function () { applyTheme("amber", true); } },
      { label: "Theme: Light", group: "Theme", run: function () { applyTheme("light", true); } },
      { label: "Trigger Matrix Rain", group: "Fun", run: function () { runMatrix(4500); } }
    ];
  }

  function ensurePaletteModal() {
    var existing = qs("#cmdOverlay");
    if (existing) return existing;
    var ov = document.createElement("div");
    ov.id = "cmdOverlay";
    ov.className = "overlay";
    ov.setAttribute("role", "dialog");
    ov.setAttribute("aria-modal", "true");
    ov.setAttribute("aria-label", "Command palette");
    ov.setAttribute("aria-hidden", "true");
    ov.innerHTML =
      '<div class="modal-box">' +
        '<div class="modal-head">' +
          '<div><div class="sec-eyebrow">Quick Actions</div><h2 style="margin:0.15rem 0 0;font-size:1.15rem;">Command Palette</h2></div>' +
          '<button type="button" class="icon-btn" data-modal-close="cmdOverlay">Esc</button>' +
        '</div>' +
        '<input id="cmdInput" class="field field-mono" type="text" placeholder="Type a page, theme, or action..." autocomplete="off">' +
        '<div id="cmdList" class="cmd-list" role="listbox"></div>' +
      '</div>';
    document.body.appendChild(ov);
    ov.addEventListener("click", function (e) { if (e.target === ov) closeModal(ov); });
    qs("[data-modal-close]", ov).addEventListener("click", function () { closeModal(ov); });
    return ov;
  }

  function initCommandPalette() {
    var commands = buildCommands(), ov = null, input = null, list = null, filtered = commands.slice(), selected = 0;
    function render() {
      if (!list) return;
      list.innerHTML = "";
      if (!filtered.length) {
        list.innerHTML = '<div class="muted mono" style="padding:0.75rem;">No matching commands.</div>';
        return;
      }
      filtered.forEach(function (cmd, idx) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "cmd-item" + (idx === selected ? " selected" : "");
        btn.innerHTML = "<span>" + esc(cmd.label) + "</span><small>" + esc(cmd.group) + "</small>";
        btn.addEventListener("click", function () { closeModal(ov); cmd.run(); });
        list.appendChild(btn);
      });
    }
    function openPalette() {
      ov = ensurePaletteModal();
      input = qs("#cmdInput", ov);
      list = qs("#cmdList", ov);
      input.value = "";
      filtered = commands.slice();
      selected = 0;
      render();
      if (!input.dataset.bound) {
        input.dataset.bound = "1";
        input.addEventListener("input", function () {
          var q = input.value.trim().toLowerCase();
          filtered = commands.filter(function (c) {
            return c.label.toLowerCase().indexOf(q) >= 0 || c.group.toLowerCase().indexOf(q) >= 0;
          });
          selected = 0;
          render();
        });
        input.addEventListener("keydown", function (e) {
          if (e.key === "ArrowDown") { e.preventDefault(); selected = (selected + 1) % Math.max(1, filtered.length); render(); }
          else if (e.key === "ArrowUp") { e.preventDefault(); selected = (selected - 1 + Math.max(1, filtered.length)) % Math.max(1, filtered.length); render(); }
          else if (e.key === "Enter" && filtered[selected]) { e.preventDefault(); var item = filtered[selected]; closeModal(ov); item.run(); }
        });
      }
      openModal(ov);
    }
    document.addEventListener("click", function (e) {
      if (e.target.closest("[data-cmd-open], #cmdBtn")) openPalette();
    });
    document.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        openPalette();
      }
    });
  }

  /* ---------- Unified Auth Helper (matches js/auth.js AUTH_KEY) ---------- */
  var auth = {
    isAuthed: function () { return safeGet(window.sessionStorage, AUTH_KEY) === "1"; },
    setAuthed: function (flag) {
      if (flag) safeSet(window.sessionStorage, AUTH_KEY, "1");
      else safeRemove(window.sessionStorage, AUTH_KEY);
    },
    logout: function (redirectUrl) {
      safeRemove(window.sessionStorage, AUTH_KEY);
      if (redirectUrl) window.location.replace(redirectUrl);
    }
  };

  /* ---------- Global API (backward compatible with inline onclick handlers!) ---------- */
  window.setTheme = function (t) { applyTheme(t, true); };
  window.copyText = copyText;
  window.AMR = {
    PROFILE: PROFILE,
    THEMES: THEMES,
    qs: qs,
    qsa: qsa,
    esc: esc,
    toast: toast,
    copy: copyText,
    setTheme: window.setTheme,
    openModal: openModal,
    closeModal: closeModal,
    runMatrix: runMatrix,
    stopMatrix: stopMatrix,
    auth: auth
  };

  function boot() {
    initTheme();
    initNav();
    initScrollChrome();
    initReveal();
    initModals();
    initCopyButtons();
    initCommandPalette();
    initKonami();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
