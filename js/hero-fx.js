/* AMRajput.sec Hero FX v2.0 - Canvas Grid, Scramble, Live Pill, Typewriter & 3D Avatar Tilt */
(() => {
  'use strict';

  const origTextMap = new WeakMap();
  const activeTimers = new WeakMap();
  const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function initScrollBar() {
    if (document.querySelector('.scroll-progress') || document.getElementById('hxScrollBar')) return;
    const bar = document.createElement('div');
    bar.id = 'hxScrollBar';
    document.body.appendChild(bar);
    const update = () => {
      const h = document.documentElement;
      const max = Math.max(1, h.scrollHeight - h.clientHeight);
      bar.style.width = `${Math.min(100, (h.scrollTop / max) * 100)}%`;
    };
    window.addEventListener('scroll', update, { passive: true });
    update();
  }

  function syncAccent() {
    const val = getComputedStyle(document.documentElement).getPropertyValue('--accent').trim();
    const col = val || '#10b981';
    document.documentElement.style.setProperty('--hx-accent', col);
    return col;
  }

  function scramblePreserveDom(el) {
    if (reduceMotion) return;
    if (!origTextMap.has(el)) {
      const nodes = [];
      const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
      let n;
      while ((n = walker.nextNode())) {
        if (n.nodeValue && n.nodeValue.trim().length > 0) {
          nodes.push({ node: n, orig: n.nodeValue });
        }
      }
      origTextMap.set(el, nodes);
    }
    const entries = origTextMap.get(el);
    if (!entries || !entries.length) return;

    const prev = activeTimers.get(el);
    if (prev) clearInterval(prev);

    const chars = '01ABCDEF#$%*/_<>';
    const maxLen = entries.reduce((sum, e) => sum + e.orig.length, 0);
    const total = Math.max(14, Math.min(34, maxLen + 5));
    let frame = 0;

    const timer = setInterval(() => {
      frame++;
      const lockedTotal = Math.floor((frame / total) * maxLen);
      let cursor = 0;
      for (const { node, orig } of entries) {
        let out = '';
        for (let i = 0; i < orig.length; i++) {
          const ch = orig[i];
          if (/\s/.test(ch) || cursor < lockedTotal) out += ch;
          else out += chars[Math.floor(Math.random() * chars.length)];
          cursor++;
        }
        node.nodeValue = out;
      }
      if (frame >= total) {
        clearInterval(timer);
        activeTimers.delete(el);
        for (const { node, orig } of entries) node.nodeValue = orig;
      }
    }, 28);
    activeTimers.set(el, timer);
  }

  function injectFlashingAfterBlackstroke(scope) {
    if (document.getElementById('hxType')) return;
    const walker = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      const parent = node.parentElement;
      if (!parent || /^(SCRIPT|STYLE|H1)$/.test(parent.tagName)) continue;
      const val = node.nodeValue || '';
      const idx = val.indexOf('BLACKSTROKE');
      if (idx === -1) continue;

      const before = document.createTextNode(val.slice(0, idx));
      const after = document.createTextNode(val.slice(idx + 'BLACKSTROKE'.length));

      const bs = document.createElement('span');
      bs.className = 'hx-bs';
      bs.textContent = 'BLACKSTROKE';

      const wrap = document.createElement('span');
      wrap.className = 'hx-role-wrap';
      wrap.setAttribute('aria-live', 'polite');
      wrap.innerHTML = '<span class="hx-sep">//</span><span class="hx-type" id="hxType"></span><span class="hx-cursor" aria-hidden="true"></span>';

      const frag = document.createDocumentFragment();
      frag.appendChild(before);
      frag.appendChild(bs);
      frag.appendChild(wrap);
      frag.appendChild(after);
      parent.replaceChild(frag, node);
      if (parent.style) parent.style.flexWrap = 'wrap';
      break;
    }

    const typeEl = document.getElementById('hxType');
    if (!typeEl) return;
    const roles = ['CTF Competitor', 'SOC Analyst', 'Ethical Hacker', 'CCNA Networking', 'Security Tooling'];
    if (reduceMotion) { typeEl.textContent = roles[0]; return; }
    let r = 0, c = 0, del = false;
    const tick = () => {
      const word = roles[r];
      if (!del) {
        c++;
        typeEl.textContent = word.slice(0, c);
        if (c >= word.length) { del = true; setTimeout(tick, 1450); return; }
        setTimeout(tick, 68);
      } else {
        c--;
        typeEl.textContent = word.slice(0, c);
        if (c <= 0) { del = false; r = (r + 1) % roles.length; setTimeout(tick, 280); return; }
        setTimeout(tick, 34);
      }
    };
    tick();
  }

  function injectLivePill(scope) {
    if (scope.querySelector('.hx-live-pill')) return;
    const badge = Array.from(scope.querySelectorAll('span,div,p')).find(el =>
      el.children.length === 0 && /BS\s+CYBERSECURITY.*KARACHI|DHA\s+SUFFA/i.test(el.textContent || '')
    );
    if (!badge || !badge.parentElement) return;
    const pill = document.createElement('span');
    pill.className = 'hx-live-pill';
    pill.innerHTML = '<span class="hx-live-dot"></span>ONLINE';
    badge.insertAdjacentElement('afterend', pill);
  }

  function injectStatsStrip(hero, textCol) {
    if (hero.querySelector('.hx-stats')) return;
    const searchRoot = textCol || hero;
    const matches = Array.from(searchRoot.querySelectorAll('div,p,ul,nav')).filter(el => {
      const t = el.textContent || '';
      return t.includes('GitHub') && t.includes('TryHackMe') && t.includes('CTFtime') && el.querySelectorAll('a').length >= 4;
    });
    const innermost = matches.filter(el => !matches.some(other => other !== el && el.contains(other)));
    const socialRow = innermost[0];
    if (!socialRow) return;

    const strip = document.createElement('div');
    strip.className = 'hx-stats';
    const items = [
      ['3rd Solo', 'TechBiz CTF 0.1'],
      ['5th', 'E33-Cyberstrix 2026'],
      ['5th', 'SuperComp 2026'],
      ['26th', 'CyberSENTS CTF 3.0'],
      ['180 / 1,263', 'HACK THE WEB'],
    ];
    strip.innerHTML = items.map(([k, v]) => `<span class="hx-stat"><b>${k}</b><span>${v}</span></span>`).join('');
    if (socialRow === hero || socialRow.parentElement === hero) {
      if (textCol && textCol !== hero) textCol.appendChild(strip);
      else socialRow.appendChild(strip);
    } else {
      socialRow.insertAdjacentElement('afterend', strip);
    }
  }

  function initHeroCanvas(hero) {
    if (hero.querySelector('.hx-fx-canvas')) return;
    hero.classList.add('hx-hero-wrap');
    const cv = document.createElement('canvas');
    cv.className = 'hx-fx-canvas';
    const spot = document.createElement('div');
    spot.className = 'hx-spotlight';
    hero.appendChild(cv);
    hero.appendChild(spot);
    const ctx = cv.getContext('2d');
    if (!ctx) return;

    let w = 0, h = 0;
    const mouse = { x: -999, y: -999 };
    const resize = () => {
      w = cv.width = hero.clientWidth || 1000;
      h = cv.height = hero.clientHeight || 480;
    };
    resize();
    window.addEventListener('resize', resize, { passive: true });
    if ('ResizeObserver' in window) new ResizeObserver(resize).observe(hero);

    hero.addEventListener('mousemove', (e) => {
      const r = hero.getBoundingClientRect();
      mouse.x = e.clientX - r.left;
      mouse.y = e.clientY - r.top;
      hero.style.setProperty('--hx-mx', `${((mouse.x / Math.max(1, r.width)) * 100).toFixed(1)}%`);
      hero.style.setProperty('--hx-my', `${((mouse.y / Math.max(1, r.height)) * 100).toFixed(1)}%`);
    }, { passive: true });
    hero.addEventListener('mouseleave', () => { mouse.x = -999; mouse.y = -999; });

    const pts = Array.from({ length: 32 }, () => ({
      x: Math.random() * w,
      y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.42,
      vy: (Math.random() - 0.5) * 0.42,
    }));

    let accent = syncAccent();
    window.addEventListener('amr:themechange', () => { accent = syncAccent(); });

    const draw = () => {
      ctx.clearRect(0, 0, w, h);
      ctx.strokeStyle = 'rgba(148,163,184,0.06)';
      ctx.lineWidth = 1;
      for (let gx = 0; gx < w; gx += 48) { ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, h); ctx.stroke(); }
      for (let gy = 0; gy < h; gy += 48) { ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(w, gy); ctx.stroke(); }
      for (const p of pts) {
        if (!reduceMotion) {
          p.x += p.vx; p.y += p.vy;
          if (p.x < 0 || p.x > w) p.vx *= -1;
          if (p.y < 0 || p.y > h) p.vy *= -1;
        }
        ctx.fillStyle = accent;
        ctx.globalAlpha = 0.55;
        ctx.beginPath();
        ctx.arc(p.x, p.y, 1.8, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.strokeStyle = accent;
      for (let i = 0; i < pts.length; i++) {
        for (let j = i + 1; j < pts.length; j++) {
          const d = Math.hypot(pts[i].x - pts[j].x, pts[i].y - pts[j].y);
          if (d < 120) {
            ctx.globalAlpha = (1 - d / 120) * 0.22;
            ctx.beginPath(); ctx.moveTo(pts[i].x, pts[i].y); ctx.lineTo(pts[j].x, pts[j].y); ctx.stroke();
          }
        }
        const dm = Math.hypot(pts[i].x - mouse.x, pts[i].y - mouse.y);
        if (dm < 145) {
          ctx.globalAlpha = (1 - dm / 145) * 0.45;
          ctx.beginPath(); ctx.moveTo(pts[i].x, pts[i].y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
        }
      }
      ctx.globalAlpha = 1;
      if (!reduceMotion) requestAnimationFrame(draw);
    };
    draw();
  }

  function initAvatarTilt(hero) {
    const img = hero.querySelector('img[src*="1.png"], img');
    if (!img) return;
    let box = img.parentElement;
    if (!box || box === hero) {
      box = document.createElement('div');
      img.parentNode.insertBefore(box, img);
      box.appendChild(img);
    }
    box.classList.add('hx-avatar-box');
    box.addEventListener('mousemove', (e) => {
      const r = box.getBoundingClientRect();
      const px = (e.clientX - r.left) / Math.max(1, r.width) - 0.5;
      const py = (e.clientY - r.top) / Math.max(1, r.height) - 0.5;
      box.style.transform = `perspective(800px) rotateX(${(-py * 16).toFixed(1)}deg) rotateY(${(px * 16).toFixed(1)}deg) scale(1.04)`;
    });
    box.addEventListener('mouseleave', () => {
      box.style.transform = 'perspective(800px) rotateX(0deg) rotateY(0deg) scale(1)';
    });
  }

  function initButtonsAndGlitch(hero) {
    const ctas = Array.from(hero.querySelectorAll('a, button')).filter(el =>
      /Launch CTF Toolkit|Play Mini Games|Recruitment|CTF Tools/i.test((el.textContent || '').trim())
    );
    ctas.forEach(btn => {
      btn.classList.add('hx-cta');
      btn.addEventListener('click', (e) => {
        const r = btn.getBoundingClientRect();
        const rip = document.createElement('span');
        rip.className = 'hx-ripple';
        const sz = Math.max(r.width, r.height);
        rip.style.cssText = `width:${sz}px;height:${sz}px;left:${e.clientX - r.left - sz / 2}px;top:${e.clientY - r.top - sz / 2}px;`;
        btn.appendChild(rip);
        setTimeout(() => rip.remove(), 580);
      });
    });

    const h1 = hero.querySelector('h1');
    if (h1) {
      h1.addEventListener('mouseenter', () => scramblePreserveDom(h1));
      setTimeout(() => scramblePreserveDom(h1), 180);
    }
    const brand = Array.from(document.querySelectorAll('nav a, header a')).find(a => /AMRajput\.sec/i.test(a.textContent || ''));
    if (brand) {
      brand.addEventListener('mouseenter', () => scramblePreserveDom(brand));
    }
  }

  function boot() {
    initScrollBar();
    syncAccent();
    // Always bind brand scramble on every page!
    const brand = Array.from(document.querySelectorAll('header a')).find(a => /AMRajput\.sec/i.test(a.textContent || ''));
    if (brand) brand.addEventListener('mouseenter', () => scramblePreserveDom(brand));

    const h1 = Array.from(document.querySelectorAll('h1')).find(el => /Ali Mohammad Rajput/i.test(el.textContent || ''));
    if (!h1) return;

    let hero = h1.parentElement;
    while (hero && hero !== document.body) {
      if (hero.querySelector('img') && /BLACKSTROKE/i.test(hero.textContent || '')) break;
      hero = hero.parentElement;
    }
    if (!hero || hero === document.body) hero = h1.closest('section') || h1.parentElement;

    let textCol = h1;
    while (textCol && textCol.parentElement && textCol.parentElement !== hero) {
      textCol = textCol.parentElement;
    }
    if (textCol === hero) textCol = null;

    injectFlashingAfterBlackstroke(textCol || hero);
    injectLivePill(textCol || hero);
    injectStatsStrip(hero, textCol);
    initHeroCanvas(hero);
    initAvatarTilt(hero);
    initButtonsAndGlitch(hero);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
