/* AMRajput.sec - Unified Pop-up Interactive Terminal Modal + Hidden Mini-CTF */
(function () {
  var hist = [];
  var histIdx = -1;
  var SECRET_FLAG = ['AMRajput', '{', 'l1nux', '_r3c0n_', '101', '}'].join('');
  var SECRET_B64 = btoa(SECRET_FLAG);
  var SOLVE_KEY = 'amrajput_term_ctf_solved';
  var booted = false;

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function ensureTerminalModal() {
    var existing = document.getElementById('termOverlay');
    if (existing) return existing;

    var ov = document.createElement('div');
    ov.id = 'termOverlay';
    ov.className = 'overlay';
    ov.setAttribute('role', 'dialog');
    ov.setAttribute('aria-modal', 'true');
    ov.setAttribute('aria-label', 'Interactive terminal');
    ov.setAttribute('aria-hidden', 'true');
    ov.innerHTML =
      '<div class="term-modal-box" id="termModalBox">' +
        '<div class="term-titlebar">' +
          '<div>' +
            '<span class="term-dots">' +
              '<span style="background:#f43f5e;"></span>' +
              '<span style="background:#f59e0b;"></span>' +
              '<span style="background:#10b981;"></span>' +
            '</span>' +
            '<strong>amrajput@sec-box</strong><span class="t-muted">:~/portfolio</span>' +
            '<span id="termFlagBadge" class="chip green" style="display:none;margin-left:0.55rem;padding:0.1rem 0.48rem;font-size:0.65rem;">CTF Solved</span>' +
          '</div>' +
          '<div style="display:flex;gap:0.38rem;">' +
            '<button type="button" class="icon-btn" id="termMaxBtn" title="Toggle Maximize">Max</button>' +
            '<button type="button" class="icon-btn" id="termCloseBtn" title="Close (Esc)">Esc</button>' +
          '</div>' +
        '</div>' +
        '<div class="term-quick" aria-label="Quick commands">' +
          '<button type="button" data-qcmd="help">help</button>' +
          '<button type="button" data-qcmd="whoami">whoami</button>' +
          '<button type="button" data-qcmd="ls -la">ls -la</button>' +
          '<button type="button" data-qcmd="ctfs">ctfs</button>' +
          '<button type="button" data-qcmd="skills">skills</button>' +
          '<button type="button" data-qcmd="certs">certs</button>' +
          '<button type="button" data-qcmd="ccna">ccna</button>' +
          '<button type="button" data-qcmd="social">social</button>' +
          '<button type="button" data-qcmd="matrix">matrix</button>' +
          '<button type="button" data-qcmd="clear">clear</button>' +
        '</div>' +
        '<div id="termModalOut" class="term-modal-out" aria-live="polite"></div>' +
        '<div class="term-input-row">' +
          '<span class="t-prompt">amrajput@sec-box:~$</span>' +
          '<input id="termModalInput" type="text" placeholder="Type help, ls -la, ctfs, open tools..." autocomplete="off" spellcheck="false" />' +
        '</div>' +
      '</div>';
    document.body.appendChild(ov);

    ov.addEventListener('click', function (e) { if (e.target === ov) closeTerminal(); });
    ov.querySelector('#termCloseBtn').addEventListener('click', closeTerminal);
    ov.querySelector('#termMaxBtn').addEventListener('click', function () {
      var box = ov.querySelector('#termModalBox');
      var max = box.classList.toggle('is-max');
      this.textContent = max ? 'Restore' : 'Max';
    });
    ov.querySelectorAll('[data-qcmd]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var c = btn.getAttribute('data-qcmd');
        hist.push(c); histIdx = hist.length;
        handleCommand(c);
        var inp = ov.querySelector('#termModalInput');
        if (inp) inp.focus();
      });
    });

    var inp = ov.querySelector('#termModalInput');
    inp.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') {
        var val = inp.value;
        if (val.trim()) { hist.push(val.trim()); histIdx = hist.length; }
        handleCommand(val);
        inp.value = '';
      } else if (e.key === 'ArrowUp') {
        if (histIdx > 0) { histIdx--; inp.value = hist[histIdx]; }
        e.preventDefault();
      } else if (e.key === 'ArrowDown') {
        if (histIdx < hist.length - 1) { histIdx++; inp.value = hist[histIdx]; }
        else { histIdx = hist.length; inp.value = ''; }
        e.preventDefault();
      }
    });

    return ov;
  }

  function ensureFab() {
    if (document.getElementById('termFab')) return;
    var fab = document.createElement('button');
    fab.type = 'button';
    fab.id = 'termFab';
    fab.className = 'term-fab';
    fab.title = 'Open interactive pop-up terminal (Ctrl+`)';
    fab.innerHTML = '&gt;_ Terminal';
    fab.addEventListener('click', function () { openTerminal(); });
    document.body.appendChild(fab);
  }

  function appendLine(html) {
    var out = document.getElementById('termModalOut');
    if (!out) return;
    var div = document.createElement('div');
    div.className = 'term-line';
    div.innerHTML = html;
    out.appendChild(div);
    out.scrollTop = out.scrollHeight;
  }

  function setSolvedBanner() {
    var badge = document.getElementById('termFlagBadge');
    if (!badge) return;
    var solved = false;
    try { solved = localStorage.getItem(SOLVE_KEY) === '1'; } catch (e) {}
    badge.style.display = solved ? 'inline-flex' : 'none';
  }

  function openTerminal(initialCmd) {
    var ov = ensureTerminalModal();
    if (!booted) {
      booted = true;
      setSolvedBanner();
      appendLine('<span class="t-muted">AMRajput.sec Pop-up Shell v3.2 — Type</span> <span class="t-cmd">help</span> <span class="t-muted">or tap a command pill above.</span>');
      appendLine('<span class="t-muted">Hidden mini-CTF active: run</span> <span class="t-cmd">ls -la</span> <span class="t-muted">to inspect hidden files.</span>');
    }
    ov.classList.add('open');
    ov.setAttribute('aria-hidden', 'false');
    document.body.style.overflow = 'hidden';
    var inp = document.getElementById('termModalInput');
    if (initialCmd) {
      hist.push(initialCmd); histIdx = hist.length;
      handleCommand(initialCmd);
    }
    if (inp) window.setTimeout(function () { inp.focus(); }, 30);
  }

  function closeTerminal() {
    var ov = document.getElementById('termOverlay');
    if (!ov) return;
    ov.classList.remove('open');
    ov.setAttribute('aria-hidden', 'true');
    if (!document.querySelector('.overlay.open')) document.body.style.overflow = '';
  }

  function handleCommand(raw) {
    var trimmed = (raw || '').trim();
    if (!trimmed) return;
    appendLine('<span class="t-prompt">amrajput@sec-box:~$</span> <span class="t-cmd">' + esc(trimmed) + '</span>');

    var parts = trimmed.split(/\s+/);
    var cmd = parts[0].toLowerCase();
    var arg = parts.slice(1).join(' ');

    if (cmd === 'clear') {
      var out = document.getElementById('termModalOut');
      if (out) out.innerHTML = '';
      return;
    }
    if (cmd === 'exit' || cmd === 'quit' || cmd === 'close') {
      closeTerminal();
      return;
    }
    if (cmd === 'help') {
      appendLine('<span class="t-accent">Available commands:</span>');
      appendLine('  whoami           Operator profile');
      appendLine('  ls / ls -la      List files (try -la to reveal hidden CTF files)');
      appendLine('  cat &lt;file&gt;       Read about.txt, ccna.txt, ctfs.txt, skills.txt, .hint, .secret');
      appendLine('  decode &lt;base64&gt;  Quick Base64 decode');
      appendLine('  submit &lt;flag&gt;    Verify the hidden terminal CTF flag');
      appendLine('  ctfs | skills | certs | projects | ccna | social');
      appendLine('  open &lt;page&gt;      home | labs | games | recruit | tools');
      appendLine('  theme &lt;name&gt;     emerald | cobalt | crimson | amber | light');
      appendLine('  matrix | id | pwd | uname | date | echo | clear | exit');
      return;
    }
    if (cmd === 'whoami') {
      appendLine('<span class="t-ok">Ali Mohammad Rajput</span> (handle: <strong>AMRajput</strong>)');
      appendLine('BS Cybersecurity (2nd Year) @ DHA Suffa University, Karachi');
      appendLine('Team Lead: BLACKSTROKE | TechBiz Security Intern Alumnus (SOC / EH / CCNA)');
      return;
    }
    if (cmd === 'pwd') { appendLine('/home/amrajput/portfolio'); return; }
    if (cmd === 'id') { appendLine('uid=1337(amrajput) gid=1337(blackstroke) groups=1337(blackstroke),27(soc),42(ccna)'); return; }
    if (cmd === 'uname') { appendLine('Linux sec-box 6.x #AMRajput.sec SMP x86_64 GNU/Linux'); return; }
    if (cmd === 'date') { appendLine(esc(new Date().toString())); return; }
    if (cmd === 'echo') { appendLine(esc(arg)); return; }
    if (cmd === 'ls') {
      if (/-[a-z]*a/i.test(arg)) {
        appendLine('<span class="t-muted">.  ..</span>  <span class="t-accent">.hint  .secret</span>  about.txt  ccna.txt  ctfs.txt  skills.txt');
      } else {
        appendLine('about.txt  ccna.txt  ctfs.txt  skills.txt');
      }
      return;
    }
    if (cmd === 'ctfs' || (cmd === 'cat' && arg === 'ctfs.txt')) {
      appendLine('<span class="t-accent">2026 CTF Standings:</span>');
      appendLine('  [3rd]       TechBiz Security CTF 0.1  (Solo, 12/12, 3330 pts)');
      appendLine('  [5th]       SuperComp 2026            (BLACKSTROKE Lead)');
      appendLine('  [5th]       E33-CYBERSTRIX CTF 2026   (BLACKSTROKE Lead)');
      appendLine('  [13th]      TEKNOFEST 4.0 x AIRICE    (BLACKSTROKE Lead)');
      appendLine('  [26th]      CyberSENTS CTF 3.0        (BLACKSTROKE Lead)');
      appendLine('  [180/1263]  HACK THE WEB CTF 2026     (Solo AMRajput)');
      appendLine('  [185th]     SecLeaf Q4 CTF 2026       (Team Cyphrion)');
      appendLine('  [Also]      DPCH 2026, Glacier CTF, PINK+ CTF, HHCTF 2026');
      return;
    }
    if (cmd === 'certs') {
      appendLine('<span class="t-accent">Verified Training &amp; Internships (2026):</span>');
      appendLine('  - Google / Coursera: Foundations of Cybersecurity (1ENBUS2O41IW)');
      appendLine('  - Google / Coursera: Play It Safe: Manage Security Risks (1R0ZFBLM4M7T)');
      appendLine('  - Google / Coursera: Connect and Protect: Networks &amp; Network Security');
      appendLine('  - TechBiz Security: SOC Analyst, Ethical Hacking, CCNA Networking Tracks');
      return;
    }
    if (cmd === 'projects') {
      appendLine('<span class="t-accent">Repositories &amp; Labs:</span>');
      appendLine('  - Portfolio Site   : https://alimohammadrajput.github.io');
      appendLine('  - TechBiz Labs     : https://github.com/alimohammadrajput/techbiz-cybersecurity-internship');
      appendLine('  - CTF Writeups     : https://github.com/alimohammadrajput/ctf-writeups');
      appendLine('  - CTF Toolkit      : 23 offline tools + 36-layer Magic Decoder (open tools)');
      return;
    }
    if (cmd === 'skills' || (cmd === 'cat' && arg === 'skills.txt')) {
      appendLine('Blue Team : Splunk, LetsDefend (SOC113), auth log triage (web-srv-01)');
      appendLine('Red Team  : Web vulns (SSRF, Boolean Blind SQLi, XSS), CTF crypto');
      appendLine('Network   : Cisco Packet Tracer (.pkt), TCP/IP, subnetting');
      appendLine('Code/CLI  : Linux CLI, Python, C/C++, Git &amp; GitHub');
      return;
    }
    if (cmd === 'ccna' || (cmd === 'cat' && arg === 'ccna.txt')) {
      appendLine('<span class="t-accent">[CCNA &amp; Networking Track]</span>');
      appendLine('Completed TechBiz Security CCNA Networking remote track (Nov-Dec 2026).');
      appendLine('Hands-on Cisco Packet Tracer (.pkt) topologies, routing/switching &amp; subnetting.');
      appendLine('Full breakdown + live CIDR calculator: type "open labs"');
      return;
    }
    if (cmd === 'social') {
      appendLine('GitHub    : https://github.com/alimohammadrajput');
      appendLine('LinkedIn  : https://www.linkedin.com/in/ali-mohammad-rajput/');
      appendLine('X         : https://x.com/_AMRajput_');
      appendLine('Instagram : https://www.instagram.com/_amrajput_/');
      appendLine('TryHackMe : https://tryhackme.com/p/AMRajput');
      appendLine('CTFtime   : alimohammadrajput | Discord: _amrajput_');
      return;
    }
    if (cmd === 'open') {
      var pages = { home: 'index.html', index: 'index.html', labs: 'labs.html', games: 'games.html', recruit: 'recruit.html', login: 'login.html', tools: (window.AMR && window.AMR.auth && window.AMR.auth.isAuthed()) ? 'tools.html' : 'login.html' };
      var dest = pages[arg.toLowerCase()];
      if (dest) { appendLine('<span class="t-ok">Opening ' + dest + ' ...</span>'); window.location.href = dest; }
      else appendLine('<span class="t-warn">Usage: open &lt;home|labs|games|recruit|tools|login&gt;</span>');
      return;
    }
    if (cmd === 'theme') {
      if (['emerald','cobalt','cyber','crimson','amber','light'].indexOf(arg.toLowerCase()) >= 0 && window.setTheme) {
        window.setTheme(arg.toLowerCase());
        appendLine('<span class="t-ok">Theme switched to ' + esc(arg.toLowerCase()) + '</span>');
      } else {
        appendLine('<span class="t-warn">Themes: emerald | cobalt | crimson | amber | light</span>');
      }
      return;
    }
    if (cmd === 'matrix') {
      if (window.AMR && window.AMR.runMatrix) { window.AMR.runMatrix(4500); appendLine('<span class="t-ok">Launching matrix rain...</span>'); }
      return;
    }
    if (cmd === 'hint' || (cmd === 'cat' && arg === '.hint')) {
      appendLine('<span class="t-accent">[MINI-CTF]</span> Run <span class="t-cmd">ls -la</span>, read <span class="t-cmd">cat .secret</span>, decode it with <span class="t-cmd">decode &lt;text&gt;</span>, then run <span class="t-cmd">submit &lt;flag&gt;</span>.');
      return;
    }
    if (cmd === 'cat') {
      if (!arg) appendLine('<span class="t-err">cat: missing file operand</span> (try: cat about.txt)');
      else if (arg === 'about.txt') {
        appendLine('Ali Mohammad Rajput (AMRajput) - Karachi, Pakistan.');
        appendLine('2nd-year BS Cybersecurity student at DHA Suffa University, leading BLACKSTROKE in national and global CTFs.');
        appendLine('Repos: techbiz-cybersecurity-internship | ctf-writeups');
      } else if (arg === '.secret') {
        appendLine('<span class="t-ok">Encoded Flag Found:</span> ' + esc(SECRET_B64));
        appendLine('<span class="t-muted">Tip: run decode ' + esc(SECRET_B64) + ' or paste into CTF Tools.</span>');
      } else {
        appendLine('<span class="t-err">cat: ' + esc(arg) + ': No such file</span>');
      }
      return;
    }
    if (cmd === 'decode') {
      if (!arg) { appendLine('<span class="t-err">Usage:</span> decode &lt;base64-string&gt;'); return; }
      try { appendLine('<span class="t-ok">Decoded:</span> ' + esc(atob(arg.trim()))); }
      catch (e) { appendLine('<span class="t-err">Invalid Base64 string. Try CTF Tools for 36-layer ciphers.</span>'); }
      return;
    }
    if (cmd === 'submit') {
      if (!arg) { appendLine('<span class="t-err">Usage:</span> submit AMRajput{...}'); return; }
      if (arg.trim() === SECRET_FLAG) {
        try { localStorage.setItem(SOLVE_KEY, '1'); } catch (e) {}
        setSolvedBanner();
        appendLine('<span class="t-ok">FLAG ACCEPTED! Nice recon — mini-CTF cleared. Try all 3 stages on games.html next!</span>');
      } else {
        appendLine('<span class="t-err">Nope! Wrong flag. Try ls -la and cat .hint.</span>');
      }
      return;
    }
    appendLine('<span class="t-err">bash: ' + esc(cmd) + ': command not found.</span> Type <span class="t-cmd">help</span>.');
  }

  // Legacy inline-terminal bridge: opens the pop-up modal instead of scrolling down the page!
  function upgradeLegacyInlineTerminal() {
    var legacyOut = document.getElementById('termOut');
    var legacyInput = document.getElementById('termInput');
    if (legacyOut && legacyInput) {
      var box = legacyOut.closest('.card, section, .terminal-shell, div');
      legacyInput.addEventListener('focus', function () {
        legacyInput.blur();
        openTerminal();
      });
      if (box && !box.querySelector('[data-term-open]')) {
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-primary';
        btn.setAttribute('data-term-open', '');
        btn.style.marginTop = '0.65rem';
        btn.textContent = 'Open Pop-up Terminal';
        legacyOut.style.display = 'none';
        if (legacyInput.parentElement) legacyInput.parentElement.style.display = 'none';
        box.appendChild(btn);
      }
    }
  }

  window.openTerminalModal = openTerminal;
  window.closeTerminalModal = closeTerminal;
  window.runTermCmd = function (cmd) { openTerminal(cmd); };

  document.addEventListener('click', function (e) {
    if (e.target.closest('[data-term-open]')) openTerminal();
  });

  document.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && (e.key === '`' || e.code === 'Backquote')) {
      e.preventDefault();
      var ov = document.getElementById('termOverlay');
      if (ov && ov.classList.contains('open')) closeTerminal();
      else openTerminal();
    }
  });

  document.addEventListener('DOMContentLoaded', function () {
    ensureFab();
    upgradeLegacyInlineTerminal();
  });
})();
