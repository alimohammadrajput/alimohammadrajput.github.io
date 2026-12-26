/* AMRajput.sec - Browser Mini Games (3-Stage Mini CTF, Port Quiz, Phish Spotter, CLI Drill) */
(function () {
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function rot13(s) {
    return s.replace(/[a-zA-Z]/g, function (c) {
      var b = c <= 'Z' ? 65 : 97;
      return String.fromCharCode(((c.charCodeAt(0) - b + 13) % 26) + b);
    });
  }

  function toHex(s) {
    var out = [];
    for (var i = 0; i < s.length; i++) out.push(s.charCodeAt(i).toString(16).padStart(2, '0'));
    return out.join(' ');
  }

  var STAGES = [
    {
      id: 0,
      title: 'Stage 1: Base64 Recon',
      flag: ['AMRajput', '{b64_', 'unp4ck3d}'].join(''),
      hint: 'Decode Base64 (or paste directly into CTF Tools).',
      getChallenge: function () { return btoa(this.flag); }
    },
    {
      id: 1,
      title: 'Stage 2: ROT13 Rotate',
      flag: ['AMRajput', '{r0t_13_', 'm4st3r}'].join(''),
      hint: 'Each letter is shifted by 13 places (ROT13).',
      getChallenge: function () { return rot13(this.flag); }
    },
    {
      id: 2,
      title: 'Stage 3: Hex Bytes',
      flag: ['AMRajput', '{h3x_', 'd3c0d3d}'].join(''),
      hint: 'Hexadecimal ASCII bytes (2 hex chars = 1 character).',
      getChallenge: function () { return toHex(this.flag); }
    }
  ];

  var PORT_BANK = [
    { q: 'Which port is default for SSH?', ans: '22', opts: ['22', '23', '25', '80'] },
    { q: 'Which port does HTTPS use?', ans: '443', opts: ['80', '443', '445', '8080'] },
    { q: 'Which port is SMB (Windows file sharing)?', ans: '445', opts: ['139', '445', '3389', '161'] },
    { q: 'Which port handles DNS queries?', ans: '53', opts: ['53', '67', '110', '123'] },
    { q: 'Which port is default for Windows RDP?', ans: '3389', opts: ['3306', '3389', '22', '143'] },
    { q: 'Which port does MySQL listen on by default?', ans: '3306', opts: ['1433', '3306', '5432', '8080'] },
    { q: 'Which port is cleartext Telnet?', ans: '23', opts: ['21', '22', '23', '25'] },
    { q: 'Which port handles NTP clock sync?', ans: '123', opts: ['110', '123', '143', '161'] }
  ];

  var PHISH_BANK = [
    { url: 'https://login.micros0ft-verify.example/auth', verdict: 'phish', why: 'Uses digit zero (0) in "micros0ft" plus an unrelated domain (.example).' },
    { url: 'https://github.com/alimohammadrajput/ctf-writeups', verdict: 'legit', why: 'Exact official domain github.com over HTTPS.' },
    { url: 'https://dsu.edu.pk.account-reset.net/login', verdict: 'phish', why: 'Subdomain trick: the real domain is account-reset.net, NOT dsu.edu.pk.' },
    { url: 'https://tryhackme.com/p/AMRajput', verdict: 'legit', why: 'Official tryhackme.com root domain with HTTPS.' },
    { url: 'http://paypa1-security-alert.com/verify', verdict: 'phish', why: 'No HTTPS, digit 1 instead of letter l, and urgent alert path.' },
    { url: 'https://www.linkedin.com/in/ali-mohammad-rajput/', verdict: 'legit', why: 'Verified root domain linkedin.com over HTTPS.' }
  ];

  var CLI_BANK = [
    { q: 'Which command lists hidden dotfiles like .secret?', ans: 'ls -a', opts: ['ls -a', 'whoami', 'pwd', 'cat'] },
    { q: 'Which command searches text lines for a keyword?', ans: 'grep', opts: ['cd', 'grep', 'ls', 'man'] },
    { q: 'Which command displays the manual page of a tool?', ans: 'man', opts: ['cat', 'grep', 'man', 'cd'] },
    { q: 'Which command prints the contents of a file?', ans: 'cat', opts: ['cat', 'ls', 'whoami', 'cd'] },
    { q: 'Which command prints the current logged-in username?', ans: 'whoami', opts: ['cd', 'whoami', 'grep', 'man'] },
    { q: 'Which command changes your working directory?', ans: 'cd', opts: ['cat', 'cd', 'ls -a', 'grep'] }
  ];

  var pIdx = 0, pScore = 0, pStreak = 0, pLocked = false;
  var phIdx = 0, phScore = 0, phLocked = false;
  var cIdx = 0, cScore = 0, cLocked = false;

  function loadSolved() {
    try { return JSON.parse(localStorage.getItem('amrajput_mini_ctf') || '{}'); }
    catch (e) { return {}; }
  }
  function saveSolved(obj) {
    try { localStorage.setItem('amrajput_mini_ctf', JSON.stringify(obj)); } catch (e) {}
  }

  function renderStages() {
    var box = document.getElementById('ctfStages');
    var prog = document.getElementById('ctfProgress');
    if (!box) return;
    var solved = loadSolved();
    var count = 0;
    box.innerHTML = STAGES.map(function (st) {
      var done = !!solved[st.id];
      if (done) count++;
      var ch = st.getChallenge();
      return '<div class="detect-card" style="' + (done ? 'border-color:var(--secondary);' : '') + '">' +
        '<div class="detect-head"><span><strong>' + esc(st.title) + '</strong></span>' +
        '<span class="chip ' + (done ? 'green' : 'accent') + '">' + (done ? 'Solved' : 'Active') + '</span></div>' +
        '<pre class="log-box" style="margin:0 0 0.65rem;">' + esc(ch) + '</pre>' +
        '<div style="display:flex;gap:0.5rem;flex-wrap:wrap;align-items:center;">' +
        '<input type="text" id="ctfAns' + st.id + '" class="field field-mono" placeholder="AMRajput{...}" style="flex:1;min-width:175px;" value="' + (done ? esc(st.flag) : '') + '" />' +
        '<button type="button" class="pill-btn" onclick="checkStage(' + st.id + ')">Submit</button>' +
        '<button type="button" class="pill-btn" onclick="toggleHint(' + st.id + ')">Hint</button>' +
        '</div>' +
        '<div id="ctfMsg' + st.id + '" class="small muted" style="margin-top:0.45rem;">' + (done ? 'Flag captured!' : '') + '</div>' +
        '<div id="ctfHint' + st.id + '" class="small" style="display:none;margin-top:0.35rem;color:var(--accent);">Hint: ' + esc(st.hint) + '</div>' +
        '</div>';
    }).join('');
    if (prog) prog.textContent = count + ' / ' + STAGES.length + ' Solved';
  }

  window.checkStage = function (id) {
    var st = STAGES[id];
    var inp = document.getElementById('ctfAns' + id);
    var msg = document.getElementById('ctfMsg' + id);
    if (!st || !inp || !msg) return;
    if (inp.value.trim() === st.flag) {
      var s = loadSolved();
      s[id] = true;
      saveSolved(s);
      renderStages();
      if (window.AMR && window.AMR.toast) window.AMR.toast('Stage ' + (id + 1) + ' cleared!', false);
    } else {
      msg.style.color = 'var(--danger)';
      msg.textContent = 'Not quite - double-check spacing or try the Hint.';
    }
  };

  window.resetMiniCtf = function () {
    saveSolved({});
    renderStages();
    if (window.AMR && window.AMR.toast) window.AMR.toast('Mini CTF progress reset', false);
  };

  window.toggleHint = function (id) {
    var h = document.getElementById('ctfHint' + id);
    if (!h) return;
    h.style.display = h.style.display === 'none' ? 'block' : 'none';
  };

  function renderPortQ() {
    var qEl = document.getElementById('portQ');
    var oEl = document.getElementById('portOpts');
    var sEl = document.getElementById('portScore');
    var mEl = document.getElementById('portMsg');
    if (!qEl || !oEl) return;
    var item = PORT_BANK[pIdx % PORT_BANK.length];
    pLocked = false;
    qEl.textContent = item.q;
    if (mEl) mEl.textContent = '';
    if (sEl) sEl.textContent = 'Score: ' + pScore + ' | Streak: ' + pStreak;
    oEl.innerHTML = item.opts.map(function (op) {
      return '<button type="button" class="quiz-opt" data-opt="' + esc(op) + '" onclick="answerPort(this, this.dataset.opt)">Port ' + esc(op) + '</button>';
    }).join('');
  }

  window.answerPort = function (btn, choice) {
    if (pLocked) return;
    pLocked = true;
    var item = PORT_BANK[pIdx % PORT_BANK.length];
    var mEl = document.getElementById('portMsg');
    if (choice === item.ans) {
      btn.classList.add('is-right');
      pScore++; pStreak++;
      if (mEl) { mEl.style.color = 'var(--secondary)'; mEl.textContent = 'Correct!'; }
    } else {
      btn.classList.add('is-wrong');
      pStreak = 0;
      var rightBtn = document.querySelector('#portOpts [data-opt="' + item.ans + '"]');
      if (rightBtn) rightBtn.classList.add('is-right');
      if (mEl) { mEl.style.color = 'var(--danger)'; mEl.textContent = 'Wrong - correct answer is Port ' + item.ans + '.'; }
    }
    var sEl = document.getElementById('portScore');
    if (sEl) sEl.textContent = 'Score: ' + pScore + ' | Streak: ' + pStreak;
  };
  window.nextPortQ = function () { pIdx++; renderPortQ(); };

  function renderPhish() {
    var uEl = document.getElementById('phishUrl');
    var mEl = document.getElementById('phishMsg');
    var sEl = document.getElementById('phishScore');
    if (!uEl) return;
    phLocked = false;
    var item = PHISH_BANK[phIdx % PHISH_BANK.length];
    uEl.textContent = item.url;
    if (mEl) { mEl.textContent = 'Inspect the domain carefully before clicking.'; mEl.style.color = 'var(--muted)'; }
    if (sEl) sEl.textContent = 'Score: ' + phScore + ' / ' + PHISH_BANK.length;
  }

  window.answerPhish = function (pick) {
    if (phLocked) return;
    phLocked = true;
    var item = PHISH_BANK[phIdx % PHISH_BANK.length];
    var mEl = document.getElementById('phishMsg');
    var sEl = document.getElementById('phishScore');
    if (pick === item.verdict) {
      phScore++;
      if (mEl) { mEl.style.color = 'var(--secondary)'; mEl.textContent = 'Right call! ' + item.why; }
    } else {
      if (mEl) { mEl.style.color = 'var(--danger)'; mEl.textContent = 'Missed! ' + item.why; }
    }
    if (sEl) sEl.textContent = 'Score: ' + phScore + ' / ' + PHISH_BANK.length;
  };
  window.nextPhish = function () { phIdx++; if (phIdx % PHISH_BANK.length === 0) phScore = 0; renderPhish(); };

  function renderCliQ() {
    var qEl = document.getElementById('cliQ');
    var oEl = document.getElementById('cliOpts');
    var sEl = document.getElementById('cliScore');
    var mEl = document.getElementById('cliMsg');
    if (!qEl || !oEl) return;
    var item = CLI_BANK[cIdx % CLI_BANK.length];
    cLocked = false;
    qEl.textContent = item.q;
    if (mEl) mEl.textContent = '';
    if (sEl) sEl.textContent = 'Score: ' + cScore;
    oEl.innerHTML = item.opts.map(function (op) {
      return '<button type="button" class="quiz-opt" data-opt="' + esc(op) + '" onclick="answerCli(this, this.dataset.opt)"><code>' + esc(op) + '</code></button>';
    }).join('');
  }

  window.answerCli = function (btn, choice) {
    if (cLocked) return;
    cLocked = true;
    var item = CLI_BANK[cIdx % CLI_BANK.length];
    var mEl = document.getElementById('cliMsg');
    if (choice === item.ans) {
      btn.classList.add('is-right');
      cScore++;
      if (mEl) { mEl.style.color = 'var(--secondary)'; mEl.textContent = 'Spot on!'; }
    } else {
      btn.classList.add('is-wrong');
      var rightBtn = document.querySelector('#cliOpts [data-opt="' + item.ans + '"]');
      if (rightBtn) rightBtn.classList.add('is-right');
      if (mEl) { mEl.style.color = 'var(--danger)'; mEl.textContent = 'Correct command: ' + item.ans; }
    }
    var sEl = document.getElementById('cliScore');
    if (sEl) sEl.textContent = 'Score: ' + cScore;
  };
  window.nextCliQ = function () { cIdx++; renderCliQ(); };

  document.addEventListener('DOMContentLoaded', function () {
    renderStages();
    renderPortQ();
    renderPhish();
    renderCliQ();
  });
})();
