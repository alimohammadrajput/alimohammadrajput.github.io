/* AMRajput.sec - CTF Toolkit Client-Side Gate */
(function () {
  var AUTH_KEY = 'amrajput_ctf_auth';
  var EXPECTED = '1909aff9bf263a9b';

  function mix32(s, seed, mult) {
    var h = seed >>> 0;
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, mult) >>> 0;
    }
    return ('00000000' + h.toString(16)).slice(-8);
  }

  function computeDigest(id, pass) {
    var pair = id + ':' + pass;
    return mix32(pair, 2166136261, 16777619) + mix32(pair, 1540483477, 668265261);
  }

  window.isToolkitUnlocked = function () {
    try { return sessionStorage.getItem(AUTH_KEY) === '1'; }
    catch (e) { return false; }
  };

  window.lockToolkit = function () {
    try { sessionStorage.removeItem(AUTH_KEY); } catch (e) {}
    window.location.replace('login.html');
  };

  window.handleToolkitLogin = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    var idEl = document.getElementById('loginId');
    var pwEl = document.getElementById('loginPass');
    var errEl = document.getElementById('loginErr');
    var id = idEl ? idEl.value.trim() : '';
    var pw = pwEl ? pwEl.value : '';

    if (computeDigest(id, pw) === EXPECTED) {
      try { sessionStorage.setItem(AUTH_KEY, '1'); } catch (ex) {}
      window.location.replace('tools.html');
      return false;
    }

    if (errEl) {
      errEl.style.display = 'block';
      errEl.textContent = 'Invalid ID or password. Access denied.';
    }
    if (pwEl) {
      pwEl.value = '';
      pwEl.focus();
    }
    return false;
  };

  window.toggleLoginPw = function (btn) {
    var pwEl = document.getElementById('loginPass');
    if (!pwEl) return;
    if (pwEl.type === 'password') {
      pwEl.type = 'text';
      if (btn) btn.textContent = 'Hide';
    } else {
      pwEl.type = 'password';
      if (btn) btn.textContent = 'Show';
    }
  };

  window.addEventListener('pageshow', function (ev) {
    var onTools = /(?:^|\/)tools\.html$/i.test(window.location.pathname || '');
    if ((ev.persisted || onTools) && (document.getElementById('amrajput-auth-guard') || onTools)) {
      if (!window.isToolkitUnlocked()) {
        document.documentElement.style.visibility = 'hidden';
        window.location.replace('login.html');
      }
    }
  });

  document.addEventListener('DOMContentLoaded', function () {
    if (document.getElementById('loginForm') && window.isToolkitUnlocked()) {
      window.location.replace('tools.html');
    }
  });
})();
