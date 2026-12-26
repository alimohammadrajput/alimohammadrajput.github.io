/* AMRajput.sec - Magic Auto-Decoder v3.2 (36-Layer Beam + Lookahead, 24+ Formats, Gzip/Deflate, JWT) */
(function () {
  "use strict";

  var KNOWN_PREFIXES = "flag|ctf|amrajput|blackstroke|pcc|picoctf|htb|thm|hhctf|dpch|secleaf|bucis|e33|cte|sekai|corctf|dice|bi0s|csaw";
  var KNOWN_FLAG_RE = new RegExp("\\b(?:" + KNOWN_PREFIXES + ")\\{[^{}\\r\\n]{2,140}\\}", "i");
  var GENERIC_FLAG_RE = /\b[A-Za-z][A-Za-z0-9_]{2,20}\{[^{}\r\n]{4,140}\}/;
  var B32_A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  var B45_A = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
  var B58_A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  var B62_A = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  var RFC_B85_A = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
  var Z85_A = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";
  var B91_A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\"";

  var MORSE_R = {
    ".-":"A","-...":"B","-.-.":"C","-..":"D",".":"E","..-.":"F","--.":"G","....":"H","..":"I",".---":"J",
    "-.-":"K",".-..":"L","--":"M","-.":"N","---":"O",".--.":"P","--.-":"Q",".-.":"R","...":"S","-":"T",
    "..-":"U","...-":"V",".--":"W","-..-":"X","-.--":"Y","--..":"Z",
    "-----":"0",".----":"1","..---":"2","...--":"3","....-":"4",".....":"5","-....":"6","--...":"7","---..":"8","----.":"9",
    "..--.-":"_","-....-":"-",".-.--":"{","-.--.-":"}","-..-.":"/",".-.-.-":".","--..--":",","---...":":"
  };

  var utf8Dec = new TextDecoder("utf-8", { fatal: false });
  var utf8Enc = new TextEncoder();

  function esc(s) {
    return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }
  function visCtrl(s) {
    return String(s).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, function (c) {
      return "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0");
    });
  }
  function printableRatio(s) {
    if (!s || !s.length) return 0;
    var ok = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if ((c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13) ok++;
    }
    return ok / s.length;
  }
  function bytesToAscii(bytes) {
    var s = utf8Dec.decode(bytes);
    if (s.indexOf("\uFFFD") !== -1) {
      var raw = "";
      for (var i = 0; i < bytes.length; i++) raw += String.fromCharCode(bytes[i]);
      return { text: raw, bytes: bytes, utf8Clean: false };
    }
    return { text: s, bytes: bytes, utf8Clean: true };
  }
  function isFlagHit(s, customRe) {
    if (customRe && customRe.test(s)) return true;
    return KNOWN_FLAG_RE.test(s) || GENERIC_FLAG_RE.test(s);
  }
  function looksEncoded(s) {
    var t = s.trim();
    if (t.length < 4) return false;
    if (/^[A-Za-z0-9+/_-]{8,}={0,2}$/.test(t)) return true;
    if (/^[0-9a-fA-F\s:]{8,}$/.test(t) && t.replace(/\s|:/g, "").length % 2 === 0) return true;
    if (/^[01\s]{16,}$/.test(t)) return true;
    if (/^[A-Z2-7=\s]{8,}$/.test(t)) return true;
    if (/%[0-9a-fA-F]{2}/.test(t)) return true;
    if (/&#x?[0-9a-fA-F]+;/.test(t)) return true;
    if (/\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}/.test(t)) return true;
    if (/^[\.\-\s/]{6,}$/.test(t)) return true;
    if (/^<~[\s\S]+~>$/.test(t)) return true;
    if (/[\u200B-\u200D\uFEFF]/.test(t)) return true;
    if (/^[+\-<>.,\[\]\s]{12,}$/.test(t) && t.indexOf("[") !== -1) return true;
    if (/^(?:[1-9]|1\d|2[0-6])(?:[\s,-]+(?:[1-9]|1\d|2[0-6])){3,}$/.test(t)) return true;
    return false;
  }
  function scoreText(s, customRe) {
    var pr = printableRatio(s);
    if (pr < 0.72) return -50 + pr * 20;
    var base = window.CTFCore ? window.CTFCore.englishScore(s) : pr * 5;
    if (customRe && customRe.test(s)) base += 1000;
    else if (KNOWN_FLAG_RE.test(s)) base += 900;
    else if (GENERIC_FLAG_RE.test(s)) base += 320;
    if (looksEncoded(s)) base += 6;
    if (/^\s*[\{\[]/.test(s) && /[\}\]]\s*$/.test(s)) base += 28;
    return base + pr * 8;
  }

  /* ---------- Decoders ---------- */
  function dBase64(s) {
    var t = s.trim();
    if (t.length < 4 || /[^A-Za-z0-9+/=_\-\s]/.test(t)) return null;
    var clean = t.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    if (clean.length % 4 === 1) return null;
    while (clean.length % 4) clean += "=";
    try {
      var bin = atob(clean);
      var bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return bytesToAscii(bytes);
    } catch (e) { return null; }
  }
  function dBase32(s) {
    var t = s.trim().toUpperCase().replace(/\s+/g, "");
    if (t.length < 8 || /[^A-Z2-7=]/.test(t)) return null;
    var clean = t.replace(/=+$/, "");
    var bits = 0, val = 0, out = [];
    for (var i = 0; i < clean.length; i++) {
      var idx = B32_A.indexOf(clean[i]); if (idx === -1) return null;
      val = (val << 5) | idx; bits += 5;
      if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
    }
    return out.length ? bytesToAscii(new Uint8Array(out)) : null;
  }
  function dBase45(s) {
    var t = s.trim();
    if (t.length < 3 || t.length % 3 === 1) return null;
    var out = [];
    for (var i = 0; i < t.length; i += 3) {
      var a = B45_A.indexOf(t[i]), b = B45_A.indexOf(t[i+1]);
      if (a < 0 || b < 0) return null;
      if (i + 2 < t.length) {
        var c = B45_A.indexOf(t[i+2]); if (c < 0) return null;
        var x = a + b * 45 + c * 2025; if (x > 65535) return null;
        out.push(x >>> 8, x & 255);
      } else {
        var y = a + b * 45; if (y > 255) return null;
        out.push(y);
      }
    }
    return out.length ? bytesToAscii(new Uint8Array(out)) : null;
  }
  function dBaseN(s, alpha, minLen) {
    var t = s.trim();
    if (t.length < minLen) return null;
    var base = BigInt(alpha.length), num = 0n;
    for (var i = 0; i < t.length; i++) {
      var idx = alpha.indexOf(t[i]); if (idx === -1) return null;
      num = num * base + BigInt(idx);
    }
    var bytes = [];
    while (num > 0n) { bytes.unshift(Number(num & 255n)); num >>= 8n; }
    for (var j = 0; j < t.length && t[j] === alpha[0]; j++) bytes.unshift(0);
    return bytes.length ? bytesToAscii(new Uint8Array(bytes)) : null;
  }
  function dAscii85(s) {
    var t = s.trim();
    if (/^<~[\s\S]*~>$/.test(t)) t = t.slice(2, -2);
    t = t.replace(/\s+/g, "").replace(/z/g, "!!!!!");
    if (t.length < 5 || /[^\x21-\x75]/.test(t)) return null;
    var out = [], i = 0;
    while (i < t.length) {
      var chunk = t.slice(i, i + 5), pad = 5 - chunk.length;
      if (pad) chunk += "u".repeat(pad);
      var val = 0;
      for (var j = 0; j < 5; j++) val = val * 85 + (chunk.charCodeAt(j) - 33);
      if (val > 0xFFFFFFFF) return null;
      var arr = [(val>>>24)&255,(val>>>16)&255,(val>>>8)&255,val&255];
      for (var k = 0; k < 4 - pad; k++) out.push(arr[k]);
      i += 5;
    }
    return out.length ? bytesToAscii(new Uint8Array(out)) : null;
  }
  function dBase85Alpha(s, alpha) {
    var t = s.trim().replace(/\s+/g, "");
    if (t.length < 5 || t.length % 5 !== 0) return null;
    var out = [];
    for (var i = 0; i < t.length; i += 5) {
      var val = 0;
      for (var j = 0; j < 5; j++) {
        var idx = alpha.indexOf(t[i+j]); if (idx < 0) return null;
        val = val * 85 + idx;
      }
      if (val > 0xFFFFFFFF) return null;
      out.push((val>>>24)&255,(val>>>16)&255,(val>>>8)&255,val&255);
    }
    return out.length ? bytesToAscii(new Uint8Array(out)) : null;
  }
  function dBase91(s) {
    var t = s.trim();
    if (t.length < 4) return null;
    var v = -1, b = 0, n = 0, out = [];
    for (var i = 0; i < t.length; i++) {
      var c = B91_A.indexOf(t[i]); if (c < 0) return null;
      if (v < 0) v = c;
      else {
        v += c * 91; b |= v << n;
        n += (v & 8191) > 88 ? 13 : 14;
        do { out.push(b & 255); b >>= 8; n -= 8; } while (n > 7);
        v = -1;
      }
    }
    if (v + 1) out.push((b | (v << n)) & 255);
    return out.length ? bytesToAscii(new Uint8Array(out)) : null;
  }
  function dHex(s) {
    var t = s.trim().replace(/0x/gi, "").replace(/\\x/gi, "");
    if (!/^[0-9a-fA-F\s:,-]+$/.test(t)) return null;
    var clean = t.replace(/[\s:,-]+/g, "");
    if (clean.length < 4 || clean.length % 2 !== 0) return null;
    var out = new Uint8Array(clean.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return bytesToAscii(out);
  }
  function dBinary(s) {
    var t = s.trim();
    if (!/^[01\s]+$/.test(t)) return null;
    var clean = t.replace(/\s+/g, "");
    if (clean.length < 16 || clean.length % 8 !== 0) return null;
    var out = new Uint8Array(clean.length / 8);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 8, 8), 2);
    return bytesToAscii(out);
  }
  function dOctal(s) {
    var t = s.trim();
    if (!/^[0-7]{2,3}(?:[\s,]+[0-7]{2,3}){2,}$/.test(t)) return null;
    var toks = t.split(/[\s,]+/), out = [];
    for (var i = 0; i < toks.length; i++) {
      var v = parseInt(toks[i], 8); if (v > 255) return null;
      out.push(v);
    }
    return bytesToAscii(new Uint8Array(out));
  }
  function dDecimal(s) {
    var t = s.trim();
    if (!/^\d{1,3}(?:[\s,]+\d{1,3}){3,}$/.test(t)) return null;
    var toks = t.split(/[\s,]+/), out = [];
    for (var i = 0; i < toks.length; i++) {
      var v = parseInt(toks[i], 10); if (v < 0 || v > 255) return null;
      out.push(v);
    }
    return bytesToAscii(new Uint8Array(out));
  }
  function dUrl(s) {
    if (!/%[0-9a-fA-F]{2}/.test(s)) return null;
    try {
      var out = decodeURIComponent(s.replace(/\+/g, " "));
      return out !== s ? { text: out } : null;
    } catch (e) { return null; }
  }
  function dHtml(s) {
    if (!/&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]{2,8});/.test(s)) return null;
    var el = document.createElement("textarea"); el.innerHTML = s;
    return el.value !== s ? { text: el.value } : null;
  }
  function dUnicode(s) {
    if (!/\\u\{[0-9a-fA-F]+\}|\\u[0-9a-fA-F]{4}/.test(s)) return null;
    var out = s.replace(/\\u\{([0-9a-fA-F]+)\}|\\u([0-9a-fA-F]{4})/g, function (_, a, b) {
      return String.fromCodePoint(parseInt(a || b, 16));
    });
    return out !== s ? { text: out } : null;
  }
  function dMorse(s) {
    var t = s.trim();
    if (!/^[\.\-\s/]+$/.test(t) || t.indexOf(".") === -1 && t.indexOf("-") === -1) return null;
    var words = t.split(/\s*\/\s*/), hits = 0, total = 0;
    var out = words.map(function (w) {
      return w.trim().split(/\s+/).map(function (tok) {
        if (!tok) return "";
        total++; if (MORSE_R[tok]) { hits++; return MORSE_R[tok]; }
        return "?";
      }).join("");
    }).join(" ");
    return (total >= 3 && hits / total >= 0.7) ? { text: out } : null;
  }
  function dBacon(s) {
    var t = s.trim().replace(/\s+/g, "").toUpperCase();
    if (!/^[AB]{20,}$/.test(t) || t.length % 5 !== 0) return null;
    var out = "";
    for (var i = 0; i < t.length; i += 5) {
      var val = 0;
      for (var j = 0; j < 5; j++) val = (val << 1) | (t[i+j] === "B" ? 1 : 0);
      if (val > 25) return null;
      out += String.fromCharCode(65 + val);
    }
    return { text: out };
  }
  function dA1Z26(s) {
    var t = s.trim();
    if (!/^(?:[1-9]|1\d|2[0-6])(?:[\s,-]+(?:[1-9]|1\d|2[0-6])){3,}$/.test(t)) return null;
    var out = t.split(/[\s,-]+/).map(function (n) { return String.fromCharCode(64 + parseInt(n, 10)); }).join("");
    return { text: out };
  }
  function dZeroWidth(s) {
    if (!/[\u200B\u200C\u200D\uFEFF]/.test(s)) return null;
    var bits = "";
    for (var i = 0; i < s.length; i++) {
      var ch = s[i];
      if (ch === "\u200B") bits += "0";
      else if (ch === "\u200C") bits += "1";
    }
    if (bits.length < 16 || bits.length % 8 !== 0) return null;
    var out = new Uint8Array(bits.length / 8);
    for (var j = 0; j < out.length; j++) out[j] = parseInt(bits.substr(j * 8, 8), 2);
    return bytesToAscii(out);
  }
  function dBrainfuck(s) {
    var code = s.replace(/[^+\-<>\[\].,]/g, "");
    if (code.length < 12 || code.indexOf(".") === -1) return null;
    var jumps = {}, st = [];
    for (var i = 0; i < code.length; i++) {
      if (code[i] === "[") st.push(i);
      else if (code[i] === "]") { if (!st.length) return null; var j = st.pop(); jumps[j] = i; jumps[i] = j; }
    }
    if (st.length) return null;
    var mem = new Uint8Array(1024), ptr = 0, ip = 0, steps = 0, out = "";
    while (ip < code.length && steps < 250000 && out.length < 2000) {
      var c = code[ip];
      if (c === ">") ptr = (ptr + 1) & 1023;
      else if (c === "<") ptr = (ptr + 1023) & 1023;
      else if (c === "+") mem[ptr] = (mem[ptr] + 1) & 255;
      else if (c === "-") mem[ptr] = (mem[ptr] + 255) & 255;
      else if (c === ".") out += String.fromCharCode(mem[ptr]);
      else if (c === "[" && mem[ptr] === 0) ip = jumps[ip];
      else if (c === "]" && mem[ptr] !== 0) ip = jumps[ip];
      ip++; steps++;
    }
    return out.length >= 2 ? { text: out } : null;
  }

  function rot13(s) { return s.replace(/[a-zA-Z]/g, function (c) { var b = c <= "Z" ? 65 : 97; return String.fromCharCode(((c.charCodeAt(0) - b + 13) % 26) + b); }); }
  function rot47(s) { return s.replace(/[!-~]/g, function (c) { return String.fromCharCode(33 + ((c.charCodeAt(0) - 33 + 47) % 94)); }); }
  function atbash(s) { return s.replace(/[a-zA-Z]/g, function (c) { return c <= "Z" ? String.fromCharCode(90 - (c.charCodeAt(0) - 65)) : String.fromCharCode(122 - (c.charCodeAt(0) - 97)); }); }
  function rev(s) { return Array.from(s).reverse().join(""); }
  function caesar(s, k) { return s.replace(/[a-zA-Z]/g, function (c) { var b = c <= "Z" ? 65 : 97; return String.fromCharCode(((c.charCodeAt(0) - b + k) % 26) + b); }); }

  async function tryDecompress(bytes) {
    if (typeof DecompressionStream === "undefined" || !bytes || bytes.length < 4) return [];
    var jobs = [];
    if (bytes[0] === 0x1F && bytes[1] === 0x8B) jobs.push(["Gzip", "gzip"]);
    if (bytes[0] === 0x78 && (bytes[1] === 0x9C || bytes[1] === 0xDA || bytes[1] === 0x01)) jobs.push(["Zlib/Deflate", "deflate"]);
    var out = [];
    for (var i = 0; i < jobs.length; i++) {
      try {
        var ds = new DecompressionStream(jobs[i][1]);
        var w = ds.writable.getWriter();
        w.write(bytes); w.close();
        var buf = await new Response(ds.readable).arrayBuffer();
        var u8 = new Uint8Array(buf);
        if (u8.length) out.push({ label: jobs[i][0], text: utf8Dec.decode(u8), bytes: u8 });
      } catch (e) {}
    }
    return out;
  }

  function detectJwt(s) {
    var t = s.trim();
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(t)) return null;
    var p = t.split(".");
    var h = dBase64(p[0]), b = dBase64(p[1]);
    if (!h || !b) return null;
    try {
      return { header: JSON.parse(h.text), payload: JSON.parse(b.text), sig: p[2] || "(unsigned)" };
    } catch (e) { return null; }
  }

  function singleByteHexXorCheck(s, customRe) {
    var h = dHex(s);
    if (!h || !h.bytes || h.bytes.length < 6 || h.bytes.length > 512) return null;
    var best = null;
    for (var k = 1; k < 256; k++) {
      var out = "";
      for (var i = 0; i < h.bytes.length; i++) out += String.fromCharCode(h.bytes[i] ^ k);
      if (isFlagHit(out, customRe)) return { label: "Hex XOR (0x" + k.toString(16).padStart(2, "0") + ")", text: out, hit: true };
      var sc = scoreText(out, customRe);
      if (printableRatio(out) > 0.94 && (!best || sc > best.sc)) best = { sc: sc, label: "Hex XOR (0x" + k.toString(16).padStart(2, "0") + ")", text: out };
    }
    return (best && best.sc > 10.5) ? best : null;
  }

  async function expandNode(node, opts, customRe) {
    var s = node.text;
    var cands = [];
    function push(label, res, rawBytes) {
      if (!res || typeof res.text !== "string") return;
      var txt = res.text;
      if (!txt.length || txt === s || txt.length > 60000) return;
      var pr = printableRatio(txt);
      if (pr < 0.65 && !rawBytes) return;
      cands.push({ label: label, text: txt, bytes: res.bytes || rawBytes || null });
    }

    push("Base64", dBase64(s), true);
    push("Base32", dBase32(s), true);
    push("Base45", dBase45(s));
    push("Base58", dBaseN(s, B58_A, 6));
    if (opts.intensive) push("Base62", dBaseN(s, B62_A, 8));
    push("Ascii85", dAscii85(s));
    push("RFC1924-B85", dBase85Alpha(s, RFC_B85_A));
    push("Z85", dBase85Alpha(s, Z85_A));
    push("Base91", dBase91(s));
    push("Hex", dHex(s), true);
    push("Binary", dBinary(s), true);
    push("Octal", dOctal(s));
    push("Decimal", dDecimal(s));
    push("URL", dUrl(s));
    push("HTML Entities", dHtml(s));
    push("Unicode Esc", dUnicode(s));
    push("Morse", dMorse(s));
    push("Baconian", dBacon(s));
    push("A1Z26", dA1Z26(s));
    push("Zero-Width", dZeroWidth(s));
    push("Brainfuck", dBrainfuck(s));

    // Decompress gzip/deflate results right away when Base64 or Hex produced compressed bytes
    for (var i = 0; i < cands.length; i++) {
      if (cands[i].bytes && (cands[i].label === "Base64" || cands[i].label === "Hex")) {
        var infs = await tryDecompress(cands[i].bytes);
        infs.forEach(function (inf) {
          cands.push({ label: cands[i].label + " → " + inf.label, text: inf.text, bytes: inf.bytes });
        });
      }
    }

    // Classical & symmetric transforms (prevent immediate reverse+reverse loops)
    var lastStep = node.chain.length ? node.chain[node.chain.length - 1] : "";
    if (/[a-zA-Z]/.test(s)) {
      if (lastStep !== "ROT13") push("ROT13", { text: rot13(s) });
      if (lastStep !== "Atbash") push("Atbash", { text: atbash(s) });
      if (opts.intensive) {
        for (var k = 1; k <= 25; k++) {
          if (k === 13) continue;
          var cs = caesar(s, k);
          if (isFlagHit(cs, customRe) || (window.CTFCore && window.CTFCore.englishScore(cs) > 4.2)) {
            push("Caesar +" + k, { text: cs });
          }
        }
      }
    }
    if (lastStep !== "ROT47" && /[!-~]/.test(s)) {
      var r47 = rot47(s);
      if (isFlagHit(r47, customRe) || looksEncoded(r47) || scoreText(r47, customRe) > scoreText(s, customRe) + 1.2) {
        push("ROT47", { text: r47 });
      }
    }
    if (lastStep !== "Reverse" && s.length >= 6 && s.length <= 4000) {
      var rv = rev(s);
      if (isFlagHit(rv, customRe) || looksEncoded(rv)) push("Reverse", { text: rv });
      // Combo lookahead: Reverse + Base64 / ROT13
      var rvb64 = dBase64(rv);
      if (rvb64 && printableRatio(rvb64.text) > 0.78) push("Reverse → Base64", rvb64);
      var rvr13 = rot13(rv);
      if (isFlagHit(rvr13, customRe)) push("Reverse → ROT13", { text: rvr13 });
    }
    var xorHit = singleByteHexXorCheck(s, customRe);
    if (xorHit) push(xorHit.label, { text: xorHit.text });

    return cands;
  }

  async function runMagicSearch(input, opts) {
    opts = opts || {};
    var maxDepth = Math.max(1, Math.min(36, parseInt(opts.maxDepth, 10) || 36));
    var beamWidth = Math.max(4, Math.min(120, parseInt(opts.beamWidth, 10) || 24));
    var stopRef = opts.stopRef || { stopped: false };
    var customRe = null;
    if (opts.flagPrefix && opts.flagPrefix.trim()) {
      try { customRe = new RegExp(opts.flagPrefix.trim(), "i"); } catch (e) {}
    }

    var start = String(input || "");
    if (!start.trim()) return [];
    var seen = new Set([start]);
    var beam = [{ text: start, chain: [], score: scoreText(start, customRe), hit: isFlagHit(start, customRe), jwt: detectJwt(start) }];
    var best = [];

    for (var depth = 1; depth <= maxDepth; depth++) {
      if (stopRef.stopped) break;
      if (opts.onProgress) opts.onProgress(depth, maxDepth, best.length);
      var next = [];
      for (var i = 0; i < beam.length; i++) {
        if (stopRef.stopped) break;
        var node = beam[i];
        var cands = await expandNode(node, opts, customRe);
        for (var j = 0; j < cands.length; j++) {
          var c = cands[j];
          var key = c.text.slice(0, 600);
          if (seen.has(key)) continue;
          seen.add(key);
          var chain = node.chain.concat(c.label);
          var hit = isFlagHit(c.text, customRe);
          var jwt = detectJwt(c.text);
          var sc = scoreText(c.text, customRe) + (jwt ? 400 : 0) - depth * 0.15;
          var rec = { text: c.text, chain: chain, depth: depth, score: sc, hit: hit, jwt: jwt, pr: printableRatio(c.text) };
          if (rec.pr >= 0.72 || hit || jwt) {
            best.push(rec);
            next.push(rec);
          }
        }
      }
      if (!next.length) break;
      next.sort(function (a, b) { return b.score - a.score; });
      beam = next.slice(0, beamWidth);
      await new Promise(function (r) { setTimeout(r, 0); });
    }

    best.sort(function (a, b) {
      if (a.hit !== b.hit) return a.hit ? -1 : 1;
      if (b.score !== a.score) return b.score - a.score;
      return b.depth - a.depth;
    });
    // Also surface direct JWT if input itself was a JWT
    var topJwt = detectJwt(start);
    if (topJwt) {
      best.unshift({
        text: "HEADER:\n" + JSON.stringify(topJwt.header, null, 2) + "\n\nPAYLOAD:\n" + JSON.stringify(topJwt.payload, null, 2) + "\n\nSIG:\n" + topJwt.sig,
        chain: ["JWT Decode"],
        depth: 1,
        score: 9999,
        hit: false,
        jwt: topJwt,
        pr: 1
      });
    }
    return best.slice(0, 18);
  }

  function makeDemoChain() {
    // 10-layer nested demo ending in AMRajput{m4g1c_36_l4y3r_d3c0d3d!}
    var flag = "AMRajput{m4g1c_36_l4y3r_d3c0d3d!}";
    var s = flag;
    s = rot13(s);                                                         // 1
    s = btoa(s);                                                          // 2
    s = Array.from(utf8Enc.encode(s)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join(""); // 3
    s = rev(s);                                                           // 4
    s = encodeURIComponent(s);                                            // 5
    s = btoa(s);                                                          // 6
    s = rot47(s);                                                         // 7
    s = btoa(s);                                                          // 8
    s = Array.from(utf8Enc.encode(s)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join(" "); // 9
    s = btoa(s);                                                          // 10
    return s;
  }

  function mount(container) {
    if (!container) return;
    container.innerHTML =
      '<div class="mv3-root">' +
        '<div>' +
          '<h2>01. 36-Layer Magic Auto-Decoder</h2>' +
          '<p class="tk-sub">Beam + lookahead solver across 24+ formats (Base64/32/45/58/62/85/RFC1924/Z85/91, Hex, Binary, Octal, Decimal, URL, HTML, Unicode, Morse, Baconian, A1Z26, Zero-Width, Brainfuck, ROT13/47, Atbash, Caesar, Reverse, Hex-XOR, Gzip/Deflate &amp; JWT). 100% offline.</p>' +
        '</div>' +
        '<textarea id="mv3-in" class="mv3-textarea" placeholder="Paste any encoded CTF blob (up to 36 layers deep)... Auto-solves on paste!"></textarea>' +
        '<div class="mv3-opts">' +
          '<label>Max Layers (1–36)<input id="mv3-depth" type="number" class="tk-input" min="1" max="36" value="36" /></label>' +
          '<label>Beam Width (4–120)<input id="mv3-beam" type="number" class="tk-input" min="4" max="120" value="24" /></label>' +
          '<label>Custom Flag Regex<input id="mv3-prefix" type="text" class="tk-input" placeholder="e.g. MYCTF\\{.+\\}" /></label>' +
          '<label class="mv3-check"><input id="mv3-int" type="checkbox" /> Intensive (Base62 + Caesar 1–25)</label>' +
          '<label class="mv3-check"><input id="mv3-auto" type="checkbox" checked /> Auto-solve on paste</label>' +
        '</div>' +
        '<div class="mv3-controls">' +
          '<button type="button" id="mv3-go" class="tk-btn tk-btn-primary">Auto-Decode</button>' +
          '<button type="button" id="mv3-stop" class="tk-btn" disabled>Stop</button>' +
          '<button type="button" id="mv3-demo" class="tk-btn">Load 10-Layer Demo</button>' +
          '<button type="button" id="mv3-copy-top" class="tk-btn">Copy Top Output</button>' +
          '<button type="button" id="mv3-clear" class="tk-btn">Clear</button>' +
        '</div>' +
        '<div id="mv3-status" class="mv3-status"></div>' +
        '<div id="mv3-results" class="stack-gap"></div>' +
      '</div>';

    var inEl = container.querySelector("#mv3-in");
    var goBtn = container.querySelector("#mv3-go");
    var stopBtn = container.querySelector("#mv3-stop");
    var statusEl = container.querySelector("#mv3-status");
    var resEl = container.querySelector("#mv3-results");
    var topOut = "";
    var stopRef = { stopped: false };

    function setStatus(msg, cls) {
      statusEl.className = "mv3-status show" + (cls ? " " + cls : "");
      statusEl.textContent = msg;
    }

    async function solve() {
      var raw = inEl.value;
      if (!raw.trim()) { setStatus("Paste an encoded string first.", "warn"); return; }
      stopRef = { stopped: false };
      goBtn.disabled = true; stopBtn.disabled = false;
      resEl.innerHTML = ""; topOut = "";
      setStatus("Scanning layers...", "");
      var t0 = performance.now();
      var results = await runMagicSearch(raw, {
        maxDepth: container.querySelector("#mv3-depth").value,
        beamWidth: container.querySelector("#mv3-beam").value,
        flagPrefix: container.querySelector("#mv3-prefix").value,
        intensive: container.querySelector("#mv3-int").checked,
        stopRef: stopRef,
        onProgress: function (d, maxD, found) {
          setStatus("Searching layer " + d + " / " + maxD + " · " + found + " candidates found…", "");
        }
      });
      var ms = Math.round(performance.now() - t0);
      goBtn.disabled = false; stopBtn.disabled = true;

      if (!results.length) {
        setStatus("No readable decoding path found (" + ms + " ms). Try toggling Intensive mode or checking single-byte XOR (Module 05).", "warn");
        return;
      }
      topOut = results[0].text;
      var hits = results.filter(function (r) { return r.hit; }).length;
      setStatus(
        (hits ? "FLAG HIT! " : "Done · ") + results.length + " candidate(s) ranked in " + ms + " ms" + (stopRef.stopped ? " (stopped early)" : "") + ".",
        hits ? "hit" : ""
      );

      resEl.innerHTML = results.map(function (r, idx) {
        var badge = r.hit ? '<span class="mv3-badge flag">FLAG HIT</span>'
          : (r.jwt ? '<span class="mv3-badge jwt">JWT</span>' : '<span class="mv3-badge plain">TEXT</span>');
        var steps = r.chain.map(function (st) { return '<span class="mv3-step">' + esc(st) + '</span>'; }).join('<span class="mv3-arrow">→</span>');
        var note = /\\x[0-9a-f]{2}/.test(visCtrl(r.text)) ? '<div class="mv3-note">⚠ Contains escaped non-printable control bytes.</div>' : '';
        return '<div class="mv3-card' + (r.hit ? ' flag' : '') + '">' +
          '<div class="mv3-card-head">' +
            '<div class="mv3-card-title">#' + (idx + 1) + ' ' + badge + ' <span class="mv3-badge depth">' + r.depth + ' layer(s)</span></div>' +
            '<div class="mv3-card-actions">' +
              '<button type="button" class="tk-btn" data-mv-rev="' + idx + '">Reverse ⇄</button>' +
              '<button type="button" class="tk-btn" data-mv-again="' + idx + '">Decode Again ↻</button>' +
              '<button type="button" class="tk-btn" data-mv-copy="' + idx + '">Copy</button>' +
            '</div>' +
          '</div>' +
          '<div class="mv3-chain">' + steps + '</div>' +
          '<pre class="mv3-output" id="mv3-out-' + idx + '">' + esc(visCtrl(r.text)) + '</pre>' +
          note +
        '</div>';
      }).join("");

      resEl.querySelectorAll("[data-mv-copy]").forEach(function (b) {
        b.addEventListener("click", function () {
          var r = results[+b.getAttribute("data-mv-copy")];
          if (r && window.CTFCore) window.CTFCore.copy(r.text, "decoded output");
        });
      });
      resEl.querySelectorAll("[data-mv-rev]").forEach(function (b) {
        b.addEventListener("click", function () {
          var idx = +b.getAttribute("data-mv-rev");
          results[idx].text = rev(results[idx].text);
          var pre = container.querySelector("#mv3-out-" + idx);
          if (pre) pre.textContent = visCtrl(results[idx].text);
        });
      });
      resEl.querySelectorAll("[data-mv-again]").forEach(function (b) {
        b.addEventListener("click", function () {
          var r = results[+b.getAttribute("data-mv-again")];
          if (r) { inEl.value = r.text; solve(); }
        });
      });
    }

    goBtn.addEventListener("click", solve);
    stopBtn.addEventListener("click", function () { stopRef.stopped = true; stopBtn.disabled = true; });
    container.querySelector("#mv3-demo").addEventListener("click", function () { inEl.value = makeDemoChain(); solve(); });
    container.querySelector("#mv3-copy-top").addEventListener("click", function () {
      if (topOut && window.CTFCore) window.CTFCore.copy(topOut, "top output");
      else setStatus("No output to copy yet.", "warn");
    });
    container.querySelector("#mv3-clear").addEventListener("click", function () {
      inEl.value = ""; resEl.innerHTML = ""; topOut = ""; statusEl.className = "mv3-status";
    });
    inEl.addEventListener("paste", function () {
      if (!container.querySelector("#mv3-auto").checked) return;
      setTimeout(solve, 80);
    });
  }

  window.MagicV3 = {
    mount: mount,
    runMagicSearch: runMagicSearch,
    makeDemoChain: makeDemoChain,
    KNOWN_FLAG_RE: KNOWN_FLAG_RE
  };
})();
