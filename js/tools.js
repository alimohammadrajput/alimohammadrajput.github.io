/* AMRajput.sec - Offline CTF Core Engine (window.CTFCore) | UTF-8 */
(function () {
  "use strict";

  var encoder = new TextEncoder();
  var decoder = new TextDecoder("utf-8", { fatal: false });

  function escHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function strToBytes(s) { return encoder.encode(String(s || "")); }
  function bytesToStr(b) { return decoder.decode(b instanceof Uint8Array ? b : new Uint8Array(b)); }
  function bytesToHex(b, sep) {
    var arr = b instanceof Uint8Array ? b : new Uint8Array(b);
    var out = [];
    for (var i = 0; i < arr.length; i++) out.push(arr[i].toString(16).padStart(2, "0"));
    return out.join(sep == null ? "" : sep);
  }
  function hexToBytes(hex) {
    var clean = String(hex || "").replace(/0x/gi, "").replace(/\\x/gi, "").replace(/[^0-9a-fA-F]/g, "");
    if (clean.length % 2 === 1) clean = "0" + clean;
    var out = new Uint8Array(clean.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return out;
  }

  function toast(msg) {
    if (window.AMR && window.AMR.toast) { window.AMR.toast(msg, false); return; }
    var el = document.getElementById("tk-toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(el._t);
    el._t = setTimeout(function () { el.classList.remove("show"); }, 1800);
  }

  function copy(text, label) {
    var t = String(text == null ? "" : text);
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(t).then(function () { toast(label ? "Copied " + label : "Copied!"); })
        .catch(function () { fallbackCopy(t, label); });
    } else fallbackCopy(t, label);
  }
  function fallbackCopy(t, label) {
    var ta = document.createElement("textarea");
    ta.value = t; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); toast(label ? "Copied " + label : "Copied!"); } catch (e) {}
    document.body.removeChild(ta);
  }

  /* ---------- Morse & Bacon Tables ---------- */
  var MORSE = {
    A:".-",B:"-...",C:"-.-.",D:"-..",E:".",F:"..-.",G:"--.",H:"....",I:"..",J:".---",
    K:"-.-",L:".-..",M:"--",N:"-.",O:"---",P:".--.",Q:"--.-",R:".-.",S:"...",T:"-",
    U:"..-",V:"...-",W:".--",X:"-..-",Y:"-.--",Z:"--..",
    0:"-----",1:".----",2:"..---",3:"...--",4:"....-",5:".....",6:"-....",7:"--...",8:"---..",9:"----.",
    "_":"..--.-","-":"-....-","{":"-.--.","}":"-.--.-",".":".-.-.-",",":"--..--","?":"..--..","/":"-..-.",":":"---...",
    " ":"/"
  };
  var MORSE_REV = {};
  Object.keys(MORSE).forEach(function (k) { MORSE_REV[MORSE[k]] = k; });

  var B32_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  var B58_ALPHA = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

  function b64Encode(s) {
    var bytes = strToBytes(s), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function b64Decode(s) {
    var c = String(s || "").trim().replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
    while (c.length % 4) c += "=";
    var bin = atob(c), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return bytesToStr(out);
  }
  function b32Encode(s) {
    var bytes = strToBytes(s), bits = 0, val = 0, out = "";
    for (var i = 0; i < bytes.length; i++) {
      val = (val << 8) | bytes[i]; bits += 8;
      while (bits >= 5) { out += B32_ALPHA[(val >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32_ALPHA[(val << (5 - bits)) & 31];
    while (out.length % 8) out += "=";
    return out;
  }
  function b32Decode(s) {
    var clean = String(s || "").toUpperCase().replace(/[^A-Z2-7]/g, "");
    var bits = 0, val = 0, out = [];
    for (var i = 0; i < clean.length; i++) {
      var idx = B32_ALPHA.indexOf(clean[i]);
      if (idx === -1) continue;
      val = (val << 5) | idx; bits += 5;
      if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
    }
    return bytesToStr(new Uint8Array(out));
  }
  function b58Encode(s) {
    var bytes = strToBytes(s);
    if (!bytes.length) return "";
    var num = 0n;
    for (var i = 0; i < bytes.length; i++) num = (num << 8n) + BigInt(bytes[i]);
    var out = "";
    while (num > 0n) { out = B58_ALPHA[Number(num % 58n)] + out; num /= 58n; }
    for (var j = 0; j < bytes.length && bytes[j] === 0; j++) out = "1" + out;
    return out;
  }
  function b58Decode(s) {
    var str = String(s || "").trim();
    var num = 0n;
    for (var i = 0; i < str.length; i++) {
      var idx = B58_ALPHA.indexOf(str[i]);
      if (idx === -1) throw new Error("Invalid Base58 character");
      num = num * 58n + BigInt(idx);
    }
    var bytes = [];
    while (num > 0n) { bytes.unshift(Number(num & 255n)); num >>= 8n; }
    for (var j = 0; j < str.length && str[j] === "1"; j++) bytes.unshift(0);
    return bytesToStr(new Uint8Array(bytes));
  }

  function rot13(s) {
    return String(s || "").replace(/[a-zA-Z]/g, function (c) {
      var b = c <= "Z" ? 65 : 97;
      return String.fromCharCode(((c.charCodeAt(0) - b + 13) % 26) + b);
    });
  }
  function rot47(s) {
    return String(s || "").replace(/[!-~]/g, function (c) {
      return String.fromCharCode(33 + ((c.charCodeAt(0) - 33 + 47) % 94));
    });
  }
  function atbash(s) {
    return String(s || "").replace(/[a-zA-Z]/g, function (c) {
      if (c <= "Z") return String.fromCharCode(90 - (c.charCodeAt(0) - 65));
      return String.fromCharCode(122 - (c.charCodeAt(0) - 97));
    });
  }
  function caesar(s, shift) {
    var k = ((shift % 26) + 26) % 26;
    return String(s || "").replace(/[a-zA-Z]/g, function (c) {
      var b = c <= "Z" ? 65 : 97;
      return String.fromCharCode(((c.charCodeAt(0) - b + k) % 26) + b);
    });
  }

  var CODECS = [
    { id: "b64", name: "Base64", enc: b64Encode, dec: b64Decode },
    { id: "b64url", name: "Base64URL", enc: function (s) { return b64Encode(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }, dec: b64Decode },
    { id: "b32", name: "Base32", enc: b32Encode, dec: b32Decode },
    { id: "b58", name: "Base58 (BTC)", enc: b58Encode, dec: b58Decode },
    { id: "hex", name: "Hex (spaced)", enc: function (s) { return bytesToHex(strToBytes(s), " "); }, dec: function (s) { return bytesToStr(hexToBytes(s)); } },
    { id: "hexraw", name: "Hex (raw)", enc: function (s) { return bytesToHex(strToBytes(s), ""); }, dec: function (s) { return bytesToStr(hexToBytes(s)); } },
    { id: "bin", name: "Binary (8-bit)", enc: function (s) { return Array.from(strToBytes(s)).map(function (b) { return b.toString(2).padStart(8, "0"); }).join(" "); }, dec: function (s) { var bits = s.replace(/[^01]/g, ""); var out = []; for (var i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.substr(i, 8), 2)); return bytesToStr(new Uint8Array(out)); } },
    { id: "oct", name: "Octal", enc: function (s) { return Array.from(strToBytes(s)).map(function (b) { return b.toString(8).padStart(3, "0"); }).join(" "); }, dec: function (s) { return bytesToStr(new Uint8Array((s.match(/[0-7]{1,3}/g) || []).map(function (x) { return parseInt(x, 8) & 255; }))); } },
    { id: "dec", name: "Decimal ASCII", enc: function (s) { return Array.from(strToBytes(s)).join(" "); }, dec: function (s) { return bytesToStr(new Uint8Array((s.match(/\d{1,3}/g) || []).map(function (x) { return parseInt(x, 10) & 255; }))); } },
    { id: "url", name: "URL Percent", enc: encodeURIComponent, dec: function (s) { return decodeURIComponent(String(s).replace(/\+/g, " ")); } },
    { id: "html", name: "HTML Entities", enc: function (s) { return Array.from(String(s)).map(function (ch) { return "&#" + ch.charCodeAt(0) + ";"; }).join(""); }, dec: function (s) { var el = document.createElement("textarea"); el.innerHTML = String(s); return el.value; } },
    { id: "uni", name: "Unicode \\uXXXX", enc: function (s) { return Array.from(String(s)).map(function (ch) { return "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"); }).join(""); }, dec: function (s) { return String(s).replace(/\\u\{([0-9a-fA-F]+)\}|\\u([0-9a-fA-F]{4})/g, function (_, a, b) { return String.fromCodePoint(parseInt(a || b, 16)); }); } },
    { id: "rot13", name: "ROT13", enc: rot13, dec: rot13 },
    { id: "rot47", name: "ROT47", enc: rot47, dec: rot47 },
    { id: "atbash", name: "Atbash", enc: atbash, dec: atbash },
    { id: "rev", name: "Reverse Text", enc: function (s) { return Array.from(String(s)).reverse().join(""); }, dec: function (s) { return Array.from(String(s)).reverse().join(""); } },
    { id: "morse", name: "Morse Code", enc: function (s) { return String(s).toUpperCase().split("").map(function (c) { return MORSE[c] || c; }).join(" "); }, dec: function (s) { return String(s).trim().split(/\s*\/\s*/).map(function (w) { return w.trim().split(/\s+/).map(function (tok) { return MORSE_REV[tok] || tok; }).join(""); }).join(" "); } },
    { id: "a1z26", name: "A1Z26 (1-26)", enc: function (s) { return String(s).toUpperCase().split("").map(function (c) { var code = c.charCodeAt(0); return (code >= 65 && code <= 90) ? String(code - 64) : c; }).join("-"); }, dec: function (s) { return String(s).replace(/\b(2[0-6]|1\d|[1-9])\b/g, function (m) { return String.fromCharCode(64 + parseInt(m, 10)); }).replace(/-+/g, ""); } },
    { id: "hexesc", name: "\\xNN Escapes", enc: function (s) { return Array.from(strToBytes(s)).map(function (b) { return "\\x" + b.toString(16).padStart(2, "0"); }).join(""); }, dec: function (s) { return bytesToStr(hexToBytes(s)); } }
  ];

  /* ---------- Pure-JS MD5 + CRC32 + WebCrypto SHA ---------- */
  function md5(input) {
    var msg = typeof input === "string" ? strToBytes(input) : input;
    var n = msg.length;
    var bitLen = n * 8;
    var padLen = (((n + 8) >>> 6) + 1) << 6;
    var buf = new Uint8Array(padLen);
    buf.set(msg);
    buf[n] = 0x80;
    var dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, bitLen >>> 0, true);
    dv.setUint32(padLen - 4, Math.floor(bitLen / 0x100000000) >>> 0, true);

    var s = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
             5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
             4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
             6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
    var K = new Uint32Array(64);
    for (var i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
    var a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (var o = 0; o < padLen; o += 64) {
      var M = new Uint32Array(16);
      for (var j = 0; j < 16; j++) M[j] = dv.getUint32(o + j * 4, true);
      var A = a0, B = b0, C = c0, D = d0;
      for (var k = 0; k < 64; k++) {
        var F, g;
        if (k < 16) { F = (B & C) | ((~B) & D); g = k; }
        else if (k < 32) { F = (D & B) | ((~D) & C); g = (5 * k + 1) % 16; }
        else if (k < 48) { F = B ^ C ^ D; g = (3 * k + 5) % 16; }
        else { F = C ^ (B | (~D)); g = (7 * k) % 16; }
        F = (F + A + K[k] + M[g]) >>> 0;
        A = D; D = C; C = B;
        B = (B + ((F << s[k]) | (F >>> (32 - s[k])))) >>> 0;
      }
      a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
    }
    var out = new Uint8Array(16), odv = new DataView(out.buffer);
    odv.setUint32(0, a0, true); odv.setUint32(4, b0, true); odv.setUint32(8, c0, true); odv.setUint32(12, d0, true);
    return bytesToHex(out, "");
  }

  var CRC_TAB = (function () {
    var t = new Uint32Array(256);
    for (var i = 0; i < 256; i++) {
      var c = i;
      for (var j = 0; j < 8; j++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      t[i] = c >>> 0;
    }
    return t;
  })();
  function crc32(input) {
    var bytes = typeof input === "string" ? strToBytes(input) : input;
    var c = 0xffffffff;
    for (var i = 0; i < bytes.length; i++) c = CRC_TAB[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    return ((c ^ 0xffffffff) >>> 0).toString(16).padStart(8, "0");
  }

  async function hashAll(input) {
    var bytes = typeof input === "string" ? strToBytes(input) : input;
    var res = { crc32: crc32(bytes), md5: md5(bytes), sha1: "N/A", sha256: "N/A", sha512: "N/A" };
    if (window.crypto && crypto.subtle) {
      var names = [["sha1", "SHA-1"], ["sha256", "SHA-256"], ["sha512", "SHA-512"]];
      for (var i = 0; i < names.length; i++) {
        try {
          var dig = await crypto.subtle.digest(names[i][1], bytes);
          res[names[i][0]] = bytesToHex(new Uint8Array(dig), "");
        } catch (e) {}
      }
    }
    return res;
  }

  function identifyHash(raw) {
    var h = String(raw || "").trim();
    var hits = [];
    if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(h)) hits.push(["bcrypt", "Hashcat -m 3200"]);
    if (/^\$6\$/.test(h)) hits.push(["SHA-512 crypt (Linux shadow)", "Hashcat -m 1800"]);
    if (/^\$5\$/.test(h)) hits.push(["SHA-256 crypt", "Hashcat -m 7400"]);
    if (/^\$1\$/.test(h)) hits.push(["MD5 crypt", "Hashcat -m 500"]);
    if (/^\$y\$/.test(h)) hits.push(["yescrypt (modern Linux)", "John the Ripper"]);
    if (/^\$argon2/.test(h)) hits.push(["Argon2id/i/d", "Memory-hard KDF"]);
    if (/^[0-9a-f]{32}:[0-9a-f]{32}$/i.test(h)) hits.push(["LM:NTLM pair", "Hashcat -m 1000 (NTLM part)"]);
    if (/^[0-9a-fA-F]{8}$/.test(h)) hits.push(["CRC32 / Adler32", "8 hex chars"]);
    if (/^[0-9a-fA-F]{32}$/.test(h)) hits.push(["MD5 / NTLM / MD4", "Hashcat -m 0 (MD5) / -m 1000 (NTLM)"]);
    if (/^[0-9a-fA-F]{40}$/.test(h)) hits.push(["SHA-1 / MySQL5", "Hashcat -m 100 / -m 300"]);
    if (/^[0-9a-fA-F]{56}$/.test(h)) hits.push(["SHA-224", "Hashcat -m 1300"]);
    if (/^[0-9a-fA-F]{64}$/.test(h)) hits.push(["SHA-256 / BLAKE2s", "Hashcat -m 1400"]);
    if (/^[0-9a-fA-F]{96}$/.test(h)) hits.push(["SHA-384", "Hashcat -m 10800"]);
    if (/^[0-9a-fA-F]{128}$/.test(h)) hits.push(["SHA-512 / Whirlpool", "Hashcat -m 1700"]);
    if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(h)) hits.push(["JWT Token (not a hash)", "Use Module 10 JWT Inspector"]);
    return hits;
  }

  /* ---------- English Scoring & Entropy ---------- */
  var FREQ = { e:12.7,t:9.1,a:8.2,o:7.5,i:7.0,n:6.7,s:6.3,h:6.1,r:6.0,d:4.3,l:4.0,c:2.8,u:2.8,m:2.4,w:2.4,f:2.2,g:2.0,y:2.0,p:1.9,b:1.5,v:1.0,k:0.8,j:0.15,x:0.15,q:0.1,z:0.07 };
  function englishScore(str) {
    if (!str) return -999;
    var s = 0, n = Math.min(str.length, 4000);
    for (var i = 0; i < n; i++) {
      var c = str.charCodeAt(i);
      if (c === 32 || c === 10 || c === 9) s += 4.2;
      else if (c >= 97 && c <= 122) s += (FREQ[str[i]] || 0.2) * 0.45 + 1.5;
      else if (c >= 65 && c <= 90) s += (FREQ[str[i].toLowerCase()] || 0.2) * 0.35 + 1.0;
      else if (c >= 48 && c <= 57) s += 0.9;
      else if (c >= 33 && c <= 126) s += 0.4;
      else s -= 12;
    }
    return s / Math.max(1, n);
  }
  function shannonEntropy(bytes) {
    var arr = bytes instanceof Uint8Array ? bytes : strToBytes(bytes);
    if (!arr.length) return 0;
    var cnt = new Uint32Array(256);
    for (var i = 0; i < arr.length; i++) cnt[arr[i]]++;
    var ent = 0;
    for (var j = 0; j < 256; j++) {
      if (!cnt[j]) continue;
      var p = cnt[j] / arr.length;
      ent -= p * Math.log2(p);
    }
    return ent;
  }

  /* ---------- Magic Bytes Database ---------- */
  var MAGIC = [
    ["PNG Image", [0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A]],
    ["JPEG Image", [0xFF,0xD8,0xFF]],
    ["GIF Image", [0x47,0x49,0x46,0x38]],
    ["PDF Document", [0x25,0x50,0x44,0x46,0x2D]],
    ["ZIP / DOCX / APK / JAR", [0x50,0x4B,0x03,0x04]],
    ["ELF Executable", [0x7F,0x45,0x4C,0x46]],
    ["PE / Windows EXE / DLL", [0x4D,0x5A]],
    ["GZIP Archive", [0x1F,0x8B]],
    ["BZIP2 Archive", [0x42,0x5A,0x68]],
    ["XZ Archive", [0xFD,0x37,0x7A,0x58,0x5A,0x00]],
    ["7-Zip Archive", [0x37,0x7A,0xBC,0xAF,0x27,0x1C]],
    ["RAR Archive", [0x52,0x61,0x72,0x21,0x1A,0x07]],
    ["SQLite 3 Database", [0x53,0x51,0x4C,0x69,0x74,0x65,0x20,0x66]],
    ["PCAP Capture (LE)", [0xD4,0xC3,0xB2,0xA1]],
    ["PCAP Capture (BE)", [0xA1,0xB2,0xC3,0xD4]],
    ["PCAPNG Capture", [0x0A,0x0D,0x0D,0x0A]],
    ["RIFF (WAV / AVI / WEBP)", [0x52,0x49,0x46,0x46]],
    ["MP3 Audio (ID3)", [0x49,0x44,0x33]],
    ["WebAssembly (WASM)", [0x00,0x61,0x73,0x6D]],
    ["BMP Image", [0x42,0x4D]],
    ["OGG Container", [0x4F,0x67,0x67,0x53]]
  ];
  function detectMagicBytes(bytes) {
    var hits = [];
    for (var i = 0; i < MAGIC.length; i++) {
      var sig = MAGIC[i][1], ok = true;
      if (bytes.length < sig.length) continue;
      for (var j = 0; j < sig.length; j++) if (bytes[j] !== sig[j]) { ok = false; break; }
      if (ok) hits.push(MAGIC[i][0]);
    }
    return hits;
  }

  /* ---------- BigInt Math (Mini-RSA) ---------- */
  function modPow(base, exp, mod) {
    if (mod === 1n) return 0n;
    var r = 1n, b = ((base % mod) + mod) % mod, e = exp;
    while (e > 0n) {
      if (e & 1n) r = (r * b) % mod;
      e >>= 1n; b = (b * b) % mod;
    }
    return r;
  }
  function gcd(a, b) { a = a < 0n ? -a : a; b = b < 0n ? -b : b; while (b) { var t = a % b; a = b; b = t; } return a; }
  function modInv(a, m) {
    if (m <= 0n) throw new Error("Modulus must be positive"); var m0 = m, x0 = 0n, x1 = 1n, aa = ((a % m) + m) % m; if (m > 1n && aa === 0n) throw new Error("No modular inverse");
    if (m === 1n) return 0n;
    while (aa > 1n) {
      if (m === 0n) throw new Error("No modular inverse");
      var q = aa / m, t = m; m = aa % m; aa = t;
      t = x0; x0 = x1 - q * x0; x1 = t;
    }
    if (x1 < 0n) x1 += m0;
    return x1;
  }
  function intSqrt(n) {
    if (n < 0n) throw new Error("Negative sqrt");
    if (n < 2n) return n;
    var x = n, y = (x + 1n) >> 1n;
    while (y < x) { x = y; y = (x + n / x) >> 1n; }
    return x;
  }
  function bigIntToText(n) {
    if (n <= 0n) return "";
    var h = n.toString(16);
    if (h.length % 2) h = "0" + h;
    return bytesToStr(hexToBytes(h));
  }

  /* ---------- Cyclic Pattern (De Bruijn 3-set) ---------- */
  var A1 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", A2 = "abcdefghijklmnopqrstuvwxyz", A3 = "0123456789";
  function cyclic(len) {
    var out = "";
    outer: for (var i = 0; i < A1.length; i++) {
      for (var j = 0; j < A2.length; j++) {
        for (var k = 0; k < A3.length; k++) {
          out += A1[i] + A2[j] + A3[k];
          if (out.length >= len) break outer;
        }
      }
    }
    return out.slice(0, len);
  }
  function cyclicFind(q) {
    var pat = cyclic(20280), s = String(q || "").trim();
    if (/^0x[0-9a-f]+$/i.test(s)) {
      var h = s.slice(2); if (h.length % 2) h = "0" + h;
      var bytes = hexToBytes(h);
      var ascii = Array.from(bytes).map(function (b) { return String.fromCharCode(b); }).join("");
      var rev = Array.from(bytes).reverse().map(function (b) { return String.fromCharCode(b); }).join("");
      return { be: pat.indexOf(ascii), le: pat.indexOf(rev), ascii: ascii, rev: rev };
    }
    return { exact: pat.indexOf(s) };
  }

  /* ---------- Vigenere / RailFence / Affine ---------- */
  function vigenere(text, key, decrypt) {
    var k = String(key || "").toUpperCase().replace(/[^A-Z]/g, "");
    if (!k) return text;
    var ki = 0;
    return String(text || "").replace(/[a-zA-Z]/g, function (c) {
      var base = c <= "Z" ? 65 : 97;
      var s = k.charCodeAt(ki % k.length) - 65; ki++;
      if (decrypt) s = -s;
      return String.fromCharCode(((c.charCodeAt(0) - base + s + 26) % 26) + base);
    });
  }
  function railFenceDecode(ct, rails) {
    var n = ct.length, r = Math.max(2, Math.min(20, parseInt(rails, 10) || 3));
    if (!n) return "";
    var pattern = [], row = 0, dir = 1;
    for (var i = 0; i < n; i++) {
      pattern.push(row);
      if (row === 0) dir = 1; else if (row === r - 1) dir = -1;
      row += dir;
    }
    var counts = new Array(r).fill(0);
    pattern.forEach(function (p) { counts[p]++; });
    var buckets = [], idx = 0;
    for (var rr = 0; rr < r; rr++) { buckets.push(ct.slice(idx, idx + counts[rr]).split("")); idx += counts[rr]; }
    return pattern.map(function (p) { return buckets[p].shift() || ""; }).join("");
  }

  /* ---------- IPv4 CIDR helper ---------- */
  function calcCidr(raw) {
    var s = String(raw || "").trim();
    var parts = s.split("/");
    var ip = parts[0].trim();
    if (parts.length > 2) return null; var prefix = parts.length === 2 ? (/^\d+$/.test(parts[1].trim()) ? parseInt(parts[1].trim(), 10) : NaN) : 24;
    var oct = ip.split(".");
    if (oct.length !== 4 || oct.some(function (o) { return !/^\d+$/.test(o) || +o > 255; }) || isNaN(prefix) || prefix < 0 || prefix > 32) {
      return null;
    }
    var ipInt = (((+oct[0] << 24) | (+oct[1] << 16) | (+oct[2] << 8) | (+oct[3])) >>> 0);
    var mask = prefix === 0 ? 0 : ((0xFFFFFFFF << (32 - prefix)) >>> 0);
    var wild = (~mask) >>> 0;
    var net = (ipInt & mask) >>> 0;
    var bcast = (net | wild) >>> 0;
    var total = Math.pow(2, 32 - prefix);
    var usable = prefix >= 31 ? total : Math.max(0, total - 2);
    function ipS(x) { return [(x>>>24)&255,(x>>>16)&255,(x>>>8)&255,x&255].join("."); }
    return {
      network: ipS(net) + "/" + prefix,
      mask: ipS(mask),
      wildcard: ipS(wild),
      broadcast: ipS(bcast),
      first: ipS(prefix >= 31 ? net : (net + 1) >>> 0),
      last: ipS(prefix >= 31 ? bcast : (bcast - 1) >>> 0),
      usable: usable,
      total: total,
      ipClass: +oct[0] < 128 ? "A" : (+oct[0] < 192 ? "B" : (+oct[0] < 224 ? "C" : "D/E"))
    };
  }

  /* ---------- Fallback simple magic decode ---------- */
  function magicDecode(input) {
    if (window.MagicV3 && window.MagicV3.runMagicSearch) {
      return window.MagicV3.runMagicSearch(input, { maxDepth: 36, beamWidth: 24 });
    }
    return Promise.resolve([]);
  }

  window.CTFCore = {
    escHtml: escHtml, strToBytes: strToBytes, bytesToStr: bytesToStr,
    bytesToHex: bytesToHex, hexToBytes: hexToBytes,
    toast: toast, copy: copy, CODECS: CODECS,
    b64Encode: b64Encode, b64Decode: b64Decode, b32Encode: b32Encode, b32Decode: b32Decode,
    b58Encode: b58Encode, b58Decode: b58Decode,
    rot13: rot13, rot47: rot47, atbash: atbash, caesar: caesar,
    vigenere: vigenere, railFenceDecode: railFenceDecode,
    md5: md5, crc32: crc32, hashAll: hashAll, identifyHash: identifyHash,
    englishScore: englishScore, shannonEntropy: shannonEntropy,
    detectMagicBytes: detectMagicBytes,
    modPow: modPow, gcd: gcd, modInv: modInv, intSqrt: intSqrt, bigIntToText: bigIntToText,
    cyclic: cyclic, cyclicFind: cyclicFind, calcCidr: calcCidr,
    magicDecode: magicDecode
  };
})();
