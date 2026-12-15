// Hash identifier. Recognises password hash and digest formats by their structure (prefix, length,
// alphabet, parameters), names the likely algorithm(s) with the hashcat mode, and says whether the
// format is an acceptable way to store passwords, judged against the OWASP Password Storage Cheat
// Sheet. Runs entirely in the browser: nothing is sent anywhere or stored, and output is rendered
// with textContent only.

const HASHID = (() => {
  const MAX_IN = 1024 * 1024;
  const MAX_LINES = 10000;
  class HashError extends Error {}

  // Storage verdicts, worst first.
  const VERDICT = {
    unsuitable: { rank: 0, sev: "critical", text: "unsuitable for passwords" },
    weak: { rank: 1, sev: "high", text: "weak" },
    dated: { rank: 2, sev: "medium", text: "dated or under-tuned" },
    ok: { rank: 3, sev: "low", text: "acceptable" },
    good: { rank: 4, sev: "none", text: "good" },
    na: { rank: 5, sev: "none", text: "not a password hash" },
  };

  const ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  const fmtN = (n) => n.toLocaleString("en-US");
  const c = (name, mode, verdict, note, extra = {}) => ({ name, mode, verdict, note, ...extra });

  // Well-known digests of the empty string: a hash that matches one of these stores an empty password.
  const EMPTY = {
    d41d8cd98f00b204e9800998ecf8427e: "MD5", "31d6cfe0d16ae931b73c59d7e0c089c0": "NTLM", aad3b435b51404eeaad3b435b51404ee: "LM",
    da39a3ee5e6b4b0d3255bfef95601890afd80709: "SHA-1", e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855: "SHA-256",
    cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e: "SHA-512",
  };

  const FAST = "A fast, unsalted digest: a GPU tries billions of guesses per second, and identical passwords give identical hashes, so one cracked hash cracks them all. Never acceptable for passwords; migrate to Argon2id, scrypt, bcrypt or PBKDF2.";
  const SALTED_FAST = "A salted fast digest. The salt stops precomputed tables and makes equal passwords look different, but each guess still costs one hash, so GPUs crack most real passwords quickly.";

  // Prefixed and structured formats. Each test returns candidates or null.
  const RULES = [
    [/^\$2[abxy]?\$(\d{2})\$[./A-Za-z0-9]{53}$/, (m) => {
      const cost = +m[1];
      return [c("bcrypt", "3200", cost < 10 ? "dated" : "good", `Cost factor ${cost} (2^${cost} rounds). ${cost < 10 ? "OWASP recommends at least 10; raise it on the next login." : "At or above the OWASP minimum of 10."} bcrypt only uses the first 72 bytes of the password.`, { params: `cost ${cost}` })];
    }],
    [/^\$argon2(id|i|d)\$(?:v=(\d+)\$)?m=(\d+),t=(\d+),p=(\d+)\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/, (m) => {
      const [, v, , mem, t, p] = m;
      const strong = +mem >= 19456 && +t >= 2 || +mem >= 12288 && +t >= 3 || +mem >= 9216 && +t >= 4 || +mem >= 7168 && +t >= 5 || +mem >= 47104;
      const verdict = v !== "id" ? "ok" : strong ? "good" : "dated";
      return [c(`Argon2${v}`, "34000", verdict, `${fmtN(+mem)} KiB memory, ${t} iteration(s), parallelism ${p}. ${strong ? "Meets an OWASP configuration (e.g. 19 MiB and 2 iterations)." : "Below the OWASP minimum configurations (e.g. 19 MiB with 2 iterations, or 46 MiB with 1)."}${v !== "id" ? " OWASP recommends the id variant." : ""}`, { params: `m=${mem} KiB, t=${t}, p=${p}` })];
    }],
    [/^\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]*\$[./A-Za-z0-9]{43}$/, () => [c("yescrypt", "36100", "good", "The default in current Debian, Ubuntu and Fedora /etc/shadow. Memory-hard, with the cost encoded in the parameter field.")]],
    [/^\$gy\$/, () => [c("gost-yescrypt", "36200", "good", "yescrypt with a GOST R 34.11-2012 wrapper (ALT Linux).")]],
    [/^\$7\$[./A-Za-z0-9]{11,}\$[./A-Za-z0-9]{43}$/, (m, s) => {
      const n = ITOA64.indexOf(s[3]);
      return [c("scrypt (crypt $7$)", "36300", n >= 17 ? "good" : "dated", `N = 2^${n}. OWASP recommends at least N = 2^17 with r = 8, p = 1.`, { params: `N=2^${n}` })];
    }],
    [/^SCRYPT:(\d+):(\d+):(\d+):[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/, (m) => [c("scrypt", "8900", +m[1] >= 131072 ? "good" : "dated", `N = ${fmtN(+m[1])}, r = ${m[2]}, p = ${m[3]}. OWASP recommends N = 2^17 (131,072), r = 8, p = 1.`, { params: `N=${m[1]}, r=${m[2]}, p=${m[3]}` })]],
    [/^\$6\$(?:rounds=(\d+)\$)?[^$]{0,16}\$[./A-Za-z0-9]{86}$/, (m) => {
      const r = m[1] ? +m[1] : 5000;
      return [c("sha512crypt", "1800", r >= 100000 ? "ok" : "dated", `${fmtN(r)} rounds${m[1] ? "" : " (the default)"}. Not memory-hard, and the default is cheap for GPUs. Prefer yescrypt (the current Linux default) or Argon2id.`, { params: `rounds ${r}` })];
    }],
    [/^\$5\$(?:rounds=(\d+)\$)?[^$]{0,16}\$[./A-Za-z0-9]{43}$/, (m) => {
      const r = m[1] ? +m[1] : 5000;
      return [c("sha256crypt", "7400", r >= 100000 ? "ok" : "dated", `${fmtN(r)} rounds${m[1] ? "" : " (the default)"}. Not memory-hard, and the default is cheap for GPUs.`, { params: `rounds ${r}` })];
    }],
    [/^\$1\$[^$]{0,8}\$[./A-Za-z0-9]{22}$/, () => [c("md5crypt", "500", "weak", "1,000 MD5 iterations with a salt (1994). Too fast for today's GPUs; Cisco IOS type 5 passwords use the same format.")]],
    [/^\$apr1\$[^$]{0,8}\$[./A-Za-z0-9]{22}$/, () => [c("Apache apr1 (MD5)", "1600", "weak", "Apache's md5crypt variant, the htpasswd default for years. Use htpasswd -B (bcrypt).")]],
    [/^\$sha1\$(\d+)\$/, (m) => [c("sha1crypt (NetBSD)", "40038", "dated", `${fmtN(+m[1])} iterations of HMAC-SHA1.`, { oldMode: "15100" })]],
    [/^\$sm3\$/, () => [c("sm3crypt", "35100", "dated", "SM3-based crypt, the sha256crypt design with the Chinese SM3 hash.")]],
    [/^\$[PH]\$([./A-Za-z0-9])[./A-Za-z0-9]{8}[./A-Za-z0-9]{22}$/, (m) => {
      const n = ITOA64.indexOf(m[1]);
      return [c("phpass (WordPress, phpBB)", "400", "weak", `2^${n} iterations of MD5. WordPress used this until 6.8 (2025), which moved to bcrypt.`, { params: `2^${n} iterations` })];
    }],
    [/^\$S\$([./A-Za-z0-9])[./A-Za-z0-9]{8}[./A-Za-z0-9]{43}$/, (m) => [c("Drupal 7 (SHA-512)", "40020", "dated", `phpass design with SHA-512, 2^${ITOA64.indexOf(m[1])} iterations.`, { oldMode: "7900" })]],
    [/^pbkdf2_sha256\$(\d+)\$[^$]+\$[A-Za-z0-9+/=]{44}$/, (m) => [c("Django PBKDF2-SHA256", "40022", +m[1] >= 600000 ? "good" : "dated", `${fmtN(+m[1])} iterations. OWASP recommends 600,000 for PBKDF2-HMAC-SHA256; Django raises its default with each release and rehashes on login.`, { oldMode: "10000", params: `${m[1]} iterations` })]],
    [/^pbkdf2_sha1\$(\d+)\$/, (m) => [c("Django PBKDF2-SHA1", null, +m[1] >= 1300000 ? "ok" : "dated", `${fmtN(+m[1])} iterations. OWASP recommends 1,300,000 for PBKDF2-HMAC-SHA1.`)]],
    [/^sha1\$[^$]*\$[0-9a-f]{40}$/, () => [c("Django salted SHA-1 (legacy)", "124", "weak", SALTED_FAST)]],
    [/^md5\$[^$]*\$[0-9a-f]{32}$/, () => [c("Django salted MD5 (legacy)", null, "weak", SALTED_FAST)]],
    [/^bcrypt(_sha256)?\$\$2/, () => [c("Django bcrypt", null, "good", "bcrypt as stored by Django.")]],
    [/^argon2\$argon2/, () => [c("Django Argon2", null, "good", "Argon2 as stored by Django; parameters follow in the string.")]],
    [/^(sha1|sha256|sha512|md5):(\d+):[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/, (m) => {
      const map = { sha1: ["PBKDF2-HMAC-SHA1", "40032", "12000", 1300000], sha256: ["PBKDF2-HMAC-SHA256", "40024", "10900", 600000], sha512: ["PBKDF2-HMAC-SHA512", "40034", "12100", 210000], md5: ["PBKDF2-HMAC-MD5", "40031", "11900", Infinity] };
      const [name, mode, old, rec] = map[m[1]];
      return [c(name, mode, +m[2] >= rec ? "good" : "dated", `${fmtN(+m[2])} iterations.${rec !== Infinity ? ` OWASP recommends ${fmtN(rec)} for ${name}.` : " MD5 isn't recommended at any iteration count."}`, { oldMode: old, params: `${m[2]} iterations` })];
    }],
    [/^\{PKCS5S2\}[A-Za-z0-9+/]{64}$/, () => [c("Atlassian PBKDF2-HMAC-SHA1", "40033", "dated", "10,000 iterations of PBKDF2-HMAC-SHA1 (Confluence, Jira, Crowd), far below today's recommendation.", { oldMode: "12001" })]],
    [/^\{SSHA512\}[A-Za-z0-9+/=]+$/i, () => [c("LDAP {SSHA512}", "1711", "weak", SALTED_FAST)]],
    [/^\{SSHA256\}[A-Za-z0-9+/=]+$/i, () => [c("LDAP {SSHA256}", "1411", "weak", SALTED_FAST)]],
    [/^\{SSHA\}[A-Za-z0-9+/=]+$/i, () => [c("LDAP {SSHA} (salted SHA-1)", "111", "weak", SALTED_FAST)]],
    [/^\{SHA\}[A-Za-z0-9+/=]{28}$/i, () => [c("LDAP {SHA} (SHA-1)", "101", "unsuitable", FAST)]],
    [/^\{(S?MD5)\}[A-Za-z0-9+/=]+$/i, (m) => [c(`LDAP {${m[1].toUpperCase()}}`, null, m[1].length === 4 ? "weak" : "unsuitable", m[1].length === 4 ? SALTED_FAST : FAST)]],
    [/^\{(CRYPT)\}(.+)$/i, (m, s, id) => id(m[2]).map((x) => ({ ...x, name: `LDAP {CRYPT} → ${x.name}` }))],
    [/^\{(PBKDF2[-_]SHA\d+|ARGON2|BCRYPT)\}/i, (m) => [c(`LDAP {${m[1].toUpperCase()}}`, m[1].toUpperCase() === "PBKDF2_SHA256" ? "40025" : null, "ok", "A key-derivation scheme as stored by 389-DS / OpenLDAP modules.")]],
    [/^\$9\$[./A-Za-z0-9]{14}\$[./A-Za-z0-9]{43}$/, () => [c("Cisco IOS type 9 (scrypt)", "9300", "good", "The type Cisco recommends for enable secrets.")]],
    [/^\$8\$[./A-Za-z0-9]{14}\$[./A-Za-z0-9]{43}$/, () => [c("Cisco IOS type 8 (PBKDF2-SHA256)", "40021", "ok", "20,000 iterations of PBKDF2-SHA256. Type 9 (scrypt) is preferred.", { oldMode: "9200" })]],
    [/^\*[0-9A-F]{40}$/i, () => [c("MySQL 4.1+ (mysql_native_password)", "300", "unsuitable", "SHA-1 of SHA-1, unsalted. The plugin is deprecated in MySQL 8 and removed in 9; use caching_sha2_password.")]],
    [/^\$A\$\d{3}\$/, () => [c("MySQL caching_sha2_password", "7401", "dated", "sha256crypt-based, with 5,000 rounds by default.")]],
    [/^md5[0-9a-f]{32}$/, () => [c("PostgreSQL MD5 (md5 + MD5(password + username))", "12", "weak", "Salted only with the user name. Deprecated since PostgreSQL 14 in favour of SCRAM-SHA-256; hashcat expects hash:username.")]],
    [/^SCRAM-SHA-256\$(\d+):[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/, (m) => [c("PostgreSQL SCRAM-SHA-256", "40055", +m[1] >= 4096 ? "ok" : "dated", `${fmtN(+m[1])} PBKDF2 iterations (4,096 is the PostgreSQL default). Better than md5, but the default is low by today's standards.`, { oldMode: "28600" })]],
    [/^0x0200[0-9A-F]{8}[0-9A-F]{128}$/i, () => [c("MSSQL 2012+ (salted SHA-512)", "1731", "weak", SALTED_FAST)]],
    [/^0x0100[0-9A-F]{8}[0-9A-F]{40}$/i, () => [c("MSSQL 2005/2008 (salted SHA-1)", "132", "weak", SALTED_FAST)]],
    [/^0x0100[0-9A-F]{8}[0-9A-F]{80}$/i, () => [c("MSSQL 2000 (salted SHA-1, plus an uppercase copy)", "131", "unsuitable", "Contains a hash of the upper-cased password, which makes cracking far easier.")]],
    [/^\$BLAKE2\$[0-9a-f]{128}$/, () => [c("BLAKE2b-512", "600", "unsuitable", FAST)]],
    [/^\$BLAKE2\$[0-9a-f]{64}$/, () => [c("BLAKE2s-256", "31000", "unsuitable", FAST), c("BLAKE2b-256", "34800", "unsuitable", FAST)]],
    [/^[./0-9A-Za-z]{13}$/, (m, s) => (/^[0-9a-f]+$/i.test(s) ? null : [c("DES crypt (traditional Unix)", "1500", "unsuitable", "Only the first 8 characters of the password count, and the 12-bit salt is tiny. Broken since the 1990s.")])],
    [/^_[./0-9A-Za-z]{19}$/, () => [c("BSDi extended DES crypt", "12400", "unsuitable", "DES-based, from the 1990s.")]],
  ];

  // Raw hex digests by length. The first candidate is the most common one in practice.
  const HEX = {
    8: [c("CRC32", "11500", "na", "A checksum, not a hash: trivially reversible to some input, never used for passwords.")],
    16: [c("MySQL 3.x (OLD_PASSWORD)", "200", "unsuitable", "A non-cryptographic scramble. Removed from MySQL 5.7."), c("LM (one half)", "3000", "unsuitable", "Each 7-character half of an LM hash is attacked separately.")],
    32: [c("MD5", "0", "unsuitable", FAST), c("NTLM (NT hash)", "1000", "unsuitable", "MD4 of the UTF-16 password, unsalted. In Windows it's also a credential in itself (pass-the-hash), so a dumped NT hash is as sensitive as the password."), c("MD4", "900", "unsuitable", FAST), c("LM", "3000", "unsuitable", "Upper-cased, split into two 7-character DES halves. Disabled by default since Windows Vista.")],
    40: [c("SHA-1", "100", "unsuitable", FAST), c("RIPEMD-160", "6000", "unsuitable", FAST), c("MySQL 4.1+ without the leading *", "300", "unsuitable", "SHA-1 of SHA-1.")],
    56: [c("SHA-224", "1300", "unsuitable", FAST), c("SHA3-224", "17300", "unsuitable", FAST)],
    64: [c("SHA-256", "1400", "unsuitable", FAST), c("SHA3-256", "17400", "unsuitable", FAST), c("Keccak-256", "17800", "unsuitable", FAST), c("Streebog-256", "11700", "unsuitable", FAST), c("BLAKE2s-256 or BLAKE2b-256", "31000", "unsuitable", `${FAST} hashcat expects the $BLAKE2$ prefix (mode 31000 for BLAKE2s, 34800 for BLAKE2b).`)],
    96: [c("SHA-384", "10800", "unsuitable", FAST), c("SHA3-384", "17500", "unsuitable", FAST)],
    128: [c("SHA-512", "1700", "unsuitable", FAST), c("SHA3-512", "17600", "unsuitable", FAST), c("BLAKE2b-512", "600", "unsuitable", `${FAST} hashcat expects the $BLAKE2$ prefix.`), c("Whirlpool", "6100", "unsuitable", FAST), c("Keccak-512", "18000", "unsuitable", FAST), c("Streebog-512", "11800", "unsuitable", FAST)],
  };
  // Raw digests that were base64-encoded instead of hex.
  const B64 = { 24: ["MD5 or NTLM", 16], 28: ["SHA-1", 20], 44: ["SHA-256", 32], 64: ["SHA-384", 48], 88: ["SHA-512", 64] };

  function identify(s) {
    for (const [re, fn] of RULES) {
      const m = re.exec(s);
      if (m) { const r = fn(m, s, identify); if (r && r.length) return r; }
    }
    if (/^[0-9a-f]+$/i.test(s) && HEX[s.length]) {
      const list = HEX[s.length].map((x) => ({ ...x }));
      const e = EMPTY[s.toLowerCase()];
      if (e) {
        const i = list.findIndex((x) => x.name.startsWith(e));
        if (i > 0) list.unshift(list.splice(i, 1)[0]);
        list[0] = { ...list[0], empty: true };
      }
      return list;
    }
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(s) && B64[s.length] && /[g-zG-Z+/=]/.test(s)) {
      const [name] = B64[s.length];
      return [c(`${name}, base64-encoded`, null, "unsuitable", `${FAST} Convert to hex before using it with a cracking tool.`)];
    }
    return [];
  }

  function parseLine(raw) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return null;
    let m;
    // pwdump / secretsdump: user:rid:LM:NT:::
    if ((m = /^([^:]*):(\d+):([0-9a-f]{32}):([0-9a-f]{32}):/i.exec(line))) {
      const out = [];
      const lm = m[3].toLowerCase();
      if (lm !== "aad3b435b51404eeaad3b435b51404ee") out.push({ user: m[1], hash: m[3], context: "pwdump LM", candidates: [HEX[32][3]] });
      const nt = { ...HEX[32][1] };
      if (m[4].toLowerCase() === "31d6cfe0d16ae931b73c59d7e0c089c0") nt.empty = true;
      out.push({ user: m[1], hash: m[4], context: lm === "aad3b435b51404eeaad3b435b51404ee" ? "pwdump NT (LM disabled)" : "pwdump NT", candidates: [nt] });
      return out;
    }
    // /etc/shadow: user:hash:lastchg:...
    if ((m = /^([^:\s]+):([^:]*):(\d*):(\d*):(\d*):/.exec(line))) {
      const h = m[2];
      if (!h || /^[!*]/.test(h)) return [{ user: m[1], hash: h || "(empty)", context: "shadow", locked: true, candidates: [] }];
      return [{ user: m[1], hash: h, context: "shadow", candidates: identify(h) }];
    }
    const whole = identify(line);
    if (whole.length) return [{ user: null, hash: line, candidates: whole }];
    const i = line.indexOf(":");
    if (i > 0) {
      const a = line.slice(0, i), b = line.slice(i + 1);
      const asHash = identify(b);
      if (asHash.length) return [{ user: a, hash: b, candidates: asHash }];
      const first = identify(a);
      if (first.length && /^[0-9a-f]+$/i.test(a)) {
        return [{ user: null, hash: a, salt: b, candidates: first.filter((x) => x.verdict !== "na").map((x) => ({ ...x, name: `${x.name} with salt (hash:salt)`, mode: null, verdict: "weak", note: `${SALTED_FAST} The order of salt and password decides the exact mode (e.g. md5($pass.$salt) or md5($salt.$pass)).` })) }];
      }
    }
    return [{ user: null, hash: line, candidates: [] }];
  }

  function analyze(text) {
    const s = String(text);
    if (!s.trim()) return null;
    if (s.length > MAX_IN) throw new HashError("That's more than 1 MiB. Paste a sample of the hashes, not the whole dump.");
    const lines = s.split(/\r?\n/);
    if (lines.length > MAX_LINES) throw new HashError(`More than ${fmtN(MAX_LINES)} lines. A sample is enough to identify the format.`);
    const rows = [];
    for (const [n, l] of lines.entries()) {
      const r = parseLine(l);
      if (r) for (const x of r) rows.push({ ...x, line: n + 1 });
    }
    if (!rows.length) return null;
    // Group by best candidate.
    const groups = new Map();
    const seen = new Map();
    for (const r of rows) {
      const key = r.locked ? "locked" : r.candidates.length ? r.candidates[0].name : "unknown";
      if (!groups.has(key)) groups.set(key, { key, rows: [], candidates: r.candidates, locked: !!r.locked });
      groups.get(key).rows.push(r);
      if (!r.locked && r.candidates.length) {
        const h = r.hash.toLowerCase();
        seen.set(h, (seen.get(h) || 0) + 1);
      }
    }
    const dupes = [...seen.values()].filter((v) => v > 1);
    const list = [...groups.values()].sort((a, b) => (a.locked || a.key === "unknown" ? 9 : VERDICT[a.candidates[0].verdict].rank) - (b.locked || b.key === "unknown" ? 9 : VERDICT[b.candidates[0].verdict].rank) || b.rows.length - a.rows.length);
    return {
      rows, groups: list,
      empty: rows.filter((r) => r.candidates[0] && r.candidates[0].empty).length,
      dupes: { distinct: dupes.length, total: dupes.reduce((a, b) => a + b, 0) },
    };
  }

  return { analyze, identify, parseLine, VERDICT, HashError };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = HASHID;

if (typeof document !== "undefined" && document.getElementById("hashid")) {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const input = $("hashid-input");
  const status = $("hashid-status");
  const out = $("hashid-out");
  let timer = 0;

  // Every hash below is of the word "password" (generated with OpenSSL, libxcrypt, argon2 and Python), so the example holds nothing real.
  const EXAMPLE = [
    "5f4dcc3b5aa765d61d8327deb882cf99",
    "alice:$2b$12$VazJTbIPNKO.8wTQzUbavOggPFlQuergO9QJVNzBI6ampDMBXwYzG",
    "bob:$y$j9T$sFEf4M.hhWEF2FnF.G0iz1$zVhsqQAXEiowI17s8fiz3i3QfY9OPrnv1kC1PMrlcJ8:20000:0:99999:7:::",
    "carol:$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/",
    "Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::",
    "pbkdf2_sha256$870000$saltsaltsalt$1k/uGqoLWWfesGu0Ry2rW1QrLt2i/kAW3HN6+fP3s38=",
    "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0$r8aHA5ipzgCBZ+GG4nmVxw6T30JorwMePu+jz30BBMc",
    "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19",
    "dave:!:20000:0:99999:7:::",
  ].join("\n");

  const short = (h) => (h.length > 48 ? `${h.slice(0, 44)}…` : h);
  const modeText = (x) => (x.mode ? `${x.mode}${x.oldMode ? ` (was ${x.oldMode})` : ""}` : "—");

  function render() {
    let r;
    try {
      r = HASHID.analyze(input.value);
    } catch (e) {
      if (!(e instanceof HASHID.HashError)) throw e;
      out.hidden = true;
      status.textContent = e.message;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    input.removeAttribute("aria-invalid");
    status.textContent = "";
    if (!r) { out.hidden = true; return; }
    out.hidden = false;
    const known = r.rows.filter((x) => x.candidates.length).length;
    $("hashid-summary").textContent = [`${r.rows.length} hash${r.rows.length === 1 ? "" : "es"}`, `${known} recognised`, `${r.groups.length} group${r.groups.length === 1 ? "" : "s"}`].join(" · ");

    const notes = [];
    if (r.empty) notes.push(el("li", { className: "finding" }, el("span", { className: "sev sev--high", textContent: "high" }), el("div", {}, el("b", { textContent: `${r.empty} empty password${r.empty === 1 ? "" : "s"}` }), el("p", { textContent: "These are the well-known hashes of an empty string. The accounts have no password at all." }))));
    if (r.dupes.distinct) notes.push(el("li", { className: "finding" }, el("span", { className: "sev sev--medium", textContent: "medium" }), el("div", {}, el("b", { textContent: `${r.dupes.total} hashes share ${r.dupes.distinct} value${r.dupes.distinct === 1 ? "" : "s"}` }), el("p", { textContent: "Identical hashes mean identical passwords, which an unsalted format reveals to anyone holding the file. With a salted format, duplicates usually mean the same hash was copied." }))));
    $("hashid-notes").replaceChildren(...notes);
    $("hashid-notes").hidden = !notes.length;

    $("hashid-groups").replaceChildren(...r.groups.map((g) => {
      const head = g.locked ? "Locked or disabled accounts" : g.key === "unknown" ? "Not recognised" : g.candidates[0].name;
      const kids = [el("h2", { className: "tool-title", textContent: `${head} · ${g.rows.length}` })];
      if (g.locked) kids.push(el("p", { className: "tool-hint", textContent: "A shadow entry starting with ! or * holds no usable hash: the password is locked or was never set." }));
      else if (g.key === "unknown") kids.push(el("p", { className: "tool-hint", textContent: "No known structure. It may be encrypted rather than hashed, encoded differently, truncated, or a format this page doesn't know." }));
      else {
        const best = g.candidates[0];
        const v = HASHID.VERDICT[best.verdict];
        kids.push(el("ol", { className: "findings" }, el("li", { className: "finding" },
          el("span", { className: `sev sev--${v.sev}`, textContent: v.text.split(" ")[0] }),
          el("div", {}, el("b", { textContent: `${best.name}: ${v.text}` }), el("p", { textContent: best.note })))));
        kids.push(el("div", { className: "scope-table-wrap" }, el("table", { className: "data-table hashid-table" },
          el("thead", {}, el("tr", {}, el("th", { scope: "col", textContent: "candidate" }), el("th", { scope: "col", textContent: "storage" }), el("th", { scope: "col", textContent: "hashcat -m" }))),
          el("tbody", {}, ...g.candidates.map((x) => el("tr", {}, el("td", { textContent: x.name }), el("td", { textContent: HASHID.VERDICT[x.verdict].text }), el("td", { textContent: modeText(x) })))))));
        if (g.candidates.length > 1) kids.push(el("p", { className: "tool-hint", textContent: "The format alone can't tell these apart; they're ordered by how common they are. Where the hash came from (a Windows dump, a web app's database, a config file) usually settles it." }));
      }
      const sample = g.rows.slice(0, 50).map((x) => el("tr", {},
        el("td", { textContent: String(x.line) }),
        el("td", { textContent: [x.user, short(x.hash)].filter((y) => y !== null && y !== undefined).join(" : ") }),
        el("td", { textContent: [x.context, x.candidates[0] && x.candidates[0].params, x.candidates[0] && x.candidates[0].empty ? "empty password" : null, x.salt !== undefined ? "salted" : null].filter(Boolean).join(" · ") })));
      kids.push(el("details", { className: "har-doc" }, el("summary", { textContent: `lines (${g.rows.length > 50 ? "first 50 of " : ""}${g.rows.length})` }),
        el("div", { className: "scope-table-wrap" }, el("table", { className: "data-table hashid-lines" }, el("tbody", {}, ...sample)))));
      return el("section", { className: "tool-block" }, ...kids);
    }));
  }

  const later = () => { clearTimeout(timer); timer = setTimeout(render, 150); };
  input.addEventListener("input", later);
  $("hashid-example").addEventListener("click", () => { input.value = EXAMPLE; render(); });
  $("hashid-clear").addEventListener("click", () => { input.value = ""; render(); input.focus(); });
}
