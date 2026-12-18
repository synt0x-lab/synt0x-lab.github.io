// UUID and timestamp decoder. Finds UUIDs (RFC 9562, versions 1–8, nil and max), ULIDs, MongoDB
// ObjectIds and KSUIDs in pasted text such as URLs or logs, and shows what each one gives away:
// creation time, MAC address, clock sequence, counters, and how guessable it is. Plain numbers and
// dates are converted between Unix seconds/ms/µs/ns, Windows FILETIME, WebKit/Chrome, Apple Cocoa
// time and Snowflake IDs. Runs entirely in the browser; nothing is sent anywhere or stored, and
// output is rendered with textContent only.

const IDTIME = (() => {
  const MAX_IN = 512 * 1024;
  const MAX_ITEMS = 1000;
  class IdError extends Error {}

  const GREG_OFFSET = 122192928000000000n; // 100 ns intervals from 1582-10-15 to 1970-01-01
  const FILETIME_OFFSET = 116444736000000000n; // 100 ns intervals from 1601-01-01 to 1970-01-01
  const MIN_PLAUSIBLE = Date.UTC(1990, 0, 1);
  const MAX_PLAUSIBLE = Date.UTC(2100, 0, 1);

  const hexBytes = (h) => Array.from({ length: h.length / 2 }, (_, i) => parseInt(h.slice(i * 2, i * 2 + 2), 16));
  const iso = (ms) => {
    if (typeof ms === "bigint") ms = Number(ms);
    if (!Number.isFinite(ms) || Math.abs(ms) > 8.64e15) return "out of range";
    return new Date(ms).toISOString();
  };

  function relative(ms, now) {
    const d = (ms - now) / 1000;
    const a = Math.abs(d);
    const unit = a < 90 ? [a, "second"] : a < 5400 ? [a / 60, "minute"] : a < 129600 ? [a / 3600, "hour"] : a < 86400 * 60 ? [a / 86400, "day"] : a < 86400 * 730 ? [a / (86400 * 30.44), "month"] : [a / (86400 * 365.25), "year"];
    const n = Math.round(unit[0]);
    const s = `${n} ${unit[1]}${n === 1 ? "" : "s"}`;
    return d < 0 ? `${s} ago` : `in ${s}`;
  }

  // ---- UUID ----
  function variantOf(b8) {
    if ((b8 & 0x80) === 0) return "NCS (reserved, pre-RFC)";
    if ((b8 & 0xc0) === 0x80) return "RFC 9562";
    if ((b8 & 0xe0) === 0xc0) return "Microsoft (reserved)";
    return "reserved for future use";
  }
  const mac = (b) => b.slice(10, 16).map((x) => x.toString(16).padStart(2, "0")).join(":");

  function uuid(hex, raw) {
    hex = hex.toLowerCase();
    const b = hexBytes(hex);
    const r = { kind: "UUID", raw, canonical: `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`, fields: [], findings: [] };
    const f = (k, v) => r.fields.push([k, v]);
    const add = (severity, title, detail) => r.findings.push({ severity, title, detail });
    if (/^0{32}$/.test(hex)) { r.label = "Nil UUID"; add("info", "Nil UUID", "All zeros. A placeholder for 'no value'. If it shows up as a real identifier, something failed to generate one."); return r; }
    if (/^f{32}$/.test(hex)) { r.label = "Max UUID"; add("info", "Max UUID", "All ones (RFC 9562). A sentinel value, not a real identifier."); return r; }
    const version = b[6] >> 4;
    const variant = variantOf(b[8]);
    f("variant", variant);
    if (variant !== "RFC 9562") {
      r.label = `UUID, ${variant} variant`;
      f("version", "not defined for this variant");
      add("low", "Not an RFC 9562 UUID", variant.startsWith("Microsoft") ? "The variant bits say Microsoft's legacy GUID layout. Fields can't be decoded with the RFC rules." : "The variant bits aren't the RFC's 10xx. It may be random hex shaped like a UUID, or a home-made format.");
      return r;
    }
    f("version", String(version));
    const clockSeq = ((b[8] & 0x3f) << 8) | b[9];
    const node = mac(b);
    const multicast = (b[10] & 0x01) === 1;
    const BIG = (h) => BigInt(`0x${h}`);
    switch (version) {
      case 1:
      case 6: {
        const ts = version === 1
          ? (BIG(hex.slice(13, 16)) << 48n) | (BIG(hex.slice(8, 12)) << 32n) | BIG(hex.slice(0, 8))
          : (BIG(hex.slice(0, 8)) << 28n) | (BIG(hex.slice(8, 12)) << 12n) | BIG(hex.slice(13, 16));
        const ms = Number((ts - GREG_OFFSET) / 10000n);
        r.label = version === 1 ? "UUIDv1 (time and node)" : "UUIDv6 (reordered time and node)";
        r.time = ms;
        f("created", iso(ms));
        f("timestamp", `${ts} (100 ns intervals since 1582-10-15)`);
        f("clock sequence", String(clockSeq));
        f("node", multicast ? `${node} (multicast bit set: random, not a MAC)` : `${node} (MAC address)`);
        if (!multicast) add("medium", "Leaks a MAC address and the creation time", `The last field is the network card address of the machine that generated it (${node}), and the timestamp is accurate to 100 ns. Together they identify the host and when the record was created; in 1999 this helped link the Melissa virus to its author.`);
        else add("low", "Leaks the creation time", "The node is random (multicast bit set), but the timestamp is still exact.");
        add("medium", "Guessable", "Apart from the timestamp, a host's v1/v6 UUIDs share the node and clock sequence. Knowing one ID and roughly when another was created leaves about ten million candidates per second of uncertainty, few enough to try: an attacker who can trigger a password-reset token at a known moment can brute-force it. Never use time-based UUIDs as secrets or as the only protection on a resource.");
        break;
      }
      case 2: {
        r.label = "UUIDv2 (DCE Security)";
        const domain = b[9];
        f("local identifier", `${parseInt(hex.slice(0, 8), 16)} (${["a user ID (POSIX UID)", "a group ID (POSIX GID)", "an organisation"][domain] || "site-defined"})`);
        f("local domain", String(domain));
        f("node", multicast ? `${node} (multicast bit set: random)` : `${node} (MAC address)`);
        add("medium", "Leaks a local user or group ID and a MAC address", "DCE Security UUIDs replace part of the timestamp with a POSIX UID or GID. They're rare outside old DCE/RPC systems.");
        break;
      }
      case 3:
      case 5:
        r.label = version === 3 ? "UUIDv3 (name-based, MD5)" : "UUIDv5 (name-based, SHA-1)";
        add("low", "Deterministic", "Generated by hashing a namespace and a name. The same name always gives the same UUID, so anyone who knows (or guesses) the namespace and the naming scheme can compute the IDs. Fine as a stable key, wrong as a secret or an unguessable reference.");
        break;
      case 4:
        r.label = "UUIDv4 (random)";
        add("info", "Random", "122 random bits: not guessable, provided it came from a cryptographic random number generator. Math.random()-based generators in old JavaScript libraries were predictable. The format can't show which one was used.");
        break;
      case 7: {
        const ms = parseInt(hex.slice(0, 12), 16);
        r.label = "UUIDv7 (Unix time and random)";
        r.time = ms;
        f("created", iso(ms));
        f("unix ms", String(ms));
        f("rand_a", `0x${hex.slice(13, 16)}`);
        add("info", "Shows the creation time", "The first 48 bits are the creation time in Unix milliseconds. Not guessable (at least 62 random bits remain), but anyone who sees the ID knows when the record was created: when an account was registered, when an order was placed.");
        add("info", "Sortable", "IDs sort by creation time, which is why v7 is good for database keys. Some generators put a counter in rand_a, so IDs from the same millisecond can be consecutive.");
        break;
      }
      case 8:
        r.label = "UUIDv8 (custom)";
        add("info", "Vendor-specific layout", "Only the version and variant bits are defined. The rest means whatever the generator decided; check its documentation.");
        break;
      default:
        r.label = `UUID with version ${version}`;
        add("low", "Undefined version", `Version ${version} isn't defined by RFC 9562. Probably random hex shaped like a UUID.`);
    }
    return r;
  }

  // ---- ULID, ObjectId, KSUID ----
  const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  function ulid(s) {
    const u = s.toUpperCase();
    let t = 0;
    for (const ch of u.slice(0, 10)) t = t * 32 + CROCKFORD.indexOf(ch);
    if (t < MIN_PLAUSIBLE || t > MAX_PLAUSIBLE) return null;
    return {
      kind: "ULID", label: "ULID (time and random)", raw: s, time: t,
      fields: [["created", iso(t)], ["unix ms", String(t)], ["random", u.slice(10)]],
      findings: [{ severity: "info", title: "Shows the creation time", detail: "The first 10 characters are the creation time in Unix milliseconds; the other 80 bits are random. In monotonic mode the random part is incremented within one millisecond, so IDs created together are consecutive." }],
    };
  }
  function objectId(hex, raw) {
    const t = parseInt(hex.slice(0, 8), 16) * 1000;
    if (t < Date.UTC(2009, 0, 1) || t > MAX_PLAUSIBLE) return null;
    return {
      kind: "ObjectId", label: "MongoDB ObjectId (if it is one)", raw, time: t, counter: parseInt(hex.slice(18), 16), middle: hex.slice(8, 18),
      fields: [["created", iso(t)], ["unix seconds", String(t / 1000)], ["process value", `${hex.slice(8, 18)} (random per process; machine ID + PID in drivers before 2018)`], ["counter", String(parseInt(hex.slice(18), 16))]],
      findings: [
        { severity: "medium", title: "Partly predictable", detail: "4 bytes of time in seconds, 5 bytes fixed per process, 3 bytes of incrementing counter. Two IDs from the same server differ only in time and counter, so from one ID an attacker can enumerate its neighbours. Predictable ObjectIds have led to real IDOR findings. They must never be the only thing protecting a record." },
        { severity: "info", title: "Shows the creation time", detail: "To the second." },
      ],
    };
  }
  const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  function ksuid(s) {
    let n = 0n;
    for (const ch of s) n = n * 62n + BigInt(B62.indexOf(ch));
    if (n >> 160n) return null;
    const secs = Number(n >> 128n) + 1400000000;
    const t = secs * 1000;
    if (t < Date.UTC(2014, 4, 13) || t > MAX_PLAUSIBLE) return null;
    return {
      kind: "KSUID", label: "KSUID (if it is one)", raw: s, time: t,
      fields: [["created", iso(t)], ["unix seconds", String(secs)], ["payload", `${(n & ((1n << 128n) - 1n)).toString(16).padStart(32, "0")} (128 random bits)`]],
      findings: [{ severity: "info", title: "Shows the creation time", detail: "27 base62 characters: 4 bytes of time since 2014-05-13 and 16 random bytes. Not guessable, but the creation time is visible. Any 27-character alphanumeric token decodes this way, so trust it only if you know the system uses KSUIDs." }],
    };
  }

  // ---- timestamps ----
  const MS_PER = { s: 1000, ms: 1, us: 0.001, ns: 0.000001 };
  function interpretNumber(str, now) {
    const neg = str.startsWith("-");
    const [ip, fp = ""] = str.replace(/^-/, "").split(".");
    const n = BigInt(ip) * (neg ? -1n : 1n);
    const out = [];
    const push = (name, ms, note) => { if (Number.isFinite(ms) && ms >= MIN_PLAUSIBLE && ms <= MAX_PLAUSIBLE) out.push({ name, ms, note }); };
    const frac = fp ? Number(`0.${fp}`) * (neg ? -1 : 1) : 0;
    push("Unix seconds", (Number(n) + frac) * 1000);
    push("Unix milliseconds", Number(n) + frac);
    if (!fp) {
      push("Unix microseconds", Number(n / 1000n) + Number(n % 1000n) / 1000);
      push("Unix nanoseconds", Number(n / 1000000n) + Number(n % 1000000n) / 1e6);
      push("Windows FILETIME / LDAP / .NET UTC ticks since 1601", Number((n - FILETIME_OFFSET) / 10000n), "100 ns intervals since 1601-01-01 (Active Directory lastLogon, pwdLastSet).");
      push(".NET DateTime ticks", Number((n - 621355968000000000n) / 10000n), "100 ns intervals since 0001-01-01.");
      push("WebKit / Chrome time", Number(n / 1000n) - 11644473600000, "Microseconds since 1601-01-01 (Chrome history and cookie databases).");
      if (n > 0n && n < 1n << 63n) {
        push("Twitter/X Snowflake ID", Number(n >> 22n) + 1288834974657, "Top 42 bits are ms since 2010-11-04.");
        push("Discord Snowflake ID", Number(n >> 22n) + 1420070400000, "Top 42 bits are ms since 2015-01-01.");
      }
    }
    push("Apple Cocoa / Core Data", (Number(n) + frac + 978307200) * 1000, "Seconds since 2001-01-01 (macOS and iOS databases).");
    out.sort((a, b) => Math.abs(a.ms - now) - Math.abs(b.ms - now));
    return out;
  }

  function fromDate(ms) {
    const big = BigInt(Math.round(ms));
    return [
      ["ISO 8601 (UTC)", iso(ms)],
      ["Unix seconds", String(Math.floor(ms / 1000))],
      ["Unix milliseconds", String(Math.round(ms))],
      ["Windows FILETIME", String(big * 10000n + FILETIME_OFFSET)],
      ["WebKit / Chrome", String((big + 11644473600000n) * 1000n)],
      ["RFC 7231 (HTTP date)", new Date(ms).toUTCString()],
    ];
  }

  const UUID_RE = /\b(?:urn:uuid:)?\{?([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})\}?(?![0-9a-z-])/gi;
  const HEX_RE = /(?<![0-9a-z])([0-9a-f]{32}|[0-9a-f]{24})(?![0-9a-z])/gi;
  const ULID_RE = /(?<![0-9a-z])([0-7][0-9A-HJKMNP-TV-Z]{25})(?![0-9a-z])/gi;
  const KSUID_RE = /(?<![0-9a-z])([0-9A-Za-z]{27})(?![0-9a-z])/g;
  const DATEISH = /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?\s*(Z|[+-]\d{2}:?\d{2}|UTC|GMT)?)?$|^[A-Z][a-z]{2},? \d{1,2} [A-Z][a-z]{2} \d{4}/;

  function analyze(text, now = Date.now()) {
    text = String(text);
    if (text.length > MAX_IN) throw new IdError(`That's ${Math.round(text.length / 1024)} KiB; the limit is ${MAX_IN / 1024} KiB.`);
    if (!text.trim()) return null;
    const items = [];
    const seen = new Set();
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length && items.length < MAX_ITEMS; i++) {
      const l = lines[i].trim();
      if (!l) continue;
      const line = i + 1;
      if (/^-?\d{1,20}(\.\d{1,9})?$/.test(l)) {
        items.push({ kind: "number", raw: l, line, interpretations: interpretNumber(l, now) });
        continue;
      }
      if (DATEISH.test(l)) {
        const t = Date.parse(/^\d{4}-\d{2}-\d{2} \d/.test(l) ? l.replace(" ", "T") : l);
        if (!Number.isNaN(t)) { items.push({ kind: "date", raw: l, line, ms: t, conversions: fromDate(t), local: !/(Z|[+-]\d{2}:?\d{2}|UTC|GMT)$/.test(l) && /\d:\d/.test(l) }); continue; }
      }
      const taken = [];
      const overlaps = (s, e) => taken.some(([a, b]) => s < b && e > a);
      const found = (r, idx, len) => { if (!r) return; taken.push([idx, idx + len]); const key = `${r.kind}:${(r.canonical || r.raw).toLowerCase()}`; if (seen.has(key)) return; seen.add(key); r.line = line; items.push(r); };
      for (const m of l.matchAll(UUID_RE)) found(uuid(m.slice(1).join(""), m[0]), m.index, m[0].length);
      for (const m of l.matchAll(HEX_RE)) {
        if (overlaps(m.index, m.index + m[0].length)) continue;
        if (m[1].length === 32) {
          const h = m[1].toLowerCase();
          const v = parseInt(h[12], 16);
          if (v >= 1 && v <= 8 && (parseInt(h[16], 16) & 0xc) === 0x8) { const r = uuid(h, m[0]); r.label += ", without hyphens"; found(r, m.index, m[0].length); }
        } else found(objectId(m[1].toLowerCase(), m[0]), m.index, m[0].length);
      }
      for (const m of l.matchAll(ULID_RE)) if (!overlaps(m.index, m.index + 26) && /[A-Z]/i.test(m[1]) && /\d/.test(m[1])) found(ulid(m[1]), m.index, 26);
      for (const m of l.matchAll(KSUID_RE)) if (!overlaps(m.index, m.index + 27) && /[a-z]/.test(m[1]) && /[A-Z]/.test(m[1]) && /\d/.test(m[1])) found(ksuid(m[1]), m.index, 27);
    }
    if (items.length >= MAX_ITEMS) items.length = MAX_ITEMS;

    // Across IDs: neighbouring ObjectIds from one process, and the time span of time-based IDs.
    const notes = [];
    const oids = items.filter((x) => x.kind === "ObjectId");
    const byProc = new Map();
    for (const o of oids) byProc.set(o.middle, [...(byProc.get(o.middle) || []), o]);
    for (const [proc, list] of byProc) if (list.length > 1) {
      const cs = list.map((o) => o.counter).sort((a, b) => a - b);
      notes.push({ severity: "medium", title: `${list.length} ObjectIds from one process (${proc})`, detail: `Same process value, counters ${cs[0]}–${cs[cs.length - 1]}. IDs created between these can be enumerated by stepping the counter and the timestamp.` });
    }
    const macs = new Map();
    for (const u of items.filter((x) => x.kind === "UUID" && x.time !== undefined && /^[16]$/.test(x.fields.find((f) => f[0] === "version")?.[1]))) {
      const node = u.canonical.slice(24);
      macs.set(node, (macs.get(node) || 0) + 1);
    }
    for (const [node, n] of macs) if (n > 1) notes.push({ severity: "medium", title: `${n} time-based UUIDs from one node`, detail: `All carry node ${node.match(/../g).join(":")}: one machine generated them, and their timestamps show its activity over time.` });
    const timed = items.filter((x) => x.time !== undefined);
    if (timed.length > 1) {
      const ts = timed.map((x) => x.time).sort((a, b) => a - b);
      notes.push({ severity: "info", title: `Time span of ${timed.length} time-based IDs`, detail: `From ${iso(ts[0])} to ${iso(ts[ts.length - 1])}. If these come from one system, the rate shows how busy it is: the classic German tank problem.` });
    }
    return { items, notes, now };
  }

  return { analyze, uuid, ulid, objectId, ksuid, interpretNumber, fromDate, relative, iso, IdError };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = IDTIME;

if (typeof document !== "undefined" && document.getElementById("idtime")) {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const input = $("idtime-input");
  const status = $("idtime-status");
  let timer = 0;

  const EXAMPLE = [
    "https://app.example.com/invoices/1ef9e2a4-6c1b-11ee-8c99-0242ac120002",
    "https://app.example.com/users/0190f4a2-7b7e-7c3d-9b1e-4a6f8f0c2d11",
    "/api/orders/65a1f0c2e4b0a1b2c3d4e5f6 /api/orders/65a1f0c3e4b0a1b2c3d4e5f9",
    "01HQ3Z8Y4K7V2M9N6P5R4S3T2W",
    "f47ac10b-58cc-4372-a567-0e02b2c3d479",
    "1735689600",
    "133800000000000000",
    "2026-12-07T09:30:00Z",
  ].join("\n");

  const findingList = (list) => el("ol", { className: "findings" }, ...list.map((f) => el("li", { className: "finding" },
    el("span", { className: `sev sev--${f.severity === "info" ? "none" : f.severity}`, textContent: f.severity }),
    el("div", {}, el("b", { textContent: f.title }), el("p", { textContent: f.detail })))));
  const kv = (rows) => el("div", { className: "scope-table-wrap" }, el("table", { className: "data-table idtime-table" }, el("tbody", {}, ...rows.map(([k, v]) => el("tr", {}, el("td", { textContent: k }), el("td", { textContent: v }))))));

  function render() {
    let r;
    try {
      r = IDTIME.analyze(input.value);
    } catch (e) {
      if (!(e instanceof IDTIME.IdError)) throw e;
      $("idtime-out").hidden = true;
      status.textContent = e.message;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    input.removeAttribute("aria-invalid");
    status.textContent = "";
    if (!r) { $("idtime-out").hidden = true; return; }
    $("idtime-out").hidden = false;
    const ids = r.items.filter((x) => x.kind !== "number" && x.kind !== "date").length;
    const times = r.items.length - ids;
    $("idtime-summary").textContent = r.items.length ? [`${ids} identifier${ids === 1 ? "" : "s"}`, `${times} timestamp${times === 1 ? "" : "s"}`, r.items.length >= 1000 ? "first 1000 only" : null].filter(Boolean).join(" · ") : "Nothing recognised. Paste UUIDs, ULIDs, ObjectIds, Unix timestamps or dates, one per line or inside URLs and logs.";
    $("idtime-notes").replaceChildren(...(r.notes.length ? [findingList(r.notes)] : []));
    $("idtime-items").replaceChildren(...r.items.map((x) => {
      const kids = [];
      if (x.kind === "number") {
        kids.push(el("h2", { className: "tool-title", textContent: `${x.raw} · line ${x.line}` }));
        if (!x.interpretations.length) kids.push(el("p", { className: "tool-hint", textContent: "No reading of this number lands between 1990 and 2100." }));
        else {
          kids.push(el("p", { className: "tool-hint", textContent: "Readings that land between 1990 and 2100, closest to now first. The number alone can't say which unit it is; where it came from does." }));
          kids.push(el("div", { className: "scope-table-wrap" }, el("table", { className: "data-table idtime-table" },
            el("thead", {}, el("tr", {}, el("th", { scope: "col", textContent: "as" }), el("th", { scope: "col", textContent: "UTC" }), el("th", { scope: "col", textContent: "relative" }))),
            el("tbody", {}, ...x.interpretations.map((t) => el("tr", { title: t.note || "" }, el("td", { textContent: t.name }), el("td", { textContent: IDTIME.iso(t.ms) }), el("td", { textContent: IDTIME.relative(t.ms, r.now) })))))));
        }
      } else if (x.kind === "date") {
        kids.push(el("h2", { className: "tool-title", textContent: `${x.raw} · line ${x.line}` }));
        if (x.local) kids.push(el("p", { className: "tool-hint", textContent: "No time zone given, so it was read in your browser's local time zone." }));
        kids.push(kv([...x.conversions, ["relative", IDTIME.relative(x.ms, r.now)]]));
      } else {
        kids.push(el("h2", { className: "tool-title", textContent: `${x.label} · line ${x.line}` }));
        kids.push(el("p", { className: "idtime-raw", textContent: x.canonical || x.raw }));
        const rows = [...x.fields];
        if (x.time !== undefined) rows.push(["relative", IDTIME.relative(x.time, r.now)]);
        if (rows.length) kids.push(kv(rows));
        if (x.findings.length) kids.push(findingList(x.findings));
      }
      return el("section", { className: "tool-block" }, ...kids);
    }));
  }

  const later = () => { clearTimeout(timer); timer = setTimeout(render, 150); };
  input.addEventListener("input", later);
  $("idtime-example").addEventListener("click", () => { input.value = EXAMPLE; render(); });
  $("idtime-now").addEventListener("click", () => { input.value = String(Math.floor(Date.now() / 1000)); render(); });
  $("idtime-clear").addEventListener("click", () => { input.value = ""; render(); input.focus(); });
}
