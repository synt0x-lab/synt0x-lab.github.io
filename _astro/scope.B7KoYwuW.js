// Scope and CIDR checker. Parses in-scope and out-of-scope target lists (IPv4, IPv6,
// CIDR, address ranges, domains, wildcards, URLs), normalizes them, reports overlaps
// and counts, and tells whether a given target is covered. Scope lists are client
// data: nothing is sent anywhere or written to the URL, history or storage, and all
// output is rendered with textContent. Names are never resolved.

const SCOPE = (() => {
  const MAX_INPUT = 262144; // characters per list
  const MAX_LINES = 1000; // targets per list
  const MAX_EFFECTIVE = 512; // CIDRs listed in the effective scope

  const BITS = { 4: 32, 6: 128 };
  const ALL = { 4: (1n << 32n) - 1n, 6: (1n << 128n) - 1n };

  class ScopeError extends Error {}
  const fail = (msg) => { throw new ScopeError(msg); };

  // ---- addresses ----

  function parseV4(s) {
    const parts = s.split(".");
    if (parts.length !== 4) return null;
    let v = 0n;
    for (const p of parts) {
      if (!/^\d{1,3}$/.test(p)) return null;
      if (p.length > 1 && p[0] === "0") {
        fail(`"${s}" has an octet with a leading zero. Some tools read that as octal (010 = 8), others as decimal, so the same line can mean two different hosts. Write it without leading zeros.`);
      }
      const n = Number(p);
      if (n > 255) return null;
      v = (v << 8n) | BigInt(n);
    }
    return v;
  }

  function parseV6(s) {
    if (s.includes("%")) fail(`"${s}" has a zone index (%…). A zone only means something on one machine; leave it out.`);
    if (!/^[0-9a-fA-F:.]+$/.test(s) || !s.includes(":")) return null;
    let tail = [];
    let body = s;
    const lastColon = s.lastIndexOf(":");
    if (s.slice(lastColon + 1).includes(".")) {
      const v4 = parseV4(s.slice(lastColon + 1));
      if (v4 === null) return null;
      tail = [Number(v4 >> 16n), Number(v4 & 0xffffn)];
      body = s.slice(0, lastColon + 1);
      if (body.endsWith(":") && !body.endsWith("::")) body = body.slice(0, -1);
    }
    const halves = body.split("::");
    if (halves.length > 2) return null;
    const groups = (h) => (h === "" ? [] : h.split(":"));
    const head = groups(halves[0]);
    const rest = halves.length === 2 ? groups(halves[1]) : [];
    for (const g of [...head, ...rest]) if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    const have = head.length + rest.length + tail.length;
    if (halves.length === 1 ? have !== 8 : have > 7) return null;
    const words = [...head.map((g) => parseInt(g, 16)), ...Array(8 - have).fill(0), ...rest.map((g) => parseInt(g, 16)), ...tail];
    if (halves.length === 1 && words.length !== 8) return null;
    return words.reduce((v, w) => (v << 16n) | BigInt(w), 0n);
  }

  const MAPPED = 0xffffn << 32n;
  const isMapped = (v) => v >> 32n === 0xffffn;

  // An address: { fam: 4|6, v: BigInt }. IPv4-mapped IPv6 becomes IPv4.
  function parseAddr(s) {
    const v4 = parseV4(s);
    if (v4 !== null) return { fam: 4, v: v4 };
    const v6 = parseV6(s);
    if (v6 === null) return null;
    if (isMapped(v6)) return { fam: 4, v: v6 - MAPPED, unmapped: true };
    return { fam: 6, v: v6 };
  }

  function fmtV4(v) {
    return [24n, 16n, 8n, 0n].map((sh) => String((v >> sh) & 255n)).join(".");
  }

  // RFC 5952: lower case, no leading zeros, the longest run of two or more zero
  // groups shortened to "::" (the first one on a tie).
  function fmtV6(v) {
    const w = [];
    for (let i = 7; i >= 0; i--) w.push(Number((v >> BigInt(i * 16)) & 0xffffn));
    let best = -1, bestLen = 1;
    for (let i = 0; i < 8;) {
      if (w[i] !== 0) { i++; continue; }
      let j = i;
      while (j < 8 && w[j] === 0) j++;
      if (j - i > bestLen) { best = i; bestLen = j - i; }
      i = j;
    }
    const hex = (a) => a.map((x) => x.toString(16)).join(":");
    if (best < 0) return hex(w);
    return `${hex(w.slice(0, best))}::${hex(w.slice(best + bestLen))}`;
  }

  const fmt = (fam, v) => (fam === 4 ? fmtV4(v) : fmtV6(v));

  // The fewest CIDR blocks that cover lo..hi exactly.
  function toCIDRs(fam, lo, hi, limit = Infinity) {
    const bits = BITS[fam];
    const out = [];
    while (lo <= hi) {
      if (out.length >= limit) return null;
      let size = 0;
      while (size < bits) {
        const block = 1n << BigInt(size + 1);
        if (lo % block !== 0n || lo + block - 1n > hi) break;
        size++;
      }
      out.push({ fam, lo, bits: bits - size });
      lo += 1n << BigInt(size);
    }
    return out;
  }

  const cidrText = (c) => `${fmt(c.fam, c.lo)}/${c.bits}`;

  // ---- special-purpose ranges (IANA registries, the ones that matter in a scope) ----

  const SPECIAL = [
    ["0.0.0.0/8", "“this network” (0.0.0.0/8)", "not routable; 0.0.0.0 is often treated as localhost by local software"],
    ["10.0.0.0/8", "private (RFC 1918)", "internal network: reachable only from inside, so the scope must say from where you test"],
    ["100.64.0.0/10", "carrier-grade NAT (RFC 6598)", "shared ISP address space; the hosts behind it usually belong to someone else"],
    ["127.0.0.0/8", "loopback", "every machine's own localhost; a scope entry here only makes sense for an on-host test"],
    ["169.254.169.254/32", "cloud instance metadata", "the metadata service of AWS, Azure, GCP and others; it hands out credentials, and is the classic SSRF target"],
    ["169.254.0.0/16", "link-local", "only valid on one network segment"],
    ["172.16.0.0/12", "private (RFC 1918)", "internal network: reachable only from inside, so the scope must say from where you test"],
    ["192.0.2.0/24", "documentation (TEST-NET-1)", "reserved for examples; no real host lives here"],
    ["192.168.0.0/16", "private (RFC 1918)", "internal network: reachable only from inside, so the scope must say from where you test"],
    ["198.18.0.0/15", "benchmarking (RFC 2544)", "reserved for lab testing"],
    ["198.51.100.0/24", "documentation (TEST-NET-2)", "reserved for examples; no real host lives here"],
    ["203.0.113.0/24", "documentation (TEST-NET-3)", "reserved for examples; no real host lives here"],
    ["224.0.0.0/4", "multicast", "not a host address"],
    ["240.0.0.0/4", "reserved", "not assigned; 255.255.255.255 is broadcast"],
    ["::1/128", "loopback", "every machine's own localhost"],
    ["::/128", "unspecified", "not a host address"],
    ["64:ff9b::/96", "NAT64", "IPv4 addresses embedded in IPv6; the real target is the embedded IPv4 host"],
    ["2001:db8::/32", "documentation", "reserved for examples; no real host lives here"],
    ["fc00::/7", "unique local (ULA)", "the IPv6 equivalent of a private network"],
    ["fe80::/10", "link-local", "only valid on one network segment"],
    ["ff00::/8", "multicast", "not a host address"],
  ].map(([cidr, name, why]) => {
    const [a, b] = cidr.split("/");
    const addr = parseAddr(a);
    const bits = Number(b);
    const host = BigInt(BITS[addr.fam] - bits);
    return { fam: addr.fam, lo: addr.v, hi: addr.v | ((1n << host) - 1n), cidr, name, why };
  });

  // ---- names ----

  const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

  function parseName(s, allowWildcard) {
    let n = s.toLowerCase().replace(/\.$/, "");
    let wildcard = false;
    if (n.startsWith("*.") && allowWildcard) { wildcard = true; n = n.slice(2); }
    if (/[^\x00-\x7f]/.test(n)) {
      fail(`"${s}" contains non-ASCII characters. Write international names in their xn-- (punycode) form: look-alike letters, such as a Cyrillic а in place of a Latin a, are how a wrong domain gets approved by eye.`);
    }
    if (n.includes("*")) fail(`"${s}": a wildcard is only allowed as the whole first label, as in *.example.com.`);
    if (!n || n.length > 253) return null;
    const labels = n.split(".");
    if (labels.some((l) => !LABEL.test(l))) {
      if (labels.some((l) => l.includes("_"))) fail(`"${s}" contains an underscore. Host names can't have one (RFC 1123); records like _dmarc are not targets.`);
      return null;
    }
    if (/^\d+$/.test(labels[labels.length - 1])) return null; // an address typed as a name
    if (wildcard && labels.length < 2) fail(`"${s}" would cover a whole top-level domain. A wildcard needs at least two labels after *.`);
    return { name: n, wildcard };
  }

  // ---- targets ----

  // A target: { raw, type, value, fam?, lo?, hi?, name?, wildcard?, notes[] }.
  // type is ip | cidr | range | domain | wildcard | url.
  function parseTarget(raw) {
    const s = raw.trim();
    const notes = [];

    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) return parseURLTarget(s, notes);

    const slash = s.indexOf("/");
    if (slash >= 0) {
      const a = parseAddr(s.slice(0, slash));
      const pb = s.slice(slash + 1);
      if (!a || !/^\d{1,3}$/.test(pb)) fail(`"${s}" is not a valid CIDR block.`);
      let bits = Number(pb);
      let fam = a.fam;
      if (a.unmapped) {
        if (bits < 96 || bits > 128) fail(`"${s}": an IPv4-mapped prefix needs a length of /96 to /128.`);
        bits -= 96;
        notes.push("IPv4-mapped IPv6 rewritten as IPv4");
      }
      if (bits > BITS[fam]) fail(`"${s}": the prefix length can be at most /${BITS[fam]} for IPv${fam}.`);
      const host = BigInt(BITS[fam] - bits);
      const lo = (a.v >> host) << host;
      const hi = lo | ((1n << host) - 1n);
      if (lo !== a.v) notes.push(`host bits set: ${fmt(fam, a.v)} is one host in this network, the line covers all ${count(lo, hi)} addresses`);
      const t = { raw: s, type: "cidr", fam, lo, hi, value: `${fmt(fam, lo)}/${bits}`, notes, hostBits: lo !== a.v };
      return t;
    }

    const dash = s.indexOf("-");
    if (dash > 0 && /^[0-9a-fA-F:.]+\s*-\s*[0-9a-fA-F:.]+$/.test(s)) {
      const left = s.slice(0, dash).trim();
      let right = s.slice(dash + 1).trim();
      const a = parseAddr(left);
      if (a && a.fam === 4 && /^\d{1,3}$/.test(right)) {
        right = fmtV4(a.v).replace(/\d+$/, right); // nmap-style 10.0.0.10-20
        notes.push("short form: the last octet is the end of the range");
      }
      const b = parseAddr(right);
      if (a && b) {
        if (a.fam !== b.fam) fail(`"${s}" mixes an IPv4 and an IPv6 address.`);
        if (b.v < a.v) fail(`"${s}": the range ends before it starts.`);
        if (a.unmapped || b.unmapped) notes.push("IPv4-mapped IPv6 rewritten as IPv4");
        const fam = a.fam;
        const cidrs = toCIDRs(fam, a.v, b.v, 8);
        if (a.v === b.v) return { raw: s, type: "ip", fam, lo: a.v, hi: a.v, value: fmt(fam, a.v), notes };
        if (cidrs && cidrs.length === 1) notes.push("this range is exactly one CIDR block");
        return { raw: s, type: "range", fam, lo: a.v, hi: b.v, value: `${fmt(fam, a.v)}-${fmt(fam, b.v)}`, cidrs, notes };
      }
      if (a || /^\d+(\.\d+){3}\s*-/.test(s)) fail(`"${s}" is not a valid address range.`);
    }

    const a = parseAddr(s);
    if (a) {
      if (a.unmapped) notes.push("IPv4-mapped IPv6 rewritten as IPv4");
      return { raw: s, type: "ip", fam: a.fam, lo: a.v, hi: a.v, value: fmt(a.fam, a.v), notes };
    }

    if (/^[\d.]+$/.test(s)) fail(`"${s}" is not a valid IPv4 address. Shorthand like 10.1 is expanded differently by different tools; write all four octets.`);
    if (/^[^\s/:]+:\d+$/.test(s)) fail(`"${s}" has a port. This tool compares hosts only; leave the port out, or give a full URL.`);
    if (/:/.test(s) && /^[0-9a-fA-F:.%]+$/.test(s)) fail(`"${s}" is not a valid IPv6 address.`);

    const n = parseName(s, true);
    if (!n) fail(`"${s}" is not an IP address, CIDR block, range, domain or URL.`);
    return { raw: s, type: n.wildcard ? "wildcard" : "domain", name: n.name, wildcard: n.wildcard, value: n.wildcard ? `*.${n.name}` : n.name, notes };
  }

  function parseURLTarget(s, notes) {
    const scheme = s.slice(0, s.indexOf(":")).toLowerCase();
    if (scheme !== "http" && scheme !== "https") fail(`"${s}": only http and https URLs are supported.`);
    const rawHost = (/^[a-z]+:\/\/(?:[^@/?#]*@)?(\[[^\]]*\]|[^:/?#]*)/i.exec(s) || [])[1] || "";
    if (/[^\x00-\x7f]/.test(rawHost)) parseName(rawHost, false); // throws the homograph message
    let u;
    try { u = new URL(s); } catch { fail(`"${s}" is not a valid URL.`); }
    if (u.username || u.password) fail(`"${s}" contains credentials. Leave them out of a scope list.`);
    let host = u.hostname;
    if (!host) fail(`"${s}" has no host.`);
    const written = rawHost.toLowerCase().replace(/\.$/, "");
    const normal = host.replace(/\.$/, "");
    if (written && written !== normal && !(written.startsWith("[") && normal.startsWith("["))) {
      notes.push(`the host "${rawHost}" is read by browsers as ${normal}`);
    }
    u.hash = "";
    const base = { raw: s, type: "url", value: u.href, notes };
    if (host.startsWith("[")) {
      const a = parseAddr(host.slice(1, -1));
      if (!a) fail(`"${s}" has an invalid IPv6 host.`);
      if (a.unmapped) notes.push("IPv4-mapped IPv6 rewritten as IPv4");
      return { ...base, fam: a.fam, lo: a.v, hi: a.v, host: fmt(a.fam, a.v) };
    }
    const a4 = parseV4(host);
    if (a4 !== null) return { ...base, fam: 4, lo: a4, hi: a4, host };
    const n = parseName(host, false);
    if (!n) fail(`"${s}" has an invalid host name.`);
    return { ...base, name: n.name, wildcard: false, host: n.name };
  }

  const isAddr = (t) => t.fam !== undefined;
  const count = (lo, hi) => hi - lo + 1n;

  // Does a cover every host of b?
  function covers(a, b) {
    if (isAddr(a) && isAddr(b)) return a.fam === b.fam && a.lo <= b.lo && b.hi <= a.hi;
    if (isAddr(a) || isAddr(b)) return false;
    if (!a.wildcard) return !b.wildcard && a.name === b.name;
    return (b.wildcard && b.name === a.name) || b.name.endsWith(`.${a.name}`);
  }

  // Do a and b share at least one host?
  function meets(a, b) {
    if (isAddr(a) && isAddr(b)) return a.fam === b.fam && a.lo <= b.hi && b.lo <= a.hi;
    return covers(a, b) || covers(b, a);
  }

  // ---- interval sets (per family) ----

  function union(list) {
    const s = [...list].sort((x, y) => (x.lo < y.lo ? -1 : x.lo > y.lo ? 1 : 0));
    const out = [];
    for (const { lo, hi } of s) {
      const last = out[out.length - 1];
      if (last && lo <= last.hi + 1n) { if (hi > last.hi) last.hi = hi; } else out.push({ lo, hi });
    }
    return out;
  }

  function subtract(a, b) {
    const out = [];
    for (const r of a) {
      let pieces = [{ lo: r.lo, hi: r.hi }];
      for (const x of b) {
        if (x.hi < r.lo || x.lo > r.hi) continue;
        pieces = pieces.flatMap((p) => {
          if (x.hi < p.lo || x.lo > p.hi) return [p];
          const res = [];
          if (x.lo > p.lo) res.push({ lo: p.lo, hi: x.lo - 1n });
          if (x.hi < p.hi) res.push({ lo: x.hi + 1n, hi: p.hi });
          return res;
        });
      }
      out.push(...pieces);
    }
    return out;
  }

  const total = (set) => set.reduce((n, r) => n + count(r.lo, r.hi), 0n);

  // ---- lists ----

  function parseList(text, which) {
    if (text.length > MAX_INPUT) fail(`The ${which} list is longer than 256 KiB.`);
    const items = [];
    const errors = [];
    const lines = text.split(/\r?\n/);
    let truncated = false;
    lines.forEach((line, i) => {
      for (const piece of line.replace(/#.*$/, "").split(",")) {
        const s = piece.trim();
        if (!s || truncated) continue;
        if (items.length + errors.length >= MAX_LINES) {
          truncated = true;
          errors.push({ line: i + 1, raw: s, list: which, msg: `Only the first ${MAX_LINES} targets of a list are checked.` });
          continue;
        }
        try {
          items.push({ ...parseTarget(s), line: i + 1, list: which });
        } catch (e) {
          if (!(e instanceof ScopeError)) throw e;
          errors.push({ line: i + 1, raw: s, list: which, msg: e.message });
        }
      }
    });
    return { items, errors };
  }

  const ref = (t) => `${t.list === "in" ? "in-scope" : "out-of-scope"} line ${t.line}`;

  function sizeText(t) {
    if (!isAddr(t)) return t.wildcard ? "all subdomains" : "1 name";
    return fmtCount(count(t.lo, t.hi));
  }

  function fmtCount(n) {
    if (n < 1000000000000n) return `${n.toLocaleString("en-US")} address${n === 1n ? "" : "es"}`;
    const log2 = Math.round(Math.log2(Number(n)));
    const exact = n === 1n << BigInt(log2);
    return `${exact ? "" : "≈ "}2^${log2} addresses`;
  }

  // Large blocks worth a second look before anyone points a scanner at them.
  const LARGE = { 4: 65536n, 6: 1n << 80n }; // more than a /16, more than a /48

  function analyze(inText, outText) {
    const inList = parseList(inText, "in");
    const outList = parseList(outText, "out");
    const ins = inList.items;
    const outs = outList.items;
    const f = [];
    const add = (sev, title, detail) => f.push({ sev, title, detail });

    for (const e of inList.errors) add("high", `In scope, line ${e.line}: not understood`, e.msg);
    for (const e of outList.errors) add("high", `Out of scope, line ${e.line}: not understood`, e.msg);

    // Exclusions against inclusions.
    const usedOut = new Set();
    for (const i of ins) {
      for (const o of outs) {
        if (covers(o, i)) {
          usedOut.add(o);
          add("high", `In-scope ${i.value} is entirely excluded`, `It lies within out-of-scope ${o.value} (${ref(i)}, ${ref(o)}). Exclusions win, so this line has no effect. Either the inclusion or the exclusion is a mistake; ask which.`);
        } else if (meets(o, i)) {
          usedOut.add(o);
          const cut = isAddr(o) ? fmtCount(count(o.lo > i.lo ? o.lo : i.lo, o.hi < i.hi ? o.hi : i.hi)) : o.value;
          add("info", `Hole in ${i.value}`, `Out-of-scope ${o.value} removes ${cut} from it (${ref(i)}, ${ref(o)}). This is how exceptions are written; listed so it's visible.`);
        }
      }
    }
    for (const o of outs) {
      if (!usedOut.has(o)) add("low", `Exclusion ${o.value} matches nothing in scope`, `No in-scope line covers or overlaps it (${ref(o)}). Harmless as a reminder, but check that it isn't meant to cut a hole in something written differently, such as a domain that resolves into this network.`);
    }

    // Duplicates and redundancy within each list.
    for (const [list, name] of [[ins, "In scope"], [outs, "Out of scope"]]) {
      list.forEach((a, ai) => list.forEach((b, bi) => {
        if (ai === bi) return;
        const same = covers(a, b) && covers(b, a);
        if (same && ai < bi && a.value === b.value) add("low", `${name}: duplicate ${b.value}`, `Line ${b.line} repeats line ${a.line}${a.raw !== b.raw ? ` after normalization ("${a.raw}" and "${b.raw}")` : ""}.`);
        else if (same && ai < bi) add("info", `${name}: ${a.value} and ${b.value} name the same hosts`, `Lines ${a.line} and ${b.line} are compared as equal, because only hosts are compared, not URL paths.`);
        else if (!same && covers(a, b)) add("low", `${name}: ${b.value} is redundant`, `It is already covered by ${a.value} (line ${b.line} within line ${a.line}).`);
        else if (!same && ai < bi && isAddr(a) && isAddr(b) && meets(a, b) && !covers(b, a)) add("info", `${name}: ${a.value} and ${b.value} overlap`, `Lines ${a.line} and ${b.line} share ${fmtCount(count(a.lo > b.lo ? a.lo : b.lo, a.hi < b.hi ? a.hi : b.hi))}. Counted once in the totals.`);
      }));
    }

    // Per-target observations, in scope only.
    for (const t of ins) {
      if (t.hostBits) add("medium", `Host bits set in ${t.raw}`, `${t.raw} names one host but covers the whole network ${t.value}, ${fmtCount(count(t.lo, t.hi))}. If the client meant a single host, this puts their neighbours in scope.`);
      if (isAddr(t) && count(t.lo, t.hi) > LARGE[t.fam]) add("medium", `Large block: ${t.value}`, `${fmtCount(count(t.lo, t.hi))}, more than a /${t.fam === 4 ? 16 : 48}. Confirm the client owns all of it; a mistyped prefix length is an easy way to scan someone else's network.`);
      if (t.type === "range" && (!t.cidrs || t.cidrs.length > 1) && t.fam === 4 && count(t.lo, t.hi) > 256n) add("low", `Irregular range: ${t.value}`, `It doesn't align to CIDR boundaries${t.cidrs ? ` (it takes ${t.cidrs.length} blocks)` : " (more than 8 blocks)"}. Irregular ranges come from typos more often than from real allocations.`);
      if (isAddr(t)) {
        for (const sp of SPECIAL) {
          if (sp.fam === t.fam && sp.lo <= t.hi && t.lo <= sp.hi) {
            const sev = sp.cidr === "169.254.169.254/32" ? "medium" : "info";
            add(sev, `${t.value} touches ${sp.name} space`, `${sp.cidr}: ${sp.why}.`);
            if (sp.cidr === "169.254.169.254/32") break;
          }
        }
      }
      for (const n of t.notes) if (/^the host/.test(n)) add("medium", `Unusual host notation in ${t.raw}`, `${n[0].toUpperCase()}${n.slice(1)}. Write the address in its normal form so that everyone reads the same target.`);
      if (t.type === "wildcard" && !ins.some((x) => x.type !== "wildcard" && !isAddr(x) && x.name === t.name)) {
        add("info", `${t.value} does not include ${t.name}`, `A wildcard covers names below ${t.name}, not ${t.name} itself. If the apex is in scope, list it too.`);
      }
    }
    if (ins.some(isAddr) && ins.some((t) => !isAddr(t))) {
      add("info", "Names and addresses are compared separately", "Nothing is resolved, so a domain that points into an excluded network is not flagged. Resolution would send the client's host names to a DNS resolver, and the answer changes over time anyway.");
    }

    // Totals and the effective address set.
    const effective = {};
    const totals = {};
    for (const fam of [4, 6]) {
      const inc = union(ins.filter((t) => t.fam === fam));
      const exc = union(outs.filter((t) => t.fam === fam));
      const eff = union(subtract(inc, exc));
      effective[fam] = eff;
      totals[fam] = { listed: total(inc), excluded: total(inc) - total(eff), effective: total(eff) };
    }
    const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    f.sort((a, b) => sevOrder[a.sev] - sevOrder[b.sev]);
    return { ins, outs, errors: [...inList.errors, ...outList.errors], findings: f, effective, totals, names: ins.filter((t) => !isAddr(t)).length };
  }

  function effectiveCIDRs(effective) {
    const out = [];
    for (const fam of [4, 6]) {
      for (const r of effective[fam]) {
        const c = toCIDRs(fam, r.lo, r.hi, MAX_EFFECTIVE - out.length + 1);
        if (!c) return { list: out, truncated: true };
        out.push(...c);
        if (out.length > MAX_EFFECTIVE) return { list: out.slice(0, MAX_EFFECTIVE), truncated: true };
      }
    }
    return { list: out, truncated: false };
  }

  // How a target relates to the scope: in, partial, out (excluded) or none (not listed).
  function check(raw, res) {
    let t;
    try {
      t = parseTarget(raw);
    } catch (e) {
      if (!(e instanceof ScopeError)) throw e;
      return { verdict: "error", detail: e.message };
    }
    if (isAddr(t)) {
      const target = [{ lo: t.lo, hi: t.hi }];
      const excludedBy = res.outs.filter((o) => meets(o, t));
      const coveredBy = res.ins.filter((i) => meets(i, t));
      const inside = total(subtract(target, res.effective[t.fam]));
      const host = t.host ? `${t.host} (host of the URL)` : t.value;
      if (inside === 0n) return { verdict: "in", target: host, detail: `Covered by ${coveredBy.map((i) => i.value).join(", ")}.` };
      if (inside < count(t.lo, t.hi)) {
        return { verdict: "partial", target: host, detail: `${fmtCount(count(t.lo, t.hi) - inside).replace(/ address(es)?$/, "")} of ${fmtCount(count(t.lo, t.hi))} are in scope.${excludedBy.length ? ` Excluded: ${excludedBy.map((o) => o.value).join(", ")}.` : ""}` };
      }
      if (excludedBy.length) return { verdict: "out", target: host, detail: `Excluded by ${excludedBy.map((o) => o.value).join(", ")}.` };
      return { verdict: "none", target: host, detail: res.names ? "No in-scope address covers it. Names in the scope are not resolved, so a domain pointing here doesn't count." : "No in-scope line covers it." };
    }
    const host = t.host ? `${t.host} (host of the URL)` : t.value;
    const ex = res.outs.find((o) => covers(o, t));
    if (ex) return { verdict: "out", target: host, detail: `Excluded by ${ex.value}.` };
    const inc = res.ins.find((i) => covers(i, t));
    const holes = res.outs.filter((o) => covers(t, o));
    if (inc && holes.length) return { verdict: "partial", target: host, detail: `Covered by ${inc.value}, except ${holes.map((o) => o.value).join(", ")}.` };
    if (inc) return { verdict: "in", target: host, detail: `Covered by ${inc.value}${t.type === "url" ? ". Only the host is compared; a path-level scope has to be checked by hand" : ""}.` };
    const apex = res.ins.find((i) => i.wildcard && i.name === t.name);
    if (apex) return { verdict: "none", target: host, detail: `${apex.value} covers subdomains of ${t.name}, not ${t.name} itself.` };
    return { verdict: "none", target: host, detail: res.ins.some(isAddr) ? "No in-scope name covers it. Names are not resolved, so it doesn't count even if it points into an in-scope network." : "No in-scope line covers it." };
  }

  return { parseTarget, parseAddr, fmt, toCIDRs, cidrText, analyze, effectiveCIDRs, check, fmtCount, sizeText, ScopeError };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = SCOPE;

if (typeof document !== "undefined" && document.getElementById("scope")) {
  const EXAMPLE_IN = [
    "# the client's network",
    "203.0.113.0/24",
    "198.51.100.10-20",
    "2001:db8:1::/64",
    "*.example.com",
    "https://app.example.net/login",
    "192.0.2.77/26",
  ].join("\n");
  const EXAMPLE_OUT = [
    "203.0.113.200-203.0.113.210  # production database",
    "vpn.example.com",
    "198.51.100.15",
  ].join("\n");
  const EXAMPLE_CHECK = ["203.0.113.205", "shop.example.com", "example.com", "198.51.100.0/27", "https://app.example.net/admin"].join("\n");

  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const inField = $("scope-in");
  const outField = $("scope-out");
  const checkField = $("scope-check");
  const status = $("scope-status");
  const out = $("scope-out-block");
  const TYPE = { ip: "address", cidr: "CIDR", range: "range", domain: "domain", wildcard: "wildcard", url: "URL" };
  const VERDICT = { in: ["in scope", "verify-ok"], partial: ["partly in scope", "scope-partial"], out: ["out of scope", "verify-bad"], none: ["not in scope", "verify-bad"], error: ["not understood", "verify-bad"] };
  let res = null;
  let timer = 0;

  function finding({ sev, title, detail }) {
    return el("li", { className: "finding" },
      el("span", { className: `sev sev--${sev === "info" ? "none" : sev}`, textContent: sev }),
      el("div", {}, el("b", { textContent: title }), el("p", { textContent: detail })));
  }

  function row(t) {
    const norm = el("td", {}, el("code", { textContent: t.value }));
    if (t.value !== t.raw) norm.append(el("span", { className: "scope-norm", textContent: " normalized" }));
    for (const n of t.notes) norm.append(el("div", { className: "scope-note", textContent: n }));
    if (t.type === "range" && t.cidrs && t.cidrs.length > 1) norm.append(el("div", { className: "scope-note", textContent: `= ${t.cidrs.map(SCOPE.cidrText).join(" + ")}` }));
    if (t.type === "url") norm.append(el("div", { className: "scope-note", textContent: `compared by host: ${t.host}` }));
    return el("tr", {},
      el("td", { textContent: String(t.line) }),
      el("td", { textContent: t.list === "in" ? "in" : "out", className: t.list === "in" ? "scope-in" : "scope-ex" }),
      el("td", { textContent: TYPE[t.type] }),
      norm,
      el("td", { textContent: SCOPE.sizeText(t) }));
  }

  function totalsRows(r) {
    const rows = [];
    for (const fam of [4, 6]) {
      const t = r.totals[fam];
      if (t.listed === 0n) continue;
      rows.push(el("dt", { textContent: `IPv${fam}` }), el("dd", { textContent: `${SCOPE.fmtCount(t.effective)} in scope${t.excluded ? ` (${SCOPE.fmtCount(t.listed)} listed, ${SCOPE.fmtCount(t.excluded)} excluded)` : ""}` }));
    }
    if (r.names) rows.push(el("dt", { textContent: "names" }), el("dd", { textContent: `${r.names} in-scope domain, wildcard or URL line${r.names === 1 ? "" : "s"}; names are not counted or resolved` }));
    return rows;
  }

  function renderCheck() {
    const lines = checkField.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean).slice(0, 200);
    $("scope-check-result").replaceChildren(...(!res ? [] : lines.map((l) => {
      const c = SCOPE.check(l, res);
      const [label, cls] = VERDICT[c.verdict];
      return el("li", { className: "finding" },
        el("span", { className: `scope-verdict ${cls}`, textContent: label }),
        el("div", {}, el("b", { textContent: c.target || l }), el("p", { textContent: c.detail })));
    })));
  }

  function render() {
    let r;
    try {
      r = SCOPE.analyze(inField.value, outField.value);
    } catch (e) {
      res = null;
      out.hidden = true;
      status.textContent = e.message;
      return;
    }
    res = r;
    const any = r.ins.length || r.outs.length || r.errors.length;
    out.hidden = !any;
    status.textContent = any ? `${r.ins.length} in scope, ${r.outs.length} out of scope${r.errors.length ? `, ${r.errors.length} not understood` : ""}.` : "";
    for (const [field, list] of [[inField, "in"], [outField, "out"]]) {
      if (r.errors.some((e) => e.list === list)) field.setAttribute("aria-invalid", "true");
      else field.removeAttribute("aria-invalid");
    }
    if (!any) { renderCheck(); return; }

    $("scope-findings").replaceChildren(...(r.findings.length ? r.findings.slice(0, 300).map(finding) : [el("li", { className: "finding" }, el("span", { className: "sev sev--none", textContent: "ok" }), el("div", {}, el("b", { textContent: "No overlaps or problems found" }), el("p", { textContent: "Every line parsed, and no inclusion and exclusion contradict each other." })))]));
    $("scope-totals").replaceChildren(...totalsRows(r));
    $("scope-totals-block").hidden = !$("scope-totals").childElementCount;
    $("scope-rows").replaceChildren(...[...r.ins, ...r.outs].map(row));

    const eff = SCOPE.effectiveCIDRs(r.effective);
    $("scope-effective-block").hidden = eff.list.length === 0;
    $("scope-effective").value = eff.list.map(SCOPE.cidrText).join("\n");
    $("scope-effective-note").textContent = eff.truncated
      ? `Only the first ${eff.list.length} blocks are shown; the exclusions cut the scope into more pieces than that.`
      : `${eff.list.length} CIDR block${eff.list.length === 1 ? "" : "s"}: the in-scope addresses minus the exclusions. Names are not included.`;
    renderCheck();
  }

  const later = () => { clearTimeout(timer); timer = setTimeout(render, 150); };
  inField.addEventListener("input", later);
  outField.addEventListener("input", later);
  checkField.addEventListener("input", renderCheck);
  $("scope-example").addEventListener("click", () => { inField.value = EXAMPLE_IN; outField.value = EXAMPLE_OUT; checkField.value = EXAMPLE_CHECK; render(); });
  $("scope-clear").addEventListener("click", () => { inField.value = ""; outField.value = ""; checkField.value = ""; render(); inField.focus(); });
  $("scope-copy").addEventListener("click", async () => {
    const btn = $("scope-copy");
    try { await navigator.clipboard.writeText($("scope-effective").value); btn.textContent = "copied"; } catch { $("scope-effective").select(); btn.textContent = "select + copy"; }
    setTimeout(() => { btn.textContent = "copy"; }, 1500);
  });
}
