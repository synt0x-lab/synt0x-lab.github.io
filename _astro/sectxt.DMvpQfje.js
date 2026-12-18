// security.txt generator and validator (RFC 9116). The validator parses a pasted file, including an
// OpenPGP cleartext-signed one, and checks the required fields, field syntax, URIs, the expiry date,
// Canonical against the URL the file is served from, and common mistakes from the drafts. The
// generator builds a file from a form and runs it through the same checks. Runs entirely in the
// browser; nothing is fetched, sent anywhere or stored, and output is rendered with textContent only.

const SECTXT = (() => {
  const MAX_IN = 64 * 1024;
  const DAY = 86400000;
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  class SecTxtError extends Error {}

  // RFC 9116 fields plus CSAF (registered in the IANA security.txt field registry by OASIS CSAF 2.0).
  const FIELDS = {
    "acknowledgments": { name: "Acknowledgments", uri: true },
    "canonical": { name: "Canonical", uri: true },
    "contact": { name: "Contact", uri: true, contact: true },
    "encryption": { name: "Encryption", uri: true, encryption: true },
    "expires": { name: "Expires", once: true },
    "hiring": { name: "Hiring", uri: true },
    "policy": { name: "Policy", uri: true },
    "preferred-languages": { name: "Preferred-Languages", once: true },
    "csaf": { name: "CSAF", uri: true },
  };
  // Names from the Internet-Drafts or common misspellings that parsers ignore.
  const MISTAKES = {
    "acknowledgements": "The RFC spells it Acknowledgments (American spelling). Parsers ignore Acknowledgements.",
    "acknowledgement": "The field is Acknowledgments. Parsers ignore this spelling.",
    "signature": "Signature was dropped in the drafts. Sign the file inline instead (an OpenPGP cleartext signature).",
    "permission": "Permission was dropped in the drafts and has no meaning in RFC 9116.",
    "expiry": "The field is Expires.", "expire": "The field is Expires.", "expiration": "The field is Expires.",
    "contacts": "The field is Contact, repeated once per contact.", "email": "Use Contact: mailto:…", "e-mail": "Use Contact: mailto:…",
    "preferred-language": "The field is Preferred-Languages.", "languages": "The field is Preferred-Languages.",
    "encryption-key": "The field is Encryption.", "pgp": "Use Encryption: with a URI to the key.", "policy-url": "The field is Policy.",
    "canonical-url": "The field is Canonical.", "hire": "The field is Hiring.", "hiring-url": "The field is Hiring.",
  };
  const ORDER = ["contact", "expires", "encryption", "acknowledgments", "preferred-languages", "canonical", "policy", "hiring", "csaf"];

  const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/;
  const LANGTAG = /^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$/;

  function parseDate(v) {
    const m = RFC3339.exec(v);
    if (!m) return null;
    const [, y, mo, d, h, mi, s] = m.map(Number);
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return null;
    const t = Date.parse(v.toUpperCase());
    if (Number.isNaN(t)) return null;
    // Date.parse rolls 2026-02-31 over to March; refuse that.
    if (new Date(Date.UTC(y, mo - 1, d)).getUTCDate() !== d) return null;
    return t;
  }

  function uri(v) {
    try { return new URL(v); } catch { return null; }
  }

  // Splits an OpenPGP cleartext-signed message (RFC 4880 §7) into its parts.
  function unwrap(text) {
    const lines = text.split(/\r?\n/);
    const begin = lines.findIndex((l) => l.trim() === "-----BEGIN PGP SIGNED MESSAGE-----");
    if (begin === -1) {
      const stray = lines.findIndex((l) => /^-----(BEGIN|END) PGP /.test(l.trim()));
      return { signed: false, body: lines.map((l, i) => ({ n: i + 1, text: l })), stray: stray === -1 ? null : stray + 1 };
    }
    const r = { signed: true, before: lines.slice(0, begin).some((l) => l.trim()), hash: [], body: [], after: false, complete: false, noDash: false };
    let i = begin + 1;
    for (; i < lines.length && lines[i].trim(); i++) {
      const m = /^Hash:\s*(.+)$/i.exec(lines[i].trim());
      if (m) r.hash.push(...m[1].split(",").map((x) => x.trim().toUpperCase()));
    }
    i++;
    const sig = lines.findIndex((l, j) => j >= i && l.trim() === "-----BEGIN PGP SIGNATURE-----");
    const end = sig === -1 ? lines.length : sig;
    for (let j = i; j < end; j++) {
      let l = lines[j];
      if (l.startsWith("- ")) l = l.slice(2);
      else if (l.startsWith("-")) r.noDash = true;
      r.body.push({ n: j + 1, text: l });
    }
    if (sig !== -1) {
      const fin = lines.findIndex((l, j) => j > sig && l.trim() === "-----END PGP SIGNATURE-----");
      r.complete = fin !== -1;
      if (fin !== -1) r.after = lines.slice(fin + 1).some((l) => l.trim());
    }
    return r;
  }

  // opts: { now: ms, url: "https://…" (where the file is served, optional) }
  function validate(text, opts = {}) {
    if (typeof text !== "string") text = String(text);
    if (text.length > MAX_IN) throw new SecTxtError(`That's ${Math.round(text.length / 1024)} KiB; the limit is ${MAX_IN / 1024} KiB. A security.txt file is a few lines.`);
    if (!text.trim()) return null;
    const now = opts.now ?? Date.now();
    const findings = [];
    const add = (severity, title, detail, line) => findings.push({ severity, title, detail, line });

    if (text.charCodeAt(0) === 0xfeff) {
      text = text.slice(1);
      add("info", "Byte order mark at the start", "The file starts with a UTF-8 BOM. Most parsers cope, but some will read the first field name with an invisible character in front of it.");
    }
    if (/\r(?!\n)/.test(text)) add("low", "Bare CR line endings", "Lines must end in LF or CRLF.");

    const u = unwrap(text);
    if (u.stray) add("high", "Broken PGP block", "There's a PGP armour line, but no -----BEGIN PGP SIGNED MESSAGE----- header. If the file is meant to be signed, sign it again with gpg --clearsign.", u.stray);
    if (u.signed) {
      if (u.before) add("high", "Content before the signed message", "Lines before -----BEGIN PGP SIGNED MESSAGE----- aren't covered by the signature. Anyone who can change the file can add a field there and it still verifies.");
      if (!u.complete) add("high", "Signature block missing or incomplete", "The signed message has no complete -----BEGIN/END PGP SIGNATURE----- block, so it can't be verified.");
      if (u.after) add("high", "Content after the signature", "Lines after the signature aren't covered by it, and a parser may still read them.");
      if (u.hash.some((h) => h === "SHA1" || h === "MD5")) add("medium", `Signed with ${u.hash.filter((h) => h === "SHA1" || h === "MD5").join(", ")}`, "Re-sign with a SHA-256 or stronger digest (gpg --clearsign --digest-algo SHA512).");
      if (u.noDash) add("medium", "Unescaped dash line", "Inside a cleartext signature, a line that starts with a dash must be written as '- -…'. gpg does this itself; a hand-edited file can break verification.");
    }

    const fields = [];
    const unknown = [];
    for (const { n, text: raw } of u.body) {
      const l = raw.replace(/\s+$/, "");
      if (!l.trim() || /^\s*#/.test(l)) continue;
      const m = /^([^:\s]+)\s*:(\s*)(.*)$/.exec(l);
      if (!m || !/^[A-Za-z0-9-]+$/.test(m[1])) { add("medium", "Line is neither a field nor a comment", `"${l.slice(0, 60)}" doesn't have the form Name: value and doesn't start with #. Parsers skip it.`, n); continue; }
      const key = m[1].toLowerCase();
      if (/^\s/.test(raw)) add("low", "Indented field", "Field names start at the beginning of the line. Folding a value over several lines isn't allowed.", n);
      if (m[2] === "" && m[3]) add("info", "No space after the colon", `The RFC's grammar has one space after "${m[1]}:". Most parsers accept it without.`, n);
      if (FIELDS[key]) fields.push({ key, name: m[1], value: m[3].trim(), line: n });
      else unknown.push({ key, name: m[1], value: m[3].trim(), line: n });
    }
    const of = (k) => fields.filter((f) => f.key === k);

    for (const f of unknown) {
      if (MISTAKES[f.key]) add("medium", `Unknown field ${f.name}`, MISTAKES[f.key], f.line);
      else if (!/^x-/i.test(f.key)) add("info", `Unknown field ${f.name}`, "Not defined in RFC 9116 or registered with IANA. Parsers must ignore unknown fields, so it does nothing unless someone reads the file by hand.", f.line);
    }
    for (const [k, def] of Object.entries(FIELDS)) {
      const list = of(k);
      if (def.once && list.length > 1) add("high", `${def.name} appears ${list.length} times`, `${def.name} must appear at most once. Parsers disagree on which one wins.`, list[1].line);
      for (const f of list) {
        if (!f.value) { add("high", `Empty ${def.name}`, "The field has no value.", f.line); continue; }
        if (f.name !== def.name) add("info", `${f.name} written in unusual case`, `Field names are case-insensitive, so this works; the RFC writes it ${def.name}.`, f.line);
      }
    }

    // Contact (required)
    const contacts = of("contact").filter((f) => f.value);
    if (!contacts.length) add("critical", "No Contact field", "Contact is required: it's the reason the file exists. Add at least one, e.g. Contact: mailto:security@example.com.");
    for (const f of contacts) {
      if (/^[^\s:@]+@[^\s@]+\.[^\s@]+$/.test(f.value)) { add("high", "Contact is an address, not a URI", `Write it as mailto:${f.value}. A bare address isn't a valid value and strict parsers drop it.`, f.line); continue; }
      const x = uri(f.value);
      if (!x) { add("high", "Contact isn't a URI", `"${f.value.slice(0, 60)}" can't be parsed as a URI.`, f.line); continue; }
      if (x.protocol === "http:") add("high", "Contact uses http://", "Web URIs must start with https://. Reports sent over http can be read and changed in transit.", f.line);
      else if (x.protocol === "mailto:") { if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(decodeURIComponent(x.pathname))) add("medium", "mailto: without a valid address", `"${f.value}" doesn't contain a usable e-mail address.`, f.line); }
      else if (x.protocol === "tel:") { if (!/^\+?[0-9().\- ]{5,}$/.test(decodeURIComponent(x.pathname))) add("low", "tel: number looks wrong", "Use the international form, e.g. tel:+1-201-555-0123.", f.line); }
      else if (x.protocol !== "https:") add("medium", `Contact uses ${x.protocol}`, "Expected mailto:, tel: or https://. Researchers' tools may not know what to do with this scheme.", f.line);
    }
    if (contacts.length && contacts.every((f) => /^https:/i.test(f.value))) add("info", "Only web contacts", "A form is fine, but an e-mail address is what most researchers and their tools look for first. List contacts in order of preference.");

    // Expires (required)
    const exp = of("expires")[0];
    let expires = null;
    if (!exp) add("critical", "No Expires field", "Expires is required since RFC 9116. Without it the file doesn't conform and a researcher can't tell whether it's still maintained.");
    else if (exp.value) {
      expires = parseDate(exp.value);
      if (expires === null) add("high", "Expires isn't an RFC 3339 date-time", `"${exp.value.slice(0, 40)}" must look like 2027-06-30T23:59:59Z (date, T, time, and Z or an offset).`, exp.line);
      else if (expires <= now) add("critical", "The file has expired", `It expired on ${new Date(expires).toISOString().slice(0, 10)}. Researchers should treat the contents as stale. Review the contacts and set a new date.`, exp.line);
      else if (expires - now > 366 * DAY) add("medium", "Expires is more than a year away", "The RFC recommends less than a year, so that someone has to look at the contacts at least once a year. A date far away is how files outlive the team that wrote them.", exp.line);
      else if (expires - now < 30 * DAY) add("low", "Expires within 30 days", `It expires on ${new Date(expires).toISOString().slice(0, 10)}. Renew it before then.`, exp.line);
    }

    // URIs in the other fields
    for (const k of ["encryption", "acknowledgments", "canonical", "policy", "hiring", "csaf"]) {
      for (const f of of(k)) {
        if (!f.value) continue;
        const x = uri(f.value);
        const name = FIELDS[k].name;
        if (!x) { add("medium", `${name} isn't a URI`, `"${f.value.slice(0, 60)}" can't be parsed as a URI.`, f.line); continue; }
        if (x.protocol === "http:") add(k === "canonical" || k === "encryption" || k === "csaf" ? "high" : "medium", `${name} uses http://`, "Web URIs must start with https://." + (k === "encryption" ? " A key fetched over http can be swapped in transit." : ""), f.line);
        else if (k === "encryption") {
          if (!["https:", "openpgp4fpr:", "dns:"].includes(x.protocol)) add("low", `Encryption uses ${x.protocol}`, "Expected https://, openpgp4fpr: or dns:.", f.line);
          if (/-----BEGIN PGP/.test(f.value)) add("high", "Key pasted into Encryption", "Encryption takes a URI to the key, not the key itself.", f.line);
        } else if (x.protocol !== "https:") add("low", `${name} uses ${x.protocol}`, "Expected an https:// URI.", f.line);
        if (k === "csaf" && x.protocol === "https:" && !/\/provider-metadata\.json$/.test(x.pathname)) add("low", "CSAF doesn't point to provider-metadata.json", "CSAF 2.0 expects the URL of a provider-metadata.json file.", f.line);
        if (k === "canonical" && x.protocol === "https:" && !/^\/(\.well-known\/)?security\.txt$/.test(x.pathname)) add("low", "Canonical isn't at the standard path", "Canonical should be the URI the file is served from, normally https://<host>/.well-known/security.txt.", f.line);
      }
    }

    // Preferred-Languages
    const pl = of("preferred-languages")[0];
    if (pl && pl.value) {
      const bad = pl.value.split(",").map((x) => x.trim()).filter((x) => !LANGTAG.test(x));
      if (bad.length) add("medium", "Preferred-Languages has invalid tags", `${bad.map((b) => `"${b || "(empty)"}"`).join(", ")} isn't a language tag such as en or de-AT. Separate tags with commas.`, pl.line);
    }

    // Signature and Canonical
    const canon = of("canonical").map((f) => f.value).filter(Boolean);
    if (u.signed && !canon.length) add("medium", "Signed without Canonical", "A signed file should list where it lives in Canonical. Otherwise a valid signed file can be copied to another domain and still verify.");
    if (!u.signed) add("info", "Not signed", "Signing is optional. A signature only helps if researchers can get your key from somewhere other than this file.");

    // Where it's served
    let served = null;
    if (opts.url) {
      served = uri(opts.url);
      if (!served || !/^https?:$/.test(served.protocol)) add("medium", "Served-from URL isn't a web URL", "Enter the full URL, e.g. https://example.com/.well-known/security.txt.");
      else {
        if (served.protocol !== "https:") add("high", "Served over http", "The file must be served over HTTPS. Over http, anyone on the path can replace the contacts.");
        if (served.pathname === "/security.txt") add("low", "Served at /security.txt", "The standard location is /.well-known/security.txt. The root path is only for backwards compatibility and should redirect there.");
        else if (served.pathname !== "/.well-known/security.txt") add("medium", "Not at the standard path", "Clients only look at /.well-known/security.txt (and /security.txt for older tools). A file anywhere else won't be found.");
        if (canon.length && !canon.some((c) => { const x = uri(c); return x && x.href === served.href; })) add("high", "Served URL isn't listed in Canonical", "When Canonical is present and the file was fetched from a URL it doesn't list, clients shouldn't trust the contents. Often a sign of a file copied from another site or a staging host.");
      }
    }

    findings.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || (a.line || 0) - (b.line || 0));
    return {
      signed: u.signed, fields, unknown, findings, expires, served,
      valid: !findings.some((f) => f.severity === "critical" || f.severity === "high"),
    };
  }

  // Generator. o: { contacts: [..], expires: ms, encryption: [..], acknowledgments, policy, hiring, csaf: [..], languages: "en, de", canonical: [..], comment }
  function normaliseContact(c) {
    c = c.trim();
    if (/^[^\s:@]+@[^\s@]+\.[^\s@]+$/.test(c)) return `mailto:${c}`;
    if (/^\+[0-9][0-9().\- ]{4,}$/.test(c)) return `tel:${c.replace(/[ ().]/g, "-").replace(/-+/g, "-").replace(/-$/, "")}`;
    return c;
  }
  function expiresValue(ms) {
    return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  }
  function generate(o) {
    const out = [];
    const list = (v) => (Array.isArray(v) ? v : String(v || "").split(/\r?\n/)).map((x) => x.trim()).filter(Boolean);
    if (o.comment) for (const c of String(o.comment).split(/\r?\n/)) out.push(`# ${c}`.trimEnd());
    for (const c of list(o.contacts)) out.push(`Contact: ${normaliseContact(c)}`);
    if (o.expires !== undefined && o.expires !== null && !Number.isNaN(o.expires)) out.push(`Expires: ${expiresValue(o.expires)}`);
    for (const x of list(o.encryption)) out.push(`Encryption: ${x}`);
    for (const x of list(o.acknowledgments)) out.push(`Acknowledgments: ${x}`);
    const langs = String(o.languages || "").split(/[,\s]+/).filter(Boolean);
    if (langs.length) out.push(`Preferred-Languages: ${langs.join(", ")}`);
    for (const x of list(o.canonical)) out.push(`Canonical: ${x}`);
    for (const x of list(o.policy)) out.push(`Policy: ${x}`);
    for (const x of list(o.hiring)) out.push(`Hiring: ${x}`);
    for (const x of list(o.csaf)) out.push(`CSAF: ${x}`);
    return out.join("\n") + "\n";
  }

  return { validate, generate, normaliseContact, parseDate, unwrap, FIELDS, ORDER, SecTxtError };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = SECTXT;

if (typeof document !== "undefined" && document.getElementById("sectxt")) {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const DAY = 86400000;
  let timer = 0;
  let dlUrl = null;

  function renderFindings(list, target) {
    target.replaceChildren(...list.map((f) => el("li", { className: "finding" },
      el("span", { className: `sev sev--${f.severity === "info" ? "none" : f.severity}`, textContent: f.severity }),
      el("div", {}, el("b", { textContent: f.line ? `${f.title} · line ${f.line}` : f.title }), el("p", { textContent: f.detail })))));
  }
  function summary(r) {
    const crit = r.findings.filter((f) => f.severity === "critical" || f.severity === "high").length;
    return [r.valid ? "conforms to RFC 9116" : `${crit} problem${crit === 1 ? "" : "s"} to fix`, `${r.fields.length} field${r.fields.length === 1 ? "" : "s"}`, r.signed ? "signed (signature not verified)" : "unsigned", r.expires ? `expires ${new Date(r.expires).toISOString().slice(0, 10)}` : null].filter(Boolean).join(" · ");
  }

  // ---- generator ----
  const gen = {
    contacts: $("sectxt-g-contacts"), expires: $("sectxt-g-expires"), domain: $("sectxt-g-domain"), encryption: $("sectxt-g-encryption"),
    policy: $("sectxt-g-policy"), acknowledgments: $("sectxt-g-ack"), hiring: $("sectxt-g-hiring"), csaf: $("sectxt-g-csaf"), languages: $("sectxt-g-langs"),
  };
  const dateIn = (ms) => new Date(ms).toISOString().slice(0, 10);
  gen.expires.value = dateIn(Date.now() + 335 * DAY);
  gen.expires.min = dateIn(Date.now() + DAY);

  function host() {
    let d = gen.domain.value.trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
    return /^[a-z0-9.-]+(:\d+)?$/i.test(d) ? d.toLowerCase() : "";
  }
  function buildOpts() {
    const h = host();
    const e = gen.expires.value ? Date.parse(`${gen.expires.value}T23:59:59Z`) : null;
    return {
      contacts: gen.contacts.value, expires: e, encryption: gen.encryption.value, acknowledgments: gen.acknowledgments.value,
      policy: gen.policy.value, hiring: gen.hiring.value, csaf: gen.csaf.value, languages: gen.languages.value,
      canonical: h ? [`https://${h}/.well-known/security.txt`] : [],
    };
  }
  function renderGen() {
    const text = SECTXT.generate(buildOpts());
    $("sectxt-g-out").textContent = text;
    const r = SECTXT.validate(text, { url: host() ? `https://${host()}/.well-known/security.txt` : undefined });
    const shown = r ? r.findings.filter((f) => f.title !== "Not signed") : [];
    $("sectxt-g-summary").textContent = r ? summary(r) : "";
    renderFindings(shown, $("sectxt-g-findings"));
    if (dlUrl) URL.revokeObjectURL(dlUrl);
    dlUrl = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
    $("sectxt-g-download").href = dlUrl;
  }
  for (const i of Object.values(gen)) i.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(renderGen, 120); });
  $("sectxt-g-copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("sectxt-g-out").textContent); $("sectxt-g-status").textContent = "Copied."; }
    catch { $("sectxt-g-status").textContent = "Copy failed; select the text and copy it by hand."; }
  });
  $("sectxt-g-check").addEventListener("click", () => { $("sectxt-input").value = $("sectxt-g-out").textContent; $("sectxt-url").value = host() ? `https://${host()}/.well-known/security.txt` : ""; renderVal(); $("sectxt-val").scrollIntoView(); });
  renderGen();

  // ---- validator ----
  const input = $("sectxt-input");
  const status = $("sectxt-status");
  function renderVal() {
    let r;
    try {
      r = SECTXT.validate(input.value, { url: $("sectxt-url").value.trim() || undefined });
    } catch (e) {
      if (!(e instanceof SECTXT.SecTxtError)) throw e;
      $("sectxt-out").hidden = true;
      status.textContent = e.message;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    input.removeAttribute("aria-invalid");
    status.textContent = "";
    if (!r) { $("sectxt-out").hidden = true; return; }
    $("sectxt-out").hidden = false;
    $("sectxt-summary").textContent = summary(r);
    renderFindings(r.findings, $("sectxt-findings"));
    $("sectxt-fields").replaceChildren(...[...r.fields, ...r.unknown].sort((a, b) => a.line - b.line).map((f) => el("tr", {},
      el("td", { textContent: String(f.line) }),
      el("td", { textContent: SECTXT.FIELDS[f.key] ? SECTXT.FIELDS[f.key].name : `${f.name} (unknown)` }),
      el("td", { textContent: f.value || "(empty)" }))));
  }
  const later = () => { clearTimeout(timer); timer = setTimeout(renderVal, 150); };
  input.addEventListener("input", later);
  $("sectxt-url").addEventListener("input", later);
  $("sectxt-file").addEventListener("change", async () => {
    const f = $("sectxt-file").files[0];
    if (!f) return;
    if (f.size > 64 * 1024) { status.textContent = "That file is over 64 KiB; a security.txt file is a few lines."; return; }
    input.value = await f.text();
    renderVal();
  });
  const EXAMPLE_BAD = [
    "# Our security contact",
    "Contact: security@example.com",
    "Contact: http://example.com/report",
    "Expires: 2024-12-31",
    "Acknowledgements: https://example.com/hall-of-fame",
    "Preferred-Languages: en; de",
    "Canonical: https://www.example.org/.well-known/security.txt",
    "Encryption: http://example.com/pgp-key.txt",
  ].join("\n");
  $("sectxt-example").addEventListener("click", () => { input.value = EXAMPLE_BAD; $("sectxt-url").value = "https://example.com/.well-known/security.txt"; renderVal(); });
  $("sectxt-clear").addEventListener("click", () => { input.value = ""; $("sectxt-url").value = ""; renderVal(); input.focus(); });
}
