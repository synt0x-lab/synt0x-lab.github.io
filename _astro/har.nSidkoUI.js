// HAR viewer and sanitizer. Loads a HAR file (a browser's network log), lists what's sensitive in
// it, and produces a sanitized copy to share. Runs entirely in the browser: the file is read
// locally, nothing is sent anywhere or stored, and sensitive values are never displayed.
// Needs secrets.js (SECRETS) and, for the header checks, csp.js + headers.js (HDRS).

const HARS = (() => {
  const MAX_BYTES = 64 * 1024 * 1024;
  const SCAN_LIMIT = 4 * 1024 * 1024 - 1;
  const SEC = typeof SECRETS !== "undefined" ? SECRETS : (typeof require === "function" ? require("./secrets.js") : null);
  const HDR = typeof HDRS !== "undefined" ? HDRS : (typeof require === "function" ? require("./headers.js") : null);
  const R = "REDACTED";

  const AUTH_HEADERS = /^(authorization|proxy-authorization)$/i;
  const SECRET_HEADERS = /^(x-api-key|api-key|apikey|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|csrf-token|x-amz-security-token|x-goog-api-key|x-functions-key|ocp-apim-subscription-key)$|token|secret|api-?key|session|signature|credential|password/i;
  const NOT_SECRET_HEADERS = /^(access-control-|www-authenticate$|sec-|x-content-type|content-security-policy)/i;
  const URL_HEADERS = /^(referer|location|origin|content-location|:path|link|refresh)$/i;
  const SENSITIVE_NAME = /pass(word|wd)?$|^pwd$|secret|token|api[-_]?key|apikey|authorization|^auth$|credential|private[-_]?key|^otp$|^pin$|^ssn$|card[-_]?(number|no)|^cvv|^cvc|session[-_]?id|^sessid$|^sid$|^jsessionid$|^phpsessid$|signature|^sig$|^code$|^state$|^nonce$|^samlrequest$|^samlresponse$|^relaystate$|^ticket$|^assertion$|^key$|^x-amz-(credential|signature|security-token)$|^x-goog-(credential|signature)$|refresh|cookie/i;
  const TEXTUAL = /^(text\/|application\/(json|[\w.+-]*\+json|javascript|ecmascript|xml|[\w.+-]*\+xml|x-www-form-urlencoded|graphql))|^$/i;

  const isRedacted = (v) => /^\[?REDACTED/i.test(String(v)) || v === "";

  class HarError extends Error {}

  function parse(text) {
    const s = String(text);
    if (s.length > MAX_BYTES) throw new HarError("The file is larger than 64 MiB. Export a shorter recording.");
    if (!s.trim()) return null;
    let har;
    try { har = JSON.parse(s.replace(/^﻿/, "")); } catch { throw new HarError("This isn't valid JSON, so it can't be a HAR file."); }
    if (!har || typeof har !== "object" || !har.log || !Array.isArray(har.log.entries)) throw new HarError("This JSON has no log.entries array. A HAR file is a JSON object with log.entries.");
    return har;
  }

  // One walker serves both purposes: with `apply`, it changes the copy it's given; without, it only
  // records what it would change. Records hold where and what, never the value.
  function walk(har, opts = {}) {
    const rec = [];
    const apply = !!opts.apply;
    const add = (entry, kind, where, name) => rec.push({ entry, kind, where, name });

    function scanText(s, entry, where) {
      if (typeof s !== "string" || !s) return s;
      if (s.length > SCAN_LIMIT) { add(entry, "Too large to scan", where, `${s.length} chars`); return apply ? "[REMOVED: too large to scan]" : s; }
      const { text, hits } = SEC.redactString(s);
      const real = hits.filter((h) => !/REDACTED/i.test(h.value));
      for (const h of real) add(entry, h.name, where, "");
      return apply && real.length ? text : s;
    }

    function url(u, entry, where) {
      if (typeof u !== "string" || !u) return u;
      let out = u.replace(/^([a-z][a-z0-9+.-]*:\/\/)([^@/?#\s]+)@/i, (m, scheme, ui) => {
        if (isRedacted(ui)) return m;
        add(entry, "Credentials in a URL", where, "user:password");
        return `${scheme}${R}@`;
      });
      out = out.replace(/([?&#;])([^=&#;?]*)=([^&#;]*)/g, (m, sep, name, val) => {
        let n = name;
        try { n = decodeURIComponent(name.replace(/\+/g, " ")); } catch { /* keep raw */ }
        if (!val || isRedacted(val) || !SENSITIVE_NAME.test(n)) return m;
        add(entry, "Sensitive URL parameter", where, n);
        return `${sep}${name}=${R}`;
      });
      out = scanText(out, entry, where);
      return apply ? out : u;
    }

    function cookieList(v) {
      return v.split(";").map((p) => {
        const i = p.indexOf("=");
        return i === -1 || isRedacted(p.slice(i + 1).trim()) ? p : `${p.slice(0, i)}=${R}`;
      }).join(";");
    }

    function headers(list, entry, side) {
      if (!Array.isArray(list)) return;
      for (const h of list) {
        if (!h || typeof h.name !== "string" || typeof h.value !== "string") continue;
        const n = h.name.toLowerCase();
        const where = `${side} header ${h.name}`;
        let v = h.value;
        if (n === "cookie") {
          if (v.split(";").some((p) => p.includes("=") && !isRedacted(p.slice(p.indexOf("=") + 1).trim()))) { add(entry, "Cookie", where, ""); v = cookieList(v); }
        } else if (n === "set-cookie") {
          v = v.split("\n").map((line) => {
            const semi = line.indexOf(";");
            const first = semi === -1 ? line : line.slice(0, semi);
            const eq = first.indexOf("=");
            if (eq === -1 || isRedacted(first.slice(eq + 1).trim())) return line;
            add(entry, "Set-Cookie", where, first.slice(0, eq).trim());
            return `${first.slice(0, eq)}=${R}${semi === -1 ? "" : line.slice(semi)}`;
          }).join("\n");
        } else if (AUTH_HEADERS.test(n)) {
          const m = /^(\S+\s+)?(.*)$/.exec(v);
          const scheme = m[1] && /^(bearer|basic|digest|negotiate|ntlm|token|hoba|mutual|aws4-hmac-sha256|dpop)\s+$/i.test(m[1]) ? m[1] : "";
          if (!isRedacted(scheme ? m[2] : v)) { add(entry, "Authorization header", where, scheme.trim() || "credentials"); v = `${scheme}${R}`; }
        } else if (SECRET_HEADERS.test(n) && !NOT_SECRET_HEADERS.test(n)) {
          if (!isRedacted(v)) { add(entry, "Token or key header", where, h.name); v = R; }
        } else if (URL_HEADERS.test(n)) {
          v = url(v, entry, where);
        } else {
          v = scanText(v, entry, where);
        }
        if (apply) h.value = v;
      }
    }

    function nameValues(list, entry, where, kind) {
      if (!Array.isArray(list)) return;
      for (const p of list) {
        if (!p || typeof p.name !== "string") continue;
        const sensitive = kind === "cookie" || SENSITIVE_NAME.test(p.name);
        if (sensitive && typeof p.value === "string" && !isRedacted(p.value)) {
          add(entry, kind === "cookie" ? "Cookie" : kind, where, p.name);
          if (apply) p.value = R;
        } else if (typeof p.value === "string") {
          const v = scanText(p.value, entry, `${where} ${p.name}`);
          if (apply) p.value = v;
        }
      }
    }

    function json(v, entry, where, depth = 0) {
      if (depth > 64) return v;
      if (Array.isArray(v)) return v.map((x) => json(x, entry, where, depth + 1));
      if (v && typeof v === "object") {
        const o = {};
        for (const [k, x] of Object.entries(v)) {
          if (SENSITIVE_NAME.test(k) && x !== null && typeof x !== "object" && !isRedacted(x)) { add(entry, "Sensitive body field", where, k); o[k] = R; }
          else o[k] = json(x, entry, where, depth + 1);
        }
        return o;
      }
      return typeof v === "string" ? (apply ? scanText(v, entry, where) : (scanText(v, entry, where), v)) : v;
    }

    function form(s, entry, where) {
      return s.split("&").map((pair) => {
        const i = pair.indexOf("=");
        if (i === -1) return pair;
        let n = pair.slice(0, i);
        try { n = decodeURIComponent(n.replace(/\+/g, " ")); } catch { /* keep raw */ }
        const val = pair.slice(i + 1);
        if (val && !isRedacted(val) && SENSITIVE_NAME.test(n)) { add(entry, "Sensitive body field", where, n); return `${pair.slice(0, i)}=${R}`; }
        return pair;
      }).join("&");
    }

    // Redact a body by its type: JSON field by field, form data by parameter, anything else by
    // secret pattern. Returns the new text.
    function body(text, mime, entry, where) {
      if (typeof text !== "string" || !text) return text;
      if (text.length > SCAN_LIMIT) { add(entry, "Too large to scan", where, `${text.length} chars`); return "[REMOVED: too large to scan]"; }
      const m = (mime || "").toLowerCase();
      const before = rec.length;
      let out = null;
      if (/json/.test(m) || /^\s*[{[]/.test(text)) {
        try { out = JSON.stringify(json(JSON.parse(text), entry, where)); } catch { /* not JSON after all */ }
      }
      if (out === null) out = /x-www-form-urlencoded/.test(m) ? scanText(form(text, entry, where), entry, where) : scanText(text, entry, where);
      return rec.length === before ? text : out; // untouched bodies keep their exact bytes
    }

    function b64decode(s) {
      const bin = atob(s.replace(/\s+/g, ""));
      return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
    }
    function b64encode(s) {
      const bytes = new TextEncoder().encode(s);
      let bin = "";
      for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      return btoa(bin);
    }

    for (const p of har.log.pages || []) {
      if (p && typeof p.title === "string") { const t = url(p.title, null, "page title"); if (apply) p.title = t; }
    }
    har.log.entries.forEach((e, i) => {
      if (!e || typeof e !== "object") return;
      const rq = e.request || {};
      const rs = e.response || {};
      const u = url(rq.url, i, "request URL");
      if (apply && typeof rq.url === "string") rq.url = u;
      headers(rq.headers, i, "request");
      headers(rs.headers, i, "response");
      nameValues(rq.cookies, i, "request cookie", "cookie");
      nameValues(rs.cookies, i, "response cookie", "cookie");
      nameValues(rq.queryString, i, "query parameter", "Sensitive URL parameter");
      if (typeof rs.redirectURL === "string") { const r = url(rs.redirectURL, i, "redirect URL"); if (apply) rs.redirectURL = r; }

      const pd = rq.postData;
      if (pd && typeof pd === "object") {
        if (opts.dropRequestBodies && (pd.text || (pd.params && pd.params.length))) {
          add(i, "Request body removed", "request body", "");
          if (apply) { delete pd.text; pd.params = []; pd.comment = "removed by sanitizer"; }
        } else {
          nameValues(pd.params, i, "request body", "Sensitive body field");
          const t = body(pd.text, pd.mimeType, i, "request body");
          if (apply && typeof pd.text === "string") pd.text = t;
        }
      }

      const c = rs.content;
      if (c && typeof c === "object" && typeof c.text === "string" && c.text && !/^\[REMOVED/.test(c.text)) {
        if (opts.dropResponseBodies) {
          add(i, "Response body removed", "response body", "");
          if (apply) { delete c.text; delete c.encoding; c.comment = "removed by sanitizer"; }
        } else if (TEXTUAL.test(c.mimeType || "")) {
          if (c.encoding === "base64") {
            let decoded = null;
            try { decoded = b64decode(c.text); } catch { /* binary after all */ }
            if (decoded !== null) { const t = body(decoded, c.mimeType, i, "response body"); if (apply && t !== decoded) c.text = b64encode(t); }
          } else {
            const t = body(c.text, c.mimeType, i, "response body");
            if (apply) c.text = t;
          }
        }
      }
      for (const msg of e._webSocketMessages || []) {
        if (!msg || typeof msg.data !== "string") continue;
        if (opts.dropResponseBodies) { add(i, "WebSocket message removed", "WebSocket", ""); if (apply) msg.data = "[REMOVED by sanitizer]"; }
        else { const t = body(msg.data, "", i, "WebSocket message"); if (apply) msg.data = t; }
      }
    });
    return rec;
  }

  function inventory(har, opts = {}) { return walk(har, { ...opts, apply: false }); }

  function sanitize(har, opts = {}) {
    const copy = typeof structuredClone === "function" ? structuredClone(har) : JSON.parse(JSON.stringify(har));
    const changes = walk(copy, { ...opts, apply: true });
    if (copy.log.creator && typeof copy.log.creator === "object") copy.log.comment = `${copy.log.comment ? `${copy.log.comment} · ` : ""}sanitized in the browser; review before sharing`;
    const residual = walk(copy, { apply: false }).filter((r) => !/removed/i.test(r.kind));
    return { har: copy, changes, residual };
  }

  function group(rec) {
    const by = new Map();
    for (const r of rec) {
      const e = by.get(r.kind) || { kind: r.kind, count: 0, names: new Map(), entries: new Set() };
      e.count++;
      if (r.name) e.names.set(r.name, (e.names.get(r.name) || 0) + 1);
      if (r.entry !== null) e.entries.add(r.entry);
      by.set(r.kind, e);
    }
    return [...by.values()].sort((a, b) => b.count - a.count);
  }

  // Overview of the recording, with URLs shown sanitized.
  function overview(har) {
    const hosts = new Map();
    let http = 0, start = Infinity, end = -Infinity;
    const rows = har.log.entries.map((e, i) => {
      const rq = (e && e.request) || {};
      const rs = (e && e.response) || {};
      let host = "", path = "", scheme = "";
      try { const u = new URL(rq.url); host = u.host; path = u.pathname; scheme = u.protocol; } catch { path = String(rq.url || ""); }
      if (scheme === "http:") http++;
      const h = hosts.get(host) || { host, count: 0, http: 0 };
      h.count++; if (scheme === "http:") h.http++;
      hosts.set(host, h);
      const t = Date.parse(e && e.startedDateTime);
      if (!Number.isNaN(t)) { start = Math.min(start, t); end = Math.max(end, t + (Number(e.time) || 0)); }
      const mime = ((rs.content && rs.content.mimeType) || "").split(";")[0];
      const query = /[?#]/.test(String(rq.url || ""));
      return { i, method: rq.method || "", status: rs.status, host, path: path + (query ? "?…" : ""), mime, size: rs.content && rs.content.size, type: e && e._resourceType };
    });
    return { rows, hosts: [...hosts.values()].sort((a, b) => b.count - a.count), http, start: Number.isFinite(start) ? start : null, end: Number.isFinite(end) ? end : null, pages: (har.log.pages || []).length, creator: har.log.creator };
  }

  // HTML documents in the recording, each run through the headers analyzer.
  function documents(har, limit = 25) {
    if (!HDR) return [];
    const out = [];
    har.log.entries.forEach((e, i) => {
      if (out.length >= limit || !e || !e.response) return;
      const rs = e.response;
      const mime = ((rs.content && rs.content.mimeType) || "").toLowerCase();
      const isDoc = e._resourceType === "document" || (/^text\/html/.test(mime) && rs.status >= 200 && rs.status < 300);
      if (!isDoc) return;
      const headers = (rs.headers || []).filter((h) => h && typeof h.name === "string" && !h.name.startsWith(":")).map((h) => ({ name: h.name, lname: h.name.toLowerCase(), value: String(h.value) }));
      let u = "";
      try { const x = new URL(e.request.url); u = x.origin + x.pathname; } catch { u = String(e.request && e.request.url); }
      const r = HDR.analyze({ headers, status: `${rs.httpVersion || "HTTP"} ${rs.status}`, responses: 1, junk: [] });
      out.push({ i, url: u, status: rs.status, findings: r.findings });
    });
    return out;
  }

  return { parse, inventory, sanitize, group, overview, documents, HarError, SENSITIVE_NAME };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = HARS;

if (typeof document !== "undefined" && document.getElementById("har")) {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const status = $("har-status");
  const out = $("har-out");
  let har = null;
  let fileName = "recording.har";

  // A small synthetic recording. Values are built from parts so the page source holds no
  // complete token; none of them is real.
  function example() {
    const j = (...p) => p.join("");
    const jwt = j("eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiJ1c2VyLTQyIiwiZXhwIjoxOTAwMDAwMDAwfQ", ".bm90LWEtcmVhbC1zaWduYXR1cmU");
    const t = "2026-11-30T09:00:00.000Z";
    const H = (o) => Object.entries(o).map(([name, value]) => ({ name, value }));
    return {
      log: {
        version: "1.2", creator: { name: "example", version: "1" }, pages: [{ id: "p1", title: "https://shop.example/account", startedDateTime: t }],
        entries: [
          { startedDateTime: t, time: 120, _resourceType: "document",
            request: { method: "GET", url: "https://shop.example/account", httpVersion: "HTTP/2", headers: H({ cookie: j("session=", "8f2c9e7a1b4d4c3e9f0a6b5d2c1e8f7a", "; theme=dark") }), cookies: [{ name: "session", value: j("8f2c9e7a", "1b4d4c3e9f0a6b5d2c1e8f7a") }], queryString: [] },
            response: { status: 200, statusText: "", httpVersion: "HTTP/2", headers: H({ "content-type": "text/html; charset=utf-8", "strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff", "set-cookie": j("session=", "8f2c9e7a1b4d4c3e9f0a6b5d2c1e8f7a", "; Path=/; HttpOnly; Secure; SameSite=Lax") }), cookies: [], content: { size: 30, mimeType: "text/html", text: "<html><body>Account</body></html>" }, redirectURL: "" } },
          { startedDateTime: t, time: 80,
            request: { method: "POST", url: "https://shop.example/api/login", httpVersion: "HTTP/2", headers: H({ "content-type": "application/json" }), cookies: [], queryString: [], postData: { mimeType: "application/json", text: JSON.stringify({ email: "user@example.com", password: j("Corr3ct-", "horse") }) } },
            response: { status: 200, statusText: "", httpVersion: "HTTP/2", headers: H({ "content-type": "application/json" }), cookies: [], content: { size: 120, mimeType: "application/json", text: JSON.stringify({ access_token: jwt, refresh_token: j("rt_", "5f1e9a8c7b6d"), expires_in: 900 }) }, redirectURL: "" } },
          { startedDateTime: t, time: 60,
            request: { method: "GET", url: j("https://shop.example/api/orders?page=2&access_token=", jwt), httpVersion: "HTTP/2", headers: H({ authorization: j("Bearer ", jwt), "x-api-key": j("live_", "9d8c7b6a5f4e3d2c") }), cookies: [], queryString: [{ name: "page", value: "2" }, { name: "access_token", value: jwt }] },
            response: { status: 200, statusText: "", httpVersion: "HTTP/2", headers: H({ "content-type": "application/json" }), cookies: [], content: { size: 40, mimeType: "application/json", text: JSON.stringify({ orders: [{ id: 1, total: 42 }] }) }, redirectURL: "" } },
          { startedDateTime: t, time: 30,
            request: { method: "GET", url: "http://cdn.example/logo.png", httpVersion: "HTTP/1.1", headers: H({ referer: j("https://shop.example/reset?token=", "c29tZS1yZXNldC10b2tlbg") }), cookies: [], queryString: [] },
            response: { status: 200, statusText: "", httpVersion: "HTTP/1.1", headers: H({ "content-type": "image/png" }), cookies: [], content: { size: 1200, mimeType: "image/png" }, redirectURL: "" } },
        ],
      },
    };
  }

  const opts = () => ({ dropRequestBodies: $("har-drop-req").checked, dropResponseBodies: $("har-drop-res").checked });

  function finding({ sev, title, detail }) {
    return el("li", { className: "finding" },
      el("span", { className: `sev sev--${sev === "info" ? "none" : sev}`, textContent: sev }),
      el("div", {}, el("b", { textContent: title }), el("p", { textContent: detail })));
  }

  const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;

  function groupRows(rec) {
    return HARS.group(rec).map((g) => {
      const names = [...g.names.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([n, c]) => (c > 1 ? `${n} ×${c}` : n));
      return el("tr", {},
        el("td", { textContent: g.kind }),
        el("td", { textContent: String(g.count) }),
        el("td", { textContent: `${names.join(", ")}${g.names.size > 8 ? ", …" : ""}${names.length ? " · " : ""}${plural(g.entries.size, "request")}` }));
    });
  }

  function render() {
    if (!har) { out.hidden = true; return; }
    out.hidden = false;
    const ov = HARS.overview(har);
    const span = ov.start !== null ? `${Math.round((ov.end - ov.start) / 1000)} s` : "unknown duration";
    $("har-summary").textContent = [fileName, plural(ov.rows.length, "request"), plural(ov.hosts.length, "host"), span, ov.creator && ov.creator.name ? `recorded by ${ov.creator.name}` : ""].filter(Boolean).join(" · ");

    const inv = HARS.inventory(har, {});
    $("har-inventory").replaceChildren(...groupRows(inv));
    $("har-inventory-block").hidden = inv.length === 0;
    $("har-clean").hidden = inv.length !== 0;

    const notes = [];
    if (ov.http) notes.push({ sev: "medium", title: `${plural(ov.http, "request")} over plain HTTP`, detail: "These went unencrypted. Anything in them (cookies, tokens, form data) was visible to the network path when the recording was made." });
    const hostsTop = ov.hosts.slice(0, 1)[0];
    if (ov.hosts.length > 1 && hostsTop) notes.push({ sev: "info", title: `${plural(ov.hosts.length - 1, "other host")} besides ${hostsTop.host}`, detail: "Third-party requests show which services see this page's traffic. Their URLs can carry identifiers too." });
    $("har-notes").replaceChildren(...notes.map(finding));
    $("har-notes-block").hidden = notes.length === 0;

    $("har-hosts").replaceChildren(...ov.hosts.slice(0, 50).map((h) => el("tr", {}, el("td", { textContent: h.host || "(none)" }), el("td", { textContent: String(h.count) }), el("td", { textContent: h.http ? `${h.http} over HTTP` : "" }))));
    $("har-rows").replaceChildren(...ov.rows.slice(0, 400).map((r) => el("tr", {},
      el("td", { textContent: String(r.i + 1) }),
      el("td", { textContent: r.method }),
      el("td", { textContent: r.status === undefined ? "" : String(r.status) }),
      el("td", { textContent: `${r.host}${r.path}` }),
      el("td", { textContent: r.mime || r.type || "" }))));
    $("har-rows-note").textContent = ov.rows.length > 400 ? `Showing the first 400 of ${ov.rows.length} requests. Query strings are hidden.` : "Query strings are hidden; they often carry tokens.";

    const docs = HARS.documents(har);
    $("har-docs-block").hidden = docs.length === 0;
    $("har-docs").replaceChildren(...docs.map((d) => {
      const c = (s) => d.findings.filter((f) => f.sev === s).length;
      const counts = ["critical", "high", "medium", "low"].map((s) => [s, c(s)]).filter(([, n]) => n).map(([s, n]) => `${n} ${s}`).join(", ") || "no issues above info";
      return el("details", { className: "har-doc" },
        el("summary", { textContent: `#${d.i + 1} ${d.url} · ${counts}` }),
        el("ol", { className: "findings" }, ...d.findings.map(finding)));
    }));
    $("har-result").hidden = true;
  }

  async function load(text, name) {
    try {
      har = HARS.parse(text);
      fileName = name;
      status.textContent = har ? "" : "The file is empty.";
    } catch (e) {
      if (!(e instanceof HARS.HarError)) throw e;
      har = null;
      status.textContent = e.message;
    }
    render();
  }

  $("har-file").addEventListener("change", async (ev) => {
    const f = ev.target.files && ev.target.files[0];
    if (!f) return;
    if (f.size > 64 * 1024 * 1024) { har = null; status.textContent = "The file is larger than 64 MiB. Export a shorter recording."; render(); return; }
    status.textContent = "reading…";
    await load(await f.text(), f.name);
  });
  $("har-example").addEventListener("click", () => load(JSON.stringify(example()), "example.har"));
  $("har-clear").addEventListener("click", () => { har = null; $("har-file").value = ""; status.textContent = ""; render(); });

  $("har-sanitize").addEventListener("click", () => {
    if (!har) return;
    const r = HARS.sanitize(har, opts());
    const res = $("har-result");
    res.hidden = false;
    $("har-result-text").textContent = `${plural(r.changes.length, "change")} made. ${r.residual.length ? `${plural(r.residual.length, "value")} still matched after sanitizing; check them before sharing.` : "A second scan of the sanitized copy found nothing it recognises."}`;
    $("har-residual").replaceChildren(...groupRows(r.residual));
    $("har-residual-block").hidden = r.residual.length === 0;
    const blob = new Blob([JSON.stringify(r.har, null, 2)], { type: "application/json" });
    const a = $("har-download");
    if (a.href) URL.revokeObjectURL(a.href);
    a.href = URL.createObjectURL(blob);
    a.download = fileName.replace(/\.har$/i, "") + ".sanitized.har";
    a.textContent = `download ${a.download}`;
  });
}
