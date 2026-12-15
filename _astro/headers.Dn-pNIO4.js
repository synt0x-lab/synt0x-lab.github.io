// Security headers and Set-Cookie analyzer. Reads pasted HTTP response headers and checks the
// security-relevant ones, plus every cookie the response sets. Runs entirely in the browser:
// nothing is sent anywhere, and nothing is written to the URL, history or storage. Cookie values
// are never displayed. All output is rendered with textContent, never as HTML.
// Needs csp.js (CSPE) loaded first for the Content-Security-Policy part.

const HDRS = (() => {
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const MAX_LEN = 262144;
  const YEAR = 31536000;
  const DAYS_400 = 400 * 86400;
  const CSP = typeof CSPE !== "undefined" ? CSPE : (typeof require === "function" ? require("./csp.js") : null);

  class HeaderError extends Error {}

  // Accepts curl -i / -I / -v output, browser devtools "raw" headers, or bare "Name: value"
  // lines. With several responses (redirects), the last one is analysed.
  function parse(text) {
    const raw = String(text);
    if (raw.length > MAX_LEN) throw new HeaderError("That's longer than 256 KiB, too large for a set of response headers.");
    if (!raw.trim()) return null;
    const responses = [];
    let cur = null;
    const start = (status) => { cur = { status, headers: [], junk: [] }; responses.push(cur); };
    for (let line of raw.split(/\r?\n/)) {
      if (/^[>*{}]/.test(line)) continue; // curl -v: request lines, info lines, TLS data
      line = line.replace(/^< ?/, "");
      if (/^HTTP\/[\d.]+\s+\d{3}/i.test(line.trim())) { start(line.trim()); continue; }
      if (!line.trim()) continue;
      if (/^[ \t]/.test(line) && cur && cur.headers.length) { cur.headers[cur.headers.length - 1].value += ` ${line.trim()}`; continue; }
      const m = /^(:?[!#$%&'*+.^_`|~0-9A-Za-z-]+)\s*:\s?(.*)$/.exec(line);
      if (!cur) start(null);
      if (!m) { cur.junk.push(line.trim()); continue; }
      if (m[1].startsWith(":")) { if (m[1] === ":status") cur.status = `HTTP/2 ${m[2].trim()}`; continue; }
      cur.headers.push({ name: m[1], lname: m[1].toLowerCase(), value: m[2].trim() });
    }
    const withHeaders = responses.filter((r) => r.headers.length);
    if (!withHeaders.length) throw new HeaderError("No header lines found. Paste lines in the form Name: value, for example the output of curl -sI https://example.com/.");
    const last = withHeaders[withHeaders.length - 1];
    return { ...last, responses: responses.length };
  }

  // RFC 6265bis cookie parsing: name=value, then ;-separated attributes. Later attributes of the
  // same name win, except where noted.
  function parseCookie(value) {
    const parts = value.split(";");
    const nv = parts.shift();
    const eq = nv.indexOf("=");
    const c = {
      raw: value,
      name: (eq === -1 ? "" : nv.slice(0, eq)).trim(),
      valueLen: (eq === -1 ? nv : nv.slice(eq + 1)).trim().replace(/^"(.*)"$/, "$1").length,
      value: (eq === -1 ? nv : nv.slice(eq + 1)).trim(),
      secure: false, httpOnly: false, partitioned: false,
      sameSite: null, domain: null, path: null, maxAge: null, expires: null, unknown: [],
    };
    for (const p of parts) {
      const i = p.indexOf("=");
      const k = (i === -1 ? p : p.slice(0, i)).trim().toLowerCase();
      const v = i === -1 ? "" : p.slice(i + 1).trim();
      if (k === "secure") c.secure = true;
      else if (k === "httponly") c.httpOnly = true;
      else if (k === "partitioned") c.partitioned = true;
      else if (k === "samesite") c.sameSite = v;
      else if (k === "domain") c.domain = v;
      else if (k === "path") c.path = v;
      else if (k === "max-age") c.maxAge = /^-?\d+$/.test(v) ? Number(v) : NaN;
      else if (k === "expires") { const t = Date.parse(v); c.expires = Number.isNaN(t) ? NaN : t; }
      else if (k) c.unknown.push(k);
    }
    return c;
  }

  const SESSIONISH = /sess|^sid$|[_.-]sid$|^sid[_.-]|auth|token|jwt|login|remember|^id$|^user(_?id)?$|identity|^connect\.sid$|^phpsessid$|^jsessionid$|^asp\.net_sessionid$|^\.aspnetcore\.|_session$|^session/i;
  const CSRFISH = /csrf|xsrf/i;
  const looksJWT = (v) => /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$/.test(v);

  function lifetime(c, now) {
    if (c.maxAge !== null && !Number.isNaN(c.maxAge)) return c.maxAge; // Max-Age wins over Expires
    if (c.expires !== null && !Number.isNaN(c.expires)) return Math.round((c.expires - now) / 1000);
    return null; // session cookie
  }

  function duration(sec) {
    const s = Math.abs(sec);
    if (s < 90) return `${s} s`;
    if (s < 5400) return `${Math.round(s / 60)} min`;
    if (s < 172800) return `${Math.round(s / 3600)} h`;
    if (s < 63072000) return `${Math.round(s / 86400)} days`;
    return `${Math.round(s / 31557600)} years`;
  }

  function checkCookie(c, now, add) {
    const label = c.name ? `Cookie ${c.name}` : "Cookie without a name";
    const prefix = /^__host-/i.test(c.name) ? "__Host-" : /^__secure-/i.test(c.name) ? "__Secure-" : null;
    const session = SESSIONISH.test(c.name) && !CSRFISH.test(c.name);
    const ss = c.sameSite === null ? null : c.sameSite.toLowerCase();
    const life = lifetime(c, now);

    if (!c.name) add("low", label, "A Set-Cookie value without a \"=\" creates a cookie with an empty name. Browsers accept it, but frameworks often don't, and it can collide with other nameless cookies.");
    if (prefix === "__Host-") {
      const bad = [!c.secure && "no Secure", c.domain !== null && "a Domain attribute", c.path !== "/" && (c.path === null ? "no Path=/" : `Path=${c.path}`)].filter(Boolean);
      if (bad.length) add("high", `${label}: __Host- prefix rules broken`, `A __Host- cookie must have Secure and Path=/ and no Domain. This one has ${bad.join(", ")}, so browsers refuse to store it at all: the cookie silently disappears.`);
    } else if (prefix === "__Secure-" && !c.secure) {
      add("high", `${label}: __Secure- cookie without Secure`, "Browsers refuse to store a __Secure- cookie that lacks the Secure attribute, so this cookie is silently dropped.");
    }
    if (!c.secure && !prefix) {
      add(session ? "medium" : "low", `${label}: no Secure flag`, "Without Secure, the browser also sends the cookie over plain HTTP. One unencrypted request (an http:// link, a captive portal, a downgrade) exposes it to anyone on the network path. HSTS reduces the risk; the flag removes it.");
    }
    if (!c.httpOnly) {
      if (CSRFISH.test(c.name)) {
        // Double-submit CSRF tokens are meant to be read by JavaScript.
      } else if (session) {
        add("medium", `${label}: readable by JavaScript (no HttpOnly)`, "This looks like a session or authentication cookie. Without HttpOnly, any XSS on the site can read it with document.cookie and send it elsewhere, which lets the attacker take over the session from their own machine.");
      } else {
        add("info", `${label}: no HttpOnly`, "Scripts on the page can read this cookie. That's fine for a preference or a value the front end needs; it isn't fine if the value grants access to anything.");
      }
    }
    if (ss === null) {
      add(session ? "low" : "info", `${label}: no SameSite attribute`, "Chromium-based browsers treat it as SameSite=Lax; Firefox and Safari don't apply that default, so cross-site requests still carry the cookie there. Set SameSite explicitly, Lax or Strict for anything that authenticates.");
    } else if (!["strict", "lax", "none"].includes(ss)) {
      add("low", `${label}: invalid SameSite value "${c.sameSite}"`, "Browsers ignore an unknown SameSite value and fall back to their default, which differs between browsers.");
    } else if (ss === "none") {
      if (!c.secure) add("high", `${label}: SameSite=None without Secure`, "Chromium-based browsers reject a SameSite=None cookie that isn't Secure, so it's never stored there.");
      else add(session ? "low" : "info", `${label}: SameSite=None`, "The cookie goes with every cross-site request, so the endpoints it authenticates need their own CSRF protection. Some browsers block third-party cookies regardless.");
    }
    if (c.partitioned && !c.secure) add("low", `${label}: Partitioned without Secure`, "A Partitioned cookie must also be Secure; browsers reject it otherwise.");
    if (c.domain !== null) {
      const d = c.domain.replace(/^\./, "");
      add(session ? "low" : "info", `${label}: Domain=${d}`, `With a Domain attribute, the cookie goes to ${d} and every subdomain of it, and any of those subdomains can overwrite it. One compromised or taken-over subdomain is enough. Leave Domain out to keep the cookie on the exact host that set it.`);
    }
    if (Number.isNaN(c.maxAge)) add("low", `${label}: invalid Max-Age`, "Max-Age must be an integer number of seconds. Browsers ignore the attribute, which can turn the cookie into a session cookie or let Expires decide.");
    if (Number.isNaN(c.expires) && c.maxAge === null) add("low", `${label}: unreadable Expires date`, "Browsers ignore an Expires date they can't parse, so the cookie becomes a session cookie.");
    if (life !== null && life > DAYS_400) {
      add("info", `${label}: lifetime over 400 days`, `It asks for ${duration(life)}. Browsers cap cookie lifetime at 400 days, so the cookie expires earlier than the server may expect.`);
    } else if (life !== null && session && life > 30 * 86400) {
      add("low", `${label}: long-lived session cookie (${duration(life)})`, "A persistent authentication cookie survives browser restarts and stays valid on shared or stolen devices. Check that the server also expires the session on its side.");
    }
    if (life !== null && life <= 0) add("info", `${label}: deletes the cookie`, "An expiry in the past or Max-Age=0 removes the cookie from the browser. Common on logout responses.");
    if (looksJWT(c.value)) add("info", `${label}: holds a JWT`, "The value is a JSON Web Token. Anyone who holds the cookie can read its claims; inspect it with the JWT inspector.");
    if (c.unknown.length) add("info", `${label}: unknown attribute${c.unknown.length > 1 ? "s" : ""} ${c.unknown.join(", ")}`, "Browsers ignore attributes they don't recognise. Often a typo (HttpOnly; Secure; SameSite are the usual targets).");
  }

  function parseHSTS(v) {
    const r = { maxAge: null, sub: false, preload: false, dup: false, bad: false };
    const seen = new Set();
    for (const part of v.split(";")) {
      const p = part.trim();
      if (!p) continue;
      const i = p.indexOf("=");
      const k = (i === -1 ? p : p.slice(0, i)).trim().toLowerCase();
      if (seen.has(k)) r.dup = true;
      seen.add(k);
      if (k === "max-age") {
        const val = (i === -1 ? "" : p.slice(i + 1)).trim().replace(/^"(.*)"$/, "$1");
        if (/^\d+$/.test(val)) r.maxAge = Number(val); else r.bad = true;
      } else if (k === "includesubdomains") r.sub = true;
      else if (k === "preload") r.preload = true;
    }
    return r;
  }

  const REFERRER = ["no-referrer", "no-referrer-when-downgrade", "same-origin", "origin", "strict-origin", "origin-when-cross-origin", "strict-origin-when-cross-origin", "unsafe-url"];

  function analyze(resp, now = Date.now()) {
    const f = [];
    const add = (sev, title, detail) => f.push({ sev, title, detail });
    const H = resp.headers;
    const all = (n) => H.filter((h) => h.lname === n);
    const one = (n) => { const a = all(n); return a.length ? a[0] : null; };
    const rows = [];
    const row = (name, value, verdict) => rows.push({ name, value, verdict });

    // Strict-Transport-Security
    const hsts = all("strict-transport-security");
    if (!hsts.length) {
      add("medium", "No Strict-Transport-Security (HSTS)", "Without HSTS, a browser that reaches the site over http:// (a typed address, an old link) makes one unencrypted request first. An attacker on the network can answer it and keep the user on HTTP (SSL stripping). This check assumes the response came over HTTPS; browsers ignore HSTS on plain HTTP.");
      row("Strict-Transport-Security", null, "missing");
    } else {
      const v = parseHSTS(hsts[0].value);
      let verdict = "ok";
      if (hsts.length > 1) add("low", "Several Strict-Transport-Security headers", "Browsers process only the first one (RFC 6797). Make sure that's the one you meant.");
      if (v.dup || v.bad || v.maxAge === null) {
        add("medium", "Invalid Strict-Transport-Security header", v.maxAge === null && !v.bad ? "max-age is required. Without it, browsers ignore the whole header." : "A malformed or repeated directive makes the header invalid, and browsers ignore it entirely.");
        verdict = "invalid";
      } else if (v.maxAge === 0) {
        add("low", "HSTS switched off (max-age=0)", "max-age=0 tells browsers to forget the HSTS policy for this host. Right when retiring HTTPS on purpose, wrong anywhere else.");
        verdict = "weak";
      } else {
        if (v.maxAge < YEAR) {
          add("low", `Short HSTS lifetime: ${duration(v.maxAge)}`, "After max-age runs out without a new visit, the browser is back to trusting the first http:// request. One year (31536000) or more is the common baseline, and the minimum for the preload list.");
          verdict = "weak";
        }
        if (!v.sub) {
          add("low", "HSTS without includeSubDomains", "Subdomains can still be reached over plain HTTP. A network attacker can use one of them to set cookies for the parent domain (cookie tossing) or to phish under a trusted name. Add includeSubDomains once every subdomain serves HTTPS.");
          verdict = "weak";
        }
        if (v.preload && (!v.sub || v.maxAge < YEAR)) {
          add("info", "preload requested, but the preload list won't accept it", "hstspreload.org requires max-age of at least one year and includeSubDomains, besides the preload token.");
        }
      }
      row("Strict-Transport-Security", hsts[0].value, verdict);
    }

    // Content-Security-Policy (and Report-Only)
    const xfo = all("x-frame-options");
    const xfoVal = xfo.length ? xfo[0].value.trim().toLowerCase() : null;
    const xfoOK = xfo.length > 0 && new Set(xfo.flatMap((h) => h.value.split(",").map((x) => x.trim().toLowerCase()))).size === 1 && ["deny", "sameorigin"].includes(xfoVal);
    const enforced = all("content-security-policy");
    const reportOnly = all("content-security-policy-report-only");
    let frameAncestors = false;
    const cspSummaries = [];
    if (CSP) {
      for (const [list, ro] of [[enforced, false], [reportOnly, true]]) {
        for (const h of list) {
          for (const text of h.value.split(",").filter((p) => p.trim())) {
            const policy = CSP.parsePolicy(text);
            if (!ro && policy.map.has("frame-ancestors")) frameAncestors = true;
            const ff = CSP.analyzePolicy(policy, { delivery: "header", reportOnly: ro, headerName: h.name, frameHandled: true });
            cspSummaries.push({ ro, weak: ff.some((x) => x.sev === "critical" || x.sev === "high") });
            for (const x of ff) f.push({ ...x, title: `CSP${ro ? " (Report-Only)" : ""}: ${x.title}` });
          }
        }
      }
    }
    if (!enforced.length) {
      add("medium", reportOnly.length ? "Content-Security-Policy only in Report-Only mode" : "No Content-Security-Policy", reportOnly.length
        ? "The Report-Only policy reports violations but blocks nothing. Once its reports are clean, send it as Content-Security-Policy."
        : "A Content-Security-Policy limits what an injected script can do and is the main second line of defence against XSS. For a page that renders user data, it's worth the setup cost. (API responses that are never rendered as HTML need it much less.)");
      row("Content-Security-Policy", reportOnly.length ? reportOnly[0].value : null, reportOnly.length ? "report-only" : "missing");
    } else {
      row("Content-Security-Policy", enforced.map((h) => h.value).join(", "), !CSP ? "set" : cspSummaries.some((x) => !x.ro && x.weak) ? "weak" : "ok");
    }

    // Framing: X-Frame-Options and frame-ancestors
    if (xfo.length) {
      const vals = new Set(xfo.flatMap((h) => h.value.split(",").map((x) => x.trim().toLowerCase())));
      if (vals.size > 1) add("medium", "Conflicting X-Frame-Options values", `The response says ${[...vals].join(" and ")}. Browsers treat conflicting values differently; send exactly one.`);
      else if (/^allow-from/.test(xfoVal)) add(frameAncestors ? "info" : "medium", "X-Frame-Options: ALLOW-FROM is not supported", `Current browsers ignore ALLOW-FROM, so the header gives no protection.${frameAncestors ? " The CSP frame-ancestors directive covers it." : " Use CSP frame-ancestors to allow specific sites."}`);
      else if (!["deny", "sameorigin"].includes(xfoVal)) add("medium", `Invalid X-Frame-Options value "${xfo[0].value}"`, "Only DENY and SAMEORIGIN work. Browsers ignore anything else.");
    }
    if (!xfoOK && !frameAncestors) {
      add("medium", "No clickjacking protection", "Neither X-Frame-Options nor CSP frame-ancestors restricts framing, so any site can load this page in an invisible frame and trick users into clicking. Send frame-ancestors 'none' (or 'self'), or X-Frame-Options: DENY. It matters most for pages with state-changing actions.");
    }
    row("Framing", [xfo.length && `X-Frame-Options: ${xfo.map((h) => h.value).join(", ")}`, frameAncestors && "CSP frame-ancestors"].filter(Boolean).join(" · ") || null, xfoOK || frameAncestors ? "ok" : (xfo.length ? "invalid" : "missing"));

    // X-Content-Type-Options
    const xcto = one("x-content-type-options");
    if (!xcto) {
      add("low", "No X-Content-Type-Options: nosniff", "Without it, browsers may guess a response's type from its content. An uploaded text file or JSON response can then be treated as HTML or script. nosniff also makes browsers refuse scripts and stylesheets served with the wrong type.");
      row("X-Content-Type-Options", null, "missing");
    } else if (xcto.value.trim().toLowerCase() !== "nosniff") {
      add("low", `Invalid X-Content-Type-Options value "${xcto.value}"`, "The only valid value is nosniff. Browsers ignore anything else.");
      row("X-Content-Type-Options", xcto.value, "invalid");
    } else row("X-Content-Type-Options", xcto.value, "ok");

    // Referrer-Policy: the last valid token wins.
    const rp = all("referrer-policy");
    if (!rp.length) {
      add("info", "No Referrer-Policy", "Current browsers default to strict-origin-when-cross-origin: other sites see only your origin, never the path or query. Set it explicitly if URLs can carry tokens or personal data and you want no-referrer or same-origin.");
      row("Referrer-Policy", null, "default");
    } else {
      const toks = rp.flatMap((h) => h.value.split(",")).map((x) => x.trim().toLowerCase());
      const eff = toks.filter((t) => REFERRER.includes(t)).pop();
      if (!eff) add("low", "Referrer-Policy has no valid value", `Browsers ignore ${toks.join(", ")} and use their default.`);
      else if (eff === "unsafe-url") add("medium", "Referrer-Policy: unsafe-url", "The full URL, including path and query string, goes to every site the page links to or loads from, even over plain HTTP. Tokens and identifiers in URLs leak this way.");
      else if (eff === "no-referrer-when-downgrade") add("low", "Referrer-Policy: no-referrer-when-downgrade", "The full URL, including path and query string, goes to every HTTPS site the page links to or loads from. This was the old browser default; the current one, strict-origin-when-cross-origin, sends only the origin.");
      row("Referrer-Policy", rp.map((h) => h.value).join(", "), !eff ? "invalid" : ["unsafe-url", "no-referrer-when-downgrade"].includes(eff) ? "weak" : "ok");
    }

    // Permissions-Policy
    const pp = one("permissions-policy");
    const fp = one("feature-policy");
    if (pp) {
      if (/'|;/.test(pp.value)) add("medium", "Permissions-Policy in Feature-Policy syntax", "Permissions-Policy uses structured-field syntax, such as camera=(), geolocation=(self). Quoted values like 'self' or ;-separated lists come from the old Feature-Policy header and make the browser reject the whole header.");
      row("Permissions-Policy", pp.value, /'|;/.test(pp.value) ? "invalid" : "ok");
    } else {
      add("info", "No Permissions-Policy", "Permissions-Policy switches off browser features the site doesn't use (camera, microphone, geolocation, payment) for the page and every frame it embeds. Optional, but it limits what an injected script or a compromised third-party frame can ask for.");
      row("Permissions-Policy", null, "missing");
    }
    if (fp) add("info", "Feature-Policy is obsolete", "Browsers replaced Feature-Policy with Permissions-Policy. Keep the old header only if you knowingly support old browsers.");

    // Cross-origin isolation headers
    const coop = one("cross-origin-opener-policy");
    const coopV = coop ? coop.value.trim().toLowerCase().split(";")[0].trim() : null;
    if (!coop || coopV === "unsafe-none") {
      add("info", coop ? "Cross-Origin-Opener-Policy: unsafe-none" : "No Cross-Origin-Opener-Policy", "Pages this one opens, or that open it, keep a reference to its window. Cross-site leak (XS-Leak) attacks use that reference to learn things about the logged-in user. same-origin cuts it; same-origin-allow-popups keeps OAuth or payment pop-ups working.");
      row("Cross-Origin-Opener-Policy", coop ? coop.value : null, coop ? "weak" : "missing");
    } else row("Cross-Origin-Opener-Policy", coop.value, ["same-origin", "same-origin-allow-popups", "noopener-allow-popups"].includes(coopV) ? "ok" : "invalid");
    const corp = one("cross-origin-resource-policy");
    if (corp) {
      const v = corp.value.trim().toLowerCase();
      row("Cross-Origin-Resource-Policy", corp.value, ["same-origin", "same-site", "cross-origin"].includes(v) ? "ok" : "invalid");
    } else row("Cross-Origin-Resource-Policy", null, "optional");
    const coep = one("cross-origin-embedder-policy");
    if (coep) row("Cross-Origin-Embedder-Policy", coep.value, "set");

    // CORS
    const acao = all("access-control-allow-origin");
    if (acao.length) {
      const origin = acao[0].value.trim();
      const cred = (one("access-control-allow-credentials") || { value: "" }).value.trim().toLowerCase() === "true";
      const vary = all("vary").some((h) => h.value.split(",").some((x) => ["origin", "*"].includes(x.trim().toLowerCase())));
      let verdict = "ok";
      if (acao.length > 1 || origin.includes(",") || /\s/.test(origin)) {
        add("medium", "Invalid Access-Control-Allow-Origin", "The header must hold exactly one origin, * or null. Browsers reject a list or several headers, so cross-origin reads fail.");
        verdict = "invalid";
      } else if (origin === "null") {
        add("medium", "Access-Control-Allow-Origin: null", `Sandboxed frames, data: URLs and local files all have the origin null, and an attacker can create any of them. This grants every one of them read access${cred ? ", with the user's cookies" : ""}.`);
        verdict = "weak";
      } else if (origin === "*") {
        if (cred) add("medium", "Access-Control-Allow-Origin: * with credentials", "Browsers refuse credentialed requests when the allowed origin is *, so this combination doesn't work. It usually means someone wanted credentialed cross-origin access and may be tempted to fix it by reflecting the Origin header, which would expose every user's data.");
        else add("info", "Access-Control-Allow-Origin: *", "Any site may read this response, but without the user's cookies. Fine for public data; check that nothing here is meant for the logged-in user or depends on the caller's network position.");
      } else {
        add(cred ? "low" : "info", `Access-Control-Allow-Origin: ${origin}${cred ? " with credentials" : ""}`, "One response can't show whether the server reflects whatever Origin it receives. Repeat the request with Origin: https://attacker.example and see whether it comes back here. A reflecting server lets any site read this response as the logged-in user.");
        if (!vary) add("low", "CORS response without Vary: Origin", "The allowed origin depends on the request, but caches don't know that. A shared cache can serve one origin's response, headers included, to another.");
      }
      row("Access-Control-Allow-Origin", acao.map((h) => h.value).join(", "), verdict);
    }

    // Cookies
    const cookies = all("set-cookie").map((h) => parseCookie(h.value));
    for (const c of cookies) checkCookie(c, now, add);
    const cc = (one("cache-control") || { value: "" }).value.toLowerCase();
    if (cookies.length) {
      if (/\bpublic\b/.test(cc)) add("medium", "Cache-Control: public on a response that sets cookies", "A shared cache (CDN, proxy) may store this response, Set-Cookie included, and hand the same cookie to other users. Use private or no-store on responses that set cookies.");
      else if (!/\b(no-store|private)\b/.test(cc)) add("low", "Response sets cookies but isn't marked private", "Without Cache-Control: private or no-store, a misconfigured CDN or proxy may cache the response, including its Set-Cookie header, and serve it to other users. Most caches skip Set-Cookie responses, but not all, and not by every configuration.");
    }

    // Version disclosure and debug headers
    const server = one("server");
    if (server && /\d/.test(server.value)) add("low", `Server version disclosed: ${server.value}`, "The exact version tells an attacker which known vulnerabilities to try first. Hiding it doesn't fix anything, but it costs nothing and removes an easy lookup.");
    for (const n of ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]) {
      const h = one(n);
      if (h) add("low", `${h.name}: ${h.value}`, "Names the framework and often its version, which narrows an attacker's search for known vulnerabilities. Most frameworks can switch the header off.");
    }
    const dbg = one("x-debug-token-link") || one("x-debug-token");
    if (dbg) add("high", `Debug profiler header: ${dbg.name}`, "This is the Symfony profiler's header. In production it usually means the profiler is reachable, and it exposes request data, configuration and often secrets. Disable the profiler outside development.");

    // Obsolete headers
    const xxss = one("x-xss-protection");
    if (xxss && xxss.value.trim() !== "0") add("info", `X-XSS-Protection: ${xxss.value}`, "The XSS auditor this header controlled has been removed from every current browser, and in old ones it could be abused to disable legitimate scripts. Send 0 or drop the header, and rely on CSP.");
    if (one("expect-ct")) add("info", "Expect-CT is obsolete", "Certificate Transparency is enforced by browsers without it, and Chrome has removed support for the header. It can go.");
    if (one("public-key-pins") || one("public-key-pins-report-only")) add("low", "Public-Key-Pins (HPKP) is obsolete", "Browsers dropped HTTP Public Key Pinning because a wrong pin could lock users out of a site for months. The header is ignored now; remove it so nobody copies it into a configuration where it might still matter.");

    // Content type
    const ct = one("content-type");
    if (!ct) add("low", "No Content-Type", "Without a declared type, browsers guess from the content, and a guess of HTML means injected markup runs. Always send Content-Type, together with nosniff.");
    else if (/^\s*text\/html/i.test(ct.value) && !/charset=/i.test(ct.value)) add("info", "HTML without a charset", "Without charset=, the browser has to work out the encoding. Old encoding-confusion attacks (UTF-7 and similar) relied on that; declaring charset=utf-8 removes the guesswork.");

    return { findings: f.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]), rows, cookies, status: resp.status, responses: resp.responses, count: H.length, junk: resp.junk };
  }

  return { parse, parseCookie, parseHSTS, analyze, lifetime, duration, HeaderError };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = HDRS;

if (typeof document !== "undefined" && document.getElementById("hdrs")) {
  const EXAMPLE = [
    "HTTP/2 200",
    "date: Mon, 30 Nov 2026 10:00:00 GMT",
    "content-type: text/html",
    "server: nginx/1.24.0",
    "x-powered-by: Express",
    "strict-transport-security: max-age=86400",
    "content-security-policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
    "x-frame-options: ALLOW-FROM https://partner.example",
    "x-xss-protection: 1; mode=block",
    "referrer-policy: no-referrer-when-downgrade",
    "access-control-allow-origin: https://app.example.com",
    "access-control-allow-credentials: true",
    "set-cookie: session_id=4f9c2e7a1b8d4c3e9f0a6b5d2c1e8f7a; Path=/; Domain=example.com; Max-Age=7776000",
    "set-cookie: __Host-csrf=Zm9vYmFyYmF6; Path=/app; Secure; SameSite=Lax",
    "set-cookie: theme=dark; Path=/; Max-Age=31536000; SameSite=Lax; Secure",
  ].join("\n");
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const input = $("hdrs-input");
  const status = $("hdrs-status");
  const out = $("hdrs-out");
  let timer = 0;

  function finding({ sev, title, detail }) {
    return el("li", { className: "finding" },
      el("span", { className: `sev sev--${sev === "info" ? "none" : sev}`, textContent: sev }),
      el("div", {}, el("b", { textContent: title }), el("p", { textContent: detail })));
  }

  const VERDICT_CLASS = { ok: "hdrs-ok", missing: "hdrs-bad", invalid: "hdrs-bad", weak: "hdrs-warn", "report-only": "hdrs-warn" };

  function cookieRow(c, now) {
    const flags = [c.secure && "Secure", c.httpOnly && "HttpOnly", c.sameSite !== null && `SameSite=${c.sameSite}`, c.partitioned && "Partitioned", c.domain !== null && `Domain=${c.domain}`, c.path !== null && `Path=${c.path}`].filter(Boolean).join("; ");
    const life = HDRS.lifetime(c, now);
    const lifeText = life === null ? "session" : life <= 0 ? "deletes" : HDRS.duration(life);
    const jwt = /^eyJ[A-Za-z0-9_-]+\./.test(c.value);
    return el("tr", {},
      el("td", { textContent: c.name || "(no name)" }),
      el("td", { textContent: flags || "—" }),
      el("td", { textContent: lifeText }),
      el("td", { textContent: `${c.valueLen} chars${jwt ? " · JWT" : ""}` }));
  }

  function render() {
    let r;
    try {
      const resp = HDRS.parse(input.value);
      if (!resp) { out.hidden = true; status.textContent = ""; input.removeAttribute("aria-invalid"); return; }
      r = HDRS.analyze(resp);
    } catch (e) {
      if (!(e instanceof HDRS.HeaderError)) throw e;
      out.hidden = true;
      status.textContent = e.message;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    input.removeAttribute("aria-invalid");
    out.hidden = false;
    status.textContent = "";
    const now = Date.now();
    const bits = [
      r.status || "no status line",
      `${r.count} header${r.count === 1 ? "" : "s"}`,
      `${r.cookies.length} cookie${r.cookies.length === 1 ? "" : "s"}`,
      ...(r.responses > 1 ? [`last of ${r.responses} responses`] : []),
      ...(r.junk.length ? [`${r.junk.length} unreadable line${r.junk.length === 1 ? "" : "s"} skipped`] : []),
    ];
    $("hdrs-summary").textContent = bits.join(" · ");
    $("hdrs-findings").replaceChildren(...(r.findings.length ? r.findings.map(finding) : [el("li", { className: "finding" }, el("span", { className: "sev sev--none", textContent: "ok" }), el("div", {}, el("b", { textContent: "Nothing to report" })))]));
    $("hdrs-rows").replaceChildren(...r.rows.map((x) => el("tr", {},
      el("td", { textContent: x.name }),
      el("td", { className: VERDICT_CLASS[x.verdict] || "hdrs-info", textContent: x.verdict }),
      el("td", { className: x.value === null ? "hdrs-none" : "", textContent: x.value === null ? "—" : x.value }))));
    $("hdrs-cookies-block").hidden = r.cookies.length === 0;
    $("hdrs-cookies").replaceChildren(...r.cookies.map((c) => cookieRow(c, now)));
  }

  const later = () => { clearTimeout(timer); timer = setTimeout(render, 120); };
  input.addEventListener("input", later);
  $("hdrs-example").addEventListener("click", () => { input.value = EXAMPLE; render(); });
  $("hdrs-clear").addEventListener("click", () => { input.value = ""; render(); input.focus(); });
}
