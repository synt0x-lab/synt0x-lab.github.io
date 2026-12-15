// CSP evaluator. Parses a Content-Security-Policy (a bare policy, a header line or a <meta> tag)
// with the CSP Level 3 parsing rules and flags weaknesses. Runs entirely in the browser: nothing
// is sent anywhere, and nothing is written to the URL, history or storage. All output is rendered
// with textContent, never as HTML. The headers analyzer loads this file too and reuses CSPE.

const CSPE = (() => {
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const MAX_LEN = 65536;

  // Fetch directives and the directives they fall back to (CSP3 §6.8.3), in order.
  const FALLBACK = {
    "default-src": [],
    "script-src": ["default-src"],
    "script-src-elem": ["script-src", "default-src"],
    "script-src-attr": ["script-src", "default-src"],
    "style-src": ["default-src"],
    "style-src-elem": ["style-src", "default-src"],
    "style-src-attr": ["style-src", "default-src"],
    "worker-src": ["child-src", "script-src", "default-src"],
    "child-src": ["default-src"],
    "frame-src": ["child-src", "default-src"],
    "fenced-frame-src": ["frame-src", "child-src", "default-src"],
    "connect-src": ["default-src"],
    "font-src": ["default-src"],
    "img-src": ["default-src"],
    "manifest-src": ["default-src"],
    "media-src": ["default-src"],
    "object-src": ["default-src"],
  };
  // Source-list directives that do NOT fall back to default-src.
  const NO_FALLBACK = ["base-uri", "form-action", "frame-ancestors"];
  const OTHER = ["sandbox", "report-uri", "report-to", "upgrade-insecure-requests", "require-trusted-types-for", "trusted-types", "webrtc"];
  const DEPRECATED = {
    "block-all-mixed-content": "Deprecated: browsers now upgrade or block mixed content on their own. It does no harm, but it does nothing either.",
    "plugin-types": "Removed from the specification and from browsers. Use object-src 'none' instead.",
    "prefetch-src": "Removed from the specification; browsers ignore it.",
    "navigate-to": "Removed from the specification before any browser shipped it; it restricts nothing.",
    "referrer": "Replaced by the Referrer-Policy header; browsers ignore it.",
    "reflected-xss": "Removed long ago; browsers ignore it.",
    "require-sri-for": "Never enabled by default in any major browser; it enforces nothing.",
    "disown-opener": "Never implemented. Cross-Origin-Opener-Policy does this job.",
  };
  const META_IGNORED = ["frame-ancestors", "report-uri", "report-to", "sandbox"];
  const KNOWN = [...Object.keys(FALLBACK), ...NO_FALLBACK, ...OTHER, ...Object.keys(DEPRECATED)];
  const KEYWORDS = ["'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "'unsafe-hashes'", "'report-sample'", "'wasm-unsafe-eval'", "'inline-speculation-rules'", "'trusted-types-eval'", "'report-sha256'", "'report-sha384'", "'report-sha512'"];
  const BARE_WORDS = new Set(KEYWORDS.map((k) => k.slice(1, -1)));
  const HASH_LEN = { sha256: 44, sha384: 64, sha512: 88 };

  // Hosts that serve script an attacker can choose: public package CDNs (any library, any
  // version, including old AngularJS), JSONP endpoints, and shared hosting where anyone can publish.
  const CDN_HOSTS = ["cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com", "code.angularjs.org", "esm.sh", "cdn.skypack.dev", "esm.run"];
  const JSONP_HOSTS = ["www.google.com", "google.com", "accounts.google.com", "www.googleapis.com", "maps.googleapis.com"];
  const SHARED_SUFFIXES = ["github.io", "githubusercontent.com", "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "herokuapp.com", "azurewebsites.net", "blob.core.windows.net", "appspot.com", "firebaseapp.com", "web.app", "netlify.app", "vercel.app", "pages.dev", "workers.dev", "glitch.me", "storage.googleapis.com", "googleusercontent.com", "ngrok.io", "ngrok-free.app"];

  const lc = (s) => s.toLowerCase();

  function classify(tok) {
    const t = lc(tok);
    if (tok.length > 1 && tok.startsWith("'") && tok.endsWith("'")) {
      if (KEYWORDS.includes(t)) return { kind: "keyword", text: tok, kw: t };
      let m = /^'nonce-([A-Za-z0-9+/_-]+={0,2})'$/i.exec(tok);
      if (m) return { kind: "nonce", text: tok, value: m[1] };
      m = /^'(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})'$/i.exec(tok);
      if (m) return { kind: "hash", text: tok, alg: lc(m[1]), value: m[2] };
      return { kind: "invalid", text: tok, note: "not a CSP keyword, nonce or hash" };
    }
    if (BARE_WORDS.has(t) || /^(nonce|sha256|sha384|sha512)-/.test(t)) {
      return { kind: "unquoted", text: tok, note: `read as a host name; the keyword needs single quotes: '${tok}'` };
    }
    if (/^[a-z][a-z0-9+.-]*:$/.test(t)) return { kind: "scheme", text: tok, scheme: t.slice(0, -1) };
    const m = /^(?:([a-z][a-z0-9+.-]*):\/\/)?(\*|(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*)(?::(\d{1,5}|\*))?(\/[^\s;,]*)?$/.exec(t);
    if (m) return { kind: "host", text: tok, scheme: m[1] || "", host: m[2], port: m[3] || "", path: m[4] || "" };
    return { kind: "invalid", text: tok, note: "not a valid source expression" };
  }

  const isSourceList = (name) => name in FALLBACK || NO_FALLBACK.includes(name);

  // CSP3 §2.2.1 "parse a serialized CSP": split on ";", skip empty and non-ASCII tokens,
  // lowercase the name, ignore every repeat of a directive after the first.
  function parsePolicy(text) {
    const directives = [];
    const map = new Map();
    const issues = [];
    for (const raw of String(text).split(";")) {
      const tok = raw.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, "");
      if (!tok) continue;
      const [nameRaw, ...values] = tok.split(/[\t\n\f\r ]+/);
      if (/[^\x00-\x7f]/.test(tok)) { issues.push({ type: "nonascii", name: nameRaw, text: tok }); continue; }
      if (!/^[A-Za-z0-9-]+$/.test(nameRaw)) { issues.push({ type: "badname", name: nameRaw }); continue; }
      const name = lc(nameRaw);
      if (map.has(name)) { issues.push({ type: "duplicate", name }); continue; }
      const d = { name, values, srcs: isSourceList(name) ? values.map(classify) : null };
      map.set(name, d);
      directives.push(d);
    }
    return { directives, map, issues };
  }

  // The directive whose sources actually apply to `name`, following the fallback chain.
  function effective(policy, name) {
    for (const n of [name, ...(FALLBACK[name] || [])]) {
      if (policy.map.has(n)) return { from: n, d: policy.map.get(n) };
    }
    return null;
  }

  function summarize(srcs) {
    const s = { nonces: [], hashes: [], hosts: [], schemes: [], self: false, unsafeInline: false, unsafeEval: false, strictDynamic: false, unsafeHashes: false, none: false };
    let real = 0;
    for (const x of srcs) {
      if (x.kind === "nonce") s.nonces.push(x);
      else if (x.kind === "hash") s.hashes.push(x);
      else if (x.kind === "host") s.hosts.push(x);
      else if (x.kind === "scheme") s.schemes.push(x);
      else if (x.kind === "keyword") {
        if (x.kw === "'self'") s.self = true;
        else if (x.kw === "'unsafe-inline'") s.unsafeInline = true;
        else if (x.kw === "'unsafe-eval'") s.unsafeEval = true;
        else if (x.kw === "'strict-dynamic'") s.strictDynamic = true;
        else if (x.kw === "'unsafe-hashes'") s.unsafeHashes = true;
        else if (x.kw === "'none'") s.none = true;
        if (x.kw === "'none'" || x.kw === "'report-sample'") continue;
      }
      if (x.kind !== "invalid") real++;
    }
    // A list with nothing but 'none' (or nothing at all) matches nothing; 'none' next to other
    // sources is ignored.
    s.blocksAll = real === 0;
    s.trust = s.nonces.length + s.hashes.length > 0;
    return s;
  }

  // Wildcards over a whole top-level domain or a shared hosting suffix, and hosts that serve
  // attacker-usable script.
  function hostRisk(h) {
    const host = h.host;
    if (host === "*") return null;
    const wild = host.startsWith("*.");
    const base = wild ? host.slice(2) : host;
    if (wild && !base.includes(".")) return { cat: "tld", host };
    const covers = (x) => base === x || (wild && x.endsWith(`.${base}`));
    const cdn = CDN_HOSTS.find(covers);
    if (cdn) return { cat: "cdn", host: h.text };
    const jsonp = JSONP_HOSTS.find(covers);
    if (jsonp) return { cat: "jsonp", host: h.text };
    // A wildcard on a shared suffix (or the bare suffix itself); one named site on it is fine.
    if (SHARED_SUFFIXES.some((x) => base === x || (wild && x.endsWith(`.${base}`)))) return { cat: "shared", host: h.text };
    return null;
  }

  function levenshtein(a, b) {
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
    }
    return d[a.length][b.length];
  }

  function suggest(name) {
    let best = null, bestD = 3;
    for (const k of KNOWN) {
      const dist = levenshtein(name, k);
      if (dist < bestD) { best = k; bestD = dist; }
    }
    return best;
  }

  const list = (xs) => xs.map((x) => (typeof x === "string" ? x : x.text)).join(", ");

  function checkScripts(label, eff, policy, add) {
    const s = summarize(eff.d.srcs);
    const dn = eff.from === label ? label : `${label} (from ${eff.from})`;
    if (s.blocksAll) return s;

    if (s.unsafeInline && !s.trust && !s.strictDynamic) {
      add("high", `Inline scripts allowed: 'unsafe-inline' in ${dn}`, "Any <script> block or event handler (onerror=, onclick=) that an attacker manages to inject will run, so against cross-site scripting (XSS) this policy gives no protection. Move inline code to files, or allow the inline scripts you need with a nonce or a hash.");
    } else if (s.unsafeInline && (s.trust || s.strictDynamic)) {
      add("info", `'unsafe-inline' is ignored in ${dn}`, "Browsers that understand nonces, hashes or 'strict-dynamic' (every current one) ignore 'unsafe-inline' when one is present. Kept as a fallback for very old browsers, it does no harm.");
    }
    if (s.unsafeEval) {
      add("medium", `'unsafe-eval' in ${dn}`, "eval(), new Function() and string arguments to setTimeout() are allowed, so a DOM-based XSS that reaches one of them runs code. Old template engines and some libraries need it; check whether yours still does. For WebAssembly alone, 'wasm-unsafe-eval' is the narrower keyword.");
    }
    if (s.unsafeHashes) {
      add("low", `'unsafe-hashes' in ${dn}`, "Lets inline event handlers and javascript: URLs run if their hash is listed. Narrower than 'unsafe-inline', but an attacker who can inject markup can reuse an allowed handler on an element of their choosing.");
    }

    if (s.strictDynamic) {
      if (!s.trust) {
        add("medium", `'strict-dynamic' without a nonce or hash in ${dn}`, "'strict-dynamic' tells the browser to ignore the host allowlist and 'self' and to trust only scripts carrying a nonce or hash, plus whatever those load. With no nonce or hash, current browsers block every script on the page; only old ones fall back to the allowlist. Add a nonce, or drop 'strict-dynamic'.");
      } else if (s.hosts.length || s.schemes.length || s.self) {
        add("info", `Allowlist entries in ${dn} only apply to old browsers`, "With 'strict-dynamic', browsers ignore host and scheme sources and 'self'. Keeping them (often as https:) is the recommended fallback for browsers without CSP Level 3, so this is fine as long as the nonce is the real control.");
      }
    } else {
      const star = s.hosts.find((h) => h.host === "*");
      const wide = s.schemes.filter((x) => ["http", "https", "data"].includes(x.scheme));
      if (star || wide.length) {
        const what = [star, ...wide].filter(Boolean);
        add("high", `Scripts from anywhere: ${list(what)} in ${dn}`, `${list(what)} matches ${wide.some((x) => x.scheme === "data") ? "data: URLs, which carry the script inline" : "any host on the internet"}. An attacker who can inject a <script src> points it at code they control, and the policy lets it run.`);
      }
      const blobish = s.schemes.filter((x) => ["blob", "filesystem"].includes(x.scheme));
      if (blobish.length) {
        add("low", `${list(blobish)} allowed for scripts in ${dn}`, "A blob: URL can only be created by script already running on the page, so this matters mainly as a second step: code that runs once can create and load more code.");
      }
      const risky = s.hosts.map(hostRisk).filter(Boolean);
      const byCat = (c) => risky.filter((r) => r.cat === c).map((r) => r.host);
      if (byCat("tld").length) add("high", `Wildcard over a whole top-level domain: ${byCat("tld").join(", ")}`, "This allows scripts from any site under that top-level domain, which anyone can register.");
      if (byCat("cdn").length) add("high", `Public CDN in the script allowlist: ${byCat("cdn").join(", ")}`, "Public CDNs serve every version of every library they host, including old AngularJS releases that turn plain HTML injection into script execution. An allowlisted CDN lets an attacker load such a gadget and bypass the policy. Pin scripts with nonces or hashes instead, or self-host them.");
      if (byCat("jsonp").length) add("high", `Host with JSONP endpoints in the script allowlist: ${byCat("jsonp").join(", ")}`, "A JSONP endpoint wraps its response in a function name taken from the URL, so <script src=\"…?callback=alert\"> on an allowlisted host runs attacker-chosen code. Several Google endpoints are well-known examples.");
      if (byCat("shared").length) add("high", `Shared hosting in the script allowlist: ${byCat("shared").join(", ")}`, "Anyone can publish content under this domain (a GitHub Pages site, an S3 bucket, a CloudFront distribution, a free app). Allowlisting it lets any of them serve your page a script. Allowlist the exact host you use, or better, use nonces.");
      const plain = s.hosts.filter((h) => h.scheme === "http");
      if (plain.length && !s.schemes.some((x) => x.scheme === "http")) {
        const uir = policy.map.has("upgrade-insecure-requests");
        add(uir ? "low" : "medium", `Scripts over plain HTTP: ${list(plain)}`, uir
          ? "upgrade-insecure-requests upgrades these loads to HTTPS in current browsers, so this is mostly cosmetic. List the https:// form to avoid relying on it."
          : "Anyone on the network path can replace a script loaded over HTTP. List the https:// form.");
      }
      if (!s.trust && !star && !wide.length && s.hosts.length && !risky.length) {
        add("low", `Host allowlist without nonces or hashes in ${dn}`, "Every script on every allowlisted host is trusted, including JSONP endpoints, open redirects and old libraries you never use. A 2016 Google study found that about 95% of real-world allowlist policies could be bypassed this way. A policy built on nonces or hashes plus 'strict-dynamic' doesn't depend on what other hosts serve.");
      }
      if (s.self && !s.trust) {
        add("info", `'self' trusts everything your origin serves (${dn})`, "Any file served from your own origin can be loaded as a script: user uploads, JSONP or callback endpoints, old library copies. If the origin hosts any of these, an attacker can use them to get past the policy.");
      }
    }

    for (const n of s.nonces) {
      const len = n.value.replace(/=+$/, "").length;
      if (len < 22) {
        add("medium", `Short nonce in ${dn}: ${n.text}`, `A nonce has to be unpredictable and new in every response. The specification asks for at least 128 bits of randomness (22 base64 characters); this one has ${len} characters, about ${len * 6} bits.`);
      } else if (/^(.)\1+$/.test(n.value) || /^(nonce|random|rand|test|abc|abcd|123|1234|12345|xyz|static|secret|csp|changeme|placeholder|example)/i.test(n.value)) {
        add("medium", `Nonce doesn't look random: ${n.text}`, "A nonce that can be guessed, or that stays the same between responses, lets an attacker copy it into injected script tags. Generate it per response from a cryptographic random source.");
      }
    }
    for (const h of s.hashes) {
      const want = HASH_LEN[h.alg];
      const got = h.value.length + (h.value.endsWith("=") ? 0 : (4 - (h.value.length % 4)) % 4);
      if (got !== want) {
        add("medium", `Malformed hash: ${h.text}`, `A ${h.alg} hash is ${want} base64 characters with padding; this one has ${h.value.length}. It won't match any script, so whatever it was meant to allow is blocked.`);
      }
    }
    return s;
  }

  // ctx: { delivery: "header" | "meta", reportOnly: bool, headerName?: string,
  //        frameHandled?: bool (X-Frame-Options is present, so a missing frame-ancestors is no gap) }
  function analyzePolicy(policy, ctx = {}) {
    const f = [];
    const add = (sev, title, detail) => f.push({ sev, title, detail });
    const meta = ctx.delivery === "meta";

    for (const is of policy.issues) {
      if (is.type === "duplicate") add("medium", `Duplicate directive: ${is.name}`, "Browsers use the first occurrence and ignore every later one. If the second copy was meant to tighten or extend the first, it does nothing.");
      else if (is.type === "nonascii") add("medium", `Directive ignored: non-ASCII characters in ${is.name}`, `Browsers skip a directive that contains any non-ASCII character. The usual cause is a typographic quote (’self’ instead of 'self') pasted from a document or a chat. Ignored text: ${is.text}`);
      else add("medium", `Directive ignored: invalid name "${is.name}"`, "Directive names contain only letters, digits and hyphens. Browsers skip this one.");
    }
    if (!policy.directives.length) {
      add("high", "No directives", "The policy contains no directive a browser would apply, so it restricts nothing.");
      return sortFindings(f);
    }

    for (const d of policy.directives) {
      if (d.name in DEPRECATED) { add("low", `Deprecated directive: ${d.name}`, DEPRECATED[d.name]); continue; }
      if (!KNOWN.includes(d.name)) {
        const s = suggest(d.name);
        add("medium", `Unknown directive: ${d.name}`, `Browsers ignore directives they don't know, so this restricts nothing.${s ? ` Did you mean ${s}?` : ""}`);
        continue;
      }
      if (!d.srcs) continue;
      const bad = d.srcs.filter((x) => x.kind === "invalid");
      const unq = d.srcs.filter((x) => x.kind === "unquoted");
      if (unq.length) add("medium", `Keyword without quotes in ${d.name}: ${list(unq)}`, `Keywords, nonces and hashes need single quotes. Without them, ${unq[0].text} is read as a host name and the keyword has no effect. Write ${unq.map((x) => `'${x.text}'`).join(", ")}.`);
      if (bad.length) add("low", `Invalid source in ${d.name}: ${list(bad)}`, "Browsers skip source expressions they can't parse, so this entry allows nothing. Check for typos, a missing scheme separator or a stray character.");
      const none = d.srcs.find((x) => x.kw === "'none'");
      if (none && d.srcs.length > 1) add("low", `'none' combined with other sources in ${d.name}`, "'none' only takes effect when it's the only source. Next to other sources it is ignored, so this directive allows exactly what the other sources list.");
    }

    // Scripts.
    const script = effective(policy, "script-src");
    let s = null;
    if (!script) {
      add("high", "No script-src or default-src", "Nothing restricts where scripts come from or whether inline script runs, so the policy does nothing against XSS, whatever else it controls.");
    } else {
      s = checkScripts("script-src", script, policy, add);
    }
    for (const extra of ["script-src-elem", "script-src-attr"]) {
      if (policy.map.has(extra)) checkScripts(extra, { from: extra, d: policy.map.get(extra) }, policy, add);
    }
    const nonceBased = s && !s.blocksAll && (s.trust || s.strictDynamic);

    // object-src
    const obj = effective(policy, "object-src");
    if (!obj) {
      add("low", "No object-src", "Without object-src or default-src, <object> and <embed> can load from anywhere. Plugins such as Flash used to run script that script-src never saw. Current browsers have no such plugins, but object-src 'none' costs nothing and is what CSP checkers look for.");
    } else if (!summarize(obj.d.srcs).blocksAll) {
      add("low", `object-src is not 'none'${obj.from !== "object-src" ? ` (inherited from ${obj.from})` : ""}`, "Few sites need <object> or <embed> at all. Historically plugins ran script outside script-src's reach; setting object-src 'none' explicitly costs nothing.");
    }

    // base-uri, form-action, frame-ancestors: no fallback to default-src.
    const base = policy.map.get("base-uri");
    const baseOpen = !base || base.srcs.some((x) => x.host === "*" || (x.kind === "scheme" && ["http", "https"].includes(x.scheme)));
    if (baseOpen) {
      add(nonceBased ? "medium" : "low", base ? "base-uri allows any host" : "No base-uri", `base-uri doesn't fall back to default-src. An injected <base href="https://attacker.example/"> changes where every relative URL on the page points${nonceBased ? ", including the src of nonced script tags: the browser fetches the attacker's file and runs it, because the tag itself carries a valid nonce" : ""}. base-uri 'none' (or 'self') closes this.`);
    }
    if (!policy.map.has("form-action")) {
      add("low", "No form-action", "form-action doesn't fall back to default-src. Injected markup can add a form that sends its contents to another site, and password managers may fill in saved credentials. form-action 'self' limits where forms can submit.");
    }
    const fa = policy.map.get("frame-ancestors");
    if (meta && fa) {
      add("medium", "frame-ancestors has no effect in a <meta> tag", "Browsers ignore frame-ancestors in a policy delivered by <meta>, so this page has no clickjacking protection from it. Send it as an HTTP header (or use X-Frame-Options).");
    } else if (!meta && !fa && !ctx.frameHandled) {
      add("low", "No frame-ancestors", "Without frame-ancestors (or X-Frame-Options), any site can embed this page in a frame and trick users into clicking on it (clickjacking). frame-ancestors 'none' or 'self' prevents it. It matters most for pages with state-changing actions.");
    } else if (fa && fa.srcs.some((x) => x.host === "*" || (x.kind === "scheme" && ["http", "https"].includes(x.scheme)))) {
      add("low", "frame-ancestors allows any site", "Any site can frame this page, so it has no clickjacking protection. List the origins that really need to embed it.");
    }

    // Delivery.
    if (meta) {
      const ign = META_IGNORED.filter((n) => n !== "frame-ancestors" && policy.map.has(n));
      if (ign.length) add("info", `Ignored in a <meta> tag: ${ign.join(", ")}`, "These directives only work in an HTTP header. In a <meta> policy, browsers skip them.");
      if (ctx.reportOnly) add("high", "Report-Only policy in a <meta> tag", "Content-Security-Policy-Report-Only isn't supported in <meta>. Browsers ignore the whole policy: it neither blocks nor reports anything.");
      else add("info", "Delivered in a <meta> tag", "A <meta> policy can't use frame-ancestors, report-uri, report-to or sandbox, so it gives no clickjacking protection and sends no violation reports. It also only covers what comes after the tag in the document: put the tag first in <head>, or send the policy as a header where you can.");
    } else if (ctx.reportOnly) {
      add("info", "Report-Only: nothing is enforced", "Content-Security-Policy-Report-Only reports violations but blocks nothing. That's the right way to test a policy before enforcing it, not a protection.");
    }
    if (ctx.reportOnly && policy.map.has("upgrade-insecure-requests")) {
      add("info", "upgrade-insecure-requests is ignored in Report-Only", "Browsers don't apply this directive from a Report-Only policy.");
    }
    if (!meta && !policy.map.has("report-uri") && !policy.map.has("report-to")) {
      add("info", "No violation reports", "Without report-to or report-uri you won't hear about blocked attacks or about legitimate scripts the policy breaks.");
    }

    // Styles: weaker than scripts, but worth knowing.
    const style = effective(policy, "style-src");
    if (style) {
      const st = summarize(style.d.srcs);
      if (st.unsafeInline && !st.trust) add("info", `Inline styles allowed${style.from !== "style-src" ? ` (via ${style.from})` : ""}`, "Injected <style> blocks and style attributes are applied. CSS injection is much weaker than script injection, but attribute selectors can still leak values such as CSRF tokens out of the page.");
    }

    if (ctx.headerName && /^x-(content-security-policy|webkit-csp)/i.test(ctx.headerName)) {
      add("medium", `Obsolete header name: ${ctx.headerName}`, "Current browsers only read Content-Security-Policy. A policy sent under this name is ignored.");
    }
    return sortFindings(f);
  }

  // What the script part of the policy amounts to, in a few words.
  function scriptMode(policy) {
    const eff = effective(policy, "script-src");
    if (!eff) return "not restricted";
    const s = summarize(eff.d.srcs);
    if (s.blocksAll) return "all scripts blocked";
    const t = [s.nonces.length && "nonce", s.hashes.length && "hash"].filter(Boolean).join(" + ");
    if (s.strictDynamic) return t ? `${t} + 'strict-dynamic'` : "'strict-dynamic' with no nonce or hash";
    if (s.unsafeInline && !t) return "allowlist with 'unsafe-inline'";
    if (t) return s.hosts.length || s.schemes.length || s.self ? `${t} + allowlist` : `${t}-based`;
    return "allowlist";
  }

  const sortFindings = (f) => f.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);

  function decodeEntities(s) {
    return s.replace(/&(?:#(\d+)|#x([0-9a-f]+)|(quot|amp|apos|lt|gt));/gi, (_, d, h, n) => {
      if (d) return String.fromCodePoint(Number(d));
      if (h) return String.fromCodePoint(parseInt(h, 16));
      return { quot: "\"", amp: "&", apos: "'", lt: "<", gt: ">" }[lc(n)];
    });
  }

  const HEADER_RE = /^\s*(content-security-policy(?:-report-only)?|x-content-security-policy(?:-report-only)?|x-webkit-csp(?:-report-only)?)\s*:(.*)$/i;

  // Turn pasted text into policies. Accepts a <meta> tag, one or more header lines, or a bare
  // policy. A header value may hold several comma-separated policies (all enforced); a <meta>
  // content attribute holds exactly one.
  function parseInput(text, opts = {}) {
    const raw = String(text);
    if (raw.length > MAX_LEN) throw new Error("That's longer than 64 KiB, too large for a policy.");
    if (!raw.trim()) return null;
    const out = [];
    const metaTags = raw.match(/<meta\b[^>]*>/gi);
    if (metaTags) {
      for (const tag of metaTags) {
        const attr = (n) => {
          const m = new RegExp(`\\b${n}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(tag);
          return m ? decodeEntities(m[1] ?? m[2] ?? m[3]) : null;
        };
        const equiv = attr("http-equiv");
        if (!equiv || !/^content-security-policy(-report-only)?$/i.test(equiv.trim())) continue;
        const content = attr("content");
        if (content === null) throw new Error("The <meta> tag has no content attribute.");
        out.push({ text: content, delivery: "meta", reportOnly: /report-only/i.test(equiv), headerName: equiv.trim(), detected: true });
      }
      if (!out.length) throw new Error("No <meta http-equiv=\"Content-Security-Policy\"> tag found in the pasted markup.");
      return out;
    }
    const lines = raw.split(/\r?\n/);
    if (lines.some((l) => HEADER_RE.test(l))) {
      let cur = null;
      for (const l of lines) {
        const m = HEADER_RE.exec(l);
        if (m) { cur = { name: m[1], value: m[2] }; out.push(cur); continue; }
        if (/^\s*[!#$%&'*+.^_`|~0-9A-Za-z-]+\s*:(?!\/\/)/.test(l) && !/^\s*(https?|data|blob|wss?):/i.test(l)) { cur = null; continue; }
        if (cur) cur.value += ` ${l}`;
      }
      return out.flatMap((h) => h.value.split(",").filter((p) => p.trim()).map((p) => ({
        text: p, delivery: "header", reportOnly: /report-only/i.test(h.name), headerName: h.name, detected: true,
      })));
    }
    const delivery = opts.meta ? "meta" : "header";
    const parts = delivery === "meta" ? [raw] : raw.split(",").filter((p) => p.trim());
    return parts.map((p) => ({ text: p.replace(/\s+/g, " "), delivery, reportOnly: !!opts.reportOnly, headerName: null, detected: false }));
  }

  // Analyze every policy in the input. Several policies are all enforced, so findings are
  // labelled with the policy they belong to.
  function analyzeText(text, opts) {
    const inputs = parseInput(text, opts);
    if (!inputs) return null;
    const policies = inputs.map((inp) => {
      const policy = parsePolicy(inp.text);
      return { ...inp, policy, findings: analyzePolicy(policy, inp), mode: scriptMode(policy) };
    });
    const findings = [];
    policies.forEach((p, i) => {
      for (const x of p.findings) findings.push(policies.length > 1 ? { ...x, title: `Policy ${i + 1}: ${x.title}` } : x);
    });
    if (policies.length > 1) {
      findings.push({ sev: "info", title: `${policies.length} policies`, detail: "When several policies are present, the browser enforces all of them: a resource has to pass every one. A second policy can only make things stricter, never looser." });
    }
    return { policies, findings: sortFindings(findings) };
  }

  return { parseInput, parsePolicy, analyzePolicy, analyzeText, effective, summarize, classify, scriptMode, FALLBACK, NO_FALLBACK, SEV_ORDER };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = CSPE;

if (typeof document !== "undefined" && document.getElementById("csp")) {
  const EXAMPLE_WEAK = "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://www.google-analytics.com; style-src 'self' 'unsafe-inline'; img-src * data:; frame-ancestors 'self'; report-uri /csp-report";
  const EXAMPLE_STRICT = "Content-Security-Policy: script-src 'nonce-k3J9xQ2mVt7Lp0sWz8RbNe' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'; report-to csp-endpoint";
  const KEY = ["script-src", "style-src", "object-src", "base-uri", "form-action", "frame-ancestors"];
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const input = $("csp-input");
  const metaBox = $("csp-meta");
  const roBox = $("csp-ro");
  const status = $("csp-status");
  const out = $("csp-out");
  let timer = 0;

  function finding({ sev, title, detail }) {
    return el("li", { className: "finding" },
      el("span", { className: `sev sev--${sev === "info" ? "none" : sev}`, textContent: sev }),
      el("div", {}, el("b", { textContent: title }), el("p", { textContent: detail })));
  }

  function sources(d) {
    if (!d.values.length) return [el("span", { className: "csp-muted", textContent: "(empty)" })];
    return d.values.flatMap((v, i) => {
      const c = d.srcs ? d.srcs[i] : null;
      const cls = !c ? "csp-src" : { keyword: "csp-kw", nonce: "csp-nonce", hash: "csp-nonce", scheme: "csp-scheme", host: "csp-src", invalid: "csp-bad", unquoted: "csp-bad" }[c.kind];
      return [...(i ? [" "] : []), el("span", { className: cls, textContent: v })];
    });
  }

  function keyRows(policy) {
    return KEY.flatMap((name) => {
      const eff = CSPE.effective(policy, name);
      const dd = el("dd");
      if (eff && eff.from === name) dd.append(...sources(eff.d));
      else if (eff) dd.append(el("span", { className: "csp-muted", textContent: `not set, falls back to ${eff.from}: ` }), ...sources(eff.d));
      else dd.append(el("span", { className: "csp-warn", textContent: CSPE.NO_FALLBACK.includes(name) ? "not set, and it has no fallback: no restriction" : "not set, no default-src: no restriction" }));
      return [el("dt", { textContent: name }), dd];
    });
  }

  function render() {
    let r;
    try {
      r = CSPE.analyzeText(input.value, { meta: metaBox.checked, reportOnly: roBox.checked });
    } catch (e) {
      out.hidden = true;
      status.textContent = e.message;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    input.removeAttribute("aria-invalid");
    const detected = !!(r && r.policies[0].detected);
    metaBox.disabled = roBox.disabled = detected;
    if (detected) {
      metaBox.checked = r.policies[0].delivery === "meta";
      roBox.checked = r.policies.every((p) => p.reportOnly);
    }
    if (!r) { out.hidden = true; status.textContent = ""; return; }
    out.hidden = false;
    status.textContent = "";

    const many = r.policies.length > 1;
    $("csp-summary").replaceChildren(...r.policies.flatMap((p, i) => [
      ...(i ? [el("br")] : []),
      `${many ? `Policy ${i + 1}: ` : ""}${p.policy.directives.length} directive${p.policy.directives.length === 1 ? "" : "s"} · ${p.delivery === "meta" ? "<meta> tag" : p.headerName || "header"}${p.reportOnly && !(p.headerName || "").match(/report-only/i) ? " (Report-Only)" : ""} · scripts: `,
      el("b", { textContent: p.mode }),
    ]));
    $("csp-findings").replaceChildren(...r.findings.map(finding));
    $("csp-key").replaceChildren(...r.policies.flatMap((p, i) => [
      ...(many ? [el("dt", { className: "csp-policy", textContent: `policy ${i + 1}` }), el("dd")] : []),
      ...keyRows(p.policy),
    ]));
    $("csp-rows").replaceChildren(...r.policies.flatMap((p, i) => p.policy.directives.map((d) => el("tr", {},
      ...(many ? [el("td", { textContent: String(i + 1) })] : []),
      el("td", { textContent: d.name }),
      el("td", {}, ...sources(d))))));
    $("csp-col-policy").hidden = !many;
  }

  const later = () => { clearTimeout(timer); timer = setTimeout(render, 120); };
  input.addEventListener("input", later);
  metaBox.addEventListener("change", render);
  roBox.addEventListener("change", render);
  $("csp-example-weak").addEventListener("click", () => { input.value = EXAMPLE_WEAK; render(); });
  $("csp-example-strict").addEventListener("click", () => { input.value = EXAMPLE_STRICT; render(); });
  $("csp-clear").addEventListener("click", () => { input.value = ""; metaBox.checked = roBox.checked = false; render(); input.focus(); });
}
