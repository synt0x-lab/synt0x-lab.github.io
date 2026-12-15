// OAuth 2.0 / OpenID Connect request analyzer. Reads authorization request URLs, callback URLs,
// redirect chains and token request bodies, and checks them against RFC 9700 (OAuth 2.0 Security
// Best Current Practice), RFC 7636 (PKCE), RFC 8252 (native apps) and OpenID Connect Core. When a
// request and its response are pasted together, state, nonce, redirect_uri and the PKCE verifier
// are matched. Codes, tokens and secrets are shown masked. Runs entirely in the browser; nothing
// is sent anywhere or stored, and output is rendered with textContent only.

const OAUTHX = (() => {
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const MAX_IN = 256 * 1024;
  const MAX_LINES = 200;
  const SECRET = new Set(["code", "access_token", "id_token", "refresh_token", "client_secret", "code_verifier", "password", "assertion", "client_assertion", "device_code", "id_token_hint", "subject_token", "actor_token", "logout_token", "response"]);
  const JWTISH = new Set(["id_token", "request", "id_token_hint", "client_assertion", "assertion", "response", "logout_token"]);

  class OAuthError extends Error {}

  function mask(v) {
    if (!v) return "(empty)";
    if (v.length <= 8) return `•••• (${v.length} chars)`;
    return `${v.slice(0, 4)}…•••• (${v.length} chars)`;
  }

  function dec(s) {
    try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; }
  }
  function pairs(s, where) {
    const out = [];
    if (!s) return out;
    for (const part of s.split("&")) {
      if (!part) continue;
      const i = part.indexOf("=");
      out.push({ name: dec(i === -1 ? part : part.slice(0, i)), value: i === -1 ? "" : dec(part.slice(i + 1)), where });
    }
    return out;
  }

  function b64urlJSON(s) {
    if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
    try {
      const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
      const v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
      return v && typeof v === "object" && !Array.isArray(v) ? v : null;
    } catch { return null; }
  }
  function jwt(s) {
    const p = String(s || "").split(".");
    if (p.length === 5) { const h = b64urlJSON(p[0]); return h ? { header: h, payload: null, encrypted: true } : null; }
    if (p.length !== 3) return null;
    const header = b64urlJSON(p[0]), payload = b64urlJSON(p[1]);
    return header && payload ? { header, payload, unsigned: p[2] === "" } : null;
  }

  const LOOPBACK = /^(127(\.\d{1,3}){3}|\[::1\]|localhost)$/i;
  function url(s) {
    try { return new URL(s); } catch { return null; }
  }

  // One input line (or a request line plus its body) becomes an entry.
  function split(text) {
    const lines = String(text).split(/\r?\n/);
    const entries = [];
    let host = null;
    let last = null;
    for (let raw of lines) {
      let l = raw.trim().replace(/^[<>*]\s*/, "");
      if (!l) continue;
      let m;
      if ((m = /^host\s*:\s*(\S+)/i.exec(l))) { host = m[1]; if (last && last.reqLine && !last.url) last.url = url(`https://${host}${last.target}`); continue; }
      if ((m = /^(GET|POST|PUT)\s+(\S+)\s+HTTP\/[\d.]+$/i.exec(l))) {
        const target = m[2];
        last = { raw: l, method: m[1].toUpperCase(), target, reqLine: true, url: /^[a-z][a-z0-9+.-]*:\/\//i.test(target) ? url(target) : host ? url(`https://${host}${target}`) : null, params: [] };
        const q = target.indexOf("?");
        if (q !== -1) last.params.push(...pairs(target.slice(q + 1).replace(/#.*$/, ""), "query"));
        entries.push(last);
        continue;
      }
      l = l.replace(/^(location|referer|content-location|refresh)\s*:\s*(\d+;\s*url=)?/i, "");
      if (/^[\w-]+\s*:\s/.test(l) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(l)) continue; // other header
      if (/^[a-z][a-z0-9+.-]*:/i.test(l) && /[?#]/.test(l) && !/\s/.test(l)) {
        const u = url(l);
        const hash = l.indexOf("#");
        const q = l.indexOf("?");
        const query = q !== -1 && (hash === -1 || q < hash) ? l.slice(q + 1, hash === -1 ? undefined : hash) : "";
        const frag = hash !== -1 ? l.slice(hash + 1) : "";
        last = { raw: l, url: u, params: [...pairs(query, "query"), ...pairs(frag, "fragment")] };
        entries.push(last);
        continue;
      }
      if (/^[\w.%-]+=[^\s]*(&[\w.%-]+=?[^\s]*)*$/.test(l)) {
        const ps = pairs(l, "body");
        if (last && last.reqLine && last.method === "POST" && !last.params.length) { last.params.push(...ps); last.raw += `\n${l}`; } else { last = { raw: l, url: null, params: ps }; entries.push(last); }
        continue;
      }
      if (/^\?/.test(l)) { last = { raw: l, url: null, params: pairs(l.slice(1), "query") }; entries.push(last); continue; }
      if (/^#/.test(l)) { last = { raw: l, url: null, params: pairs(l.slice(1), "fragment") }; entries.push(last); continue; }
    }
    if (entries.length > MAX_LINES) throw new OAuthError(`More than ${MAX_LINES} URLs; paste one flow at a time.`);
    return entries;
  }

  function kind(e) {
    const has = (n) => e.params.some((p) => p.name === n);
    if (has("grant_type")) return "token";
    if (has("response_type") || has("request_uri") || has("request") || (has("client_id") && has("redirect_uri") && !has("code"))) return "authorize";
    if (["code", "access_token", "id_token", "refresh_token", "token_type", "error", "state", "response"].some(has)) return "callback";
    return null;
  }

  // ---- analysis ----
  function analyzeAuthorize(e, add) {
    const P = {};
    const dups = new Set();
    for (const p of e.params) { if (p.name in P) dups.add(p.name); P[p.name] = p.value; }
    if (dups.size) add("medium", `Repeated parameter${dups.size > 1 ? "s" : ""}: ${[...dups].join(", ")}`, "RFC 6749 forbids sending a parameter twice. When the client, a proxy and the authorization server pick different copies, checks can be bypassed (HTTP parameter pollution).");
    const u = e.url;
    if (u && u.protocol === "http:" && !LOOPBACK.test(u.hostname)) add("high", "Authorization endpoint over plain HTTP", `${u.origin} is not HTTPS. Anyone on the network can change the request or read the response.`);
    if ("client_secret" in P) add("critical", "client_secret in the authorization URL", "The client secret travels through the browser, its history, proxies and the server's access logs. Rotate it. Secrets belong in the back-channel token request, never in a front-channel URL.");
    if ("password" in P || "username" in P) add("high", "Credentials in the authorization URL", "A user name or password in a URL ends up in history and logs. The user should only ever type the password into the authorization server's own login page.");

    let req = null;
    if ("request" in P) {
      const j = jwt(P.request);
      if (!j) add("medium", "request parameter isn't a JWT", "A request object (JAR, RFC 9101) must be a signed JWT.");
      else if (j.encrypted) add("info", "Encrypted request object", "The parameters are inside a JWE, so only the authorization server can read them.");
      else {
        req = j.payload;
        if (String(j.header.alg).toLowerCase() === "none" || j.unsigned) add("high", "Unsigned request object (alg: none)", "RFC 9101 requires the request object to be signed; an unsigned one gives no integrity over the parameters, which is its whole point. The authorization server must reject it.");
        else add("info", `Signed request object (${j.header.alg})`, "The parameters inside are signed by the client (JAR, RFC 9101). Their values were merged into the checks below.");
        for (const [k, v] of Object.entries(req)) if (typeof v === "string" || typeof v === "number") P[k] = String(v);
      }
    }
    if ("request_uri" in P) {
      if (/^urn:ietf:params:oauth:request_uri:/.test(P.request_uri)) {
        add("info", "Pushed authorization request (PAR)", "The parameters were sent to the authorization server directly (RFC 9126) and this URL only carries a reference to them. That keeps them out of the browser and makes them tamper-proof, so most of the checks here don't apply to this URL. Paste the PAR body to check the parameters themselves.");
        return { P };
      }
      add("low", "request_uri points to a URL", `The authorization server fetches the request object from ${P.request_uri}. That's legitimate (RFC 9101), but servers that accept arbitrary request_uri values can be made to fetch internal URLs (SSRF).`);
    }

    const rt = new Set((P.response_type || "").split(/\s+/).filter(Boolean));
    const scope = (P.scope || "").split(/\s+/).filter(Boolean);
    const openid = scope.includes("openid");
    if (!("client_id" in P)) add("medium", "No client_id", "Every authorization request needs a client_id.");
    if (!rt.size) add("medium", "No response_type", "Every authorization request needs a response_type; without it the server has to guess or fail.");
    if (rt.has("token")) add("high", `Implicit flow (response_type=${[...rt].join(" ")})`, "The access token comes back in the URL fragment, where browser history, extensions, Referer leaks and open redirects can pick it up, and the client can't bind it to itself. RFC 9700 says not to use the implicit grant; use the authorization code flow with PKCE, also in single-page apps.");
    if (rt.has("id_token") && !rt.has("code") && !rt.has("token")) add("low", "OIDC implicit flow for the ID token only", "No access token is in the URL, but the ID token (personal data, sometimes a session credential) is. The code flow with PKCE keeps it in the back channel.");
    if (rt.has("id_token") && !("nonce" in P)) add("high", "ID token in the front channel without nonce", "OpenID Connect requires a nonce whenever an ID token is returned from the authorization endpoint. Without it, a stolen ID token can be replayed into another login.");
    if (rt.has("id_token") && !openid) add("medium", "id_token requested without the openid scope", "Without openid this isn't an OpenID Connect request, and a conforming server won't return an ID token.");

    const pkce = "code_challenge" in P;
    const method = P.code_challenge_method;
    if (rt.has("code")) {
      if (!pkce) {
        if ("nonce" in P && openid) add("low", "No PKCE (relies on nonce)", "Without PKCE, a stolen or injected authorization code is only caught by the nonce check in the ID token. RFC 9700 accepts that for confidential OpenID Connect clients, but requires PKCE for public clients (SPAs, mobile and desktop apps) and recommends it for everyone.");
        else add("high", "No PKCE", "Without code_challenge, nothing ties the authorization code to this browser session. A code stolen from a log, a Referer header or a malicious app on the device can be redeemed, and an attacker's code can be injected into the victim's session. RFC 9700 requires PKCE for public clients and recommends it for all.");
      }
    }
    if (pkce) {
      if (!method) add("medium", "code_challenge without code_challenge_method", "The method then defaults to plain, so the challenge is the verifier itself and anyone who sees this URL can redeem the code. Send code_challenge_method=S256.");
      else if (method === "plain") add("medium", "PKCE with the plain method", "The challenge equals the verifier, so whoever reads this URL can redeem the code. RFC 9700 requires S256 unless the client really can't hash.");
      else if (method === "S256" && !/^[A-Za-z0-9_-]{43}$/.test(P.code_challenge)) add("low", "Malformed S256 code_challenge", "An S256 challenge is the base64url-encoded SHA-256 hash of the verifier: exactly 43 characters, no padding. Some servers reject other forms, some accept them and then never match.");
      else if (method !== "S256" && method !== "plain") add("medium", `Unknown code_challenge_method ${method}`, "Only S256 and plain are defined.");
      if (!rt.has("code") && rt.size) add("info", "PKCE without a code", "code_challenge only does something in flows that return an authorization code.");
    }
    if (!("state" in P)) {
      if (pkce && method === "S256") add("low", "No state", "PKCE protects against CSRF on the callback if the server enforces it (RFC 9700 allows this). Many clients still need state to carry their own data across the redirect, and older servers don't enforce PKCE.");
      else add("medium", "No state", "Nothing ties the callback to the session that started the flow, so an attacker can send the victim a callback with the attacker's own code and log them in to the attacker's account (login CSRF, RFC 6749 section 10.12).");
    } else if (P.state.length < 16 || /^\d+$/.test(P.state) || /^(state|test|xyz|abc|123|1234|12345|null|undefined|true|false)$/i.test(P.state)) {
      add("low", `Guessable state (${P.state.length} chars)`, "state should be an unguessable value bound to the user's session, at least 128 bits from a CSPRNG. A short or constant value gives no CSRF protection.");
    }
    if ("nonce" in P && (P.nonce.length < 16 || /^\d+$/.test(P.nonce))) add("low", `Guessable nonce (${P.nonce.length} chars)`, "The nonce must be unguessable and fresh per request, or a captured ID token can be replayed.");

    // redirect_uri
    const ru = P.redirect_uri;
    if (ru === undefined) add(openid ? "low" : "info", "No redirect_uri", openid ? "OpenID Connect requires redirect_uri in every authorization request. The server falls back to the registered one only in plain OAuth, and only if exactly one is registered." : "The server will use the registered redirect URI. That's fine if exactly one is registered and the server does exact matching.");
    else {
      const r = url(ru);
      if (!r) add("medium", "redirect_uri isn't an absolute URL", `"${ru}" doesn't parse. RFC 6749 requires an absolute URI.`);
      else {
        const loop = LOOPBACK.test(r.hostname);
        if (/\*/.test(ru)) add("high", "Wildcard in redirect_uri", "If the server matches redirect URIs by pattern, any matching URL, including an attacker-controlled subdomain or path, can receive codes and tokens. RFC 9700 requires exact string matching.");
        if (r.protocol === "http:" && !loop) add("high", "redirect_uri over plain HTTP", `Codes and tokens are delivered to ${r.origin} unencrypted. Anyone on the network path can take them.`);
        else if (r.protocol === "http:" && r.hostname.toLowerCase() === "localhost") add("low", "Loopback redirect via localhost", "RFC 8252 recommends the IP literal 127.0.0.1 or [::1]: localhost can be resolved to something else, and firewalls treat it differently.");
        else if (r.protocol === "http:" && loop) add("info", "Loopback redirect", "A native app listening on a local port. Normal for desktop and CLI apps (RFC 8252); the server should accept any port for loopback redirect URIs.");
        else if (r.protocol !== "https:") {
          const scheme = r.protocol.slice(0, -1);
          add(scheme.includes(".") ? "info" : "low", `Custom scheme redirect (${scheme}:)`, scheme.includes(".") ? "A private-use URI scheme for a native app, in the reverse-domain form RFC 8252 asks for. Any app can register the same scheme, so PKCE is what stops an impostor app from redeeming the code." : "A private-use scheme that isn't in reverse-domain form. Any app on the device can claim it and receive the code; PKCE is the only protection then. RFC 8252 asks for a reverse-domain scheme (com.example.app:) or, better, a claimed https link.");
        }
        if (/#/.test(ru)) add("medium", "Fragment in redirect_uri", "RFC 6749 forbids a fragment in the redirect URI; servers that allow it behave inconsistently when appending parameters.");
        if (/\.\.|%2e|%2f|%5c|\\|%00|%0d|%0a/i.test(ru) || r.username || r.password) add("high", "Path tricks in redirect_uri", "Traversal sequences, encoded slashes, backslashes, control characters or user info. These defeat prefix and pattern matching on the server (classic redirect_uri bypasses). Exact matching makes them harmless.");
        const nested = [...r.searchParams.keys()].filter((k) => /^(next|url|redirect|redirect_to|return|returnto|return_url|continue|goto|dest|destination|target|r|u)$/i.test(k));
        if (nested.length) add("medium", `redirect_uri contains a redirect parameter (${nested.join(", ")})`, "If the callback page forwards to that parameter, the code or token can be passed on to another site via the redirect or the Referer header. An open redirector at the client is a classic way to steal OAuth codes.");
        if (u && r.origin === u.origin) add("info", "Redirect URI on the authorization server's origin", "Unusual: the client and the authorization server share an origin.");
      }
    }

    const rm = P.response_mode;
    if (rm === "query" && (rt.has("token") || rt.has("id_token"))) add("high", "Tokens requested in the query string", "response_mode=query puts tokens where servers log them and Referer headers carry them. OpenID Connect forbids query mode for these response types.");
    else if (rm === "form_post") add("info", "response_mode=form_post", "The response arrives in a POST body instead of the URL, so it stays out of history and logs.");
    else if (rm && /jwt$/.test(rm)) add("info", `response_mode=${rm} (JARM)`, "The response is a signed JWT, which protects it against tampering and mix-up attacks.");

    if (!scope.length && !req) add("low", "No scope", "The server picks a default scope, which may be broader than the client needs. Ask for the minimum explicitly.");
    if (scope.includes("offline_access")) add("info", "offline_access requested", "The client asks for a refresh token that keeps working after the user leaves. Make sure it needs one, and that refresh tokens are rotated or sender-constrained (RFC 9700).");
    const broad = scope.filter((s) => /(^|[:/.])(\*|all|admin|full|full_access|write:all|\.default)$|^https:\/\/www\.googleapis\.com\/auth\/cloud-platform$/i.test(s));
    if (broad.length) add("low", `Broad scope: ${broad.join(", ")}`, "A token with this scope can do far more than a single feature needs, and anything that steals it inherits all of it.");
    if (P.prompt === "none") add("info", "prompt=none (silent authentication)", "No login page is shown; the server answers from its session or returns an error. Often used in hidden iframes, which third-party cookie blocking increasingly breaks.");
    if ("id_token_hint" in P) add("low", "ID token in the URL (id_token_hint)", "The hint is a whole ID token with personal data. It ends up in history and logs; a login_hint or a session ID is usually enough.");
    if ("login_hint" in P && /@/.test(P.login_hint)) add("info", "E-mail address in the URL (login_hint)", "Personal data in a URL lands in proxy and server logs.");
    if ("resource" in P) add("info", "resource indicator (RFC 8707)", "The token will be audience-restricted to the named resource, which limits what a stolen token is good for.");
    return { P, rt, pkce, method };
  }

  function analyzeCallback(e, add) {
    const P = {};
    for (const p of e.params) P[p.name] = p.value;
    const where = (n) => (e.params.find((p) => p.name === n) || {}).where;
    const u = e.url;
    if (u && u.protocol === "http:" && !LOOPBACK.test(u.hostname)) add("high", "Callback over plain HTTP", `The response is delivered to ${u.origin} unencrypted.`);
    if ("error" in P) add("info", `Error: ${P.error}`, P.error_description ? `error_description: ${P.error_description}` : "The authorization server refused the request.");
    if ("code" in P) add("info", `Authorization code in the ${where("code")}`, "Normal for the code flow. It's single-use and should expire within a minute or so, but until it's redeemed it's as good as a token for anyone who can also pass the PKCE check.");
    if ("access_token" in P) add("high", `Access token in the ${where("access_token")}`, "A bearer token in a URL lands in browser history, and in logs and Referer headers when it's in the query. Anyone who copies this URL can use the token until it expires.");
    if ("refresh_token" in P) add("critical", "Refresh token in the URL", "A long-lived credential in a URL. No standard flow does this. Revoke it.");
    if ("id_token" in P) {
      add("medium", `ID token in the ${where("id_token")}`, "Personal data, and sometimes the client's session credential, sits in the URL. The code flow keeps it in the back channel.");
      const j = jwt(P.id_token);
      if (j && j.payload && (String(j.header.alg).toLowerCase() === "none" || j.unsigned)) add("critical", "Unsigned ID token (alg: none)", "A client that accepts it lets anyone log in as anyone. ID tokens must be signed, and the client must check the signature.");
    }
    if (!("state" in P) && !("error" in P)) add("low", "No state in the response", "If the request had a state, the server must return it; if it didn't, the callback can't be tied to the session that started the flow.");
    if (("code" in P || "access_token" in P || "id_token" in P) && !("iss" in P) && !("response" in P)) add("info", "No iss parameter", "RFC 9207 has the server name itself in the response, which defeats mix-up attacks when a client talks to more than one authorization server. Needed only in that case, and only if the server supports it.");
    if ("response" in P) add("info", "JARM response", "The response is a signed JWT (response_mode=*.jwt). The client must check its signature, issuer and audience before reading the code from it.");
    if ("session_state" in P) add("info", "session_state present", "OpenID Connect session management; it lets the client watch the login session from an iframe.");
    return { P };
  }

  function analyzeToken(e, add) {
    const P = {};
    for (const p of e.params) P[p.name] = p.value;
    const g = P.grant_type;
    if (e.url && e.url.protocol === "http:" && !LOOPBACK.test(e.url.hostname)) add("critical", "Token endpoint over plain HTTP", "Codes, secrets and tokens cross the network unencrypted.");
    if (g === "password") add("high", "Resource owner password credentials grant", "The client handles the user's password itself, which defeats the point of OAuth, rules out MFA and phishing-resistant login, and trains users to type passwords into apps. RFC 9700 says it must not be used.");
    else if (g === "authorization_code") {
      if (!("code_verifier" in P)) add("info", "No code_verifier", "No PKCE in this exchange. Fine only if the authorization request had no code_challenge (see that line).");
      else if (!/^[A-Za-z0-9._~-]{43,128}$/.test(P.code_verifier)) add("low", "Malformed code_verifier", "RFC 7636 requires 43 to 128 characters from A–Z, a–z, 0–9 and -._~. Short verifiers can be guessed.");
    } else if (g === "client_credentials") add("info", "Client credentials grant", "Machine-to-machine: the token acts as the client itself, with no user.");
    else if (g === "refresh_token") add("info", "Refresh token grant", "If refresh tokens aren't rotated or sender-constrained, a stolen one keeps working until it expires or is revoked (RFC 9700).");
    else if (g === "urn:ietf:params:oauth:grant-type:device_code") add("info", "Device authorization grant", "Watch for device code phishing: an attacker starts the flow and gets the victim to enter the user code.");
    else if (g === "urn:ietf:params:oauth:grant-type:token-exchange") add("info", "Token exchange (RFC 8693)", "Check that the server restricts which audiences and scopes a token can be exchanged for.");
    else if (g === "implicit") add("medium", "grant_type=implicit", "There's no such grant at the token endpoint; implicit is a response_type. Something is misconfigured.");
    if ("client_secret" in P) add("info", "client_secret in the body (client_secret_post)", "Allowed over TLS, but the secret is a static password shared with the server. private_key_jwt or mutual TLS don't send a reusable secret at all.");
    if (P.client_assertion_type === "urn:ietf:params:oauth:client-assertion-type:jwt-bearer") add("info", "Client authenticates with a signed JWT (private_key_jwt)", "Stronger than a client secret: nothing reusable crosses the wire.");
    return { P };
  }

  async function s256(v) {
    const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v)));
    return btoa(String.fromCharCode(...d)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function analyze(text) {
    const s = String(text);
    if (!s.trim()) return null;
    if (s.length > MAX_IN) throw new OAuthError("That's more than 256 KiB. Paste the URLs of one flow.");
    const entries = split(s).map((e) => ({ ...e, kind: kind(e) })).filter((e) => e.kind);
    if (!entries.length) throw new OAuthError("No OAuth request or response found. Paste an authorization URL (with response_type or client_id), a callback URL (with code, state or a token), or a token request body (grant_type=…), one per line.");
    const global = [];
    const addG = (sev, title, detail) => global.push({ sev, title, detail });
    const out = [];
    for (const e of entries) {
      const findings = [];
      const add = (sev, title, detail) => findings.push({ sev, title, detail });
      const res = e.kind === "authorize" ? analyzeAuthorize(e, add) : e.kind === "callback" ? analyzeCallback(e, add) : analyzeToken(e, add);
      const params = e.params.map((p) => ({ ...p, shown: SECRET.has(p.name) ? mask(p.value) : p.value }));
      const jwts = e.params.filter((p) => JWTISH.has(p.name)).map((p) => ({ name: p.name, jwt: jwt(p.value) })).filter((x) => x.jwt);
      findings.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);
      out.push({ kind: e.kind, endpoint: e.url ? `${e.url.origin}${e.url.pathname}` : e.method ? `${e.method} ${e.target.replace(/\?.*$/, "")}` : null, params, jwts, findings, P: res.P, res });
    }

    // Correlate a request with what follows it.
    const auth = out.find((o) => o.kind === "authorize");
    if (auth) {
      const A = auth.P;
      for (const cb of out.filter((o) => o.kind === "callback")) {
        const C = cb.P;
        if ("state" in A && !("state" in C) && !("error" in C)) addG("high", "The response drops state", "The request sent a state, the callback doesn't carry it back. The client can't check it, so the CSRF protection is gone.");
        else if ("state" in A && "state" in C && A.state !== C.state) addG("high", "state doesn't match", "The callback's state differs from the request's. A client must reject this callback: it belongs to a different session, or someone injected it.");
        else if ("state" in A && A.state === C.state) addG("info", "state matches", "The callback carries back the request's state.");
        if (cb.endpoint && A.redirect_uri) {
          const r = url(A.redirect_uri);
          if (r && `${r.origin}${r.pathname}` !== cb.endpoint) addG("medium", "Callback isn't the requested redirect_uri", `The request asked for ${r.origin}${r.pathname}, the response went to ${cb.endpoint}. Either there's a hop in between, or the server doesn't match redirect URIs exactly.`);
        }
        const idt = cb.jwts.find((x) => x.name === "id_token");
        if (idt && idt.jwt.payload) {
          const p = idt.jwt.payload;
          if ("nonce" in A && p.nonce !== A.nonce) addG("high", "ID token nonce doesn't match", "The ID token wasn't issued for this request. It may be replayed from another login.");
          if (A.client_id && p.aud && ![].concat(p.aud).includes(A.client_id)) addG("high", "ID token audience isn't this client", `aud is ${[].concat(p.aud).join(", ")}, the client is ${A.client_id}. A token issued to another client must be rejected.`);
          if ("iss" in C && p.iss && C.iss !== p.iss) addG("medium", "iss parameter and ID token issuer differ", "The response claims to come from one server, the ID token from another: a mix-up attack pattern.");
        }
      }
      for (const tk of out.filter((o) => o.kind === "token" && o.P.grant_type === "authorization_code")) {
        const T = tk.P;
        if ("redirect_uri" in A && "redirect_uri" in T && A.redirect_uri !== T.redirect_uri) addG("medium", "redirect_uri differs between request and token exchange", "RFC 6749 requires the same value in both; the server should refuse the exchange.");
        if ("redirect_uri" in A && !("redirect_uri" in T)) addG("low", "Token exchange without redirect_uri", "RFC 6749 requires it in the token request when it was in the authorization request.");
        if ("code_challenge" in A && !("code_verifier" in T)) addG("high", "PKCE challenge sent, but no verifier in the token request", "If the server issues tokens anyway, it doesn't enforce PKCE and the protection is decorative.");
        if ("code_challenge" in A && "code_verifier" in T) {
          const m = A.code_challenge_method || "plain";
          const expect = m === "S256" ? await s256(T.code_verifier) : T.code_verifier;
          if (expect === A.code_challenge) addG("info", `code_verifier matches the challenge (${m})`, m === "S256" ? "SHA-256 of the verifier, base64url-encoded, equals the code_challenge from the authorization request." : "With plain, the verifier is the challenge.");
          else addG("high", "code_verifier doesn't match the challenge", "The server must refuse this exchange. If it issued tokens, it doesn't check PKCE.");
        }
        if (A.client_id && T.client_id && A.client_id !== T.client_id) addG("high", "client_id differs between request and token exchange", "A code issued to one client must not be redeemable by another.");
      }
    }
    global.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);
    return { entries: out, findings: global };
  }

  return { analyze, split, jwt, mask, s256, OAuthError, SEV_ORDER };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = OAUTHX;

if (typeof document !== "undefined" && document.getElementById("oauth")) {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const input = $("oauth-input");
  const status = $("oauth-status");
  const out = $("oauth-out");
  let gen = 0;
  let timer = 0;

  const b64u = (o) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const rnd = (n) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[b & 63]).join("");
  function example(bad) {
    if (bad) {
      const now = Math.floor(Date.now() / 1000);
      const idt = `${b64u({ alg: "none", typ: "JWT" })}.${b64u({ iss: "https://login.example.com", sub: "248289761001", aud: "web-app", exp: now + 3600, iat: now, email: "alice@example.org" })}.`;
      return [
        "https://login.example.com/authorize?client_id=web-app&response_type=id_token%20token&scope=openid%20profile%20offline_access%20admin&redirect_uri=http%3A%2F%2Fapp.example.org%2Fcallback%3Fnext%3D%2Fhome&state=1234",
        `http://app.example.org/callback?next=/home#access_token=${rnd(40)}&token_type=Bearer&expires_in=3600&id_token=${idt}&state=1234`,
      ].join("\n");
    }
    // The verifier and challenge are the test vector from RFC 7636, appendix B.
    return [
      `https://login.example.com/authorize?response_type=code&client_id=spa-7f3a&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&scope=openid%20email&state=${rnd(32)}&nonce=${rnd(32)}&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256`,
      "",
      "https://app.example.org/callback?code=SplxlOBeZQQYbYS6WxSbIA&state=STATE&iss=https%3A%2F%2Flogin.example.com",
      "",
      "POST /token HTTP/1.1",
      "Host: login.example.com",
      "grant_type=authorization_code&code=SplxlOBeZQQYbYS6WxSbIA&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&client_id=spa-7f3a&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    ].join("\n");
  }

  function finding({ sev, title, detail }) {
    return el("li", { className: "finding" },
      el("span", { className: `sev sev--${sev === "info" ? "none" : sev}`, textContent: sev }),
      el("div", {}, el("b", { textContent: title }), el("p", { textContent: detail })));
  }
  const LABEL = { authorize: "Authorization request", callback: "Callback", token: "Token request" };

  async function render() {
    const my = ++gen;
    let r;
    try {
      r = await OAUTHX.analyze(input.value);
      if (my !== gen) return;
      if (!r) { out.hidden = true; status.textContent = ""; input.removeAttribute("aria-invalid"); return; }
    } catch (e) {
      if (my !== gen) return;
      if (!(e instanceof OAUTHX.OAuthError)) throw e;
      out.hidden = true;
      status.textContent = e.message;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    input.removeAttribute("aria-invalid");
    status.textContent = "";
    out.hidden = false;
    $("oauth-summary").textContent = r.entries.map((e) => LABEL[e.kind]).join(" → ");
    const multi = r.entries.length > 1;
    const all = [
      ...r.findings.map((f) => ({ ...f, title: `flow: ${f.title}` })),
      ...r.entries.flatMap((e, i) => e.findings.map((f) => ({ ...f, title: multi ? `${i + 1}. ${LABEL[e.kind].toLowerCase()}: ${f.title}` : f.title }))),
    ].sort((a, b) => OAUTHX.SEV_ORDER[a.sev] - OAUTHX.SEV_ORDER[b.sev]);
    $("oauth-findings").replaceChildren(...(all.length ? all.map(finding) : [finding({ sev: "info", title: "Nothing flagged", detail: "The parameters follow the current best practice. Whether the server enforces them (exact redirect matching, PKCE, single-use codes) can only be tested against the server." })]));
    $("oauth-details").replaceChildren(...r.entries.map((e, i) => {
      const rows = e.params.map((p) => el("tr", {}, el("td", { textContent: p.where }), el("td", { textContent: p.name }), el("td", { textContent: p.shown })));
      const blocks = [
        el("h2", { className: "tool-title", textContent: `${i + 1}. ${LABEL[e.kind]}` }),
        ...(e.endpoint ? [el("p", { className: "meta-line", textContent: e.endpoint })] : []),
        el("div", { className: "scope-table-wrap" }, el("table", { className: "data-table oauth-table" },
          el("thead", {}, el("tr", {}, el("th", { scope: "col", textContent: "in" }), el("th", { scope: "col", textContent: "parameter" }), el("th", { scope: "col", textContent: "value" }))),
          el("tbody", {}, ...rows))),
      ];
      for (const x of e.jwts) {
        if (!x.jwt.payload) continue;
        const keep = ["iss", "aud", "azp", "sub", "exp", "iat", "nonce", "acr", "amr", "client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method"];
        const p = x.jwt.payload;
        const kids = [el("dt", { textContent: "alg" }), el("dd", { textContent: String(x.jwt.header.alg) })];
        for (const k of keep) if (k in p) kids.push(el("dt", { textContent: k }), el("dd", { textContent: (k === "exp" || k === "iat") && typeof p[k] === "number" ? `${p[k]} (${new Date(p[k] * 1000).toISOString().replace(".000", "")})` : Array.isArray(p[k]) ? p[k].join(", ") : String(p[k]) }));
        blocks.push(el("p", { className: "tool-hint", textContent: `${x.name}, decoded (selected claims; the signature isn't checked here, use the JWT inspector for that):` }), el("dl", { className: "dossier" }, ...kids));
      }
      return el("section", { className: "tool-block" }, ...blocks);
    }));
  }

  const later = () => { clearTimeout(timer); timer = setTimeout(render, 150); };
  input.addEventListener("input", later);
  $("oauth-example").addEventListener("click", () => {
    const t = example(false);
    const state = /state=([^&\s]+)/.exec(t)[1];
    input.value = t.replace("state=STATE", `state=${state}`);
    render();
  });
  $("oauth-example-bad").addEventListener("click", () => { input.value = example(true); render(); });
  $("oauth-clear").addEventListener("click", () => { input.value = ""; render(); input.focus(); });
}
