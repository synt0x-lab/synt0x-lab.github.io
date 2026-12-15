// JWT inspector. Decodes, analyses and verifies JSON Web Tokens entirely in the browser.
// Tokens are credentials: nothing is sent anywhere, and nothing is written to the URL,
// history or storage. All output is rendered with textContent, never as HTML.

const JWTI = (() => {
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const KNOWN_ALGS = ["HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519"];
  // Defaults from documentation, tutorials and framework examples.
  const WEAK_SECRETS = [
    "your-256-bit-secret", "your-384-bit-secret", "your-512-bit-secret", "secret", "Secret", "SECRET",
    "secretkey", "secret_key", "secret-key", "secretKey", "mysecret", "my_secret", "my-secret", "mysecretkey",
    "supersecret", "super-secret", "topsecret", "password", "Password", "changeme", "change-me", "changeit",
    "jwt", "jwt_secret", "jwt-secret", "jwtsecret", "JWT_SECRET", "key", "private", "test", "testing",
    "default", "admin", "123456", "1234567890", "shhhhh", "shhhhhared-secret", "keyboard cat", "dev",
    "development", "s3cr3t", "qwerty", "hello", "token", "auth", "example",
  ];
  const MAX_LEN = 65536;

  function b64urlToBytes(s, what) {
    if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error(`The ${what} contains characters that are not base64url.`);
    if (s.length % 4 === 1) throw new Error(`The ${what} has an invalid base64url length.`);
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }

  function decodeJSON(s, what) {
    let text;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(b64urlToBytes(s, what));
    } catch (e) {
      throw e instanceof TypeError ? new Error(`The ${what} is not valid UTF-8.`) : e;
    }
    let v;
    try { v = JSON.parse(text); } catch { throw new Error(`The ${what} is not valid JSON.`); }
    if (v === null || typeof v !== "object" || Array.isArray(v)) throw new Error(`The ${what} is not a JSON object.`);
    return v;
  }

  function parse(input) {
    const t = String(input).replace(/^\s*bearer\s+/i, "").replace(/\s+/g, "");
    if (!t) return null;
    if (t.length > MAX_LEN) throw new Error("That is longer than 64 KiB, too large for a token.");
    const parts = t.split(".");
    if (parts.length === 5) {
      return { kind: "jwe", parts, header: decodeJSON(parts[0], "header") };
    }
    if (parts.length !== 3) {
      throw new Error(`A JWT has three dot-separated parts (five for an encrypted JWE). This has ${parts.length}.`);
    }
    const header = decodeJSON(parts[0], "header");
    const payload = decodeJSON(parts[1], "payload");
    const sig = b64urlToBytes(parts[2], "signature");
    return { kind: "jws", parts, header, payload, sig };
  }

  function duration(sec) {
    const s = Math.abs(Math.round(sec));
    if (s < 90) return `${s} s`;
    if (s < 5400) return `${Math.round(s / 60)} min`;
    if (s < 172800) return `${Math.round(s / 3600)} h`;
    if (s < 63072000) return `${Math.round(s / 86400)} days`;
    return `${Math.round(s / 31557600)} years`;
  }

  const isNum = (v) => typeof v === "number" && Number.isFinite(v);

  function analyze(tok, nowMs) {
    const f = [];
    const add = (sev, title, detail) => f.push({ sev, title, detail });
    const h = tok.header;
    const alg = h.alg;

    if (tok.kind === "jwe") {
      add("info", "Encrypted token (JWE)", "The payload is encrypted, so only the header can be decoded here. Inspect the decrypted claims on the server side.");
      if (alg === "RSA1_5") add("medium", "RSA1_5 key encryption", "RSAES-PKCS1-v1_5 is exposed to padding-oracle (Bleichenbacher) attacks unless the library is very careful. Prefer RSA-OAEP or ECDH-ES.");
      if (alg === "none" || alg === "dir") add("info", `Key management: ${alg}`, alg === "dir" ? "The content key is a shared symmetric key used directly." : "No key management algorithm.");
      return sortFindings(f);
    }

    if (typeof alg !== "string" || !alg) {
      add("high", "No algorithm in the header", "The header has no alg. How the server verifies this token depends entirely on its own configuration.");
    } else if (alg.toLowerCase() === "none") {
      add("critical", "Unsigned token (alg: none)", "Anyone can create a token like this. A server that accepts it accepts forgeries. Verification must use an explicit allowlist of algorithms, never the alg from the token.");
    } else {
      if (tok.sig.length === 0) add("high", "Signature is empty", `The header claims ${alg}, but no signature is attached. A server that accepts this token is not verifying signatures.`);
      if (/^HS/.test(alg)) add("info", "Symmetric signature (HMAC)", "Every service that can verify this token can also create one. If the same server also accepts RSA or EC keys, check that it pins the algorithm: in an algorithm-confusion attack, the public key is used as an HMAC secret.");
      if (!KNOWN_ALGS.includes(alg)) add("medium", `Unusual algorithm: ${alg}`, "This is not one of the common JWS algorithms. Check that the server rejects algorithms it does not expect.");
    }
    if (h.jwk) add("high", "Key embedded in the header (jwk)", "A server must never verify a token with a key the token supplies. Trusting it lets anyone sign with their own key (CVE-2018-0114 is a known case).");
    if (h.jku || h.x5u) add("high", `Key URL in the header (${h.jku ? "jku" : "x5u"})`, "If the server fetches keys from this URL without a strict allowlist, an attacker can point it at their own key set. Fetching it is also a server-side request forgery vector.");
    if (typeof h.kid === "string" && /\.\.|[\/\\'";|`$<>]|\s/.test(h.kid)) {
      add("medium", "Suspicious key ID (kid)", "The kid contains characters used in path traversal or injection payloads. Servers often use kid in file paths or database lookups, so it has to be treated as untrusted input.");
    }

    const p = tok.payload;
    const now = nowMs / 1000;
    if (!("exp" in p)) {
      add("medium", "No expiry (exp)", "A stolen copy of this token stays valid until the signing key is rotated or the server revokes it some other way.");
    } else if (!isNum(p.exp)) {
      add("medium", "exp is not a number", "exp must be a NumericDate (seconds since 1970). Libraries handle malformed values differently, some by ignoring them.");
    } else if (p.exp < now) {
      add("info", "Expired", `Expired ${duration(now - p.exp)} ago.`);
    }
    if (isNum(p.exp) && isNum(p.iat) && p.exp - p.iat > 86400) {
      add("low", "Long lifetime", `Valid for ${duration(p.exp - p.iat)}. Access tokens usually live for minutes or hours; a long lifetime raises the value of a stolen token.`);
    }
    if (isNum(p.nbf) && p.nbf > now) add("info", "Not valid yet", `Becomes valid in ${duration(p.nbf - now)}.`);
    if (isNum(p.iat) && p.iat > now + 300) add("low", "Issued in the future", "iat is more than five minutes ahead. Either the issuer's clock is wrong, or the token was not created by the real issuer.");
    if (!("aud" in p)) add("low", "No audience (aud)", "Without an audience, a token issued for one service may be accepted by another service that trusts the same issuer or key.");

    const sensitive = [];
    (function walk(o, path, depth) {
      if (depth > 3 || !o || typeof o !== "object") return;
      for (const k of Object.keys(o)) {
        if (/pass(word|wd)?$|secret|private|api[-_]?key|ssn|credit|card[-_]?n|cvv/i.test(k)) sensitive.push(path + k);
        walk(o[k], `${path}${k}.`, depth + 1);
      }
    })(p, "", 0);
    if (sensitive.length) {
      add("medium", `Possibly sensitive claim${sensitive.length > 1 ? "s" : ""}: ${sensitive.join(", ")}`, "The payload is only encoded, not encrypted. Anyone who holds the token, including the browser and every log it passes through, can read every claim.");
    }
    return sortFindings(f);
  }

  const sortFindings = (f) => f.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);

  const HASH = { 256: "SHA-256", 384: "SHA-384", 512: "SHA-512" };

  function algParams(alg) {
    const m = /^(HS|RS|PS|ES)(256|384|512)$/.exec(alg || "");
    if (m) {
      const hash = HASH[m[2]];
      switch (m[1]) {
        case "HS": return { kind: "hmac", imp: { name: "HMAC", hash }, ver: { name: "HMAC" } };
        case "RS": return { kind: "pub", imp: { name: "RSASSA-PKCS1-v1_5", hash }, ver: { name: "RSASSA-PKCS1-v1_5" } };
        case "PS": return { kind: "pub", imp: { name: "RSA-PSS", hash }, ver: { name: "RSA-PSS", saltLength: Number(m[2]) / 8 } };
        case "ES": {
          const curve = { 256: "P-256", 384: "P-384", 512: "P-521" }[m[2]];
          return { kind: "pub", imp: { name: "ECDSA", namedCurve: curve }, ver: { name: "ECDSA", hash } };
        }
      }
    }
    if (alg === "EdDSA" || alg === "Ed25519") return { kind: "pub", imp: { name: "Ed25519" }, ver: { name: "Ed25519" } };
    return null;
  }

  const enc = (s) => new TextEncoder().encode(s);
  const signingInput = (tok) => enc(`${tok.parts[0]}.${tok.parts[1]}`);

  async function hmacVerify(tok, params, keyBytes) {
    const key = await crypto.subtle.importKey("raw", keyBytes, params.imp, false, ["verify"]);
    return crypto.subtle.verify(params.ver, key, tok.sig, signingInput(tok));
  }

  async function importPublic(text, params, kid) {
    const t = text.trim();
    if (/PRIVATE KEY/.test(t)) throw new Error("This is a private key. Verification needs only the public key; never paste a private key into a web page.");
    if (/BEGIN CERTIFICATE/.test(t)) throw new Error("This is a certificate. Paste its public key instead (openssl x509 -pubkey -noout -in cert.pem).");
    if (/BEGIN RSA PUBLIC KEY/.test(t)) throw new Error("This is a PKCS#1 key. Convert it to SPKI first (openssl rsa -RSAPublicKey_in -pubout).");
    if (/^-----BEGIN PUBLIC KEY-----/.test(t)) {
      const b64 = t.replace(/-----(BEGIN|END) PUBLIC KEY-----/g, "").replace(/\s+/g, "");
      const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      return crypto.subtle.importKey("spki", der, params.imp, false, ["verify"]);
    }
    let jwk;
    try { jwk = JSON.parse(t); } catch { throw new Error("Paste a PEM public key (-----BEGIN PUBLIC KEY-----) or a JWK / JWKS in JSON."); }
    if (Array.isArray(jwk.keys)) {
      const keys = jwk.keys.filter((k) => !kid || k.kid === kid);
      if (keys.length !== 1) throw new Error(kid ? `The key set has no single key with kid "${kid}".` : "The key set has more than one key and the token has no kid. Paste the right key alone.");
      jwk = keys[0];
    }
    if ("d" in jwk || "p" in jwk) throw new Error("This JWK contains private key material. Verification needs only the public key; never paste a private key into a web page.");
    const { alg: _a, key_ops: _k, ...pub } = jwk;
    return crypto.subtle.importKey("jwk", pub, params.imp, false, ["verify"]);
  }

  async function verify(tok, keyText, keyIsB64) {
    const params = algParams(tok.header.alg);
    if (!params) throw new Error(`Verification of ${tok.header.alg || "this algorithm"} is not supported here.`);
    if (!keyText.trim()) throw new Error(params.kind === "hmac" ? "Enter the shared secret." : "Paste the public key.");
    if (params.kind === "hmac") {
      const bytes = keyIsB64 ? b64urlToBytes(keyText.trim().replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_"), "secret") : enc(keyText);
      return hmacVerify(tok, params, bytes);
    }
    const key = await importPublic(keyText, params, tok.header.kid);
    return crypto.subtle.verify(params.ver, key, tok.sig, signingInput(tok));
  }

  async function weakSecret(tok) {
    const params = algParams(tok.header.alg);
    if (!params || params.kind !== "hmac" || tok.sig.length === 0) return null;
    for (const s of WEAK_SECRETS) if (await hmacVerify(tok, params, enc(s))) return s;
    return null;
  }

  return { parse, analyze, verify, weakSecret, algParams, duration, WEAK_SECRETS };
})();

if (typeof document !== "undefined" && document.getElementById("jwt")) {
  const EXAMPLE = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkV4YW1wbGUgVXNlciIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTcwMDAwMDAwMH0.E6i6Uqpq8hP0v3WkjtEXoDEY5LFAvJ5joKqf_Nxd4Fw";
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const input = $("jwt-token");
  const status = $("jwt-status");
  const out = $("jwt-out");
  const keyInput = $("jwt-key");
  const verifyResult = $("jwt-verify-result");
  let tok = null;
  let gen = 0;

  function finding({ sev, title, detail }) {
    return el("li", { className: "finding" },
      el("span", { className: `sev sev--${sev === "info" ? "none" : sev}`, textContent: sev }),
      el("div", {}, el("b", { textContent: title }), el("p", { textContent: detail })));
  }

  function timeRow(name, v) {
    const dd = el("dd");
    if (typeof v === "number" && Number.isFinite(v)) {
      const d = new Date(v * 1000);
      const rel = v * 1000 > Date.now() ? `in ${JWTI.duration(v - Date.now() / 1000)}` : `${JWTI.duration(Date.now() / 1000 - v)} ago`;
      dd.append(isNaN(d) ? String(v) : `${d.toISOString().replace(".000Z", "Z")} · ${rel}`);
    } else {
      dd.append(JSON.stringify(v));
    }
    return [el("dt", { textContent: name }), dd];
  }

  function render() {
    const my = ++gen;
    verifyResult.textContent = "";
    let t;
    try {
      t = JWTI.parse(input.value);
    } catch (e) {
      tok = null;
      out.hidden = true;
      status.textContent = e.message;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    input.removeAttribute("aria-invalid");
    tok = t;
    if (!t) { out.hidden = true; status.textContent = ""; return; }
    out.hidden = false;
    status.textContent = "";

    const cls = ["jwt-h", "jwt-p", "jwt-s", "jwt-p", "jwt-s"];
    $("jwt-parts").replaceChildren(...t.parts.flatMap((p, i) => [...(i ? [el("span", { className: "jwt-dot", textContent: "." })] : []), el("span", { className: cls[i], textContent: p })]));

    const findings = JWTI.analyze(t, Date.now());
    $("jwt-findings").replaceChildren(...findings.map(finding));
    $("jwt-header").textContent = JSON.stringify(t.header, null, 2);
    const payloadBlock = $("jwt-payload-block");
    payloadBlock.hidden = t.kind === "jwe";
    if (t.kind === "jws") $("jwt-payload").textContent = JSON.stringify(t.payload, null, 2);

    const times = t.kind === "jws" ? ["iat", "nbf", "exp"].filter((k) => k in t.payload) : [];
    $("jwt-times-block").hidden = times.length === 0;
    $("jwt-times").replaceChildren(...times.flatMap((k) => timeRow(k, t.payload[k])));

    const params = t.kind === "jws" ? JWTI.algParams(t.header.alg) : null;
    $("jwt-verify-block").hidden = !params;
    if (params) {
      const hmac = params.kind === "hmac";
      $("jwt-b64-wrap").hidden = !hmac;
      keyInput.placeholder = hmac ? "shared secret" : "-----BEGIN PUBLIC KEY-----  or a JWK / JWKS";
      $("jwt-key-hint").textContent = hmac
        ? `${t.header.alg} is verified with the shared secret. Use a test secret where you can: whoever knows it can sign tokens.`
        : `${t.header.alg} is verified with the issuer's public key, as PEM (SPKI) or JWK. A JWKS is accepted too; the key is picked by kid.`;

      if (hmac) {
        JWTI.weakSecret(t).then((s) => {
          if (my !== gen || s === null) return;
          $("jwt-findings").prepend(finding({
            sev: "critical",
            title: "Signed with a well-known secret",
            detail: `The HMAC secret is "${s}", one of ${JWTI.WEAK_SECRETS.length} defaults from documentation and tutorials that this page tries. Anyone can forge tokens for this issuer: rotate the secret and treat every token signed with it as compromised.`,
          }));
        }).catch(() => {});
      }
    }
  }

  input.addEventListener("input", render);
  $("jwt-example").addEventListener("click", () => { input.value = EXAMPLE; render(); });
  $("jwt-clear").addEventListener("click", () => { input.value = ""; keyInput.value = ""; render(); input.focus(); });
  $("jwt-verify").addEventListener("click", async () => {
    if (!tok || tok.kind !== "jws") return;
    verifyResult.className = "meta-line";
    verifyResult.textContent = "verifying…";
    try {
      const ok = await JWTI.verify(tok, keyInput.value, $("jwt-b64").checked);
      verifyResult.className = `meta-line verify-${ok ? "ok" : "bad"}`;
      verifyResult.textContent = ok ? "✓ Signature valid for this key." : "✗ Signature does not match this key.";
    } catch (e) {
      verifyResult.className = "meta-line verify-bad";
      verifyResult.textContent = e.name === "NotSupportedError" ? "This browser does not support this algorithm in Web Crypto." : (e.message || "The key could not be imported.");
    }
  });
}
