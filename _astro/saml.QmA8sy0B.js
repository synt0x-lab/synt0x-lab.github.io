// SAML message decoder. Decodes a SAMLResponse or SAMLRequest (POST or Redirect binding, or raw
// XML), shows what it says and flags what a reviewer checks: signature placement and coverage,
// signature wrapping (XSW) indicators, validity windows, audience, recipient. It does not verify
// signatures. Runs entirely in the browser; nothing is sent anywhere or stored. XML is parsed with
// DOMParser only after rejecting any DOCTYPE, and output is rendered with textContent only.

const SAMLX = (() => {
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const MAX_IN = 1024 * 1024;
  const MAX_XML = 4 * 1024 * 1024;
  const NS = {
    p: "urn:oasis:names:tc:SAML:2.0:protocol",
    a: "urn:oasis:names:tc:SAML:2.0:assertion",
    ds: "http://www.w3.org/2000/09/xmldsig#",
  };
  const SAML1 = /^urn:oasis:names:tc:SAML:1\.[01]:(protocol|assertion)$/;

  class SamlError extends Error {}

  function b64bytes(s) {
    const clean = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) throw new SamlError("This isn't base64. Paste the SAMLResponse or SAMLRequest value, the whole URL or form body, or the XML itself.");
    let bin;
    try { bin = atob(clean + "=".repeat((4 - (clean.length % 4)) % 4)); } catch { throw new SamlError("The base64 value is damaged (wrong length or characters)."); }
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }

  async function inflate(bytes, format) {
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream(format));
    const reader = stream.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_XML) { await reader.cancel(); throw new SamlError("The inflated message is larger than 4 MiB; refusing to go on (a compression bomb is the likely explanation)."); }
      chunks.push(value);
    }
    const out = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) { out.set(c, at); at += c.length; }
    return out;
  }

  const utf8 = (bytes) => {
    try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch { return null; }
  };
  const looksXML = (s) => s !== null && /^﻿?\s*</.test(s);

  function params(s) {
    const out = {};
    for (const part of s.replace(/^[^?]*\?/, "").replace(/#.*$/, "").split("&")) {
      const i = part.indexOf("=");
      if (i === -1) continue;
      const k = part.slice(0, i).trim();
      let v = part.slice(i + 1);
      try { v = decodeURIComponent(v); } catch { /* keep raw */ }
      out[k] = v;
    }
    return out;
  }

  // Accepts raw XML, a bare base64 value (deflated or not), a URL with SAMLRequest/SAMLResponse in
  // the query, or a form body (SAMLResponse=...&RelayState=...).
  async function decode(input) {
    const s = String(input).trim();
    if (!s) return null;
    if (s.length > MAX_IN) throw new SamlError("That's more than 1 MiB, too large for a SAML message.");
    if (s.startsWith("<")) return { xml: s, encoding: "raw XML", param: null, extra: {} };
    let value = s;
    let param = null;
    const extra = {};
    if (/(^|[?&])(SAMLRequest|SAMLResponse)=/.test(s)) {
      const q = params(s);
      param = "SAMLResponse" in q ? "SAMLResponse" : "SAMLRequest";
      value = q[param];
      for (const k of ["RelayState", "SigAlg", "Signature"]) if (k in q) extra[k] = q[k];
    } else if (/%[0-9A-Fa-f]{2}/.test(s)) {
      try { value = decodeURIComponent(s); } catch { /* keep raw */ }
    }
    const bytes = b64bytes(value);
    const direct = utf8(bytes);
    if (looksXML(direct)) return { xml: direct, encoding: "base64 (HTTP-POST binding)", param, extra };
    for (const fmt of ["deflate-raw", "deflate"]) {
      let out;
      try { out = await inflate(bytes, fmt); } catch (e) { if (e instanceof SamlError) throw e; continue; }
      const xml = utf8(out);
      if (looksXML(xml)) return { xml, encoding: `base64 + ${fmt === "deflate-raw" ? "DEFLATE" : "zlib"} (HTTP-Redirect binding)`, param, extra };
    }
    throw new SamlError("The value decodes, but not to XML, and it doesn't inflate to XML either. Is it the whole value, and not encrypted at the transport level?");
  }

  const el = (n) => n && n.nodeType === 1;
  const kids = (n, ns, name) => Array.from(n.childNodes || []).filter((c) => el(c) && c.namespaceURI === ns && c.localName === name);
  const kid = (n, ns, name) => (n ? kids(n, ns, name)[0] || null : null);
  const desc = (n, ns, name) => (n ? Array.from(n.getElementsByTagNameNS(ns, name)) : []);
  const text = (n) => (n ? (n.textContent || "").trim() : "");
  const attr = (n, a) => (n && n.hasAttribute(a) ? n.getAttribute(a) : null);
  const hasComment = (n) => {
    if (!n) return false;
    for (const c of Array.from(n.childNodes || [])) {
      if (c.nodeType === 8) return true;
      if (el(c) && hasComment(c)) return true;
    }
    return false;
  };

  function duration(sec) {
    const s = Math.abs(Math.round(sec));
    if (s < 90) return `${s} s`;
    if (s < 5400) return `${Math.round(s / 60)} min`;
    if (s < 172800) return `${Math.round(s / 3600)} h`;
    if (s < 63072000) return `${Math.round(s / 86400)} days`;
    return `${Math.round(s / 31557600)} years`;
  }

  function when(v, now) {
    if (!v) return null;
    const t = Date.parse(v);
    if (Number.isNaN(t)) return { raw: v, bad: true };
    return { raw: v, t, rel: t > now ? `in ${duration((t - now) / 1000)}` : `${duration((now - t) / 1000)} ago` };
  }

  function pretty(node, depth = 0, out = [], budget = { n: 0 }) {
    const pad = "  ".repeat(depth);
    if (budget.n > MAX_XML) return out;
    for (const c of Array.from(node.childNodes || [])) {
      let line = null;
      if (c.nodeType === 1) {
        const attrs = Array.from(c.attributes || []).map((a) => ` ${a.name}="${a.value}"`).join("");
        const ch = Array.from(c.childNodes || []).filter((x) => x.nodeType !== 3 || x.nodeValue.trim());
        if (!ch.length) line = `${pad}<${c.nodeName}${attrs}/>`;
        else if (ch.length === 1 && ch[0].nodeType === 3) line = `${pad}<${c.nodeName}${attrs}>${ch[0].nodeValue.trim()}</${c.nodeName}>`;
        else {
          out.push(`${pad}<${c.nodeName}${attrs}>`);
          pretty(c, depth + 1, out, budget);
          line = `${pad}</${c.nodeName}>`;
        }
      } else if (c.nodeType === 3 && c.nodeValue.trim()) line = `${pad}${c.nodeValue.trim()}`;
      else if (c.nodeType === 4) line = `${pad}<![CDATA[${c.nodeValue}]]>`;
      else if (c.nodeType === 8) line = `${pad}<!--${c.nodeValue}-->`;
      else if (c.nodeType === 7) line = `${pad}<?${c.nodeName} ${c.nodeValue}?>`;
      if (line !== null) { out.push(line); budget.n += line.length; }
    }
    return out;
  }

  // A quick structural check before DOMParser: balanced tags, quoted attributes, one root. Chrome's
  // DOMParser answers malformed XML with a styled <parsererror> that the page CSP then reports, so
  // the usual case (a truncated paste) is caught here instead.
  function wellFormed(xml) {
    const s = xml.replace(/^\uFEFF/, "").replace(/<!--[\s\S]*?-->/g, "").replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, "").replace(/<\?[\s\S]*?\?>/g, "");
    const tag = /<(\/?)([A-Za-z_][\w:.-]*)((?:\s+[^\s=<>/"']+\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/?)>/g;
    const stack = [];
    let at = 0, roots = 0, m;
    while ((m = tag.exec(s))) {
      const between = s.slice(at, m.index);
      if (between.includes("<") || (!stack.length && between.trim())) return false;
      at = tag.lastIndex;
      if (m[1]) { if (m[4] || stack.pop() !== m[2]) return false; }
      else if (!m[4]) { if (!stack.length) roots++; stack.push(m[2]); }
      else if (!stack.length) roots++;
    }
    return !stack.length && roots === 1 && !s.slice(at).trim();
  }

  function defaultParse(xml) {
    return new DOMParser().parseFromString(xml, "application/xml");
  }

  function analyze(xml, opts = {}) {
    const now = opts.now ?? Date.now();
    const f = [];
    const add = (sev, title, detail) => f.push({ sev, title, detail });
    const done = (extra) => ({ findings: f.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]), ...extra });

    if (xml.length > MAX_XML) throw new SamlError("The XML is larger than 4 MiB.");
    if (/<!DOCTYPE|<!ENTITY/i.test(xml)) {
      add("high", "DOCTYPE in a SAML message", "SAML messages never need a document type declaration. One here is either an XML external entity (XXE) or entity-expansion attack attempt, or a sign that something rewrote the message. The page refuses to parse it. A service provider must reject it too, before any other processing.");
      return done({ kind: "rejected", pretty: xml });
    }
    if (!wellFormed(xml)) throw new SamlError("The decoded text isn't well-formed XML. Was the value cut off when it was copied?");
    let doc = null;
    try { doc = (opts.parse || defaultParse)(xml); } catch { doc = null; }
    if (!doc || !doc.documentElement || doc.getElementsByTagName("parsererror").length) {
      throw new SamlError("The decoded text isn't well-formed XML.");
    }
    const root = doc.documentElement;
    const out = { kind: root.localName, ns: root.namespaceURI, pretty: pretty(doc).join("\n") };

    if (SAML1.test(root.namespaceURI || "")) {
      add("info", "SAML 1.x message", "This is SAML 1.0/1.1. It's decoded and shown, but the checks on this page follow SAML 2.0.");
      return done(out);
    }
    if (root.namespaceURI !== NS.p && root.namespaceURI !== NS.a) {
      add("medium", `Not a SAML 2.0 message: ${root.nodeName}`, "The root element isn't in the SAML 2.0 protocol or assertion namespace.");
      return done(out);
    }

    // Every ID in the document. Signatures point at IDs, so duplicates are how wrapping works.
    const ids = new Map();
    const dupIds = new Set();
    for (const n of Array.from(doc.getElementsByTagName("*"))) {
      const id = attr(n, "ID");
      if (id === null) continue;
      if (ids.has(id)) dupIds.add(id); else ids.set(id, n);
    }
    if (dupIds.size) add("high", `Duplicate ID: ${[...dupIds].join(", ")}`, "Two elements carry the same ID. A signature reference to that ID is then ambiguous, which is the core of XML signature wrapping (XSW): the signature validates against one copy while the application reads the other.");

    // Signatures: where they sit, what they cover, which algorithms.
    out.signatures = desc(root, NS.ds, "Signature").map((sig) => {
      const parent = sig.parentNode;
      const refs = desc(sig, NS.ds, "Reference");
      const uri = refs.length ? attr(refs[0], "URI") : null;
      const target = uri && uri.startsWith("#") ? ids.get(uri.slice(1)) || null : null;
      const sm = attr(desc(sig, NS.ds, "SignatureMethod")[0], "Algorithm") || "";
      const dm = attr(desc(sig, NS.ds, "DigestMethod")[0], "Algorithm") || "";
      const transforms = desc(sig, NS.ds, "Transform").map((t) => attr(t, "Algorithm") || "");
      const cert = text(desc(sig, NS.ds, "X509Certificate")[0]).replace(/\s+/g, "");
      const s = { parent: parent && parent.localName, parentId: attr(parent, "ID"), uri, refs: refs.length, sm, dm, transforms, cert, ok: false };
      const where = `signature on ${s.parent}`;
      if (!refs.length) add("high", `${where} has no Reference`, "A signature without a reference covers nothing.");
      else if (uri === "" || uri === null) add("medium", `${where} references the whole document`, "SAML expects the reference to name the ID of the element the signature sits in. An empty URI is unusual and handled inconsistently.");
      else if (!target) add("high", `${where} references a missing ID (${uri})`, "Nothing in the message has this ID, so the signature can't cover any of it. A service provider that accepts this isn't checking what was signed.");
      else if (target !== parent) add("high", `${where} signs a different element (${target.localName} ${uri})`, "The signature sits in one element but covers another. That's the shape of a signature wrapping attack: the signed copy is kept somewhere the application doesn't look, and an unsigned copy is placed where it does.");
      else s.ok = true;
      if (refs.length > 1) add("medium", `${where} has ${refs.length} references`, "SAML signatures cover exactly one element. Extra references are a wrapping technique or a misconfigured signer.");
      if (/sha1$/i.test(sm) || /sha1$/i.test(dm)) add("medium", `SHA-1 in the ${where}`, `SHA-1 collisions are practical, and current guidance (and most IdPs) use SHA-256. Algorithms: ${[sm, dm].filter(Boolean).join(", ")}.`);
      const odd = transforms.filter((t) => !/enveloped-signature|xml-exc-c14n|xml-c14n/i.test(t));
      if (odd.length) add("high", `Unexpected transform in the ${where}`, `SAML signatures use the enveloped-signature transform and exclusive canonicalization. ${odd.join(", ")} can run XPath or XSLT inside the verifier, which has led to remote code execution and to signatures that cover less than they appear to.`);
      return s;
    });
    const signedIds = new Set(out.signatures.filter((s) => s.ok).map((s) => s.parentId));
    if (out.signatures.some((s) => s.cert)) add("info", "Certificate embedded in the signature", "The KeyInfo carries the signer's certificate. A service provider must verify against the certificate from the IdP's metadata, never against this one: anyone can embed their own. Compare the fingerprint below with the metadata.");

    if (root.localName === "Response" && root.namespaceURI === NS.p) {
      const st = attr(desc(root, NS.p, "StatusCode")[0], "Value") || "";
      out.response = {
        id: attr(root, "ID"), inResponseTo: attr(root, "InResponseTo"), destination: attr(root, "Destination"),
        issueInstant: when(attr(root, "IssueInstant"), now), issuer: text(kid(root, NS.a, "Issuer")), status: st.replace(/^urn:oasis:names:tc:SAML:2\.0:status:/, ""),
        signed: signedIds.has(attr(root, "ID")),
      };
      if (attr(root, "Version") !== "2.0") add("low", `Version ${attr(root, "Version")}`, "SAML 2.0 responses carry Version=\"2.0\".");
      if (st && !/:Success$/.test(st)) add("info", `Status: ${out.response.status}`, "The IdP reports an error, so the response shouldn't carry a usable assertion.");
      if (!out.response.inResponseTo) add("info", "No InResponseTo: unsolicited response", "This response doesn't answer a request (IdP-initiated login). The service provider can't tie it to a login it started, so replay protection rests entirely on the assertion's short lifetime and on the SP remembering assertion IDs.");
      if (out.response.signed && !out.response.destination) add("low", "Signed response without Destination", "The specification requires Destination on a signed response, so an SP can reject a response meant for another endpoint.");

      const assertions = desc(root, NS.a, "Assertion");
      const encrypted = desc(root, NS.a, "EncryptedAssertion");
      if (encrypted.length) add("info", `${encrypted.length} encrypted assertion${encrypted.length > 1 ? "s" : ""}`, "Encrypted assertions can't be read without the service provider's private key, so only the response envelope is checked here.");
      if (!assertions.length && !encrypted.length && /:Success$/.test(st)) add("high", "Successful response without an assertion", "A Success status with nothing to log in with. A service provider must reject it.");
      if (assertions.length + encrypted.length > 1) add("high", `${assertions.length + encrypted.length} assertions in one response`, "The specification allows it, but real IdPs send one. Several assertions are the classic setup for signature wrapping: one signed, one forged, and an SP that verifies the first and reads the other.");
      for (const a of assertions) {
        const p = a.parentNode;
        if (p !== root) {
          const advice = p && p.localName === "Advice";
          add(advice ? "medium" : "high", `Assertion inside ${p ? p.localName : "?"}`, advice
            ? "An assertion in Advice is evidence attached to another assertion, not a login. An SP that searches the whole document for Assertion may pick it up."
            : "Assertions belong directly under Response. One nested elsewhere (Extensions, Object, a signature) is how wrapping attacks hide the original signed assertion.");
        }
      }
      const unsignedNext = assertions.filter((a) => !signedIds.has(attr(a, "ID")));
      if (!out.response.signed && assertions.length && unsignedNext.length === assertions.length) {
        add("high", "Nothing is signed", "Neither the response nor any assertion carries a valid enveloped signature. Anyone can write this message; a service provider must reject it.");
      } else if (assertions.some((a) => signedIds.has(attr(a, "ID"))) && unsignedNext.length) {
        add("high", "Signed and unsigned assertions side by side", "One assertion is signed and another isn't. Which one the SP uses decides whether the signature protects anything at all.");
      } else if (out.response.signed && unsignedNext.length) {
        add("info", "Only the response is signed", "The response signature covers the assertion inside it, which is fine if the SP verifies the response signature. Many SPs are configured to require a signed assertion and will reject this.");
      }

      out.assertions = assertions.map((a) => assertionInfo(a, now, out.response, signedIds, add));
    } else if (root.localName === "Assertion" && root.namespaceURI === NS.a) {
      out.assertions = [assertionInfo(root, now, null, signedIds, add)];
      if (!signedIds.has(attr(root, "ID"))) add("high", "Unsigned assertion", "A bare assertion without a valid enveloped signature proves nothing.");
    } else if (root.localName === "AuthnRequest") {
      const acs = attr(root, "AssertionConsumerServiceURL");
      const nip = kid(root, NS.p, "NameIDPolicy");
      out.request = {
        id: attr(root, "ID"), destination: attr(root, "Destination"), issueInstant: when(attr(root, "IssueInstant"), now), issuer: text(kid(root, NS.a, "Issuer")),
        acs, binding: attr(root, "ProtocolBinding"), nameIdFormat: attr(nip, "Format"), forceAuthn: attr(root, "ForceAuthn"), isPassive: attr(root, "IsPassive"),
        authnContext: desc(root, NS.a, "AuthnContextClassRef").map(text),
      };
      if (acs && /^http:/i.test(acs)) add("medium", "Assertion consumer URL over plain HTTP", "The IdP would post the user's assertion to this URL unencrypted, where anyone on the path can read and replay it.");
      if (acs) add("info", "The request names its own AssertionConsumerServiceURL", "The IdP must check it against the SP's registered endpoints. An IdP that trusts the value from the request sends the assertion wherever the request says, which is a straight account takeover if an attacker can craft the request.");
    } else {
      out.other = { id: attr(root, "ID"), issuer: text(kid(root, NS.a, "Issuer")), destination: attr(root, "Destination"), issueInstant: when(attr(root, "IssueInstant"), now) };
    }
    return done(out);
  }

  function assertionInfo(a, now, resp, signedIds, add) {
    const id = attr(a, "ID");
    const label = `Assertion ${id || "(no ID)"}`;
    const subj = kid(a, NS.a, "Subject");
    const nameId = kid(subj, NS.a, "NameID");
    const conds = kid(a, NS.a, "Conditions");
    const authn = kid(a, NS.a, "AuthnStatement");
    const scs = kids(subj || a, NS.a, "SubjectConfirmation");
    const bearer = scs.find((s) => /:bearer$/.test(attr(s, "Method") || "")) || scs[0] || null;
    const scd = kid(bearer, NS.a, "SubjectConfirmationData");
    const audiences = desc(conds, NS.a, "Audience").map(text);
    const info = {
      id, signed: signedIds.has(id), issuer: text(kid(a, NS.a, "Issuer")), issueInstant: when(attr(a, "IssueInstant"), now),
      nameId: text(nameId), nameIdFormat: attr(nameId, "Format"),
      method: attr(bearer, "Method"), recipient: attr(scd, "Recipient"), scdNotOnOrAfter: when(attr(scd, "NotOnOrAfter"), now), scdInResponseTo: attr(scd, "InResponseTo"),
      notBefore: when(attr(conds, "NotBefore"), now), notOnOrAfter: when(attr(conds, "NotOnOrAfter"), now), audiences,
      authnInstant: when(attr(authn, "AuthnInstant"), now), sessionIndex: attr(authn, "SessionIndex"), sessionNotOnOrAfter: when(attr(authn, "SessionNotOnOrAfter"), now),
      authnContext: text(desc(authn, NS.a, "AuthnContextClassRef")[0]),
      attributes: desc(a, NS.a, "Attribute").map((x) => ({ name: attr(x, "Name") || "", friendly: attr(x, "FriendlyName"), values: kids(x, NS.a, "AttributeValue").map(text), comment: hasComment(x) })),
    };

    if (hasComment(nameId)) add("high", `${label}: XML comment inside NameID`, "A comment splits the NameID's text. Some SAML libraries read only the text before the comment (CVE-2017-11427 and related), so user@example.com<!---->.evil.com is signed as one identity and logged in as another.");
    if (info.attributes.some((x) => x.comment) || desc(conds, NS.a, "Audience").some(hasComment)) add("high", `${label}: XML comment inside an attribute value or audience`, "Comments inside values are the same truncation trick as in NameID: the signature covers the whole text, a careless parser reads only part of it.");
    if (resp && resp.issuer && info.issuer && resp.issuer !== info.issuer) add("medium", `${label}: issuer differs from the response`, `The response says ${resp.issuer}, the assertion says ${info.issuer}. An SP should accept assertions only from the IdP it expects.`);
    if (!conds) add("medium", `${label}: no Conditions`, "Without Conditions the assertion has no audience and no expiry of its own; it can be replayed against any SP that trusts this IdP, for as long as the SP lets it.");
    else {
      if (!info.notOnOrAfter) add("medium", `${label}: no NotOnOrAfter in Conditions`, "The assertion never expires by itself.");
      if (!audiences.length) add("medium", `${label}: no AudienceRestriction`, "Nothing says which service provider this assertion is for, so another SP trusting the same IdP may accept it.");
    }
    const nb = info.notBefore, na = info.notOnOrAfter;
    if (nb && na && !nb.bad && !na.bad && (na.t - nb.t) / 1000 > 3600) add("low", `${label}: validity window of ${duration((na.t - nb.t) / 1000)}`, "IdPs usually issue assertions valid for a few minutes. A long window gives a stolen assertion (from a log, a HAR file, a proxy) a long time to be replayed.");
    if (na && !na.bad && na.t <= now) add("info", `${label}: expired ${na.rel}`, "Fine for a captured message; an SP must reject it now.");
    if (nb && !nb.bad && nb.t > now + 300000) add("info", `${label}: not valid until ${nb.raw}`, "NotBefore is more than five minutes ahead; either the clocks disagree or the assertion wasn't meant for now.");
    if (bearer && /:bearer$/.test(info.method || "")) {
      if (!info.recipient) add("medium", `${label}: bearer confirmation without Recipient`, "The profile requires Recipient, the SP endpoint the assertion is meant for. Without it, the assertion can be posted to a different endpoint.");
      if (!info.scdNotOnOrAfter) add("medium", `${label}: bearer confirmation without NotOnOrAfter`, "The profile requires a short expiry on the bearer confirmation itself.");
      if (resp && resp.destination && info.recipient && resp.destination !== info.recipient) add("low", `${label}: Recipient differs from Destination`, `Destination is ${resp.destination}, Recipient is ${info.recipient}. Usually both name the SP's assertion consumer URL.`);
    } else if (!bearer) add("medium", `${label}: no SubjectConfirmation`, "Web browser SSO assertions carry a bearer SubjectConfirmation; without one, the SP has nothing to check the delivery against.");
    return info;
  }

  return { decode, analyze, pretty, duration, wellFormed, SamlError, NS };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = SAMLX;

if (typeof document !== "undefined" && document.getElementById("saml")) {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const input = $("saml-input");
  const status = $("saml-status");
  const out = $("saml-out");
  let gen = 0;
  let timer = 0;

  // Example messages, generated so their timestamps are current. Signature and certificate values
  // are placeholders: these examples show structure, they don't verify.
  function iso(offsetSec) { return new Date(Date.now() + offsetSec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"); }
  function example(wrapped) {
    const sig = (ref) => `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#${ref}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>bm90LWEtcmVhbC1kaWdlc3Q=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>bm90LWEtcmVhbC1zaWduYXR1cmU=</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>TUlJQ2V4YW1wbGVjZXJ0aWZpY2F0ZW5vdHJlYWw=</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`;
    const assertion = (id, who, signed, inner = "") => `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${iso(-30)}"><saml:Issuer>https://idp.example.com/saml</saml:Issuer>${signed ? sig(id) : ""}${inner}<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${who}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="_req8c1f" NotOnOrAfter="${iso(270)}" Recipient="https://sp.example.org/saml/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${iso(-60)}" NotOnOrAfter="${iso(270)}"><saml:AudienceRestriction><saml:Audience>https://sp.example.org</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${iso(-35)}" SessionIndex="_sess42"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>${who}</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>staff</saml:AttributeValue>${who.startsWith("admin") ? "<saml:AttributeValue>admins</saml:AttributeValue>" : ""}</saml:Attribute></saml:AttributeStatement></saml:Assertion>`;
    const body = wrapped
      // Wrapped: a forged, unsigned assertion where the SP looks, the original signed one hidden in Extensions.
      ? `${assertion("_a1d2e3", "admin@example.com", false)}<samlp:Extensions>${assertion("_a9f8e7", "alice@example.com", true)}</samlp:Extensions>`
      : assertion("_a9f8e7", "alice@example.com", true);
    const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r4b3c2" Version="2.0" IssueInstant="${iso(-30)}" Destination="https://sp.example.org/saml/acs" InResponseTo="_req8c1f"><saml:Issuer>https://idp.example.com/saml</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${body}</samlp:Response>`;
    const bytes = new TextEncoder().encode(xml);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
  }

  function finding({ sev, title, detail }) {
    return el("li", { className: "finding" },
      el("span", { className: `sev sev--${sev === "info" ? "none" : sev}`, textContent: sev }),
      el("div", {}, el("b", { textContent: title }), el("p", { textContent: detail })));
  }

  const t = (w) => (!w ? null : w.bad ? `${w.raw} (unreadable)` : `${w.raw} · ${w.rel}`);
  function rows(pairs) {
    return pairs.filter(([, v]) => v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && !v.length))
      .flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: Array.isArray(v) ? v.join(", ") : String(v) })]);
  }

  async function fingerprint(b64) {
    try {
      const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
      return Array.from(d, (x) => x.toString(16).padStart(2, "0").toUpperCase()).join(":");
    } catch { return "(not valid base64)"; }
  }

  async function render() {
    const my = ++gen;
    let dec, r;
    try {
      dec = await SAMLX.decode(input.value);
      if (my !== gen) return;
      if (!dec) { out.hidden = true; status.textContent = ""; input.removeAttribute("aria-invalid"); return; }
      r = SAMLX.analyze(dec.xml);
    } catch (e) {
      if (my !== gen) return;
      if (!(e instanceof SAMLX.SamlError)) throw e;
      out.hidden = true;
      status.textContent = e.message;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    input.removeAttribute("aria-invalid");
    status.textContent = "";
    out.hidden = false;
    const extra = Object.entries(dec.extra).map(([k, v]) => (k === "Signature" ? `${k} present` : `${k}=${v}`));
    $("saml-summary").textContent = [r.kind, dec.encoding, dec.param, ...extra].filter(Boolean).join(" · ");
    if (dec.extra.SigAlg && /sha1$/i.test(dec.extra.SigAlg)) r.findings.unshift({ sev: "medium", title: "SHA-1 query-string signature (SigAlg)", detail: "The Redirect binding signature uses SHA-1. Use RSA-SHA256." });
    $("saml-findings").replaceChildren(...(r.findings.length ? r.findings.map(finding) : [finding({ sev: "info", title: "Nothing flagged", detail: "The structure looks like a normal message. That says nothing about whether the signature is valid: verify it with the IdP's certificate." })]));

    const blocks = [];
    if (r.response) blocks.push(["Response", rows([["ID", r.response.id], ["Issuer", r.response.issuer], ["Destination", r.response.destination], ["InResponseTo", r.response.inResponseTo], ["Issued", t(r.response.issueInstant)], ["Status", r.response.status], ["Signed", r.response.signed ? "yes (enveloped signature)" : "no"]])]);
    if (r.request) blocks.push(["Request", rows([["ID", r.request.id], ["Issuer", r.request.issuer], ["Destination", r.request.destination], ["Issued", t(r.request.issueInstant)], ["ACS URL", r.request.acs], ["Binding", r.request.binding], ["NameID format", r.request.nameIdFormat], ["ForceAuthn", r.request.forceAuthn], ["IsPassive", r.request.isPassive], ["AuthnContext", r.request.authnContext]])]);
    if (r.other) blocks.push([r.kind, rows([["ID", r.other.id], ["Issuer", r.other.issuer], ["Destination", r.other.destination], ["Issued", t(r.other.issueInstant)]])]);
    for (const a of r.assertions || []) {
      blocks.push([`Assertion ${a.id || ""}`, rows([["Signed", a.signed ? "yes" : "no"], ["Issuer", a.issuer], ["Issued", t(a.issueInstant)], ["NameID", a.nameId], ["Format", a.nameIdFormat], ["Confirmation", a.method], ["Recipient", a.recipient], ["Confirm until", t(a.scdNotOnOrAfter)], ["NotBefore", t(a.notBefore)], ["NotOnOrAfter", t(a.notOnOrAfter)], ["Audience", a.audiences], ["Authenticated", t(a.authnInstant)], ["AuthnContext", a.authnContext], ["Session until", t(a.sessionNotOnOrAfter)], ["SessionIndex", a.sessionIndex]])]);
      if (a.attributes.length) blocks.push([`Attributes of ${a.id || "assertion"}`, a.attributes.flatMap((x) => [el("dt", { textContent: x.friendly || x.name }), el("dd", { textContent: x.values.join(", ") || "(empty)" })])]);
    }
    $("saml-details").replaceChildren(...blocks.map(([title, kids]) => el("section", { className: "tool-block" }, el("h2", { className: "tool-title", textContent: title }), el("dl", { className: "dossier" }, ...kids))));

    const sigs = r.signatures || [];
    $("saml-sigs-block").hidden = sigs.length === 0;
    const prints = await Promise.all(sigs.map((s) => (s.cert ? fingerprint(s.cert) : Promise.resolve(""))));
    if (my !== gen) return;
    $("saml-sigs").replaceChildren(...sigs.map((s, i) => el("tr", {},
      el("td", { textContent: s.parent || "" }),
      el("td", { textContent: s.uri === null ? "(none)" : s.uri || "(empty)" }),
      el("td", { className: s.ok ? "hdrs-ok" : "hdrs-bad", textContent: s.ok ? "covers its parent" : "doesn't cover its parent" }),
      el("td", { textContent: [s.sm.replace(/^.*[#/]/, ""), s.dm.replace(/^.*[#/]/, "")].filter(Boolean).join(" · ") }),
      el("td", { textContent: prints[i] ? `SHA-256 ${prints[i]}` : "no certificate" }))));
    $("saml-xml").textContent = r.pretty;
  }

  const later = () => { clearTimeout(timer); timer = setTimeout(render, 150); };
  input.addEventListener("input", later);
  $("saml-example").addEventListener("click", () => { input.value = example(false); render(); });
  $("saml-example-xsw").addEventListener("click", () => { input.value = example(true); render(); });
  $("saml-clear").addEventListener("click", () => { input.value = ""; render(); input.focus(); });
}
