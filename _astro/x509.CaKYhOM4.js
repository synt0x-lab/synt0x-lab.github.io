// X.509 certificate and CSR decoder. Reads PEM or DER certificates, chains, PKCS#7 bundles,
// PKCS#10 certificate requests and public keys with its own DER parser, shows what they say and
// flags weak or unusual parameters. Signatures between the pasted certificates are checked with
// Web Crypto; nothing is checked against a trust store. Private keys are refused. Runs entirely
// in the browser: nothing is sent anywhere or stored, and output is rendered with textContent only.

const X509X = (() => {
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const MAX_IN = 2 * 1024 * 1024;
  const MAX_DEPTH = 40;
  const MAX_NODES = 200000;
  const DAY = 86400000;

  class X509Error extends Error {}
  const PRIVATE = "This contains a private key. Nothing here needs one: paste the certificate, the chain or the CSR. A private key that was pasted into a web page should be treated as exposed.";

  // ---- DER ----
  function der(bytes) {
    let count = 0;
    function read(pos, end, depth) {
      if (depth > MAX_DEPTH) throw new X509Error("The structure is nested too deeply to be a certificate.");
      if (++count > MAX_NODES) throw new X509Error("The structure has too many elements to be a certificate.");
      if (pos + 2 > end) throw new X509Error("The DER data ends in the middle of an element.");
      const id = bytes[pos];
      if ((id & 0x1f) === 0x1f) throw new X509Error("High tag numbers don't occur in certificates; this isn't X.509 DER.");
      let len = bytes[pos + 1];
      let vs = pos + 2;
      if (len === 0x80) throw new X509Error("Indefinite length (BER) isn't allowed in DER.");
      if (len > 0x80) {
        const n = len & 0x7f;
        if (n > 4 || vs + n > end) throw new X509Error("An element's length field is damaged.");
        len = 0;
        for (let i = 0; i < n; i++) len = len * 256 + bytes[vs + i];
        vs += n;
      }
      const ve = vs + len;
      if (ve > end) throw new X509Error("An element claims to be longer than the data around it (truncated or not DER).");
      const node = { cls: id >> 6, cons: (id & 0x20) !== 0, tag: id & 0x1f, hs: pos, vs, ve, kids: null };
      if (node.cons) {
        node.kids = [];
        let p = vs;
        while (p < ve) { const k = read(p, ve, depth + 1); node.kids.push(k); p = k.ve; }
      }
      return node;
    }
    return { root: (from = 0, to = bytes.length) => read(from, to, 0), read: (from, to) => read(from, to, 0) };
  }

  const U = 0, CTX = 2;
  const is = (n, cls, tag) => n && n.cls === cls && n.tag === tag;
  const isSeq = (n) => is(n, U, 16) && n.cons;
  const val = (b, n) => b.subarray(n.vs, n.ve);
  const whole = (b, n) => b.subarray(n.hs, n.ve);
  const hex = (u, sep = "") => Array.from(u, (x) => x.toString(16).padStart(2, "0")).join(sep);

  function oid(b, n) {
    const v = val(b, n);
    if (!v.length) return "";
    const out = [];
    let x = 0n;
    for (let i = 0; i < v.length; i++) {
      x = (x << 7n) | BigInt(v[i] & 0x7f);
      if (!(v[i] & 0x80)) {
        if (!out.length) { const f = x < 80n ? x / 40n : 2n; out.push(f, x - f * 40n); } else out.push(x);
        x = 0n;
      }
    }
    return out.join(".");
  }

  function str(b, n) {
    const v = val(b, n);
    switch (n.tag) {
      case 12: return new TextDecoder("utf-8").decode(v);
      case 30: { let s = ""; for (let i = 0; i + 1 < v.length; i += 2) s += String.fromCharCode((v[i] << 8) | v[i + 1]); return s; }
      case 28: {
        let s = "";
        for (let i = 0; i + 3 < v.length; i += 4) { const cp = ((v[i] << 24) | (v[i + 1] << 16) | (v[i + 2] << 8) | v[i + 3]) >>> 0; s += cp <= 0x10ffff ? String.fromCodePoint(cp) : "\ufffd"; }
        return s;
      }
      case 19: case 22: case 26: case 20: case 21: case 25: case 27: return String.fromCharCode(...v);
      default: return `#${hex(v)}`;
    }
  }

  function time(b, n) {
    const s = String.fromCharCode(...val(b, n));
    let m;
    if (n.tag === 23 && (m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/.exec(s))) {
      const y = +m[1] >= 50 ? 1900 + +m[1] : 2000 + +m[1];
      return Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
    }
    if (n.tag === 24 && (m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d+)?Z$/.exec(s))) {
      return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
    }
    throw new X509Error(`Unreadable time value "${s}".`);
  }

  function bigint(v) { let x = 0n; for (const c of v) x = (x << 8n) | BigInt(c); return x; }
  function bitlen(v) {
    let i = 0;
    while (i < v.length && v[i] === 0) i++;
    if (i === v.length) return 0;
    return (v.length - i - 1) * 8 + (32 - Math.clz32(v[i]));
  }

  // ---- names ----
  const ATTR = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber", "2.5.4.4": "SN", "2.5.4.42": "GN", "2.5.4.12": "title", "2.5.4.13": "description", "2.5.4.15": "businessCategory",
    "2.5.4.17": "postalCode", "2.5.4.41": "name", "2.5.4.46": "dnQualifier", "2.5.4.65": "pseudonym", "2.5.4.97": "organizationIdentifier",
    "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
    "1.3.6.1.4.1.311.60.2.1.1": "jurisdictionL", "1.3.6.1.4.1.311.60.2.1.2": "jurisdictionST", "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
  };
  function name(b, n) {
    const parts = [];
    for (const set of n.kids || []) for (const atv of set.kids || []) {
      if (!atv.kids || atv.kids.length < 2) continue;
      const o = oid(b, atv.kids[0]);
      parts.push({ type: ATTR[o] || o, value: str(b, atv.kids[1]) });
    }
    return { parts, text: parts.map((p) => `${p.type}=${p.value}`).join(", "), raw: hex(whole(b, n)), get: (t) => parts.filter((p) => p.type === t).map((p) => p.value) };
  }

  // ---- algorithms ----
  const SIG = {
    "1.2.840.113549.1.1.2": { name: "md2WithRSAEncryption", hash: "MD2" },
    "1.2.840.113549.1.1.4": { name: "md5WithRSAEncryption", hash: "MD5" },
    "1.2.840.113549.1.1.5": { name: "sha1WithRSAEncryption", hash: "SHA-1", wc: "RSASSA-PKCS1-v1_5" },
    "1.2.840.113549.1.1.14": { name: "sha224WithRSAEncryption", hash: "SHA-224" },
    "1.2.840.113549.1.1.11": { name: "sha256WithRSAEncryption", hash: "SHA-256", wc: "RSASSA-PKCS1-v1_5" },
    "1.2.840.113549.1.1.12": { name: "sha384WithRSAEncryption", hash: "SHA-384", wc: "RSASSA-PKCS1-v1_5" },
    "1.2.840.113549.1.1.13": { name: "sha512WithRSAEncryption", hash: "SHA-512", wc: "RSASSA-PKCS1-v1_5" },
    "1.2.840.113549.1.1.10": { name: "RSASSA-PSS", hash: null, wc: "RSA-PSS" },
    "1.2.840.10045.4.1": { name: "ecdsa-with-SHA1", hash: "SHA-1", wc: "ECDSA" },
    "1.2.840.10045.4.3.1": { name: "ecdsa-with-SHA224", hash: "SHA-224" },
    "1.2.840.10045.4.3.2": { name: "ecdsa-with-SHA256", hash: "SHA-256", wc: "ECDSA" },
    "1.2.840.10045.4.3.3": { name: "ecdsa-with-SHA384", hash: "SHA-384", wc: "ECDSA" },
    "1.2.840.10045.4.3.4": { name: "ecdsa-with-SHA512", hash: "SHA-512", wc: "ECDSA" },
    "1.3.101.112": { name: "Ed25519", hash: null, wc: "Ed25519" },
    "1.3.101.113": { name: "Ed448", hash: null, wc: "Ed448" },
    "1.2.840.10040.4.3": { name: "dsa-with-SHA1", hash: "SHA-1" },
    "2.16.840.1.101.3.4.3.2": { name: "dsa-with-SHA256", hash: "SHA-256" },
    "2.16.840.1.101.3.4.3.17": { name: "ML-DSA-44", hash: null },
    "2.16.840.1.101.3.4.3.18": { name: "ML-DSA-65", hash: null },
    "2.16.840.1.101.3.4.3.19": { name: "ML-DSA-87", hash: null },
  };
  const HASH_OID = { "1.3.14.3.2.26": "SHA-1", "2.16.840.1.101.3.4.2.4": "SHA-224", "2.16.840.1.101.3.4.2.1": "SHA-256", "2.16.840.1.101.3.4.2.2": "SHA-384", "2.16.840.1.101.3.4.2.3": "SHA-512" };
  const CURVE = {
    "1.2.840.10045.3.1.7": { name: "P-256", bits: 256, wc: "P-256" },
    "1.3.132.0.34": { name: "P-384", bits: 384, wc: "P-384" },
    "1.3.132.0.35": { name: "P-521", bits: 521, wc: "P-521" },
    "1.3.132.0.10": { name: "secp256k1", bits: 256 },
    "1.2.840.10045.3.1.1": { name: "P-192", bits: 192 },
    "1.3.132.0.33": { name: "P-224", bits: 224 },
    "1.3.36.3.3.2.8.1.1.7": { name: "brainpoolP256r1", bits: 256 },
    "1.3.36.3.3.2.8.1.1.11": { name: "brainpoolP384r1", bits: 384 },
    "1.3.36.3.3.2.8.1.1.13": { name: "brainpoolP512r1", bits: 512 },
    "1.2.156.10197.1.301": { name: "SM2", bits: 256 },
  };
  const KEYALG = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.10045.2.1": "EC", "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "1.3.101.110": "X25519", "1.3.101.111": "X448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
  };

  function sigAlg(b, n) {
    const o = oid(b, n.kids[0]);
    const s = { oid: o, ...(SIG[o] || { name: o, hash: null }) };
    if (o === "1.2.840.113549.1.1.10") {
      let h = "SHA-1", salt = 20;
      for (const p of (n.kids[1] && n.kids[1].kids) || []) {
        if (is(p, CTX, 0) && p.kids && p.kids[0]) h = HASH_OID[oid(b, p.kids[0].kids[0])] || "unknown";
        if (is(p, CTX, 2) && p.kids && p.kids[0]) salt = Number(bigint(val(b, p.kids[0])));
      }
      Object.assign(s, { hash: h, salt, name: `RSASSA-PSS (${h}, salt ${salt})` });
    }
    return s;
  }

  function spki(b, n) {
    const alg = n.kids[0];
    const o = oid(b, alg.kids[0]);
    const type = KEYALG[o] || o;
    const bits = val(b, n.kids[1]).subarray(1);
    const k = { oid: o, type, der: whole(b, n), bits: null, detail: "" };
    if (type === "RSA" || type === "RSA-PSS") {
      try {
        const seq = der(bits).root();
        const mod = val(bits, seq.kids[0]);
        k.bits = bitlen(mod);
        k.e = bigint(val(bits, seq.kids[1]));
        k.detail = `${k.bits} bit, e=${k.e}`;
      } catch { k.detail = "unreadable RSA key"; }
    } else if (type === "EC") {
      const p = alg.kids[1];
      const c = p && is(p, U, 6) ? CURVE[oid(b, p)] || { name: oid(b, p), bits: null } : { name: "explicit parameters", bits: null, explicit: true };
      k.curve = c;
      k.bits = c.bits;
      k.detail = c.name;
    } else if (type === "DSA") {
      try { k.bits = bitlen(val(b, alg.kids[1].kids[0])); k.detail = `${k.bits} bit`; } catch { /* ignore */ }
    } else if (type === "Ed25519") { k.bits = 256; } else if (type === "Ed448") { k.bits = 456; }
    return k;
  }

  // ---- extensions ----
  const EXT = {
    "2.5.29.17": "subjectAltName", "2.5.29.18": "issuerAltName", "2.5.29.19": "basicConstraints", "2.5.29.15": "keyUsage",
    "2.5.29.37": "extKeyUsage", "2.5.29.14": "subjectKeyIdentifier", "2.5.29.35": "authorityKeyIdentifier",
    "2.5.29.31": "cRLDistributionPoints", "1.3.6.1.5.5.7.1.1": "authorityInfoAccess", "2.5.29.32": "certificatePolicies",
    "1.3.6.1.4.1.11129.2.4.2": "CT SCT list", "1.3.6.1.4.1.11129.2.4.3": "CT precertificate poison", "2.5.29.30": "nameConstraints",
    "1.3.6.1.5.5.7.1.24": "TLS feature", "2.5.29.36": "policyConstraints", "2.5.29.54": "inhibitAnyPolicy", "2.5.29.33": "policyMappings",
    "1.3.6.1.5.5.7.48.1.5": "OCSP no check", "2.16.840.1.113730.1.1": "Netscape cert type", "2.16.840.1.113730.1.13": "Netscape comment",
    "1.3.6.1.4.1.311.20.2": "MS certificate template name", "1.3.6.1.4.1.311.21.7": "MS certificate template", "1.3.6.1.4.1.311.21.10": "MS application policies",
    "1.3.6.1.4.1.311.25.2": "MS SID security extension", "1.3.6.1.4.1.311.21.1": "MS CA version",
  };
  const EKU = {
    "1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth", "1.3.6.1.5.5.7.3.3": "codeSigning", "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping", "1.3.6.1.5.5.7.3.9": "OCSPSigning", "2.5.29.37.0": "anyExtendedKeyUsage", "1.3.6.1.5.5.7.3.17": "ipsecIKE",
    "1.3.6.1.5.5.7.3.36": "documentSigning", "1.3.6.1.4.1.311.20.2.2": "smartcardLogon", "1.3.6.1.5.2.3.5": "KDC authentication", "1.3.6.1.5.2.3.4": "PKINIT client auth",
    "1.3.6.1.4.1.311.10.3.4": "EFS", "1.3.6.1.4.1.311.20.2.1": "certificate request agent", "1.3.6.1.4.1.311.10.3.12": "MS document signing",
    "1.3.6.1.4.1.311.10.3.1": "MS trust list signing", "1.3.6.1.4.1.311.10.3.13": "MS lifetime signing",
  };
  const KU = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"];
  const POLICY = { "2.23.140.1.2.1": "domain validated (DV)", "2.23.140.1.2.2": "organization validated (OV)", "2.23.140.1.2.3": "individual validated (IV)", "2.23.140.1.1": "extended validation (EV)", "2.5.29.32.0": "anyPolicy", "2.23.140.1.4.1": "code signing", "2.23.140.1.3": "EV code signing", "1.3.6.1.4.1.44947.1.1.1": "ISRG domain validated" };

  function ip(v) {
    if (v.length === 4) return Array.from(v).join(".");
    if (v.length === 16) {
      const g = [];
      for (let i = 0; i < 16; i += 2) g.push(((v[i] << 8) | v[i + 1]).toString(16));
      let best = [-1, 0];
      for (let i = 0; i < 8;) { let j = i; while (j < 8 && g[j] === "0") j++; if (j - i > best[1] && j - i > 1) best = [i, j - i]; i = j > i ? j : i + 1; }
      if (best[0] < 0) return g.join(":");
      return `${g.slice(0, best[0]).join(":")}::${g.slice(best[0] + best[1]).join(":")}`;
    }
    if (v.length === 8 || v.length === 32) { const h = v.length / 2; return `${ip(v.subarray(0, h))}/${ip(v.subarray(h))}`; }
    return `#${hex(v)}`;
  }

  function generalName(b, n) {
    const v = val(b, n);
    switch (n.tag) {
      case 0: {
        const o = n.kids && n.kids[0] ? oid(b, n.kids[0]) : "";
        const inner = n.kids && n.kids[1] && n.kids[1].kids && n.kids[1].kids[0];
        const value = inner ? str(b, inner) : "";
        return o === "1.3.6.1.4.1.311.20.2.3" ? { type: "UPN", value } : { type: `otherName ${o}`, value };
      }
      case 1: return { type: "email", value: String.fromCharCode(...v) };
      case 2: return { type: "DNS", value: String.fromCharCode(...v) };
      case 4: return { type: "DirName", value: n.kids && n.kids[0] ? name(b, n.kids[0]).text : "" };
      case 6: return { type: "URI", value: String.fromCharCode(...v) };
      case 7: return { type: "IP", value: ip(v) };
      case 8: return { type: "RID", value: oid(b, n) };
      default: return { type: `[${n.tag}]`, value: hex(v) };
    }
  }
  const names = (b, n) => (n.kids || []).map((k) => generalName(b, k));

  function extension(b, n) {
    const o = oid(b, n.kids[0]);
    let i = 1, critical = false;
    if (is(n.kids[1], U, 1)) { critical = val(b, n.kids[1])[0] !== 0; i = 2; }
    const os = n.kids[i];
    const e = { oid: o, name: EXT[o] || o, critical, known: o in EXT, value: null, text: "" };
    if (!os) return e;
    if (!e.known) { e.text = `${val(b, os).length} bytes`; return e; }
    try {
      const v = der(b).read(os.vs, os.ve);
      switch (o) {
        case "2.5.29.17": case "2.5.29.18": e.value = names(b, v); e.text = e.value.map((x) => `${x.type}:${x.value}`).join(", "); break;
        case "2.5.29.19": {
          const k = v.kids || [];
          let ca = false, pathLen = null;
          for (const c of k) { if (is(c, U, 1)) ca = val(b, c)[0] !== 0; if (is(c, U, 2)) pathLen = Number(bigint(val(b, c))); }
          e.value = { ca, pathLen };
          e.text = `CA:${ca ? "TRUE" : "FALSE"}${pathLen !== null ? `, pathlen:${pathLen}` : ""}`;
          break;
        }
        case "2.5.29.15": {
          const bv = val(b, v);
          const set = [];
          for (let bit = 0; bit < 9; bit++) { const byte = 1 + (bit >> 3); if (byte < bv.length && bv[byte] & (0x80 >> (bit & 7))) set.push(KU[bit]); }
          e.value = set; e.text = set.join(", "); break;
        }
        case "2.5.29.37": e.value = (v.kids || []).map((k) => { const x = oid(b, k); return EKU[x] || x; }); e.text = e.value.join(", "); break;
        case "2.5.29.14": e.value = hex(val(b, v), ":").toUpperCase(); e.text = e.value; break;
        case "2.5.29.35": {
          const kid = (v.kids || []).find((k) => is(k, CTX, 0));
          e.value = kid ? hex(val(b, kid), ":").toUpperCase() : null;
          e.text = e.value ? `keyid ${e.value}` : "(no key identifier)";
          break;
        }
        case "2.5.29.31": {
          const uris = [];
          for (const dp of v.kids || []) for (const f of dp.kids || []) if (is(f, CTX, 0)) for (const g of f.kids || []) if (is(g, CTX, 0)) for (const gn of names(b, g)) uris.push(gn.value);
          e.value = uris; e.text = uris.join(", "); break;
        }
        case "1.3.6.1.5.5.7.1.1": {
          e.value = (v.kids || []).map((ad) => { const m = oid(b, ad.kids[0]); const gn = generalName(b, ad.kids[1]); return { method: m === "1.3.6.1.5.5.7.48.1" ? "OCSP" : m === "1.3.6.1.5.5.7.48.2" ? "CA issuers" : m, uri: gn.value }; });
          e.text = e.value.map((x) => `${x.method}: ${x.uri}`).join(", "); break;
        }
        case "2.5.29.32": e.value = (v.kids || []).map((pi) => { const x = oid(b, pi.kids[0]); return POLICY[x] ? `${x} (${POLICY[x]})` : x; }); e.text = e.value.join(", "); break;
        case "1.3.6.1.4.1.11129.2.4.2": {
          const t = val(b, v);
          const list = [];
          for (let p = 2; p + 2 <= t.length;) {
            const len = (t[p] << 8) | t[p + 1];
            const sct = t.subarray(p + 2, p + 2 + len);
            if (sct.length >= 41) list.push({ log: hex(sct.subarray(1, 9)), ts: Number(bigint(sct.subarray(33, 41))) });
            p += 2 + len;
          }
          e.value = list; e.text = `${list.length} SCT${list.length === 1 ? "" : "s"}`; break;
        }
        case "1.3.6.1.5.5.7.1.24": e.value = (v.kids || []).map((k) => Number(bigint(val(b, k)))); e.text = e.value.map((x) => (x === 5 ? "status_request (OCSP must-staple)" : x === 17 ? "status_request_v2" : String(x))).join(", "); break;
        case "2.5.29.30": {
          const out = { permitted: [], excluded: [] };
          for (const k of v.kids || []) for (const st of k.kids || []) if (st.kids && st.kids[0]) (k.tag === 0 ? out.permitted : out.excluded).push(generalName(b, st.kids[0]));
          e.value = out;
          e.text = [out.permitted.length ? `permitted ${out.permitted.map((x) => `${x.type}:${x.value}`).join(", ")}` : "", out.excluded.length ? `excluded ${out.excluded.map((x) => `${x.type}:${x.value}`).join(", ")}` : ""].filter(Boolean).join("; ");
          break;
        }
        case "1.3.6.1.4.1.311.20.2": e.value = str(b, v); e.text = e.value; break;
        case "1.3.6.1.4.1.311.21.7": e.value = oid(b, v.kids[0]); e.text = e.value; break;
        case "1.3.6.1.4.1.11129.2.4.3": e.text = "present (this is a precertificate)"; break;
        default: e.text = `${val(b, os).length} bytes`;
      }
    } catch { e.text = "(unreadable)"; e.bad = true; }
    return e;
  }

  // ---- objects ----
  function certificate(b, root) {
    const [tbs, alg, sigBits] = root.kids;
    const k = tbs.kids;
    let i = 0, version = 1;
    if (is(k[0], CTX, 0)) { version = Number(bigint(val(b, k[0].kids[0]))) + 1; i = 1; }
    const serialBytes = val(b, k[i]);
    const inner = sigAlg(b, k[i + 1]);
    const issuer = name(b, k[i + 2]);
    const validity = k[i + 3].kids;
    const subject = name(b, k[i + 4]);
    const key = spki(b, k[i + 5]);
    const exts = [];
    for (const x of k.slice(i + 6)) if (is(x, CTX, 3) && x.kids && x.kids[0]) for (const e of x.kids[0].kids || []) exts.push(extension(b, e));
    return {
      kind: "certificate", version, serial: hex(serialBytes, ":"), serialBytes, sig: sigAlg(b, alg), innerSig: inner,
      issuer, subject, notBefore: time(b, validity[0]), notAfter: time(b, validity[1]), key, exts,
      tbs: whole(b, tbs), sigValue: val(b, sigBits).subarray(1), der: whole(b, root),
    };
  }

  function csr(b, root) {
    const [info, alg, sigBits] = root.kids;
    const k = info.kids;
    const exts = [], attrs = [];
    const a = k[3];
    for (const at of (a && a.kids) || []) {
      const o = oid(b, at.kids[0]);
      const vals = (at.kids[1] && at.kids[1].kids) || [];
      if (o === "1.2.840.113549.1.9.14") for (const e of (vals[0] && vals[0].kids) || []) exts.push(extension(b, e));
      else attrs.push({ oid: o, name: o === "1.2.840.113549.1.9.7" ? "challengePassword" : o === "1.2.840.113549.1.9.2" ? "unstructuredName" : o === "1.3.6.1.4.1.311.13.2.3" ? "MS OS version" : o, present: true });
    }
    return {
      kind: "csr", version: Number(bigint(val(b, k[0]))) + 1, subject: name(b, k[1]), key: spki(b, k[2]), exts, attrs,
      sig: sigAlg(b, alg), tbs: whole(b, info), sigValue: val(b, sigBits).subarray(1), der: whole(b, root),
    };
  }

  // What one DER blob is: certificate(s), CSR, public key, or something we refuse.
  function classify(bytes) {
    let root;
    try { root = der(bytes).root(); } catch (e) { throw e instanceof X509Error ? e : new X509Error("This isn't valid DER."); }
    const k = root.kids || [];
    if (!isSeq(root)) throw new X509Error("This isn't a certificate, a CSR or a public key (no outer SEQUENCE).");
    // Private keys: PKCS#8 (INTEGER, SEQUENCE, OCTET STRING), PKCS#1 RSA (9 INTEGERs), SEC1 EC (INTEGER 1, OCTET STRING, ...).
    if (is(k[0], U, 2) && (isSeq(k[1]) && is(k[2], U, 4) || k.length >= 9 && k.every((x) => is(x, U, 2)) || is(k[1], U, 4))) throw new X509Error(PRIVATE);
    if (k.length === 2 && isSeq(k[0]) && is(k[1], U, 4)) throw new X509Error(PRIVATE); // EncryptedPrivateKeyInfo
    if (is(k[0], U, 6) && oid(bytes, k[0]) === "1.2.840.113549.1.7.2") {
      const sd = k[1] && k[1].kids && k[1].kids[0];
      const certs = ((sd && sd.kids) || []).find((x) => is(x, CTX, 0));
      if (!certs || !certs.kids || !certs.kids.length) throw new X509Error("This PKCS#7 bundle holds no certificates.");
      return certs.kids.map((c) => certificate(bytes, c)).map((c) => ({ ...c, from: "PKCS#7" }));
    }
    if (is(k[0], U, 6) && oid(bytes, k[0]) === "1.2.840.113549.1.7.1") throw new X509Error("This is a PKCS#12 or PKCS#7 data container, which usually holds a private key. Export the certificates on their own (openssl pkcs12 -nokeys).");
    if (is(k[0], U, 2) && isSeq(k[1]) && isSeq(k[2]) && k.length === 3 && is(k[1].kids && k[1].kids[0], U, 6)) throw new X509Error("This is a PKCS#12 file. It holds a private key; export the certificates on their own (openssl pkcs12 -nokeys).");
    if (isSeq(k[0]) && is(k[1], U, 3) && k.length === 2) return [{ kind: "key", key: spki(bytes, root), der: whole(bytes, root) }];
    if (k.length === 3 && isSeq(k[0]) && isSeq(k[1]) && is(k[2], U, 3)) {
      const t = k[0].kids || [];
      if (is(t[0], U, 2) && isSeq(t[1]) && isSeq(t[2]) && (t[3] === undefined || is(t[3], CTX, 0))) {
        // CertificationRequestInfo: version, subject, SubjectPublicKeyInfo, [0] attributes
        if (isSeq(t[2]) && t[2].kids && isSeq(t[2].kids[0]) && is(t[2].kids[1], U, 3)) return [csr(bytes, root)];
      }
      if (is(t[0], CTX, 0) || is(t[0], U, 2)) {
        // CRLs have no serial-then-algorithm shape and no SubjectPublicKeyInfo.
        if (is(t[0], U, 2) && isSeq(t[1]) && isSeq(t[2]) && (is(t[3], U, 23) || is(t[3], U, 24))) throw new X509Error("This is a certificate revocation list (CRL), which this page doesn't decode.");
        try { return [certificate(bytes, root)]; } catch (e) { if (e instanceof X509Error) throw e; throw new X509Error("This looks like a certificate, but its fields don't parse."); }
      }
    }
    throw new X509Error("This DER structure isn't a certificate, a CSR, a PKCS#7 bundle or a public key.");
  }

  function b64(s) {
    const clean = s.replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) throw new X509Error("This is neither PEM nor base64. Paste a certificate (-----BEGIN CERTIFICATE-----), a CSR, a chain or a PKCS#7 bundle, or load a DER file.");
    const bin = atob(clean + "=".repeat((4 - (clean.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }

  // Input: text (PEM blocks, or bare base64) or bytes (DER, or PEM read from a file).
  function parse(input) {
    let text = null;
    let bytes = null;
    if (input instanceof Uint8Array) {
      if (input.length > MAX_IN) throw new X509Error("The file is larger than 2 MiB, too large for certificates.");
      const head = String.fromCharCode(...input.subarray(0, Math.min(input.length, 4096)));
      if (/-----BEGIN /.test(head) || /^[\sA-Za-z0-9+/=]+$/.test(head)) text = new TextDecoder("latin1").decode(input);
      else bytes = input;
    } else {
      text = String(input);
      if (text.length > MAX_IN) throw new X509Error("That's more than 2 MiB, too large for certificates.");
    }
    if (text !== null) {
      if (/PRIVATE KEY|PuTTY-User-Key-File/.test(text)) throw new X509Error(PRIVATE);
      if (!text.trim()) return [];
      const blocks = [...text.matchAll(/-----BEGIN ([A-Z0-9 #]+)-----([\s\S]*?)-----END \1-----/g)];
      if (/-----BEGIN /.test(text) && !blocks.length) throw new X509Error("A PEM block starts but never ends (or its END line names a different type).");
      if (!blocks.length) {
        const raw = b64(text);
        if (raw[0] !== 0x30) throw new X509Error("This is neither PEM nor base64-encoded DER. Paste a certificate (-----BEGIN CERTIFICATE-----), a CSR, a chain or a PKCS#7 bundle, or load a DER file.");
        return classify(raw).map((o) => ({ ...o, pem: "base64" }));
      }
      const out = [];
      for (const [, label, body] of blocks) {
        if (/X509 CRL/.test(label)) throw new X509Error("This is a certificate revocation list (CRL), which this page doesn't decode.");
        if (/OPENSSH|SSH2|PGP/.test(label)) throw new X509Error(`A ${label} block isn't X.509. This page reads certificates, CSRs and public keys.`);
        const lines = body.split(/\r?\n/).filter((l) => !/^[A-Za-z-]+:/.test(l)); // drop RFC 1421 headers
        out.push(...classify(b64(lines.join(""))).map((o) => ({ ...o, pem: label })));
        if (out.length > 256) throw new X509Error("More than 256 objects. Paste a chain or a bundle, not a whole trust store.");
      }
      return out;
    }
    return classify(bytes).map((o) => ({ ...o, pem: "DER" }));
  }

  // ---- crypto ----
  const subtle = () => (typeof crypto !== "undefined" && crypto.subtle ? crypto.subtle : null);
  async function digest(alg, data) { return new Uint8Array(await subtle().digest(alg, data)); }

  function ecdsaRaw(sig, size) {
    const s = der(sig).root();
    const fix = (v) => { let x = v; while (x.length > size && x[0] === 0) x = x.subarray(1); if (x.length > size) throw new Error("r or s too long"); const o = new Uint8Array(size); o.set(x, size - x.length); return o; };
    const r = fix(val(sig, s.kids[0])), t = fix(val(sig, s.kids[1]));
    const out = new Uint8Array(size * 2);
    out.set(r); out.set(t, size);
    return out;
  }

  // Returns true/false when the signature could be checked, or a string saying why it couldn't.
  async function verify(obj, issuerKey) {
    const s = obj.sig;
    if (!subtle()) return "Web Crypto isn't available";
    if (!s.wc) return `Web Crypto can't check ${s.name} signatures`;
    const k = issuerKey;
    try {
      let key, params;
      if (s.wc === "RSASSA-PKCS1-v1_5" || s.wc === "RSA-PSS") {
        if (k.type !== "RSA") return k.type === "RSA-PSS" ? "Web Crypto can't import RSA-PSS-only keys" : "the issuer key isn't RSA";
        if (s.wc === "RSA-PSS" && !/^SHA-(1|256|384|512)$/.test(s.hash)) return `Web Crypto can't check PSS with ${s.hash}`;
        key = await subtle().importKey("spki", k.der, { name: s.wc, hash: s.hash }, false, ["verify"]);
        params = s.wc === "RSA-PSS" ? { name: "RSA-PSS", saltLength: s.salt } : { name: s.wc };
        return await subtle().verify(params, key, obj.sigValue, obj.tbs);
      }
      if (s.wc === "ECDSA") {
        if (k.type !== "EC" || !k.curve || !k.curve.wc) return `Web Crypto can't check signatures on ${k.curve ? k.curve.name : k.type}`;
        key = await subtle().importKey("spki", k.der, { name: "ECDSA", namedCurve: k.curve.wc }, false, ["verify"]);
        return await subtle().verify({ name: "ECDSA", hash: s.hash }, key, ecdsaRaw(obj.sigValue, Math.ceil(k.curve.bits / 8)), obj.tbs);
      }
      if (s.wc === "Ed25519" || s.wc === "Ed448") {
        if (k.type !== s.wc) return `the issuer key isn't ${s.wc}`;
        key = await subtle().importKey("spki", k.der, { name: s.wc }, false, ["verify"]);
        return await subtle().verify({ name: s.wc }, key, obj.sigValue, obj.tbs);
      }
    } catch (e) {
      return e && e.name === "NotSupportedError" ? `this browser can't check ${s.name}` : "the signature or key couldn't be read";
    }
    return "unsupported";
  }

  // ---- analysis ----
  const fmt = (t) => new Date(t).toISOString().replace(/\.000Z$/, "Z").replace("T", " ");
  function duration(ms) {
    const d = Math.abs(ms) / DAY;
    if (d < 2) return `${Math.round(Math.abs(ms) / 3600000)} h`;
    if (d < 730) return `${Math.round(d)} days`;
    return `${(d / 365.25).toFixed(1).replace(/\.0$/, "")} years`;
  }
  // CA/Browser Forum Baseline Requirements: maximum validity of a TLS server certificate by issue date.
  const BR_LIMITS = [[Date.UTC(2029, 2, 15), 47], [Date.UTC(2027, 2, 15), 100], [Date.UTC(2026, 2, 15), 200], [Date.UTC(2020, 8, 1), 398], [Date.UTC(2018, 2, 1), 825], [Date.UTC(2015, 3, 1), 1185]];
  const brLimit = (nb) => { for (const [t, d] of BR_LIMITS) if (nb >= t) return d; return null; };
  const INTERNAL_TLD = /\.(local|localhost|internal|intranet|corp|lan|home|private|localdomain|test|invalid|example|home\.arpa|in-addr\.arpa)$/i;
  function privateIP(s) {
    const m = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(s);
    if (m) { const a = +m[1], b2 = +m[2]; return a === 10 || a === 127 || (a === 172 && b2 >= 16 && b2 < 32) || (a === 192 && b2 === 168) || (a === 169 && b2 === 254) || (a === 100 && b2 >= 64 && b2 < 128); }
    return /^(f[cd]|fe[89ab])/i.test(s) || s === "::1";
  }

  function ext(o, n) { return o.exts.find((e) => e.name === n) || null; }

  function checkKey(add, k) {
    if (k.type === "RSA" || k.type === "RSA-PSS") {
      if (k.bits && k.bits < 1024) add("critical", `RSA key of ${k.bits} bits`, "Keys this size have been factored publicly; anyone can recover the private key.");
      else if (k.bits && k.bits < 2048) add("high", `RSA key of ${k.bits} bits`, "Below the 2048-bit minimum that CAs, browsers and NIST have required since 2013. 1024-bit RSA is within reach of a well-funded attacker.");
      if (k.bits && k.bits % 8) add("low", `Unusual RSA size (${k.bits} bits)`, "Not a multiple of 8, which usually means a broken or hand-made key generator.");
      if (typeof k.e === "bigint" && (k.e < 65537n || k.e % 2n === 0n)) add(k.e % 2n === 0n || k.e === 1n ? "critical" : "low", `RSA public exponent ${k.e}`, k.e % 2n === 0n || k.e === 1n ? "This exponent doesn't make a working RSA key." : "Small exponents are legal but were the root of several padding attacks; the CA/Browser Forum requires at least 65537.");
    } else if (k.type === "EC") {
      if (k.curve.explicit) add("high", "EC key with explicit curve parameters", "Explicit parameters were behind CVE-2020-0601 (CurveBall), where Windows accepted a spoofed curve. Named curves only.");
      else if (k.curve.bits && k.curve.bits < 256) add("high", `EC key on ${k.curve.name}`, "Curves below 256 bits are no longer accepted for new certificates.");
      else if (!k.curve.wc) add("low", `EC key on ${k.curve.name}`, "Browsers and most TLS stacks only accept P-256, P-384 (and some P-521). Fine for a private PKI whose clients support it.");
    } else if (k.type === "DSA") add("medium", "DSA key", "DSA is withdrawn from FIPS 186-5 and no longer accepted by browsers. Use ECDSA, Ed25519 or RSA.");
  }

  function checkSig(add, o, selfSigned) {
    const h = o.sig.hash;
    if (/^MD[25]$/.test(h || "")) add(selfSigned ? "info" : "critical", `${o.sig.name} signature`, selfSigned ? "The self-signature of a trust anchor isn't checked, so the algorithm doesn't matter there, but nothing should still be signed this way." : "MD5 collisions are practical: a rogue CA certificate was forged this way in 2008. Nothing signed with MD5 can be trusted.");
    else if (h === "SHA-1") add(selfSigned ? "info" : "high", `${o.sig.name} signature`, selfSigned ? "A root's self-signature isn't verified by clients, so SHA-1 there is harmless; anything it signs must use SHA-256 or better." : "SHA-1 chosen-prefix collisions are practical (SHAmbles, 2020). Browsers and CAs stopped accepting SHA-1 certificates in 2017.");
  }

  function analyzeCert(c, idx, all, now) {
    const f = [];
    const add = (sev, title, detail) => f.push({ sev, title, detail });
    const bc = ext(c, "basicConstraints");
    const ku = ext(c, "keyUsage");
    const eku = ext(c, "extKeyUsage");
    const san = ext(c, "subjectAltName");
    const isCA = !!(bc && bc.value && bc.value.ca);
    const selfSigned = c.subject.raw === c.issuer.raw;
    const sans = (san && san.value) || [];
    const dns = sans.filter((x) => x.type === "DNS").map((x) => x.value);
    const ips = sans.filter((x) => x.type === "IP").map((x) => x.value);
    const cn = c.subject.get("CN");
    const ekus = (eku && eku.value) || [];
    const hostLike = cn.some((x) => /^[\w*-]+(\.[\w-]+)+$/.test(x));
    const named = dns.length > 0 || ips.length > 0 || hostLike;
    // A TLS server certificate: serverAuth or no EKU, and a host name somewhere. CAs only count when they carry host names.
    const server = (ekus.includes("serverAuth") || !eku) && named && (!isCA || dns.length > 0 || hostLike) || ekus.includes("serverAuth") && !isCA;
    c.role = isCA ? (selfSigned ? "root CA" : "intermediate CA") : selfSigned ? "self-signed" : "end entity";

    checkSig(add, c, selfSigned && isCA);
    checkKey(add, c.key);
    if (c.sig.oid !== c.innerSig.oid) add("high", "Signature algorithm fields disagree", `The outer signatureAlgorithm is ${c.sig.name}, the one inside the signed part is ${c.innerSig.name}. RFC 5280 requires them to match; a mismatch is the shape of an algorithm-confusion attack.`);

    // Validity
    const life = c.notAfter - c.notBefore;
    if (c.notAfter < now) add("high", `Expired ${duration(now - c.notAfter)} ago`, `notAfter is ${fmt(c.notAfter)}. Clients reject it; for a captured certificate, that's expected.`);
    else if (c.notBefore > now) add("medium", `Not valid for another ${duration(c.notBefore - now)}`, `notBefore is ${fmt(c.notBefore)}. Either a clock is wrong or the certificate was issued for later.`);
    else if (!isCA && c.notAfter - now < 30 * DAY) add("low", `Expires in ${duration(c.notAfter - now)}`, "Less than 30 days left. Automated renewal (ACME) usually renews at a third of the lifetime remaining.");
    if (life < 0) add("high", "notAfter is before notBefore", "The certificate is never valid.");
    if (server && !selfSigned) {
      const lim = brLimit(c.notBefore);
      const days = (life + 1000) / DAY;
      if (lim && days > lim) add("medium", `Valid for ${Math.round(life / DAY)} days`, `A publicly trusted TLS certificate issued on ${fmt(c.notBefore).slice(0, 10)} may be valid for at most ${lim} days (CA/Browser Forum Baseline Requirements; 200 days from March 2026, 100 from March 2027, 47 from March 2029). Browsers reject longer ones from public CAs. A private CA can do what it likes, but a long life means a leaked key stays useful for longer.`);
    }

    // Serial
    const sb = c.serialBytes;
    if (sb.length && sb[0] & 0x80) add("low", "Negative serial number", "RFC 5280 requires a positive serial. Some libraries reject the certificate.");
    else if (sb.length && sb.every((x) => x === 0)) add("low", "Serial number is zero", "RFC 5280 requires a positive serial.");
    if (sb.length > 20) add("low", `Serial number of ${sb.length} bytes`, "RFC 5280 limits serials to 20 bytes; some clients reject longer ones.");
    else if (!selfSigned && sb.length < 8 && !isCA) add("low", `Short serial number (${sb.length} bytes)`, "Public CAs must put at least 64 random bits into the serial, a defence against hash-collision forgeries. A short serial is normal for a hand-run private CA.");

    // Version and extensions
    if (c.version !== 3 && c.exts.length) add("medium", `Version ${c.version} with extensions`, "Extensions only exist in v3 certificates; strict parsers reject this.");
    if (c.version === 1 && !selfSigned) add("low", "Version 1 certificate", "v1 has no basicConstraints, so nothing says whether it's a CA. Old OpenSSL test setups produce these.");
    const seen = new Set();
    for (const e of c.exts) {
      if (seen.has(e.oid)) add("medium", `Duplicate ${e.name} extension`, "RFC 5280 forbids repeating an extension. Parsers disagree on which copy wins, which is exactly what an attacker wants.");
      seen.add(e.oid);
      if (e.critical && !e.known) add("info", `Unknown critical extension ${e.oid}`, "Clients that don't understand a critical extension must reject the certificate.");
      if (e.bad) add("medium", `${e.name} doesn't parse`, "The extension's contents aren't valid DER for its type.");
    }
    if (ext(c, "CT precertificate poison")) add("info", "Precertificate", "This carries the CT poison extension: it was logged to Certificate Transparency before issuance and isn't usable for TLS. The real certificate has the same serial.");

    // CA and usage
    const kus = (ku && ku.value) || [];
    if (isCA) {
      if (ku && !kus.includes("keyCertSign")) add("medium", "CA without keyCertSign", "basicConstraints says CA, but keyUsage doesn't allow signing certificates. Strict validators won't build a chain through it.");
      if (!ku) add("low", "CA without keyUsage", "RFC 5280 requires keyUsage with keyCertSign on CA certificates.");
      if (bc && !bc.critical) add("low", "basicConstraints isn't critical", "RFC 5280 requires it to be critical in CA certificates.");
      if (dns.length || hostLike) add("high", "CA:TRUE on what looks like a server certificate", `It names ${(dns.length ? dns : cn).slice(0, 3).join(", ")} but can also sign certificates. If its key leaks, the attacker can issue certificates for any name the chain allows, and clients that trust it as a root trust everything it signs.`);
    } else {
      if (kus.includes("keyCertSign")) add("high", "keyCertSign without CA:TRUE", "An end-entity certificate that may sign certificates. Validators should refuse a chain through it, but several have not (CVE-2002-0862 class of bugs).");
      if (!bc && !selfSigned && c.version === 3 && idx > 0) add("medium", "Issuer certificate without basicConstraints", "A certificate further up the chain has to say CA:TRUE; without it, conforming clients won't accept the chain.");
    }
    if (!isCA && !eku && c.version === 3 && !selfSigned) add("info", "No extendedKeyUsage", "Without EKU the key may be used for any purpose, including client authentication and code signing. In Active Directory CS, templates like this are the starting point of ESC2.");
    if (ekus.includes("anyExtendedKeyUsage") && !isCA) add("low", "anyExtendedKeyUsage", "Usable for every purpose. Name only the uses you need.");
    if (ekus.includes("certificate request agent")) add("info", "Certificate request agent EKU", "The holder can request certificates on behalf of other users (enrollment agent; ADCS ESC3 when templates allow it).");
    const upn = sans.filter((x) => x.type === "UPN");
    if (upn.length && (ekus.includes("clientAuth") || ekus.includes("smartcardLogon") || ekus.includes("PKINIT client auth") || !eku)) {
      add("info", `Logs on to Active Directory as ${upn[0].value}`, ext(c, "MS SID security extension") ? "The SID security extension is present, so a domain controller can map the certificate strongly to one account." : "There's no SID security extension. Domain controllers in strong-mapping (full enforcement) mode reject such a certificate unless an explicit mapping exists; in compatibility mode, the UPN alone decides who logs in.");
    }

    // Names
    if (server) {
      if (!dns.length && !ips.length) add("medium", "No DNS names in subjectAltName", cn.length ? `The host name is only in the CN (${cn[0]}). Browsers have ignored the CN since 2017 (Chrome 58), so this fails as "not valid for this name".` : "Nothing says which host this certificate is for.");
      else if (cn.length && !dns.includes(cn[0]) && !ips.includes(cn[0])) add("low", "CN isn't one of the SANs", `CN=${cn[0]} doesn't appear in subjectAltName. The Baseline Requirements require it to; clients look only at the SANs.`);
      for (const d of dns) {
        if (/\*/.test(d) && !/^\*\.[^*]+$/.test(d)) add("medium", `Malformed wildcard ${d}`, "A wildcard must be the whole leftmost label (*.example.com). Partial or inner wildcards match differently in every TLS library.");
        else if (/^\*\.[^.]+$/.test(d)) add("high", `Wildcard over a top-level domain: ${d}`, "Matches every domain under the suffix. No client should accept this.");
      }
      const wild = dns.filter((d) => /^\*\./.test(d));
      if (wild.length) add("info", `Wildcard name${wild.length > 1 ? "s" : ""}: ${wild.slice(0, 3).join(", ")}`, "Any host at that level can present the certificate, so its key tends to be copied to many servers. A compromise of one exposes all of them, and it makes traffic for any matching subdomain easier to impersonate.");
      const internal = dns.filter((d) => !d.includes(".") || INTERNAL_TLD.test(d)).concat(ips.filter(privateIP));
      if (internal.length) add("info", `Internal names: ${internal.slice(0, 4).join(", ")}${internal.length > 4 ? ", …" : ""}`, "Public CAs can't issue for these, so this is from a private CA or self-signed. If the certificate is public, it tells an outsider your internal host names.");
      if (dns.length > 100) add("info", `${dns.length} DNS names`, "A large multi-domain certificate: all those sites share one key, and every name is public in CT logs.");
    }
    if (selfSigned && !isCA) add("info", "Self-signed end-entity certificate", "No CA vouches for it; clients only trust it if it's installed or pinned. Fine for a lab, a warning sign on a public service.");
    return f;
  }

  function analyzeCSR(r) {
    const f = [];
    const add = (sev, title, detail) => f.push({ sev, title, detail });
    checkKey(add, r.key);
    checkSig(add, r, false);
    const san = ext(r, "subjectAltName");
    if (!san) add("low", "No subjectAltName requested", r.subject.get("CN").length ? `Only the CN (${r.subject.get("CN")[0]}) names the host. Public CAs copy it into a SAN; a private CA may not, and then browsers reject the certificate.` : "Nothing in the request names a host.");
    if (r.attrs.some((a) => a.name === "challengePassword")) add("medium", "challengePassword attribute", "A PKCS#9 challenge password is stored in plain text inside the CSR, and CSRs are routinely mailed around and pasted into tickets. If it's a SCEP enrollment secret, treat it as disclosed.");
    const bc = ext(r, "basicConstraints");
    if (bc && bc.value && bc.value.ca) add("medium", "Requests CA:TRUE", "The request asks to become a CA. Make sure that's intended before signing it: the CA decides, but sloppy signing configs copy requested extensions.");
    return f;
  }

  async function analyze(objs, now = Date.now()) {
    const items = objs.map((o, i) => ({ ...o, idx: i, findings: [] }));
    const certs = items.filter((o) => o.kind === "certificate");
    const chain = [];
    const global = [];
    const misordered = [];
    const bundle = certs.length > 1 && certs.every((c) => c.from === "PKCS#7"); // a bag of certificates, not an ordered chain
    const addG = (sev, title, detail) => global.push({ sev, title, detail });
    for (const o of items) {
      if (o.kind === "certificate") o.findings = analyzeCert(o, certs.indexOf(o), certs, now);
      else if (o.kind === "csr") o.findings = analyzeCSR(o);
      else if (o.kind === "key") { const f = []; checkKey((sev, title, detail) => f.push({ sev, title, detail }), o.key); o.findings = f; }
    }
    // Signatures: each certificate against the next one (its presumed issuer), self-signed ones against themselves, CSRs against their own key.
    for (const [i, c] of certs.entries()) {
      const next = certs[i + 1];
      const selfIssued = c.subject.raw === c.issuer.raw;
      const link = { from: i, subject: c.subject.text, issuer: c.issuer.text, status: "", ok: null };
      let by = null;
      if (bundle) by = selfIssued ? c : certs.find((x) => x !== c && x.subject.raw === c.issuer.raw) || null;
      else if (next && next.subject.raw === c.issuer.raw) by = next;
      else if (selfIssued) by = c;
      else {
        const other = certs.find((x) => x !== c && x.subject.raw === c.issuer.raw);
        if (other) { by = other; misordered.push(i + 1); }
      }
      if (!by) {
        link.status = next && !bundle ? "issuer mismatch" : "issuer not provided";
        if (next && !bundle) addG("high", `Broken chain after #${i + 1}`, `#${i + 1} is issued by "${c.issuer.text}", but the next certificate is "${next.subject.text}". The server sends the wrong intermediate.`);
      } else {
        const r = await verify(c, by.key);
        link.ok = r === true ? true : r === false ? false : null;
        link.by = certs.indexOf(by);
        link.status = r === true ? (by === c ? "self-signature verifies" : `signature verifies with #${link.by + 1}`) : r === false ? (by === c ? "self-signature doesn't verify" : `signature doesn't verify with #${link.by + 1}`) : `not checked: ${r}`;
        if (r === false) addG("high", `Signature on #${i + 1} doesn't verify`, by === c ? "The self-signature doesn't match the certificate's own key: it was altered after signing, or it isn't self-signed after all." : `#${link.by + 1} has the right name but not the key that signed #${i + 1}. The CA re-keyed, or the certificate was altered.`);
        if (by !== c) {
          const aki = ext(c, "authorityKeyIdentifier"), ski = ext(by, "subjectKeyIdentifier");
          if (aki && aki.value && ski && ski.value && aki.value !== ski.value) addG("medium", `Key identifiers don't match between #${i + 1} and #${link.by + 1}`, "authorityKeyIdentifier of the child differs from subjectKeyIdentifier of the issuer. Same name, different key: often a renewed CA certificate.");
          if (by.notAfter < c.notAfter && by.notAfter > now) addG("low", `#${link.by + 1} expires before #${i + 1}`, `The issuer expires ${fmt(by.notAfter)}; from then on the chain fails although the leaf is still valid, unless a renewed intermediate is deployed.`);
        }
      }
      chain.push(link);
    }
    if (misordered.length) addG("medium", "Chain out of order", `The issuer of #${misordered.join(", #")} isn't the certificate right after it. TLS 1.2 requires the chain in order from the leaf; browsers cope, some API clients and older libraries don't.`);
    // pathLenConstraint: in an ordered chain, a CA at position j has j - 1 intermediates below it.
    if (!bundle && !misordered.length && chain.every((l) => l.by === undefined || l.by === l.from + 1 || l.by === l.from)) {
      for (const [j, c] of certs.entries()) {
        const bcJ = ext(c, "basicConstraints");
        if (j > 1 && bcJ && bcJ.value && bcJ.value.ca && bcJ.value.pathLen !== null && j - 1 > bcJ.value.pathLen) addG("medium", `pathLenConstraint of #${j + 1} exceeded`, `It allows ${bcJ.value.pathLen} intermediate CA certificate(s) below it, and the chain has ${j - 1}.`);
      }
    }
    if (certs.length > 1) {
      const fps = new Set();
      for (const [i, c] of certs.entries()) { const k = hex(c.der); if (fps.has(k)) addG("low", `#${i + 1} is a duplicate`, "The same certificate appears twice."); fps.add(k); }
      const last = certs[certs.length - 1];
      if (!bundle && last.subject.raw === last.issuer.raw) addG("info", "The chain includes the root", "Clients already have their trusted roots; sending it wastes a few hundred bytes per handshake and can confuse clients that build alternative paths.");
      if (!bundle && certs[0].role !== "end entity" && certs[0].role !== "self-signed") addG("medium", "The first certificate is a CA", "A server chain starts with the leaf certificate. Here the first one is a CA, so the order is wrong or the leaf is missing.");
    }
    for (const r of items.filter((o) => o.kind === "csr")) {
      const v = await verify(r, r.key);
      r.pop = v === true ? "the request's self-signature verifies (proof of possession)" : v === false ? "the request's self-signature does NOT verify" : `not checked: ${v}`;
      if (v === false) r.findings.unshift({ sev: "high", title: "CSR signature doesn't verify", detail: "The request was altered after it was signed, or it's damaged. A CA must reject it." });
    }
    // Fingerprints
    for (const o of items) {
      if (!subtle()) break;
      const spkiDer = o.key.der;
      o.fp = { sha256: hex(await digest("SHA-256", o.der), ":").toUpperCase(), sha1: hex(await digest("SHA-1", o.der), ":").toUpperCase(), spki: btoa(String.fromCharCode(...(await digest("SHA-256", spkiDer)))) };
    }
    for (const o of items) o.findings.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);
    global.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);
    return { items, chain, findings: global };
  }

  return { parse, analyze, verify, der, oid, fmt, duration, X509Error, SEV_ORDER, brLimit };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = X509X;

if (typeof document !== "undefined" && document.getElementById("x509")) {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const input = $("x509-input");
  const status = $("x509-status");
  const out = $("x509-out");
  let gen = 0;
  let timer = 0;

  // ---- examples: generated in the browser with throwaway keys, so their dates are current ----
  const enc = {
    tlv(tag, ...parts) {
      const body = parts.flatMap((p) => Array.from(p));
      const n = body.length;
      const len = n < 128 ? [n] : n < 256 ? [0x81, n] : n < 65536 ? [0x82, n >> 8, n & 255] : [0x83, n >> 16, (n >> 8) & 255, n & 255];
      return Uint8Array.from([tag, ...len, ...body]);
    },
    seq: (...p) => enc.tlv(0x30, ...p),
    set: (...p) => enc.tlv(0x31, ...p),
    int(bytes) { const b = Array.from(bytes); while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b.shift(); return enc.tlv(0x02, b[0] & 0x80 ? [0, ...b] : b); },
    oid(s) {
      const p = s.split(".").map(Number);
      const out = [p[0] * 40 + p[1]];
      for (const x of p.slice(2)) { const t = []; let v = x; do { t.unshift(v & 127); v = Math.floor(v / 128); } while (v); for (let i = 0; i < t.length - 1; i++) t[i] |= 128; out.push(...t); }
      return enc.tlv(0x06, out);
    },
    str: (tag, s) => enc.tlv(tag, new TextEncoder().encode(s)),
    time(t) { const d = new Date(t).toISOString().replace(/[-:T]/g, "").slice(2, 14); return enc.tlv(0x17, new TextEncoder().encode(`${d}Z`)); },
    bits: (b) => enc.tlv(0x03, [0, ...b]),
    oct: (b) => enc.tlv(0x04, b),
    bool: () => enc.tlv(0x01, [0xff]),
    ctx: (n, ...p) => enc.tlv(0xa0 | n, ...p),
    name: (pairs) => enc.seq(...pairs.map(([o, v]) => enc.set(enc.seq(enc.oid(o), enc.str(o === "2.5.4.6" ? 0x13 : 0x0c, v))))),
    ext: (o, critical, value) => enc.seq(enc.oid(o), ...(critical ? [enc.bool()] : []), enc.oct(value)),
  };
  const CN = "2.5.4.3", O = "2.5.4.10", C = "2.5.4.6";

  async function sign(tbs, key, alg) {
    const s = new Uint8Array(await crypto.subtle.sign(alg.name === "ECDSA" ? { name: "ECDSA", hash: alg.hash } : { name: alg.name }, key, tbs));
    if (alg.name !== "ECDSA") return s;
    const h = s.length / 2;
    return enc.seq(enc.int(s.subarray(0, h)), enc.int(s.subarray(h)));
  }

  async function makeCert({ subject, issuer, spki, signer, alg, algOid, from, days, exts, serial }) {
    const sigAlg = enc.seq(enc.oid(algOid), ...(alg.name === "ECDSA" ? [] : [enc.tlv(0x05)]));
    const tbs = enc.seq(enc.ctx(0, enc.int([2])), enc.int(serial || crypto.getRandomValues(new Uint8Array(16))), sigAlg, enc.name(issuer), enc.seq(enc.time(from), enc.time(from + days * 86400000)), enc.name(subject), spki, enc.ctx(3, enc.seq(...exts)));
    return enc.seq(tbs, sigAlg, enc.bits(await sign(tbs, signer, alg)));
  }

  const pem = (der) => { let bin = ""; for (const b of der) bin += String.fromCharCode(b); return `-----BEGIN CERTIFICATE-----\n${btoa(bin).replace(/.{64}/g, "$&\n").replace(/\n$/, "")}\n-----END CERTIFICATE-----\n`; };

  async function example(weak) {
    const now = Date.now();
    const ski = async (spki) => new Uint8Array(await crypto.subtle.digest("SHA-1", spki)).subarray(0, 20);
    if (weak) {
      const alg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" };
      const kp = await crypto.subtle.generateKey({ ...alg, modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]) }, false, ["sign", "verify"]);
      const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
      const name = [[C, "HU"], [O, "Example Corp"], [CN, "intranet.example.corp"]];
      return pem(await makeCert({
        subject: name, issuer: name, spki, signer: kp.privateKey, alg, algOid: "1.2.840.113549.1.1.5", from: now - 400 * 86400000, days: 3650, serial: [0x01],
        exts: [enc.ext("2.5.29.19", true, enc.seq(enc.bool())), enc.ext("2.5.29.15", true, enc.tlv(0x03, [1, 0xa6]))],
      }));
    }
    const alg = { name: "ECDSA", hash: "SHA-384" };
    const gen = (curve) => crypto.subtle.generateKey({ name: "ECDSA", namedCurve: curve }, false, ["sign", "verify"]);
    const [root, inter, leaf] = await Promise.all([gen("P-384"), gen("P-384"), gen("P-256")]);
    const spk = async (k) => new Uint8Array(await crypto.subtle.exportKey("spki", k.publicKey));
    const [rootSpki, interSpki, leafSpki] = await Promise.all([spk(root), spk(inter), spk(leaf)]);
    const rootName = [[C, "HU"], [O, "Example Trust"], [CN, "Example Root X1"]];
    const interName = [[C, "HU"], [O, "Example Trust"], [CN, "Example TLS CA E1"]];
    const aia = (path) => enc.ext("1.3.6.1.5.5.7.1.1", false, enc.seq(enc.seq(enc.oid("1.3.6.1.5.5.7.48.2"), enc.tlv(0x86, new TextEncoder().encode(`http://pki.example.net/${path}.der`)))));
    const interCert = await makeCert({
      subject: interName, issuer: rootName, spki: interSpki, signer: root.privateKey, alg, algOid: "1.2.840.10045.4.3.3", from: now - 200 * 86400000, days: 1826,
      exts: [enc.ext("2.5.29.19", true, enc.seq(enc.bool(), enc.int([0]))), enc.ext("2.5.29.15", true, enc.tlv(0x03, [1, 0x06])), enc.ext("2.5.29.37", false, enc.seq(enc.oid("1.3.6.1.5.5.7.3.1"), enc.oid("1.3.6.1.5.5.7.3.2"))),
        enc.ext("2.5.29.14", false, enc.oct(await ski(interSpki))), enc.ext("2.5.29.35", false, enc.seq(enc.tlv(0x80, await ski(rootSpki)))), aia("root-x1")],
    });
    const leafCert = await makeCert({
      subject: [[CN, "www.example.org"]], issuer: interName, spki: leafSpki, signer: inter.privateKey, alg, algOid: "1.2.840.10045.4.3.3", from: now - 3 * 86400000, days: 90,
      exts: [enc.ext("2.5.29.17", false, enc.seq(enc.tlv(0x82, new TextEncoder().encode("www.example.org")), enc.tlv(0x82, new TextEncoder().encode("example.org")))),
        enc.ext("2.5.29.15", true, enc.tlv(0x03, [7, 0x80])), enc.ext("2.5.29.37", false, enc.seq(enc.oid("1.3.6.1.5.5.7.3.1"))), enc.ext("2.5.29.19", true, enc.seq()),
        enc.ext("2.5.29.14", false, enc.oct(await ski(leafSpki))), enc.ext("2.5.29.35", false, enc.seq(enc.tlv(0x80, await ski(interSpki)))), aia("tls-ca-e1"),
        enc.ext("2.5.29.32", false, enc.seq(enc.seq(enc.oid("2.23.140.1.2.1"))))],
    });
    return pem(leafCert) + pem(interCert);
  }

  function finding({ sev, title, detail }) {
    return el("li", { className: "finding" },
      el("span", { className: `sev sev--${sev === "info" ? "none" : sev}`, textContent: sev }),
      el("div", {}, el("b", { textContent: title }), el("p", { textContent: detail })));
  }
  const rows = (pairs) => pairs.filter(([, v]) => v !== null && v !== undefined && v !== "").flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: String(v) })]);
  const when = (t, now) => `${X509X.fmt(t)} · ${t > now ? "in " : ""}${X509X.duration(t - now)}${t > now ? "" : " ago"}`;

  function title(o, n) {
    if (o.kind === "csr") return `#${n} certificate request`;
    if (o.kind === "key") return `#${n} public key`;
    return `#${n} ${o.role}`;
  }

  async function render(src) {
    const my = ++gen;
    let objs, r;
    const now = Date.now();
    try {
      objs = X509X.parse(src === undefined ? input.value : src);
      if (!objs.length) { out.hidden = true; status.textContent = ""; input.removeAttribute("aria-invalid"); return; }
      r = await X509X.analyze(objs, now);
      if (my !== gen) return;
    } catch (e) {
      if (my !== gen) return;
      if (!(e instanceof X509X.X509Error)) throw e;
      out.hidden = true;
      status.textContent = e.message;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    input.removeAttribute("aria-invalid");
    status.textContent = "";
    out.hidden = false;
    const kinds = r.items.reduce((m, o) => ((m[o.kind] = (m[o.kind] || 0) + 1), m), {});
    $("x509-summary").textContent = [kinds.certificate && `${kinds.certificate} certificate${kinds.certificate > 1 ? "s" : ""}`, kinds.csr && `${kinds.csr} CSR`, kinds.key && `${kinds.key} public key`, objs[0].pem && `from ${objs[0].pem}`].filter(Boolean).join(" · ");

    const all = [...r.findings.map((f) => ({ ...f, title: `chain: ${f.title}` })), ...r.items.flatMap((o) => o.findings.map((f) => ({ ...f, title: r.items.length > 1 ? `#${o.idx + 1}: ${f.title}` : f.title })))];
    all.sort((a, b) => X509X.SEV_ORDER[a.sev] - X509X.SEV_ORDER[b.sev]);
    $("x509-findings").replaceChildren(...(all.length ? all.map(finding) : [finding({ sev: "info", title: "Nothing flagged", detail: "The parameters look sound. That's not a trust decision: only a client with its trust store can say whether this chains to a root it accepts." })]));

    $("x509-chain-block").hidden = r.chain.length < 2;
    $("x509-chain").replaceChildren(...r.chain.map((l) => el("tr", {},
      el("td", { textContent: `#${l.from + 1}` }),
      el("td", { textContent: l.subject || "(empty)" }),
      el("td", { textContent: l.issuer || "(empty)" }),
      el("td", { className: l.ok === true ? "hdrs-ok" : l.ok === false ? "hdrs-bad" : "hdrs-info", textContent: l.status }))));

    $("x509-details").replaceChildren(...r.items.map((o) => {
      const ex = o.exts || [];
      const pairs = o.kind === "key"
        ? [["Key", [o.key.type, o.key.detail].filter(Boolean).join(", ")]]
        : [
          ["Subject", o.subject.text || "(empty)"],
          ...(o.kind === "certificate" ? [["Issuer", o.issuer.text || "(empty)"], ["Serial", o.serial], ["Not before", when(o.notBefore, now)], ["Not after", when(o.notAfter, now)], ["Lifetime", X509X.duration(o.notAfter - o.notBefore)]] : []),
          ["Version", `v${o.version}`],
          ["Key", [o.key.type, o.key.detail].filter(Boolean).join(", ")],
          ["Signature", o.sig.name],
          ...(o.kind === "csr" ? [["Self-signature", o.pop], ["Attributes", o.attrs.map((a) => a.name).join(", ")]] : []),
          ...ex.map((e) => [`${e.name}${e.critical ? " (critical)" : ""}`, e.text]),
        ];
      if (o.fp) pairs.push(["SHA-256", o.fp.sha256], ["SHA-1", o.fp.sha1], ["SPKI pin", `sha256/${o.fp.spki}`]);
      return el("section", { className: "tool-block" }, el("h2", { className: "tool-title", textContent: title(o, o.idx + 1) }), el("dl", { className: "dossier" }, ...rows(pairs)));
    }));
  }

  const later = () => { clearTimeout(timer); timer = setTimeout(() => render(), 150); };
  input.addEventListener("input", later);
  $("x509-file").addEventListener("change", async (ev) => {
    const file = ev.target.files && ev.target.files[0];
    ev.target.value = "";
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) { status.textContent = "The file is larger than 2 MiB, too large for certificates."; return; }
    const bytes = new Uint8Array(await file.arrayBuffer());
    input.value = "";
    await render(bytes);
    if (!out.hidden) status.textContent = `Loaded ${file.name} (${bytes.length} bytes).`;
  });
  const ex = async (weak) => {
    status.textContent = "Generating example keys…";
    try { input.value = await example(weak); } catch { status.textContent = "This browser couldn't generate the example keys."; return; }
    render();
  };
  $("x509-example").addEventListener("click", () => ex(false));
  $("x509-example-weak").addEventListener("click", () => ex(true));
  $("x509-clear").addEventListener("click", () => { input.value = ""; render(); input.focus(); });
}
