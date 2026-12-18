// SBOM viewer and diff. Reads CycloneDX JSON (1.2–1.7) and SPDX 2.2/2.3 JSON into one component
// model: name, version, purl, ecosystem, licences, and direct vs. transitive where the dependency
// graph allows. Checks the NTIA minimum elements, and compares two SBOMs: added, removed and
// upgraded/downgraded components and licence changes. It doesn't look up vulnerabilities (that would
// need the network). The files count as untrusted input: everything is rendered with textContent, and
// nothing is fetched, sent anywhere or stored.

const SBOM = (() => {
  const MAX_BYTES = 128 * 1024 * 1024;
  const MAX_COMPONENTS = 200000;
  class SbomError extends Error {}

  const str = (v) => (typeof v === "string" ? v : typeof v === "number" ? String(v) : "");
  const obj = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : {});
  const arr = (v) => (Array.isArray(v) ? v : []);

  // purl: pkg:type/namespace/name@version?qualifiers#subpath
  function purl(p) {
    p = str(p);
    const m = /^pkg:([a-zA-Z.+-][a-zA-Z0-9.+-]*)\/(.+)$/.exec(p);
    if (!m) return null;
    let rest = m[2].replace(/#.*$/, "");
    const q = rest.indexOf("?");
    if (q !== -1) rest = rest.slice(0, q);
    const at = rest.lastIndexOf("@");
    const version = at > 0 ? rest.slice(at + 1) : "";
    const path = (at > 0 ? rest.slice(0, at) : rest).replace(/^\/+|\/+$/g, "");
    let dec = path;
    try { dec = decodeURIComponent(path); } catch { /* keep */ }
    try { if (version) decodeURIComponent(version); } catch { /* keep */ }
    const type = m[1].toLowerCase();
    // Names are case-insensitive in these ecosystems (purl spec); elsewhere case is kept.
    const fold = ["npm", "pypi", "github", "bitbucket", "composer", "deb", "apk", "rpm", "nuget", "gem", "hex"].includes(type);
    return { type, path: dec, version: (() => { try { return decodeURIComponent(version); } catch { return version; } })(), key: `pkg:${type}/${fold ? dec.toLowerCase() : dec}` };
  }

  // Rough licence classes for triage, not legal advice.
  const LIC = [
    [/^(AGPL|SSPL)/i, "network copyleft"],
    [/^(GPL|EUPL|OSL|RPL|Sleepycat|CC-BY-SA|CC-BY-NC)/i, "copyleft"],
    [/^(LGPL|MPL|EPL|CDDL|CPL|CECILL-C|Ms-RL|APSL)/i, "weak copyleft"],
    [/^(MIT|X11|BSD|0BSD|Apache|ISC|Zlib|Unlicense|CC0|BSL-1\.0|Python|PSF|PostgreSQL|WTFPL|Artistic|Ruby|OpenSSL|NCSA|curl|Unicode|BlueOak|MIT-0|UPL|W3C|HPND|libpng|JSON|CC-BY-[0-9]|ImageMagick|scancode-public-domain|scancode-w3c|scancode-google-patent-license)/i, "permissive"],
  ];
  const RANK = { "network copyleft": 0, copyleft: 1, "weak copyleft": 2, "other": 3, unknown: 4, permissive: 5 };
  // A licence list applies as a whole (AND): the most restrictive entry counts. In an SPDX expression,
  // OR means the user may choose, so the least restrictive alternative counts; AND binds tighter than OR.
  const classOf = (id) => { const hit = LIC.find(([re]) => re.test(id.replace(/^LicenseRef-/i, ""))); return hit ? hit[1] : "other"; };
  const strictest = (cs) => cs.filter(Boolean).reduce((a, c) => (a === null || RANK[c] < RANK[a] ? c : a), null);
  const loosest = (cs) => cs.filter(Boolean).reduce((a, c) => (a === null || RANK[c] > RANK[a] ? c : a), null);
  function exprClass(expr) {
    const toks = expr.match(/\(|\)|[^\s()]+/g) || [];
    let i = 0;
    const factor = () => {
      if (toks[i] === "(") { i++; const v = orExpr(); if (toks[i] === ")") i++; return v; }
      const id = toks[i++] || "";
      if (/^WITH$/i.test(toks[i] || "")) i += 2; // classified by the licence; the exception is ignored
      // The DCO (Developer Certificate of Origin) is a contribution sign-off, not a licence; ScanCode reports it anyway.
      return /^(NOASSERTION|NONE)$/i.test(id) || /^LicenseRef-scancode-dco/i.test(id) || !id ? null : classOf(id);
    };
    const andExpr = () => { const v = [factor()]; while (/^AND$/i.test(toks[i] || "")) { i++; v.push(factor()); } return strictest(v); };
    const orExpr = () => { const v = [andExpr()]; while (/^OR$/i.test(toks[i] || "")) { i++; v.push(andExpr()); } return loosest(v); };
    let r = null;
    try { r = orExpr(); } catch { r = null; }
    return r;
  }
  function licClass(ids) {
    return strictest(ids.map(exprClass).filter(Boolean)) || "unknown";
  }

  function finish(meta, comps, edges, roots) {
    // Direct dependencies: what the root(s) depend on. Container and directory scans put grouping nodes
    // (OS, application binaries, lock files) between the root and the packages; look through those.
    const byRef = new Map(comps.map((c) => [c.ref, c]));
    const graph = edges.size > 0;
    let direct = new Set();
    if (graph && roots.length) {
      for (const r of roots) for (const d of edges.get(r) || []) direct.add(d);
      const grouping = (ref) => { const c = byRef.get(ref); return !c || (!c.purl && /^(application|operating-system|container|file|platform|device|firmware)$/.test(c.kind)); };
      if (direct.size && [...direct].every(grouping)) {
        const next = new Set();
        for (const g of direct) for (const d of edges.get(g) || []) next.add(d);
        if (next.size) direct = next;
      }
      const reach = new Set();
      const stack = [...roots];
      while (stack.length) { const x = stack.pop(); for (const d of edges.get(x) || []) if (!reach.has(d)) { reach.add(d); stack.push(d); } }
      for (const c of comps) c.direct = direct.has(c.ref) ? true : reach.has(c.ref) ? false : null;
    }
    // Grouping nodes without a purl (the OS, an application binary, a lock file) aren't packages.
    const lib = comps.filter((c) => c.purl || !/^(application|operating-system|container|file|platform|device|firmware)$/.test(c.kind));
    for (const c of comps) c.lic = licClass(c.licenses);
    return { ...meta, components: comps, packages: lib, graph, roots };
  }

  function cyclonedx(d) {
    const md = obj(d.metadata);
    const root = obj(md.component);
    const comps = [];
    const walk = (list, depth) => {
      for (const c0 of arr(list)) {
        if (comps.length >= MAX_COMPONENTS || depth > 50) return;
        const c = obj(c0);
        const p = purl(c.purl);
        const lic = arr(c.licenses).map((l) => { l = obj(l); return str(l.expression) || str(obj(l.license).id) || str(obj(l.license).name); }).filter(Boolean);
        comps.push({
          ref: str(c["bom-ref"]) || `#${comps.length}`, kind: str(c.type), name: c.group ? `${str(c.group)}/${str(c.name)}` : str(c.name),
          version: str(c.version), purl: str(c.purl), eco: p ? p.type : "", key: p ? p.key : `name:${(c.group ? `${str(c.group)}/` : "") + str(c.name).toLowerCase()}`,
          licenses: lic, scope: str(c.scope), supplier: str(obj(c.supplier).name) || str(c.publisher) || str(c.author) || str(obj(c.manufacturer).name),
          hashes: arr(c.hashes).length, cpe: str(c.cpe),
        });
        walk(c.components, depth + 1);
      }
    };
    walk(d.components, 0);
    const edges = new Map();
    for (const x of arr(d.dependencies)) { const e = obj(x); if (e.ref) edges.set(str(e.ref), arr(e.dependsOn).map(str)); }
    const tools = arr(obj(md.tools).components).concat(Array.isArray(md.tools) ? md.tools : []).map((t) => [str(obj(t).vendor) || str(obj(t).group), str(obj(t).name), str(obj(t).version)].filter(Boolean).join(" ")).filter(Boolean);
    return finish({
      format: `CycloneDX ${str(d.specVersion) || "(no specVersion)"}`, subject: [str(root.group), str(root.name)].filter(Boolean).join("/") + (root.version ? ` ${str(root.version)}` : ""),
      timestamp: str(md.timestamp), tools, authors: [...arr(md.authors).map((a) => str(obj(a).name)), str(obj(md.manufacturer).name), str(obj(md.supplier).name)].filter(Boolean),
      lifecycle: arr(md.lifecycles).map((l) => str(obj(l).phase) || str(obj(l).name)).filter(Boolean).join(", "),
      serial: str(d.serialNumber),
    }, comps, edges, root["bom-ref"] ? [str(root["bom-ref"])] : []);
  }

  const REVERSE = /^(DEPENDENCY_OF|DEV_DEPENDENCY_OF|BUILD_DEPENDENCY_OF|OPTIONAL_DEPENDENCY_OF|PROVIDED_DEPENDENCY_OF|TEST_DEPENDENCY_OF|RUNTIME_DEPENDENCY_OF|CONTAINED_BY)$/;
  const FORWARD = /^(DEPENDS_ON|CONTAINS|HAS_PREREQUISITE)$/;
  function spdx(d) {
    const ci = obj(d.creationInfo);
    const pkgs = arr(d.packages).slice(0, MAX_COMPONENTS).map(obj);
    const rels = arr(d.relationships).map(obj);
    const roots = new Set(arr(d.documentDescribes).map(str));
    for (const r of rels) if (r.relationshipType === "DESCRIBES" && r.spdxElementId === "SPDXRef-DOCUMENT") roots.add(str(r.relatedSpdxElement));
    for (const r of rels) if (r.relationshipType === "DESCRIBED_BY" && r.relatedSpdxElement === "SPDXRef-DOCUMENT") roots.add(str(r.spdxElementId));
    const edges = new Map();
    const link = (a, b) => { if (!edges.has(a)) edges.set(a, []); edges.get(a).push(b); };
    for (const r of rels) {
      const t = str(r.relationshipType);
      if (FORWARD.test(t)) link(str(r.spdxElementId), str(r.relatedSpdxElement));
      else if (REVERSE.test(t)) link(str(r.relatedSpdxElement), str(r.spdxElementId));
    }
    const isRoot = (p) => roots.has(str(p.SPDXID));
    const rootPkgs = pkgs.filter(isRoot);
    const comps = pkgs.filter((p) => !isRoot(p)).map((p, i) => {
      const pu = arr(p.externalRefs).map(obj).find((r) => r.referenceType === "purl");
      const cpe = arr(p.externalRefs).map(obj).find((r) => /^cpe/.test(str(r.referenceType)));
      const pp = purl(pu && pu.referenceLocator);
      const lic = [p.licenseConcluded, p.licenseDeclared].map(str).filter((x) => x && !/^(NOASSERTION|NONE)$/.test(x));
      return {
        ref: str(p.SPDXID) || `#${i}`, kind: str(p.primaryPackagePurpose).toLowerCase().replace(/_/g, "-"), name: str(p.name), version: str(p.versionInfo),
        purl: pp ? str(pu.referenceLocator) : "", eco: pp ? pp.type : "", key: pp ? pp.key : `name:${str(p.name).toLowerCase()}`,
        licenses: lic.length ? [lic[0]] : [], scope: "", supplier: str(p.supplier).replace(/^(Organization|Person):\s*/, "").replace(/^NOASSERTION$/, ""),
        hashes: arr(p.checksums).length, cpe: cpe ? str(cpe.referenceLocator) : "",
      };
    });
    return finish({
      format: str(d.spdxVersion), subject: rootPkgs.map((p) => `${str(p.name)}${p.versionInfo ? ` ${str(p.versionInfo)}` : ""}`).join(", ") || str(d.name),
      timestamp: str(ci.created), tools: arr(ci.creators).map(str).filter((c) => c.startsWith("Tool:")).map((c) => c.replace(/^Tool:\s*/, "")),
      authors: arr(ci.creators).map(str).filter((c) => !c.startsWith("Tool:")).map((c) => c.replace(/^(Organization|Person):\s*/, "")), serial: str(d.documentNamespace),
      lifecycle: "",
    }, comps, edges, [...roots]);
  }

  function parse(text, name = "the file") {
    const t = String(text).trimStart();
    if (t.startsWith("<")) throw new SbomError(`${name} looks like XML. Only JSON is read here; convert it with cyclonedx-cli convert --output-format json.`);
    if (/^SPDXVersion:/m.test(t.slice(0, 2000))) throw new SbomError(`${name} is SPDX tag-value. Convert it to JSON first, e.g. with the SPDX tools-python CLI (pyspdxtools -i in.spdx -o out.spdx.json).`);
    let d;
    try { d = JSON.parse(t); } catch (e) { throw new SbomError(`${name} isn't valid JSON: ${e.message}`); }
    d = obj(d);
    if (d.bomFormat === "CycloneDX") return cyclonedx(d);
    if (/^SPDX-2\./.test(str(d.spdxVersion))) return spdx(d);
    if (JSON.stringify(d["@context"] || "").includes("spdx.org/rdf/3")) throw new SbomError(`${name} is SPDX 3.0 (JSON-LD). Only SPDX 2.2/2.3 and CycloneDX JSON are read here so far.`);
    throw new SbomError(`${name} isn't a CycloneDX or SPDX 2.x JSON document (no bomFormat or spdxVersion).`);
  }

  // Minimum elements: NTIA (2021) and CISA's 2026 update, which added component hash, licence, the
  // generating tool and the generation context, and renamed supplier to component producer.
  function quality(s) {
    const n = s.packages.length;
    const pct = (k) => (n ? Math.round((s.packages.filter(k).length / n) * 100) : 0);
    const f = [];
    const add = (severity, title, detail) => f.push({ severity, title, detail });
    if (!n) add("high", "No components", "The SBOM lists nothing. Either the generator found no package manifests (wrong directory, a stripped binary) or it failed.");
    const ver = pct((c) => c.version), id = pct((c) => c.purl || c.cpe), sup = pct((c) => c.supplier), lic = pct((c) => c.licenses.length), hash = pct((c) => c.hashes);
    if (n && ver < 100) add(ver < 90 ? "medium" : "low", `${100 - ver}% of components have no version`, "Without a version, a scanner can't tell whether a known vulnerability applies.");
    // Manifest-based exports (GitHub's dependency graph without a lock file) list ranges such as ^1.2.0.
    const ranges = s.packages.filter((c) => /^[\^~<>=*]|\s-\s|\|\||^(latest|\*|x)$|\.[x*](\.|$)/i.test(c.version)).length;
    if (ranges) add(ranges / n > 0.1 ? "medium" : "low", `${ranges} component${ranges === 1 ? "" : "s"} with a version range instead of a version`, "Values such as ^1.2.0 come from a manifest, not a lock file: they say what may be installed, not what is. A scanner can't match a range against advisories reliably. Generate the SBOM from the lock file or the built artifact.");
    if (n && id < 100) add(id < 90 ? "medium" : "low", `${100 - id}% of components have no purl or CPE`, "Vulnerability databases match on package URLs (purl) and CPEs. A component known only by name is matched by guesswork, or not at all.");
    if (!s.graph) add("medium", "No dependency graph", "Without relationships you can't tell direct from transitive dependencies, or answer 'how did this get in?'.");
    else if (!s.roots.length) add("low", "No root component", "The graph has edges but the SBOM doesn't say what it describes, so direct dependencies can't be identified.");
    if (!s.timestamp) add("low", "No timestamp", "When the SBOM was made is a minimum element.");
    if (!s.tools.length) add("low", "No generating tool", "The tool name is a minimum element since CISA 2026: two tools produce different SBOMs for the same software, so a consumer needs to know which one made this.");
    if (!s.authors.length) add("info", "No SBOM author", "Who produced the SBOM (a person or organisation, not the tool) is a minimum element. Most generators leave it empty unless told.");
    if (s.format.startsWith("CycloneDX") && !s.lifecycle) add("info", "No generation context", "CISA 2026 asks at which lifecycle stage the SBOM was made (metadata.lifecycles in CycloneDX 1.5+: pre-build, build, post-build…). A source scan and an image scan of the same release differ.");
    if (n && lic < 100) add(lic < 80 ? "low" : "info", `${100 - lic}% of components have no licence`, "The licence is a minimum element since CISA 2026. How much a generator finds depends on the ecosystem; Go modules and binaries often have none.");
    if (n && hash < 100) add(hash < 50 ? "low" : "info", `${100 - hash}% of components have no hash`, "Component hashes are a minimum element since CISA 2026. They let a consumer check the SBOM describes the bytes they received.");
    if (n && sup < 50) add("info", `${sup}% of components name a producer`, "The component producer (formerly 'supplier') is a minimum element, but generators rarely know it for open-source packages.");
    const dup = new Map();
    for (const c of s.packages) { if (!dup.has(c.key)) dup.set(c.key, new Set()); dup.get(c.key).add(c.version); }
    const multi = [...dup.entries()].filter(([, v]) => v.size > 1);
    if (multi.length) add("info", `${multi.length} package${multi.length === 1 ? "" : "s"} in more than one version`, `${multi.slice(0, 5).map(([k, v]) => `${k.replace(/^(pkg:[^/]+\/|name:)/, "")} (${[...v].join(", ")})`).join("; ")}${multi.length > 5 ? "; …" : ""}. Normal in npm; elsewhere often a sign of duplicated vendored code.`);
    const strong = s.packages.filter((c) => c.lic === "network copyleft" || c.lic === "copyleft");
    if (strong.length) add("info", `${strong.length} component${strong.length === 1 ? "" : "s"} under a copyleft licence`, `${strong.slice(0, 6).map((c) => `${c.name} (${c.licenses.join(", ")})`).join("; ")}${strong.length > 6 ? "; …" : ""}. Whether that matters depends on how you distribute the software; ask whoever owns licence compliance.`);
    return f;
  }

  function cmpVersion(a, b) {
    const pa = String(a).replace(/^v/, "").split(/[.\-+~_:]/), pb = String(b).replace(/^v/, "").split(/[.\-+~_:]/);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      let x = pa[i] ?? "", y = pb[i] ?? "";
      if (x === "" && /^\d+$/.test(y)) x = "0";
      if (y === "" && /^\d+$/.test(x)) y = "0";
      if (x === y) continue;
      const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
      if (nx && ny) return Number(x) - Number(y) || (x.length - y.length);
      if (x === "") return /^(alpha|beta|rc|pre|dev)/i.test(y) ? 1 : -1;
      if (y === "") return /^(alpha|beta|rc|pre|dev)/i.test(x) ? -1 : 1;
      if (nx !== ny) return nx ? 1 : -1;
      return x < y ? -1 : 1;
    }
    return 0;
  }

  function diff(a, b) {
    const group = (s) => {
      const m = new Map();
      for (const c of s.packages) { if (!m.has(c.key)) m.set(c.key, []); m.get(c.key).push(c); }
      return m;
    };
    const A = group(a), B = group(b);
    const out = { added: [], removed: [], changed: [], license: [], same: 0 };
    for (const [k, list] of B) if (!A.has(k)) out.added.push(...list);
    for (const [k, list] of A) if (!B.has(k)) out.removed.push(...list);
    for (const [k, la] of A) {
      const lb = B.get(k);
      if (!lb) continue;
      const va = [...new Set(la.map((c) => c.version))].sort(cmpVersion), vb = [...new Set(lb.map((c) => c.version))].sort(cmpVersion);
      if (va.join("\u0000") !== vb.join("\u0000")) {
        const from = va[va.length - 1], to = vb[vb.length - 1];
        out.changed.push({ key: k, name: lb[0].name, eco: lb[0].eco, from: va.join(", "), to: vb.join(", "), dir: cmpVersion(to, from) > 0 ? "upgrade" : cmpVersion(to, from) < 0 ? "downgrade" : "changed", direct: lb.some((c) => c.direct) || la.some((c) => c.direct) });
      } else out.same++;
      const la1 = [...new Set(la.flatMap((c) => c.licenses))].sort().join(" | "), lb1 = [...new Set(lb.flatMap((c) => c.licenses))].sort().join(" | ");
      if (la1 !== lb1 && la1 && lb1) out.license.push({ key: k, name: lb[0].name, from: la1, to: lb1, fromClass: la[0].lic, toClass: lb[0].lic });
    }
    const byName = (x, y) => x.name.localeCompare(y.name);
    out.added.sort(byName); out.removed.sort(byName); out.changed.sort(byName); out.license.sort(byName);
    return out;
  }

  return { parse, quality, diff, purl, licClass, cmpVersion, MAX_BYTES, SbomError };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = SBOM;

if (typeof document !== "undefined" && document.getElementById("sbom")) {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const PAGE = 300;
  let A = null, B = null, shown = PAGE, timer = 0;
  const status = $("sbom-status");

  const findingList = (list) => list.map((f) => el("li", { className: "finding" },
    el("span", { className: `sev sev--${f.severity === "info" ? "none" : f.severity}`, textContent: f.severity }),
    el("div", {}, el("b", { textContent: f.title }), el("p", { textContent: f.detail }))));
  const dep = (c) => (c.direct === true ? "direct" : c.direct === false ? "transitive" : "—");
  const table = (cls, head, rows) => el("div", { className: "scope-table-wrap" }, el("table", { className: `data-table ${cls}` },
    el("thead", {}, el("tr", {}, ...head.map((h) => el("th", { scope: "col", textContent: h })))),
    el("tbody", {}, ...rows.map((r) => el("tr", {}, ...r.map((v) => el("td", { textContent: v })))))));

  function fill(sel, values, label) {
    const cur = sel.value;
    sel.replaceChildren(el("option", { value: "", textContent: label }), ...values.map(([v, n]) => el("option", { value: v, textContent: `${v} (${n})` })));
    if (values.some(([v]) => v === cur)) sel.value = cur;
  }
  const count = (list, key) => { const m = new Map(); for (const c of list) { const k = key(c); m.set(k, (m.get(k) || 0) + 1); } return [...m.entries()].sort((a, b) => b[1] - a[1]); };

  function renderList() {
    const q = $("sbom-f-text").value.trim().toLowerCase();
    const eco = $("sbom-f-eco").value, lic = $("sbom-f-lic").value, d = $("sbom-f-dep").value;
    const list = A.packages.filter((c) => (!q || c.name.toLowerCase().includes(q) || c.purl.toLowerCase().includes(q) || c.licenses.join(" ").toLowerCase().includes(q)) &&
      (!eco || (c.eco || "(no purl)") === eco) && (!lic || c.lic === lic) && (!d || dep(c) === d)).sort((x, y) => x.name.localeCompare(y.name));
    $("sbom-count").textContent = `${list.length.toLocaleString("en-US")} of ${A.packages.length.toLocaleString("en-US")} components`;
    $("sbom-rows").replaceChildren(...list.slice(0, shown).map((c) => el("tr", { title: c.purl || "" },
      el("td", { textContent: c.name || "(no name)" }), el("td", { textContent: c.version || "—" }), el("td", { textContent: c.eco || "—" }),
      el("td", { textContent: c.licenses.join(", ") || "—" }), el("td", { textContent: c.lic }), el("td", { textContent: dep(c) }))));
    $("sbom-more").hidden = list.length <= shown;
  }

  function renderA() {
    $("sbom-out").hidden = false;
    $("sbom-summary").textContent = [A.format, A.subject || null, `${A.packages.length.toLocaleString("en-US")} components`, A.graph ? `${A.packages.filter((c) => c.direct).length} direct` : "no dependency graph", A.timestamp ? `made ${A.timestamp.slice(0, 10)}` : null, A.tools.length ? `by ${A.tools.slice(0, 2).join(", ")}` : null].filter(Boolean).join(" · ");
    $("sbom-quality").replaceChildren(...findingList(SBOM.quality(A)));
    fill($("sbom-f-eco"), count(A.packages, (c) => c.eco || "(no purl)"), "all ecosystems");
    fill($("sbom-f-lic"), count(A.packages, (c) => c.lic), "all licence classes");
    $("sbom-f-dep").disabled = !A.graph;
    shown = PAGE;
    renderList();
  }

  function renderDiff() {
    if (!A || !B) { $("sbom-diff").hidden = true; return; }
    const d = SBOM.diff(A, B);
    $("sbom-diff").hidden = false;
    const up = d.changed.filter((x) => x.dir === "upgrade").length, down = d.changed.filter((x) => x.dir === "downgrade").length;
    $("sbom-diff-summary").textContent = [`${d.added.length} added`, `${d.removed.length} removed`, `${up} upgraded`, down ? `${down} downgraded` : null, d.changed.length - up - down ? `${d.changed.length - up - down} other version changes` : null, `${d.license.length} licence change${d.license.length === 1 ? "" : "s"}`, `${d.same} unchanged`].filter(Boolean).join(" · ");
    const notes = [];
    if (down) notes.push({ severity: "medium", title: `${down} downgrade${down === 1 ? "" : "s"}`, detail: "A newer build with older dependencies is unusual: a lock file reverted, a merge gone wrong, or a pinned version reintroducing a fixed vulnerability." });
    const newCopyleft = d.added.filter((c) => /copyleft/.test(c.lic)).concat(d.license.filter((x) => /copyleft/.test(x.toClass) && !/copyleft/.test(x.fromClass)).map((x) => ({ name: x.name })));
    if (newCopyleft.length) notes.push({ severity: "low", title: `${newCopyleft.length} new copyleft component${newCopyleft.length === 1 ? "" : "s"} or licence change${newCopyleft.length === 1 ? "" : "s"}`, detail: newCopyleft.slice(0, 6).map((c) => c.name).join(", ") });
    const newDirect = d.added.filter((c) => c.direct);
    if (newDirect.length) notes.push({ severity: "info", title: `${newDirect.length} new direct dependenc${newDirect.length === 1 ? "y" : "ies"}`, detail: `${newDirect.slice(0, 8).map((c) => c.name).join(", ")}${newDirect.length > 8 ? ", …" : ""}. Each one is a new supplier someone chose; worth a look in review.` });
    $("sbom-diff-notes").replaceChildren(...findingList(notes));
    const parts = [];
    const sec = (title, node) => parts.push(el("details", { className: "har-doc", open: true }, el("summary", { textContent: title }), node));
    if (d.changed.length) sec(`version changes (${d.changed.length})`, table("sbom-table", ["component", "from", "to", "", "dep."], d.changed.slice(0, 2000).map((x) => [x.name, x.from || "—", x.to || "—", x.dir, x.direct ? "direct" : ""])));
    if (d.added.length) sec(`added (${d.added.length})`, table("sbom-table", ["component", "version", "ecosystem", "licence", "dep."], d.added.slice(0, 2000).map((c) => [c.name, c.version || "—", c.eco || "—", c.licenses.join(", ") || "—", dep(c)])));
    if (d.removed.length) sec(`removed (${d.removed.length})`, table("sbom-table", ["component", "version", "ecosystem", "licence", "dep."], d.removed.slice(0, 2000).map((c) => [c.name, c.version || "—", c.eco || "—", c.licenses.join(", ") || "—", dep(c)])));
    if (d.license.length) sec(`licence changes (${d.license.length})`, table("sbom-table", ["component", "from", "to"], d.license.map((x) => [x.name, x.from, x.to])));
    $("sbom-diff-body").replaceChildren(...parts);
  }

  async function read(input, which) {
    const f = input.files[0];
    if (!f) return;
    status.textContent = "";
    try {
      if (f.size > SBOM.MAX_BYTES) throw new SBOM.SbomError(`${f.name} is ${Math.round(f.size / 1048576)} MiB; the limit is ${SBOM.MAX_BYTES / 1048576} MiB.`);
      const s = SBOM.parse(await f.text(), f.name);
      if (which === "a") { A = s; renderA(); } else { B = s; }
      if (which === "b" && !A) status.textContent = "Load the older SBOM first, then the newer one to compare.";
      renderDiff();
    } catch (e) {
      if (!(e instanceof SBOM.SbomError)) throw e;
      status.textContent = e.message;
    }
  }
  $("sbom-file-a").addEventListener("change", () => read($("sbom-file-a"), "a"));
  $("sbom-file-b").addEventListener("change", () => read($("sbom-file-b"), "b"));
  for (const id of ["sbom-f-eco", "sbom-f-lic", "sbom-f-dep"]) $(id).addEventListener("change", () => { shown = PAGE; renderList(); });
  $("sbom-f-text").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { shown = PAGE; renderList(); }, 200); });
  $("sbom-more").addEventListener("click", () => { shown += PAGE; renderList(); });

  // Example: the same small Python service before and after a dependency update, in CycloneDX.
  $("sbom-example").addEventListener("click", () => {
    const c = (name, version, lic, ref) => ({ type: "library", "bom-ref": ref || `pkg:pypi/${name}@${version}`, name, version, purl: `pkg:pypi/${name}@${version}`, licenses: lic ? [{ license: { id: lic } }] : [] });
    const bom = (ver, list, deps) => ({ bomFormat: "CycloneDX", specVersion: "1.6", version: 1, metadata: { timestamp: ver === 1 ? "2026-09-01T10:00:00Z" : "2026-12-01T10:00:00Z", tools: { components: [{ type: "application", name: "example-generator", version: "1.0" }] }, component: { type: "application", "bom-ref": "app", name: "invoice-service", version: ver === 1 ? "2.3.0" : "2.4.0" } }, components: list, dependencies: deps });
    const v1 = [c("django", "4.2.16", "BSD-3-Clause"), c("asgiref", "3.8.1", "BSD-3-Clause"), c("sqlparse", "0.5.1", "BSD-3-Clause"), c("requests", "2.32.3", "Apache-2.0"), c("urllib3", "2.2.3", "MIT"), c("certifi", "2024.8.30", "MPL-2.0"), c("idna", "3.10", "BSD-3-Clause"), c("charset-normalizer", "3.4.0", "MIT"), c("reportlab", "4.2.2", "BSD-3-Clause"), c("pillow", "10.4.0", "HPND")];
    const v2 = [c("django", "5.1.4", "BSD-3-Clause"), c("asgiref", "3.8.1", "BSD-3-Clause"), c("sqlparse", "0.5.2", "BSD-3-Clause"), c("requests", "2.32.3", "Apache-2.0"), c("urllib3", "2.2.1", "MIT"), c("certifi", "2024.8.30", "MPL-2.0"), c("idna", "3.10", "BSD-3-Clause"), c("charset-normalizer", "3.4.0", "MIT"), c("weasyprint", "63.1", "BSD-3-Clause"), c("pydyf", "0.11.0", "BSD-3-Clause"), c("fonttools", "4.55.0", "MIT"), c("pyphen", "0.17.0", "GPL-2.0-or-later OR LGPL-2.1-or-later OR MPL-1.1"), c("cssselect2", "0.7.0", "BSD-3-Clause"), c("pillow", "11.0.0", "MIT-CMU")];
    const ref = (n, l) => l.find((x) => x.name === n)["bom-ref"];
    const deps = (l, top, extra) => [{ ref: "app", dependsOn: top.map((n) => ref(n, l)) }, { ref: ref("django", l), dependsOn: [ref("asgiref", l), ref("sqlparse", l)] }, { ref: ref("requests", l), dependsOn: ["urllib3", "certifi", "idna", "charset-normalizer"].map((n) => ref(n, l)) }, ...extra(l)];
    A = SBOM.parse(JSON.stringify(bom(1, v1, deps(v1, ["django", "requests", "reportlab"], (l) => [{ ref: ref("reportlab", l), dependsOn: [ref("pillow", l)] }]))), "example");
    B = SBOM.parse(JSON.stringify(bom(2, v2, deps(v2, ["django", "requests", "weasyprint"], (l) => [{ ref: ref("weasyprint", l), dependsOn: ["pydyf", "fonttools", "pyphen", "cssselect2", "pillow"].map((n) => ref(n, l)) }]))), "example");
    status.textContent = "";
    renderA();
    renderDiff();
  });
}
