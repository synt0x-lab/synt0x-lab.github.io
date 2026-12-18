// SARIF 2.1.0 viewer. Loads one or more local SARIF files, resolves each result's rule (driver or
// extension, by index or id), its effective level (result → rule default → warning, per §3.27.10),
// location and message (with {n} placeholders and message string references), and lists them with
// filters by tool, rule, level, file and text. The file is written by an external tool and counts as
// hostile input: every string, including the markdown fields, is shown as plain text, links are only
// made from http(s) helpUris, and nothing is fetched. Runs entirely in the browser.

const SARIF = (() => {
  const MAX_BYTES = 128 * 1024 * 1024;
  const MAX_RESULTS = 500000;
  const LEVELS = ["error", "warning", "note", "none"];
  class SarifError extends Error {}

  const str = (v) => (typeof v === "string" ? v : "");
  const obj = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : {});
  const arr = (v) => (Array.isArray(v) ? v : []);

  // §3.11.5: "{0}" placeholders are replaced by arguments; "{{" and "}}" are literal braces.
  function format(text, args) {
    if (!text) return "";
    return text.replace(/\{\{|\}\}|\{(\d+)\}/g, (m, i) => (m === "{{" ? "{" : m === "}}" ? "}" : i < args.length ? String(args[i]) : m));
  }
  function messageText(msg, rule, run) {
    msg = obj(msg);
    const args = arr(msg.arguments);
    if (msg.text) return format(str(msg.text), args);
    if (msg.markdown) return format(str(msg.markdown), args);
    if (msg.id) {
      const s = obj(obj(obj(rule).messageStrings)[msg.id]);
      if (s.text) return format(str(s.text), args);
      const g = obj(obj(obj(run.tool).driver).globalMessageStrings)[msg.id];
      if (g) return format(str(obj(g).text), args);
    }
    return "";
  }

  // Severity from the GitHub "security-severity" property (CVSS-like 0–10), if the tool sets one.
  function secSev(rule, result) {
    const raw = obj(obj(result).properties)["security-severity"] ?? obj(obj(rule).properties)["security-severity"];
    const n = Number.parseFloat(raw);
    if (!Number.isFinite(n) || n < 0 || n > 10) return null;
    return { score: n, label: n >= 9 ? "critical" : n >= 7 ? "high" : n >= 4 ? "medium" : n > 0 ? "low" : "none" };
  }

  function location(result, run) {
    const loc = obj(arr(result.locations)[0]);
    const pl = obj(loc.physicalLocation);
    const al = obj(pl.artifactLocation);
    let uri = str(al.uri);
    if (!uri && Number.isInteger(al.index)) uri = str(obj(obj(arr(run.artifacts)[al.index]).location).uri);
    uri = uri.replace(/^file:\/\/\/?/i, "/").replace(/^\/([A-Za-z]:\/)/, "$1");
    try { if (/%[0-9a-f]{2}/i.test(uri)) uri = decodeURIComponent(uri); } catch { /* keep as is */ }
    const region = obj(pl.region);
    const logical = arr(loc.logicalLocations).map((l) => str(obj(l).fullyQualifiedName) || str(obj(l).name)).filter(Boolean)[0] || "";
    return {
      file: uri, base: str(al.uriBaseId),
      line: Number.isInteger(region.startLine) ? region.startLine : null,
      col: Number.isInteger(region.startColumn) ? region.startColumn : null,
      endLine: Number.isInteger(region.endLine) ? region.endLine : null,
      snippet: str(obj(region.snippet).text) || str(obj(obj(pl.contextRegion).snippet).text),
      logical,
    };
  }

  function findRule(result, run, comps) {
    const ref = obj(result.rule);
    const tcIndex = Number.isInteger(obj(ref.toolComponent).index) ? ref.toolComponent.index : null;
    const comp = tcIndex !== null && comps[tcIndex + 1] ? comps[tcIndex + 1] : comps[0];
    const idx = Number.isInteger(ref.index) ? ref.index : Number.isInteger(result.ruleIndex) ? result.ruleIndex : null;
    const id = str(result.ruleId) || str(ref.id);
    if (idx !== null && comp.rules[idx]) return { rule: comp.rules[idx], comp, id: id || str(comp.rules[idx].id) };
    if (id) {
      for (const c of [comp, ...comps]) {
        const r = c.byId.get(id);
        if (r) return { rule: r, comp: c, id };
      }
      // Hierarchical ids ("a/b") may refer to rule "a" (§3.27.5).
      const parent = id.split("/")[0];
      for (const c of comps) { const r = c.byId.get(parent); if (r) return { rule: r, comp: c, id }; }
    }
    return { rule: null, comp, id: id || "(no rule id)" };
  }

  function parse(text, fileName = "") {
    let doc;
    try { doc = JSON.parse(text); } catch (e) { throw new SarifError(`${fileName || "The file"} isn't valid JSON: ${e.message}`); }
    if (!doc || typeof doc !== "object" || !Array.isArray(doc.runs)) throw new SarifError(`${fileName || "The file"} isn't a SARIF log: there's no "runs" array.`);
    const notes = [];
    if (doc.version !== "2.1.0") notes.push({ severity: "low", title: `SARIF version ${doc.version === undefined ? "missing" : JSON.stringify(doc.version).slice(0, 20)}`, detail: "This viewer follows SARIF 2.1.0. Older 2.0 drafts used different property names, so some fields may be missing." });
    const results = [];
    const runs = [];
    doc.runs.forEach((run, ri) => {
      run = obj(run);
      const driver = obj(obj(run.tool).driver);
      const mk = (c) => {
        const rules = arr(obj(c).rules).map(obj);
        return { name: str(obj(c).name) || "(unnamed tool)", version: str(obj(c).semanticVersion) || str(obj(c).version), rules, byId: new Map(rules.filter((r) => r.id).map((r) => [String(r.id), r])) };
      };
      const comps = [mk(driver), ...arr(obj(run.tool).extensions).map(mk)];
      const tool = comps[0].name + (comps[0].version ? ` ${comps[0].version}` : "");
      const invs = arr(run.invocations).map(obj);
      const failed = invs.some((i) => i.executionSuccessful === false);
      const errors = invs.flatMap((i) => arr(i.toolExecutionNotifications).map(obj)).filter((n) => n.level === "error");
      runs.push({ index: ri, tool, rules: comps.reduce((a, c) => a + c.rules.length, 0), results: arr(run.results).length, failed, errors: errors.length });
      if (failed || errors.length) notes.push({ severity: "medium", title: `${tool}: the scan reported ${failed ? "a failed execution" : `${errors.length} error${errors.length === 1 ? "" : "s"}`}`, detail: `${(errors.slice(0, 3).map((n) => messageText(n.message, null, run)).filter(Boolean).join(" · ") || "No details given").replace(/[.\s]*$/, ".")} Results may be incomplete: no findings for a file can mean it wasn't scanned.` });
      for (const r0 of arr(run.results)) {
        if (results.length >= MAX_RESULTS) break;
        const r = obj(r0);
        const { rule, comp, id } = findRule(r, run, comps);
        const kind = str(r.kind) || "fail";
        // §3.27.10: level defaults to the rule's default configuration, then "warning"; non-"fail" kinds default to "none".
        let level = str(r.level) || str(obj(obj(rule).defaultConfiguration).level) || (kind === "fail" ? "warning" : "none");
        if (!LEVELS.includes(level)) level = "warning";
        const supp = arr(r.suppressions).map(obj);
        const suppressed = supp.length > 0 && supp.some((s) => !s.status || s.status === "accepted");
        results.push({
          run: ri, tool, toolComponent: comp.name, ruleId: id, ruleName: str(obj(rule).name),
          rule, level, kind, sec: secSev(rule, r),
          message: messageText(r.message, rule, run),
          loc: location(r, run),
          suppressed, suppressions: supp.map((s) => [str(s.kind), str(s.status), str(s.justification)].filter(Boolean).join(" · ")),
          baseline: str(r.baselineState),
          flows: arr(r.codeFlows).reduce((a, f) => a + arr(obj(f).threadFlows).reduce((b, t) => b + arr(obj(t).locations).length, 0), 0),
          fingerprint: Object.values(obj(r.partialFingerprints))[0] || Object.values(obj(r.fingerprints))[0] || "",
          raw: r,
        });
      }
    });
    if (results.length >= MAX_RESULTS) notes.push({ severity: "low", title: `Only the first ${MAX_RESULTS.toLocaleString("en-US")} results loaded`, detail: "The file holds more. Filter it with jq first if you need them all." });
    return { runs, results, notes };
  }

  function ruleHelp(rule) {
    rule = obj(rule);
    const t = (v) => str(obj(v).text) || str(obj(v).markdown);
    let uri = str(rule.helpUri);
    try { const u = new URL(uri); if (!/^https?:$/.test(u.protocol)) uri = ""; else uri = u.href; } catch { uri = ""; }
    const props = obj(rule.properties);
    return {
      short: t(rule.shortDescription), full: t(rule.fullDescription), help: t(rule.help), uri,
      tags: arr(props.tags).filter((x) => typeof x === "string"),
      precision: str(props.precision), problemSeverity: str(props["problem.severity"]),
    };
  }

  function filter(results, f) {
    const q = (f.text || "").toLowerCase();
    const file = (f.file || "").toLowerCase();
    return results.filter((r) =>
      (f.suppressed || !r.suppressed) &&
      (!f.tool || r.tool === f.tool) &&
      (!f.rule || r.ruleId === f.rule) &&
      (!f.level || r.level === f.level) &&
      (!file || r.loc.file.toLowerCase().includes(file)) &&
      (!q || r.message.toLowerCase().includes(q) || r.ruleId.toLowerCase().includes(q) || r.ruleName.toLowerCase().includes(q)));
  }

  function summary(results) {
    const by = (key) => {
      const m = new Map();
      for (const r of results) { const k = key(r); m.set(k, (m.get(k) || 0) + 1); }
      return [...m.entries()].sort((a, b) => b[1] - a[1]);
    };
    const rules = new Map();
    for (const r of results) {
      const k = `${r.tool}\u0000${r.ruleId}`;
      const e = rules.get(k) || { tool: r.tool, ruleId: r.ruleId, name: r.ruleName, level: r.level, sec: r.sec, count: 0, files: new Set() };
      e.count++;
      e.files.add(r.loc.file);
      if (LEVELS.indexOf(r.level) < LEVELS.indexOf(e.level)) e.level = r.level;
      rules.set(k, e);
    }
    return {
      levels: Object.fromEntries(LEVELS.map((l) => [l, results.filter((r) => r.level === l).length])),
      tools: by((r) => r.tool),
      files: by((r) => r.loc.file || "(no location)"),
      rules: [...rules.values()].sort((a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level) || b.count - a.count),
    };
  }

  // CSV with formula-injection protection: cells starting with = + - @ tab or CR get a leading quote.
  function csv(results) {
    const cell = (v) => {
      let s = String(v ?? "");
      if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const rows = [["tool", "rule", "level", "security-severity", "file", "line", "column", "message", "suppressed", "baseline", "fingerprint"]];
    for (const r of results) rows.push([r.tool, r.ruleId, r.level, r.sec ? r.sec.score : "", r.loc.file, r.loc.line ?? "", r.loc.col ?? "", r.message, r.suppressed ? "yes" : "", r.baseline, r.fingerprint]);
    return rows.map((r) => r.map(cell).join(",")).join("\r\n") + "\r\n";
  }

  return { parse, filter, summary, csv, ruleHelp, format, LEVELS, MAX_BYTES, SarifError };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = SARIF;

if (typeof document !== "undefined" && document.getElementById("sarif")) {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const status = $("sarif-status");
  const PAGE = 200;
  let all = [];
  let shown = PAGE;
  let csvUrl = null;
  let current = [];
  let timer = 0;

  const lvlSev = { error: "high", warning: "medium", note: "low", none: "none" };
  const where = (r) => (r.loc.file ? `${r.loc.file}${r.loc.line ? `:${r.loc.line}` : ""}${r.loc.col ? `:${r.loc.col}` : ""}` : r.loc.logical || "(no location)");

  function fillSelect(sel, values, label) {
    const cur = sel.value;
    sel.replaceChildren(el("option", { value: "", textContent: label }), ...values.map(([v, n]) => el("option", { value: v, textContent: `${v} (${n})` })));
    if (values.some(([v]) => v === cur)) sel.value = cur;
  }

  function detail(r) {
    const h = SARIF.ruleHelp(r.rule);
    const kids = [];
    const kv = [["rule", `${r.ruleId}${r.ruleName ? ` (${r.ruleName})` : ""}`], ["tool", r.toolComponent !== r.tool.split(" ")[0] ? `${r.tool} · ${r.toolComponent}` : r.tool], ["level", r.level + (r.kind !== "fail" ? ` · kind ${r.kind}` : "")]];
    if (r.sec) kv.push(["security-severity", `${r.sec.score} (${r.sec.label})`]);
    if (h.precision) kv.push(["precision", h.precision]);
    if (h.tags.length) kv.push(["tags", h.tags.join(", ")]);
    if (r.loc.logical) kv.push(["logical location", r.loc.logical]);
    if (r.loc.base) kv.push(["uri base", r.loc.base]);
    if (r.flows) kv.push(["code flow", `${r.flows} step${r.flows === 1 ? "" : "s"}`]);
    if (r.baseline) kv.push(["baseline", r.baseline]);
    if (r.suppressions.length) kv.push(["suppression", r.suppressions.join("; ") || "yes"]);
    if (r.fingerprint) kv.push(["fingerprint", r.fingerprint]);
    kids.push(el("div", { className: "scope-table-wrap" }, el("table", { className: "data-table sarif-kv" }, el("tbody", {}, ...kv.map(([k, v]) => el("tr", {}, el("td", { textContent: k }), el("td", { textContent: v })))))));
    if (r.loc.snippet) {
      // Secret scanners (gitleaks and friends) put the secret itself in the snippet; don't show it to whoever is watching the screen.
      const secret = /gitleaks|trufflehog|detect-secrets|ggshield|secret/i.test(`${r.tool} ${r.ruleId}`) || h.tags.some((t) => /secret/i.test(t));
      const pre = el("pre", { className: "sarif-pre", textContent: secret ? `•••• snippet hidden (${r.loc.snippet.length} chars): secret scanners put the secret itself here` : r.loc.snippet.slice(0, 4000) });
      kids.push(pre);
      if (secret) {
        const b = el("button", { className: "btn", type: "button", textContent: "show snippet" });
        b.addEventListener("click", () => { pre.textContent = r.loc.snippet.slice(0, 4000); b.remove(); });
        kids.push(el("div", { className: "cvss-actions" }, b));
      }
    }
    if (h.full || h.short) kids.push(el("p", { className: "sarif-text", textContent: (h.full || h.short).slice(0, 4000) }));
    if (h.help && h.help !== h.full) kids.push(el("details", { className: "har-doc" }, el("summary", { textContent: "rule help (shown as plain text)" }), el("pre", { className: "sarif-pre", textContent: h.help.slice(0, 20000) })));
    if (h.uri) kids.push(el("p", { className: "meta-line" }, el("a", { href: h.uri, textContent: h.uri, rel: "noopener noreferrer nofollow", target: "_blank" })));
    return el("div", { className: "sarif-detail" }, ...kids);
  }

  function renderTable() {
    const f = { tool: $("sarif-f-tool").value, rule: $("sarif-f-rule").value, level: $("sarif-f-level").value, file: $("sarif-f-file").value.trim(), text: $("sarif-f-text").value.trim(), suppressed: $("sarif-f-supp").checked };
    const list = SARIF.filter(all, f);
    const lvl = (r) => SARIF.LEVELS.indexOf(r.level);
    list.sort((a, b) => lvl(a) - lvl(b) || (b.sec ? b.sec.score : -1) - (a.sec ? a.sec.score : -1) || a.loc.file.localeCompare(b.loc.file) || (a.loc.line || 0) - (b.loc.line || 0));
    $("sarif-count").textContent = `${list.length.toLocaleString("en-US")} of ${all.length.toLocaleString("en-US")} results`;
    $("sarif-rows").replaceChildren(...list.slice(0, shown).map((r) => {
      const d = el("details", { className: "sarif-row" },
        el("summary", {},
          el("span", { className: `sev sev--${r.sec ? r.sec.label : lvlSev[r.level]}`, textContent: r.sec ? r.sec.label : r.level }),
          el("span", { className: "sarif-rule", textContent: r.ruleId }),
          el("span", { className: "sarif-where", textContent: where(r) }),
          el("span", { className: "sarif-msg", textContent: (r.suppressed ? "[suppressed] " : "") + (r.message || "(no message)").slice(0, 400) })));
      d.addEventListener("toggle", () => { if (d.open && d.children.length === 1) d.append(detail(r)); }, { once: false });
      return d;
    }));
    $("sarif-more").hidden = list.length <= shown;
    $("sarif-more").textContent = `show ${Math.min(PAGE, list.length - shown)} more`;
    current = list;
  }

  function renderAll(notes, runs) {
    const s = SARIF.summary(all);
    const supp = all.filter((r) => r.suppressed).length;
    $("sarif-out").hidden = false;
    $("sarif-summary").textContent = [`${runs.length} run${runs.length === 1 ? "" : "s"}`, `${all.length.toLocaleString("en-US")} results`, ...SARIF.LEVELS.filter((l) => s.levels[l]).map((l) => `${s.levels[l]} ${l}`), supp ? `${supp} suppressed` : null, `${s.files.length} file${s.files.length === 1 ? "" : "s"}`].filter(Boolean).join(" · ");
    $("sarif-notes").replaceChildren(...notes.map((n) => el("li", { className: "finding" }, el("span", { className: `sev sev--${n.severity}`, textContent: n.severity }), el("div", {}, el("b", { textContent: n.title }), el("p", { textContent: n.detail })))));
    $("sarif-runs").replaceChildren(...runs.map((r) => el("tr", {}, el("td", { textContent: r.file }), el("td", { textContent: r.tool }), el("td", { textContent: String(r.rules) }), el("td", { textContent: String(r.results) }))));
    $("sarif-rules").replaceChildren(...s.rules.slice(0, 300).map((x) => {
      const b = el("button", { className: "linkish", type: "button", textContent: x.ruleId });
      b.addEventListener("click", () => { $("sarif-f-tool").value = x.tool; $("sarif-f-rule").value = x.ruleId; shown = PAGE; renderTable(); $("sarif-list").scrollIntoView(); });
      return el("tr", {}, el("td", {}, b), el("td", { textContent: x.name || "" }), el("td", { textContent: x.sec ? `${x.level} · ${x.sec.score}` : x.level }), el("td", { textContent: String(x.count) }), el("td", { textContent: String(x.files.size) }));
    }));
    fillSelect($("sarif-f-tool"), s.tools, "all tools");
    const ruleCounts = new Map();
    for (const x of s.rules) ruleCounts.set(x.ruleId, (ruleCounts.get(x.ruleId) || 0) + x.count);
    fillSelect($("sarif-f-rule"), [...ruleCounts.entries()], "all rules");
    fillSelect($("sarif-f-level"), SARIF.LEVELS.filter((l) => s.levels[l]).map((l) => [l, s.levels[l]]), "all levels");
    shown = PAGE;
    renderTable();
  }

  async function load(files) {
    all = [];
    const notes = [];
    const runs = [];
    status.textContent = "";
    try {
      for (const f of files) {
        if (f.size > SARIF.MAX_BYTES) throw new SARIF.SarifError(`${f.name} is ${Math.round(f.size / 1048576)} MiB; the limit is ${SARIF.MAX_BYTES / 1048576} MiB.`);
        const r = SARIF.parse(await f.text(), f.name);
        for (const n of r.notes) notes.push({ ...n, title: files.length > 1 ? `${f.name}: ${n.title}` : n.title });
        const offset = runs.length;
        for (const run of r.runs) runs.push({ ...run, file: f.name });
        for (const x of r.results) { x.run += offset; all.push(x); }
      }
    } catch (e) {
      if (!(e instanceof SARIF.SarifError)) throw e;
      status.textContent = e.message;
      $("sarif-out").hidden = true;
      return;
    }
    renderAll(notes, runs);
  }

  $("sarif-file").addEventListener("change", () => { if ($("sarif-file").files.length) load([...$("sarif-file").files]); });
  for (const id of ["sarif-f-tool", "sarif-f-rule", "sarif-f-level", "sarif-f-supp"]) $(id).addEventListener("change", () => { shown = PAGE; renderTable(); });
  for (const id of ["sarif-f-file", "sarif-f-text"]) $(id).addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { shown = PAGE; renderTable(); }, 200); });
  // The CSV is built on click, not on every filter change: it takes a moment for a large log.
  $("sarif-csv").addEventListener("click", () => {
    if (csvUrl) URL.revokeObjectURL(csvUrl);
    csvUrl = URL.createObjectURL(new Blob([SARIF.csv(current)], { type: "text/csv;charset=utf-8" }));
    $("sarif-csv").href = csvUrl;
  });
  $("sarif-more").addEventListener("click", () => { shown += PAGE; renderTable(); });
  $("sarif-reset").addEventListener("click", () => { for (const id of ["sarif-f-tool", "sarif-f-rule", "sarif-f-level", "sarif-f-file", "sarif-f-text"]) $(id).value = ""; $("sarif-f-supp").checked = false; shown = PAGE; renderTable(); });

  // The example is built here, so the page ships no sample file. Two tools in one log, like a CI merge step produces.
  $("sarif-example").addEventListener("click", () => {
    const loc = (uri, line, snippet) => [{ physicalLocation: { artifactLocation: { uri, uriBaseId: "%SRCROOT%" }, region: { startLine: line, startColumn: 5, snippet: snippet ? { text: snippet } : undefined } } }];
    const log = {
      version: "2.1.0",
      runs: [
        { tool: { driver: { name: "Opengrep", semanticVersion: "1.6.0", rules: [
          { id: "python.django.security.injection.sql.raw-query", name: "raw-query", shortDescription: { text: "SQL built from user input" }, fullDescription: { text: "User input reaches a raw SQL query. Use parameterised queries." }, helpUri: "https://owasp.org/Top10/A03_2021-Injection/", defaultConfiguration: { level: "error" }, properties: { tags: ["security", "CWE-89"], precision: "high", "security-severity": "8.8" } },
          { id: "generic.secrets.hardcoded-password", name: "hardcoded-password", shortDescription: { text: "Hard-coded password" }, defaultConfiguration: { level: "warning" }, properties: { tags: ["security", "CWE-798"], "security-severity": "7.5" } },
          { id: "javascript.browser.dom-xss.innerhtml", name: "innerhtml", shortDescription: { text: "Data written to innerHTML" }, help: { text: "Use textContent, or sanitise with DOMPurify.", markdown: "Use `textContent`, or **sanitise** with DOMPurify. <img src=x onerror=alert(1)>" }, defaultConfiguration: { level: "warning" }, properties: { "security-severity": "6.1" } },
        ] } },
        results: [
          { ruleId: "python.django.security.injection.sql.raw-query", ruleIndex: 0, message: { text: "User input from {0} reaches cursor.execute()", arguments: ["request.GET['q']"] }, locations: loc("app/views/search.py", 42, "cursor.execute(f\"SELECT * FROM items WHERE name LIKE '%{q}%'\")"), partialFingerprints: { primaryLocationLineHash: "3f1c9a0b2e7d4c11:1" } },
          { ruleId: "python.django.security.injection.sql.raw-query", ruleIndex: 0, message: { text: "User input from {0} reaches cursor.execute()", arguments: ["request.POST['id']"] }, locations: loc("app/views/admin.py", 118) },
          { ruleId: "generic.secrets.hardcoded-password", ruleIndex: 1, message: { text: "Hard-coded password in settings" }, locations: loc("app/settings.py", 23, "DB_PASSWORD = \"<redacted>\"") },
          { ruleId: "generic.secrets.hardcoded-password", ruleIndex: 1, message: { text: "Hard-coded password in a test fixture" }, locations: loc("tests/fixtures.py", 7), suppressions: [{ kind: "inSource", justification: "test-only credentials" }] },
          { ruleId: "javascript.browser.dom-xss.innerhtml", ruleIndex: 2, message: { text: "=HYPERLINK(\"http://example.invalid\") reaches innerHTML" }, locations: loc("static/js/results.js", 88) },
        ] },
        { tool: { driver: { name: "Trivy", version: "0.58.1", rules: [
          { id: "CVE-2024-6345", shortDescription: { text: "setuptools: remote code execution via download functions" }, helpUri: "https://avd.aquasec.com/nvd/cve-2024-6345", properties: { "security-severity": "8.8", tags: ["vulnerability", "HIGH"] } },
        ] } },
        invocations: [{ executionSuccessful: true, toolExecutionNotifications: [{ level: "error", message: { text: "failed to analyze poetry.lock: unsupported lock file version" } }] }],
        results: [{ ruleId: "CVE-2024-6345", level: "error", message: { text: "Package: setuptools\nInstalled: 65.5.0\nFixed: 70.0.0" }, locations: loc("requirements.txt", 1) }] },
      ],
    };
    load([new File([JSON.stringify(log)], "example.sarif", { type: "application/json" })]);
  });
}
