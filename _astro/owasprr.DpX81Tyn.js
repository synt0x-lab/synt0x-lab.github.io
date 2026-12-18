// OWASP Risk Rating calculator. Likelihood (threat agent + vulnerability factors) and impact
// (technical + business factors) are the averages of the chosen 0–9 option values, mapped to
// LOW / MEDIUM / HIGH and combined in the methodology's severity matrix. Option texts and values are
// those of the OWASP Risk Rating Methodology page. Runs entirely in the browser; the vector lives in
// the URL fragment (browsers never send it to the server) and the DOM is built with DOM APIs only.

const OWASPRR = (() => {
  // [abbr, name, group, hint, [[value, label], …]]
  const FACTORS = [
    ["SL", "Skill level", "agent", "How technically skilled is this group of threat agents?", [[1, "No technical skills"], [3, "Some technical skills"], [5, "Advanced computer user"], [6, "Network and programming skills"], [9, "Security penetration skills"]]],
    ["M", "Motive", "agent", "How motivated is this group to find and exploit the vulnerability?", [[1, "Low or no reward"], [4, "Possible reward"], [9, "High reward"]]],
    ["O", "Opportunity", "agent", "What resources and opportunity does the group need to find and exploit it?", [[0, "Full access or expensive resources required"], [4, "Special access or resources required"], [7, "Some access or resources required"], [9, "No access or resources required"]]],
    ["S", "Size", "agent", "How large is this group of threat agents?", [[2, "Developers"], [2, "System administrators"], [4, "Intranet users"], [5, "Partners"], [6, "Authenticated users"], [9, "Anonymous Internet users"]]],
    ["ED", "Ease of discovery", "vuln", "How easy is it for this group to discover the vulnerability?", [[1, "Practically impossible"], [3, "Difficult"], [7, "Easy"], [9, "Automated tools available"]]],
    ["EE", "Ease of exploit", "vuln", "How easy is it for this group to actually exploit it?", [[1, "Theoretical"], [3, "Difficult"], [5, "Easy"], [9, "Automated tools available"]]],
    ["A", "Awareness", "vuln", "How well known is the vulnerability to this group?", [[1, "Unknown"], [4, "Hidden"], [6, "Obvious"], [9, "Public knowledge"]]],
    ["ID", "Intrusion detection", "vuln", "How likely is an exploit to be detected?", [[1, "Active detection in application"], [3, "Logged and reviewed"], [8, "Logged without review"], [9, "Not logged"]]],
    ["LC", "Loss of confidentiality", "tech", "How much data could be disclosed, and how sensitive is it?", [[2, "Minimal non-sensitive data disclosed"], [6, "Minimal critical data disclosed"], [6, "Extensive non-sensitive data disclosed"], [7, "Extensive critical data disclosed"], [9, "All data disclosed"]]],
    ["LI", "Loss of integrity", "tech", "How much data could be corrupted, and how badly?", [[1, "Minimal slightly corrupt data"], [3, "Minimal seriously corrupt data"], [5, "Extensive slightly corrupt data"], [7, "Extensive seriously corrupt data"], [9, "All data totally corrupt"]]],
    ["LAV", "Loss of availability", "tech", "How much service could be lost, and how vital is it?", [[1, "Minimal secondary services interrupted"], [5, "Minimal primary services interrupted"], [5, "Extensive secondary services interrupted"], [7, "Extensive primary services interrupted"], [9, "All services completely lost"]]],
    ["LAC", "Loss of accountability", "tech", "Are the threat agents' actions traceable to an individual?", [[1, "Fully traceable"], [7, "Possibly traceable"], [9, "Completely anonymous"]]],
    ["FD", "Financial damage", "biz", "How much financial damage would an exploit cause?", [[1, "Less than the cost to fix the vulnerability"], [3, "Minor effect on annual profit"], [7, "Significant effect on annual profit"], [9, "Bankruptcy"]]],
    ["RD", "Reputation damage", "biz", "Would an exploit cause reputation damage that harms the business?", [[1, "Minimal damage"], [4, "Loss of major accounts"], [5, "Loss of goodwill"], [9, "Brand damage"]]],
    ["NC", "Non-compliance", "biz", "How much exposure does non-compliance introduce?", [[2, "Minor violation"], [5, "Clear violation"], [7, "High profile violation"]]],
    ["PV", "Privacy violation", "biz", "How much personally identifiable information could be disclosed?", [[3, "One individual"], [5, "Hundreds of people"], [7, "Thousands of people"], [9, "Millions of people"]]],
  ];
  const ORDER = FACTORS.map((f) => f[0]);
  const BY = Object.fromEntries(FACTORS.map((f) => [f[0], f]));
  const GROUP = (g) => FACTORS.filter((f) => f[2] === g).map((f) => f[0]);
  const LIKELIHOOD = [...GROUP("agent"), ...GROUP("vuln")];
  const TECH = GROUP("tech");
  const BIZ = GROUP("biz");
  const BASES = ["auto", "business", "technical", "worse"];

  // Severity matrix from the methodology: rows impact LOW/MEDIUM/HIGH, columns likelihood LOW/MEDIUM/HIGH.
  const MATRIX = {
    LOW: { LOW: "note", MEDIUM: "low", HIGH: "medium" },
    MEDIUM: { LOW: "low", MEDIUM: "medium", HIGH: "high" },
    HIGH: { LOW: "medium", MEDIUM: "high", HIGH: "critical" },
  };

  const level = (x) => (x < 3 ? "LOW" : x < 6 ? "MEDIUM" : "HIGH");
  const avg = (m, keys) => (keys.every((k) => m[k] !== null && m[k] !== undefined) ? keys.reduce((a, k) => a + m[k], 0) / keys.length : null);

  // m: { SL: 5, … } with null for unset factors.
  function score(m, basis = "auto") {
    const likelihood = avg(m, LIKELIHOOD);
    const technical = avg(m, TECH);
    const business = avg(m, BIZ);
    let impact = null, used = null;
    if (basis === "business") { impact = business; used = "business"; }
    else if (basis === "technical") { impact = technical; used = "technical"; }
    else if (basis === "worse") {
      if (technical !== null && business !== null) { used = business >= technical ? "business" : "technical"; impact = Math.max(technical, business); }
    } else if (business !== null) { impact = business; used = "business"; }
    else if (technical !== null) { impact = technical; used = "technical"; }
    const lv = (x) => (x === null ? null : level(x));
    const severity = likelihood !== null && impact !== null ? MATRIX[level(impact)][level(likelihood)] : null;
    return { likelihood, technical, business, impact, used, severity, levels: { likelihood: lv(likelihood), technical: lv(technical), business: lv(business), impact: lv(impact) } };
  }

  function defaults() {
    return Object.fromEntries(ORDER.map((k) => [k, null]));
  }

  function vector(m) {
    return ORDER.filter((k) => m[k] !== null).map((k) => `${k}:${m[k]}`).join("/");
  }

  // Accepts "SL:1/M:4/…", optionally wrapped in parentheses. Values are 0–9: the methodology allows
  // estimates between the defined options (its own worked example uses some). Unknown or duplicate
  // factors are refused.
  function parse(str) {
    let s = String(str).trim();
    if (s.length > 400) throw new Error("That's far too long for a risk vector.");
    s = s.replace(/^\(\s*/, "").replace(/\s*\)$/, "");
    if (!s) throw new Error("The vector is empty.");
    const m = defaults();
    for (const part of s.split("/")) {
      const mm = /^\s*([A-Z]{1,3})\s*:\s*(\d)\s*$/i.exec(part);
      if (!mm) throw new Error(`"${part.slice(0, 20)}" isn't a factor:value pair with a value from 0 to 9, such as SL:5.`);
      const k = mm[1].toUpperCase();
      const v = Number(mm[2]);
      if (!BY[k]) throw new Error(`Unknown factor "${k}". Known: ${ORDER.join(", ")}.`);
      if (m[k] !== null) throw new Error(`${k} appears twice.`);
      m[k] = v;
    }
    return m;
  }

  const custom = (k, v) => v !== null && !BY[k][4].some((o) => o[0] === v);

  return { custom, FACTORS, ORDER, LIKELIHOOD, TECH, BIZ, BASES, MATRIX, level, score, defaults, vector, parse };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = OWASPRR;

if (typeof document !== "undefined" && document.getElementById("owasprr")) {
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const input = $("owasprr-vector");
  const status = $("owasprr-status");
  const root = $("owasprr-factors");
  let m = OWASPRR.defaults();
  let basis = "auto";

  const GROUPS = [
    ["agent", "Threat agent factors", "Who would attack? Rate the worst-case group of threat agents, not the average one."],
    ["vuln", "Vulnerability factors", "How easy is this vulnerability for that group to find and exploit?"],
    ["tech", "Technical impact", "What the exploit does to the system and its data. Used when the business impact is unknown."],
    ["biz", "Business impact", "What the exploit costs the organisation. When you can rate it, it decides the severity."],
  ];

  // Radio inputs carry the option index, because two options of one factor can share a value (Size: developers and system administrators are both 2).
  for (const [g, title, hint] of GROUPS) {
    const grid = el("div", { className: "cvss-grid" });
    for (const [k, name, , desc, opts] of OWASPRR.FACTORS.filter((f) => f[2] === g)) {
      const box = el("div", { className: "opts" });
      opts.forEach(([v, label], i) => {
        const r = el("input", { type: "radio", name: `rr-${k}`, value: String(i) });
        r.dataset.factor = k;
        r.addEventListener("change", () => { m[k] = v; const c = box.querySelector(".rr-custom"); if (c) c.remove(); update(true); });
        box.append(el("label", { className: "opt" }, r, el("span", { textContent: `${label} (${v})` })));
      });
      grid.append(el("fieldset", { className: "metric" }, el("legend", {}, name, " ", el("span", { className: "abbr", textContent: k })), el("p", { className: "hint", textContent: desc }), box));
    }
    root.append(el("section", { className: "cvss-group" }, el("h2", { className: "cvss-group-title", textContent: title }), el("p", { className: "cvss-group-hint", textContent: hint }), grid));
  }

  function syncRadios() {
    for (const [k, , , , opts] of OWASPRR.FACTORS) {
      // When two options share a value, keep the one the user picked if it still matches; else the first.
      const checked = root.querySelector(`input[name="rr-${k}"]:checked`);
      const keep = m[k] === null ? -1 : checked && checked.value !== "custom" && opts[Number(checked.value)][0] === m[k] ? Number(checked.value) : opts.findIndex((o) => o[0] === m[k]);
      const box = root.querySelector(`input[name="rr-${k}"]`).closest(".opts");
      const old = box.querySelector(".rr-custom");
      if (old) old.remove();
      if (OWASPRR.custom(k, m[k])) {
        const r = el("input", { type: "radio", name: `rr-${k}`, value: "custom", checked: true });
        r.dataset.factor = k;
        box.append(el("label", { className: "opt rr-custom" }, r, el("span", { textContent: `estimate (${m[k]})` })));
      }
      for (const r of root.querySelectorAll(`input[name="rr-${k}"]`)) if (r.value !== "custom") r.checked = Number(r.value) === keep;
    }
    for (const r of document.querySelectorAll('input[name="rr-basis"]')) r.checked = r.value === basis;
  }

  const fmt = (x) => (x === null ? "—" : String(Number(x.toFixed(3))));
  function showScore(kind, value, lvl) {
    const box = document.querySelector(`[data-score="${kind}"]`);
    box.querySelector(".score-num").textContent = kind === "severity" ? (value || "—") : fmt(value);
    const sev = box.querySelector(".sev");
    if (!lvl) { sev.hidden = true; return; }
    sev.hidden = false;
    const cls = { LOW: "low", MEDIUM: "medium", HIGH: "high", note: "none" }[lvl] || lvl;
    sev.className = `sev sev--${cls}`;
    sev.textContent = lvl.toLowerCase();
  }

  function update(fromFactors) {
    const r = OWASPRR.score(m, basis);
    showScore("likelihood", r.likelihood, r.levels.likelihood);
    showScore("impact", r.impact, r.levels.impact);
    const sevBox = document.querySelector('[data-score="severity"]');
    sevBox.querySelector(".score-num").textContent = r.severity ? r.severity[0].toUpperCase() + r.severity.slice(1) : "—";
    const sev = sevBox.querySelector(".sev");
    sev.hidden = true;
    sevBox.dataset.sev = r.severity || "";
    $("owasprr-tech").textContent = r.technical === null ? "—" : `${fmt(r.technical)} ${r.levels.technical}`;
    $("owasprr-biz").textContent = r.business === null ? "—" : `${fmt(r.business)} ${r.levels.business}`;
    $("owasprr-used").textContent = r.used || "—";

    for (const td of document.querySelectorAll("#owasprr-matrix td[data-i]")) {
      const on = r.severity && td.dataset.i === r.levels.impact && td.dataset.l === r.levels.likelihood;
      td.classList.toggle("rr-on", Boolean(on));
    }

    const vec = OWASPRR.vector(m);
    if (fromFactors) {
      input.value = vec;
      input.removeAttribute("aria-invalid");
      const left = OWASPRR.LIKELIHOOD.filter((k) => m[k] === null).length;
      const tLeft = OWASPRR.TECH.filter((k) => m[k] === null).length;
      const bLeft = OWASPRR.BIZ.filter((k) => m[k] === null).length;
      const msg = [];
      if (left) msg.push(`${left} likelihood factor${left === 1 ? "" : "s"} left`);
      if (r.impact === null) {
        if (basis === "business") msg.push(`${bLeft} business factor${bLeft === 1 ? "" : "s"} left`);
        else if (basis === "technical") msg.push(`${tLeft} technical factor${tLeft === 1 ? "" : "s"} left`);
        else if (basis === "worse") msg.push("rate both technical and business impact");
        else msg.push("rate all technical or all business impact factors");
      }
      status.textContent = msg.length ? `${msg.join("; ")}.` : "";
    }
    const url = new URL(location.href);
    url.hash = vec ? (basis === "auto" ? vec : `${vec}/basis:${basis}`) : "";
    history.replaceState(null, "", url.hash ? url : url.pathname + url.search);
  }

  function load(str, quiet) {
    let s = String(str);
    let b = "auto";
    const bm = /\/basis:(\w+)\s*$/.exec(s);
    if (bm && OWASPRR.BASES.includes(bm[1])) { b = bm[1]; s = s.slice(0, bm.index); }
    try {
      m = OWASPRR.parse(s);
    } catch (e) {
      if (!quiet) { status.textContent = e.message; input.setAttribute("aria-invalid", "true"); }
      return false;
    }
    if (bm) basis = b;
    syncRadios();
    update(true);
    return true;
  }

  for (const r of document.querySelectorAll('input[name="rr-basis"]')) r.addEventListener("change", () => { basis = r.value; update(true); });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") load(input.value); });
  input.addEventListener("change", () => load(input.value));
  input.addEventListener("paste", () => setTimeout(() => load(input.value), 0));

  $("owasprr-copy").addEventListener("click", async () => {
    const v = OWASPRR.vector(m);
    if (!v) { status.textContent = "Choose some factors first."; return; }
    try {
      await navigator.clipboard.writeText(v);
      status.textContent = "Vector copied.";
    } catch {
      input.select();
      status.textContent = "Press Ctrl+C to copy the selected vector.";
    }
  });
  $("owasprr-reset").addEventListener("click", () => {
    m = OWASPRR.defaults();
    basis = "auto";
    for (const r of root.querySelectorAll("input[type=radio]")) r.checked = false;
    syncRadios();
    update(true);
  });

  function fromHash() {
    let h = "";
    try { h = decodeURIComponent(location.hash.slice(1)); } catch { h = location.hash.slice(1); }
    if (!h) { update(true); return; }
    if (h === (basis === "auto" ? OWASPRR.vector(m) : `${OWASPRR.vector(m)}/basis:${basis}`)) return;
    if (!load(h)) {
      const err = status.textContent;
      m = OWASPRR.defaults();
      update(true);
      status.textContent = `Could not load the vector from the link. ${err}`;
    }
  }
  window.addEventListener("hashchange", fromHash);
  fromHash();
}
