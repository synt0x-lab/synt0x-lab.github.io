// CVSS v3.1 calculator (FIRST specification, incl. the 3.1 Roundup function).
// Runs entirely in the browser. The DOM is built with DOM APIs only (no innerHTML),
// so a pasted vector can never inject markup. The current vector lives in the URL
// fragment, which browsers never send to the server.

const CVSS31 = (() => {
  const W = {
    AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
    AC: { L: 0.77, H: 0.44 },
    UI: { N: 0.85, R: 0.62 },
    CIA: { H: 0.56, L: 0.22, N: 0 },
    E: { X: 1, H: 1, F: 0.97, P: 0.94, U: 0.91 },
    RL: { X: 1, U: 1, W: 0.97, T: 0.96, O: 0.95 },
    RC: { X: 1, C: 1, R: 0.96, U: 0.92 },
    REQ: { X: 1, H: 1.5, M: 1, L: 0.5 },
  };
  const pr = (v, changed) => (v === "N" ? 0.85 : v === "L" ? (changed ? 0.68 : 0.62) : changed ? 0.5 : 0.27);

  // Spec 3.1, Appendix A: avoids floating-point artefacts such as 4.000000001 -> 4.1.
  function roundup(x) {
    const i = Math.round(x * 100000);
    return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
  }

  const BASE = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
  const TEMPORAL = ["E", "RL", "RC"];
  const ENV = ["CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"];
  const ORDER = [...BASE, ...TEMPORAL, ...ENV];
  const X = ["X"];
  const VALUES = {
    AV: ["N", "A", "L", "P"], AC: ["L", "H"], PR: ["N", "L", "H"], UI: ["N", "R"],
    S: ["U", "C"], C: ["H", "L", "N"], I: ["H", "L", "N"], A: ["H", "L", "N"],
    E: ["X", "H", "F", "P", "U"], RL: ["X", "U", "W", "T", "O"], RC: ["X", "C", "R", "U"],
    CR: ["X", "H", "M", "L"], IR: ["X", "H", "M", "L"], AR: ["X", "H", "M", "L"],
  };
  for (const k of BASE) VALUES["M" + k] = [...X, ...VALUES[k]];

  function scores(m) {
    const changed = m.S === "C";
    const iss = 1 - (1 - W.CIA[m.C]) * (1 - W.CIA[m.I]) * (1 - W.CIA[m.A]);
    const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
    const expl = 8.22 * W.AV[m.AV] * W.AC[m.AC] * pr(m.PR, changed) * W.UI[m.UI];
    const base = impact <= 0 ? 0 : roundup(Math.min(changed ? 1.08 * (impact + expl) : impact + expl, 10));

    const t = W.E[m.E] * W.RL[m.RL] * W.RC[m.RC];
    const temporal = roundup(base * t);

    const mod = (k) => (m["M" + k] === "X" ? m[k] : m["M" + k]);
    const mChanged = mod("S") === "C";
    const miss = Math.min(
      1 - (1 - W.REQ[m.CR] * W.CIA[mod("C")]) * (1 - W.REQ[m.IR] * W.CIA[mod("I")]) * (1 - W.REQ[m.AR] * W.CIA[mod("A")]),
      0.915,
    );
    const mImpact = mChanged ? 7.52 * (miss - 0.029) - 3.25 * Math.pow(miss * 0.9731 - 0.02, 13) : 6.42 * miss;
    const mExpl = 8.22 * W.AV[mod("AV")] * W.AC[mod("AC")] * pr(mod("PR"), mChanged) * W.UI[mod("UI")];
    const environmental = mImpact <= 0
      ? 0
      : roundup(roundup(Math.min(mChanged ? 1.08 * (mImpact + mExpl) : mImpact + mExpl, 10)) * t);

    return { base, temporal, environmental, impact: Math.max(impact, 0), exploitability: expl };
  }

  function severity(s) {
    if (s === 0) return "none";
    if (s < 4) return "low";
    if (s < 7) return "medium";
    if (s < 9) return "high";
    return "critical";
  }

  function defaults() {
    const m = {};
    for (const k of ORDER) m[k] = BASE.includes(k) ? null : "X";
    return m;
  }

  const complete = (m) => BASE.every((k) => m[k]);

  function vector(m) {
    const parts = ["CVSS:3.1"];
    for (const k of ORDER) if (m[k] && m[k] !== "X") parts.push(`${k}:${m[k]}`);
    return parts.join("/");
  }

  // Strict parser: CVSS:3.1 prefix, known metrics and values, no duplicates, all base metrics.
  function parse(str) {
    const s = String(str).trim();
    if (/^CVSS:3\.0\//.test(s)) throw new Error("This is a CVSS 3.0 vector. 3.1 changed the formulas, so it is not scored here.");
    if (/^CVSS:4\.0\//.test(s)) throw new Error("This is a CVSS 4.0 vector. This calculator scores 3.1 only; use the CVSS 4.0 calculator in the toolkit.");
    if (!s.startsWith("CVSS:3.1/")) throw new Error('A vector has to start with "CVSS:3.1/".');
    const m = defaults();
    const seen = new Set();
    for (const part of s.slice(9).split("/")) {
      const [k, v, extra] = part.split(":");
      if (extra !== undefined || !k || !v || !VALUES[k]) throw new Error(`Unknown metric "${part}".`);
      if (seen.has(k)) throw new Error(`Metric ${k} appears twice.`);
      if (!VALUES[k].includes(v)) throw new Error(`"${v}" is not a valid value for ${k}.`);
      seen.add(k);
      m[k] = v;
    }
    const missing = BASE.filter((k) => !seen.has(k));
    if (missing.length) throw new Error(`Missing base metric${missing.length > 1 ? "s" : ""}: ${missing.join(", ")}.`);
    return m;
  }

  return { scores, severity, defaults, complete, vector, parse, roundup, BASE, TEMPORAL, ENV };
})();

if (typeof document !== "undefined" && document.getElementById("cvss")) {
  const CIA = [["H", "High"], ["L", "Low"], ["N", "None"]];
  const REQ = [["X", "Not defined"], ["H", "High"], ["M", "Medium"], ["L", "Low"]];
  const DEF = {
    AV: ["Attack Vector", "How remote the attacker can be.", [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]]],
    AC: ["Attack Complexity", "Conditions outside the attacker's control that must exist.", [["L", "Low"], ["H", "High"]]],
    PR: ["Privileges Required", "Privileges the attacker needs before the attack.", [["N", "None"], ["L", "Low"], ["H", "High"]]],
    UI: ["User Interaction", "Whether someone other than the attacker has to act.", [["N", "None"], ["R", "Required"]]],
    S: ["Scope", "Whether the impact crosses into a component under another security authority.", [["U", "Unchanged"], ["C", "Changed"]]],
    C: ["Confidentiality", "Impact on the confidentiality of data.", CIA],
    I: ["Integrity", "Impact on the integrity of data.", CIA],
    A: ["Availability", "Impact on the availability of the impacted component.", CIA],
    E: ["Exploit Code Maturity", "How far public exploit code has come.", [["X", "Not defined"], ["H", "High"], ["F", "Functional"], ["P", "Proof of concept"], ["U", "Unproven"]]],
    RL: ["Remediation Level", "What kind of fix is available.", [["X", "Not defined"], ["U", "Unavailable"], ["W", "Workaround"], ["T", "Temporary fix"], ["O", "Official fix"]]],
    RC: ["Report Confidence", "How confirmed the vulnerability is.", [["X", "Not defined"], ["C", "Confirmed"], ["R", "Reasonable"], ["U", "Unknown"]]],
    CR: ["Confidentiality Requirement", "How much confidentiality matters for this asset.", REQ],
    IR: ["Integrity Requirement", "How much integrity matters for this asset.", REQ],
    AR: ["Availability Requirement", "How much availability matters for this asset.", REQ],
  };
  for (const k of CVSS31.BASE) {
    const [name, , opts] = DEF[k];
    DEF["M" + k] = [`Modified ${name}`, "Overrides the base value in your environment.", [["X", "Not defined"], ...opts]];
  }

  const GROUPS = [
    ["base", "Base metrics", "Intrinsic to the vulnerability. Required.", CVSS31.BASE, false],
    ["temporal", "Temporal metrics", "Change over time. Optional; they can only lower the score.", CVSS31.TEMPORAL, true],
    ["env", "Environmental metrics", "Specific to your environment. Optional; they can raise or lower the score.", CVSS31.ENV, true],
  ];

  const $ = (sel) => document.querySelector(sel);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };

  let m = CVSS31.defaults();
  const metricsRoot = $("#cvss-metrics");
  const input = $("#cvss-vector");
  const status = $("#cvss-status");

  for (const [id, title, hint, keys, collapsible] of GROUPS) {
    const grid = el("div", { className: "cvss-grid" });
    for (const k of keys) {
      const [name, desc, opts] = DEF[k];
      const optsBox = el("div", { className: "opts" });
      for (const [v, label] of opts) {
        const radio = el("input", { type: "radio", name: k, value: v });
        radio.addEventListener("change", () => { m[k] = v; update(true); });
        optsBox.append(el("label", { className: "opt" }, radio, el("span", { textContent: `${label} (${v})` })));
      }
      grid.append(el("fieldset", { className: "metric" },
        el("legend", {}, name, " ", el("span", { className: "abbr", textContent: k })),
        el("p", { className: "hint", textContent: desc }),
        optsBox));
    }
    const head = el("p", { className: "cvss-group-hint", textContent: hint });
    if (collapsible) {
      metricsRoot.append(el("details", { className: "cvss-group", id: `cvss-${id}` },
        el("summary", { textContent: title }), head, grid));
    } else {
      metricsRoot.append(el("section", { className: "cvss-group", id: `cvss-${id}` },
        el("h2", { className: "cvss-group-title", textContent: title }), head, grid));
    }
  }

  function syncRadios() {
    for (const r of metricsRoot.querySelectorAll("input[type=radio]")) r.checked = m[r.name] === r.value;
  }

  function showScore(kind, value) {
    const box = document.querySelector(`[data-score="${kind}"]`);
    const num = box.querySelector(".score-num");
    const sev = box.querySelector(".sev");
    if (value === null) {
      num.textContent = "—";
      sev.hidden = true;
      return;
    }
    const s = CVSS31.severity(value);
    num.textContent = value.toFixed(1);
    sev.hidden = false;
    sev.className = `sev sev--${s}`;
    sev.textContent = s;
  }

  function update(fromMetrics) {
    const done = CVSS31.complete(m);
    const r = done ? CVSS31.scores(m) : null;
    showScore("base", r && r.base);
    showScore("temporal", r && r.temporal);
    showScore("environmental", r && r.environmental);
    $('[data-sub="impact"]').textContent = r ? r.impact.toFixed(1) : "—";
    $('[data-sub="expl"]').textContent = r ? r.exploitability.toFixed(1) : "—";
    if (fromMetrics) {
      input.value = done ? CVSS31.vector(m) : "";
      input.removeAttribute("aria-invalid");
      const left = CVSS31.BASE.filter((k) => !m[k]).length;
      status.textContent = done ? "" : `${left} base metric${left === 1 ? "" : "s"} left to choose.`;
    }
    const url = new URL(location.href);
    url.hash = done ? CVSS31.vector(m) : "";
    history.replaceState(null, "", url.hash ? url : url.pathname + url.search);
  }

  function load(str, quiet) {
    try {
      m = CVSS31.parse(str);
    } catch (e) {
      if (!quiet) {
        status.textContent = e.message;
        input.setAttribute("aria-invalid", "true");
      }
      return false;
    }
    syncRadios();
    update(true);
    if (CVSS31.ENV.some((k) => m[k] !== "X")) $("#cvss-env").open = true;
    if (CVSS31.TEMPORAL.some((k) => m[k] !== "X")) $("#cvss-temporal").open = true;
    return true;
  }

  input.addEventListener("keydown", (e) => { if (e.key === "Enter") load(input.value); });
  input.addEventListener("change", () => load(input.value));
  input.addEventListener("paste", () => setTimeout(() => load(input.value), 0));

  $("#cvss-copy").addEventListener("click", async () => {
    if (!CVSS31.complete(m)) { status.textContent = "Choose all base metrics first."; return; }
    try {
      await navigator.clipboard.writeText(CVSS31.vector(m));
      status.textContent = "Vector copied.";
    } catch {
      input.select();
      status.textContent = "Press Ctrl+C to copy the selected vector.";
    }
  });

  $("#cvss-reset").addEventListener("click", () => {
    m = CVSS31.defaults();
    syncRadios();
    update(true);
  });

  function fromHash() {
    let h = "";
    try { h = decodeURIComponent(location.hash.slice(1)); } catch { h = location.hash.slice(1); }
    if (CVSS31.complete(m) && h === CVSS31.vector(m)) return;
    if (!h || !load(h)) {
      const err = h ? status.textContent : "";
      update(true);
      if (err) status.textContent = `Could not load the vector from the link. ${err}`;
    }
  }
  // A shared link opened in a tab that already shows the calculator only changes the fragment.
  window.addEventListener("hashchange", fromHash);
  fromHash();
}
