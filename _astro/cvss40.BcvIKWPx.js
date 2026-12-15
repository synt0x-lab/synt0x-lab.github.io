/*! CVSS v4.0 scoring: a port of cvss_score.js, cvss_lookup.js, max_composed.js and
 * max_severity.js of the FIRST CVSS v4.0 calculator
 * (github.com/FIRSTdotorg/cvss-v4-calculator, commit c5b0d409ae9f57c44264c6ce5f27d89298e1d32a).
 *
 * Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

// CVSS v4.0 calculator. Runs entirely in the browser. The DOM is built with DOM
// APIs only (no innerHTML), so a pasted vector can never inject markup. The
// current vector lives in the URL fragment, which browsers never send to the server.
//
// The scoring keeps the operation order of the FIRST calculator on purpose: it
// measures severity distances in floating-point steps of 0.1, and at exact ties
// (x.x5) that can round differently from an exact computation. The point is to
// show exactly what the official calculator shows.

const CVSS40 = (() => {
  const BASE = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"];
  const THREAT = ["E"];
  const ENV = ["CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"];
  const SUPP = ["S", "AU", "R", "V", "RE", "U"];
  const ORDER = [...BASE, ...THREAT, ...ENV, ...SUPP];
  const MAX_VECTOR = 256; // the longest valid 4.0 vector has 199 characters

  const CIA = ["H", "L", "N"];
  const REQ = ["X", "H", "M", "L"];
  const VALUES = {
    AV: ["N", "A", "L", "P"], AC: ["L", "H"], AT: ["N", "P"], PR: ["N", "L", "H"], UI: ["N", "P", "A"],
    VC: CIA, VI: CIA, VA: CIA, SC: CIA, SI: CIA, SA: CIA,
    E: ["X", "A", "P", "U"],
    CR: REQ, IR: REQ, AR: REQ,
    S: ["X", "N", "P"], AU: ["X", "N", "Y"], R: ["X", "A", "U", "I"], V: ["X", "D", "C"],
    RE: ["X", "L", "M", "H"], U: ["X", "Clear", "Green", "Amber", "Red"],
  };
  for (const k of ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC"]) VALUES["M" + k] = ["X", ...VALUES[k]];
  VALUES.MSI = ["X", "S", ...CIA];
  VALUES.MSA = ["X", "S", ...CIA];

  // cvss_lookup.js: the expert-ranked score of each MacroVector.
  const LOOKUP = {
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1, "100100": 9.4, "100101": 8.9,
    "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4, "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3,
    "100220": 6.3, "100221": 4.9, "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5, "101200": 7.2, "101201": 5.7,
    "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5, "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5,
    "102111": 5.8, "102121": 2.6, "102201": 5.3, "102211": 2.1, "102221": 1.3, "110000": 9.5, "110001": 9, "110010": 8.8,
    "110011": 7.6, "110020": 7.6, "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1,
    "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9,
    "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
    "111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4,
    "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3,
    "112211": 1.3, "112221": 0.6, "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4, "200200": 7, "200201": 5.4,
    "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2, "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5,
    "201020": 6.2, "201021": 5.1, "201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8, "202001": 6.4, "202011": 5.1,
    "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1, "202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8,
    "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6, "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9,
    "210111": 4, "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2,
    "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1,
    "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
    "211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2,
    "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1, "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5,
    "000020": 9.5, "000021": 9.2, "000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8, "001000": 9.8, "001001": 9.5,
    "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4, "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1,
    "001120": 8.1, "001121": 6.5, "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5, "002201": 6.9, "002211": 5.5,
    "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5,
    "010101": 9.1, "010110": 9, "010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5,
    "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8, "011111": 7.2, "011120": 7, "011121": 5.9, "011200": 8.4,
    "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5, "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2,
    "012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
  };

  // max_composed.js: the highest severity vectors of each EQ level.
  const MAX_COMPOSED = {
    eq1: { 0: ["AV:N/PR:N/UI:N/"], 1: ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"], 2: ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"] },
    eq2: { 0: ["AC:L/AT:N/"], 1: ["AC:H/AT:N/", "AC:L/AT:P/"] },
    eq3: {
      0: { 0: ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"], 1: ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"] },
      1: {
        0: ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
        1: ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"],
      },
      2: { 1: ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"] },
    },
    eq4: { 0: ["SC:H/SI:S/SA:S/"], 1: ["SC:H/SI:H/SA:H/"], 2: ["SC:L/SI:L/SA:L/"] },
    eq5: { 0: ["E:A/"], 1: ["E:P/"], 2: ["E:U/"] },
  };

  // max_severity.js: the depth of each EQ level, plus one.
  const MAX_SEVERITY = {
    eq1: { 0: 1, 1: 4, 2: 5 },
    eq2: { 0: 1, 1: 2 },
    eq3eq6: { 0: { 0: 7, 1: 6 }, 1: { 0: 8, 1: 8 }, 2: { 1: 10 } },
    eq4: { 0: 6, 1: 5, 2: 4 },
  };

  // cvss_score.js: severity levels, as the same floating-point literals.
  const LEVELS = {
    AV: { N: 0.0, A: 0.1, L: 0.2, P: 0.3 },
    PR: { N: 0.0, L: 0.1, H: 0.2 },
    UI: { N: 0.0, P: 0.1, A: 0.2 },
    AC: { L: 0.0, H: 0.1 },
    AT: { N: 0.0, P: 0.1 },
    VC: { H: 0.0, L: 0.1, N: 0.2 },
    VI: { H: 0.0, L: 0.1, N: 0.2 },
    VA: { H: 0.0, L: 0.1, N: 0.2 },
    SC: { H: 0.1, L: 0.2, N: 0.3 },
    SI: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
    SA: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
    CR: { H: 0.0, M: 0.1, L: 0.2 },
    IR: { H: 0.0, M: 0.1, L: 0.2 },
    AR: { H: 0.0, M: 0.1, L: 0.2 },
  };
  const DIST = ["AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR"];

  // The effective value of a metric: Exploit Maturity defaults to Attacked and the
  // security requirements to High (the worst case), and a modified metric
  // overrides its base metric.
  function effective(m, k) {
    const v = m[k];
    if (k === "E" && v === "X") return "A";
    if ((k === "CR" || k === "IR" || k === "AR") && v === "X") return "H";
    const mod = m["M" + k];
    if (mod !== undefined && mod !== "X") return mod;
    return v;
  }

  // The EQ levels that select the MacroVector.
  function macroVector(m) {
    const e = (k) => effective(m, k);
    const av = e("AV"), pr = e("PR"), ui = e("UI");
    let eq1 = 2;
    if (av === "N" && pr === "N" && ui === "N") eq1 = 0;
    else if ((av === "N" || pr === "N" || ui === "N") && av !== "P") eq1 = 1;
    const eq2 = e("AC") === "L" && e("AT") === "N" ? 0 : 1;
    const vc = e("VC"), vi = e("VI"), va = e("VA");
    let eq3 = 2;
    if (vc === "H" && vi === "H") eq3 = 0;
    else if (vc === "H" || vi === "H" || va === "H") eq3 = 1;
    let eq4 = 2;
    if (e("MSI") === "S" || e("MSA") === "S") eq4 = 0;
    else if (e("SC") === "H" || e("SI") === "H" || e("SA") === "H") eq4 = 1;
    const ex = e("E");
    const eq5 = ex === "P" ? 1 : ex === "U" ? 2 : 0;
    const required = (e("CR") === "H" && vc === "H") || (e("IR") === "H" && vi === "H") || (e("AR") === "H" && va === "H");
    const eq6 = required ? 0 : 1;
    return [eq1, eq2, eq3, eq4, eq5, eq6];
  }

  function score(m) {
    const e = (k) => effective(m, k);
    if (["VC", "VI", "VA", "SC", "SI", "SA"].every((k) => e(k) === "N")) return 0;

    const [eq1, eq2, eq3, eq4, eq5, eq6] = macroVector(m);
    const key = (...eqs) => eqs.join("");
    // A missing table entry is undefined, which turns every subtraction into NaN,
    // exactly as in the original.
    let value = LOOKUP[key(eq1, eq2, eq3, eq4, eq5, eq6)];

    const lowerEQ1 = LOOKUP[key(eq1 + 1, eq2, eq3, eq4, eq5, eq6)];
    const lowerEQ2 = LOOKUP[key(eq1, eq2 + 1, eq3, eq4, eq5, eq6)];
    let lowerEQ3EQ6;
    if ((eq3 === 1 && eq6 === 1) || (eq3 === 0 && eq6 === 1)) {
      lowerEQ3EQ6 = LOOKUP[key(eq1, eq2, eq3 + 1, eq4, eq5, eq6)];
    } else if (eq3 === 1 && eq6 === 0) {
      lowerEQ3EQ6 = LOOKUP[key(eq1, eq2, eq3, eq4, eq5, eq6 + 1)];
    } else if (eq3 === 0 && eq6 === 0) {
      const left = LOOKUP[key(eq1, eq2, eq3, eq4, eq5, eq6 + 1)];
      const right = LOOKUP[key(eq1, eq2, eq3 + 1, eq4, eq5, eq6)];
      lowerEQ3EQ6 = left > right ? left : right;
    } else {
      lowerEQ3EQ6 = LOOKUP[key(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)];
    }
    const lowerEQ4 = LOOKUP[key(eq1, eq2, eq3, eq4 + 1, eq5, eq6)];
    const lowerEQ5 = LOOKUP[key(eq1, eq2, eq3, eq4, eq5 + 1, eq6)];

    // The highest severity vectors of this MacroVector, in the order of the original loops.
    const maxVectors = [];
    for (const a of MAX_COMPOSED.eq1[eq1])
      for (const b of MAX_COMPOSED.eq2[eq2])
        for (const c of MAX_COMPOSED.eq3[eq3][eq6])
          for (const d of MAX_COMPOSED.eq4[eq4])
            for (const f of MAX_COMPOSED.eq5[eq5]) maxVectors.push(a + b + c + d + f);

    // The first max vector the scored vector does not exceed. If none fits, the
    // distances to the last one remain, as in the original.
    let d = {};
    for (const mv of maxVectors) {
      const x = {};
      for (const part of mv.slice(0, -1).split("/")) {
        const [k, v] = part.split(":");
        x[k] = v;
      }
      d = {};
      for (const k of DIST) d[k] = LEVELS[k][e(k)] - LEVELS[k][x[k]];
      if (DIST.some((k) => d[k] < 0)) continue;
      break;
    }

    const distEQ1 = d.AV + d.PR + d.UI;
    const distEQ2 = d.AC + d.AT;
    const distEQ3EQ6 = d.VC + d.VI + d.VA + d.CR + d.IR + d.AR;
    const distEQ4 = d.SC + d.SI + d.SA;

    const step = 0.1;
    const availEQ1 = value - lowerEQ1;
    const availEQ2 = value - lowerEQ2;
    const availEQ3EQ6 = value - lowerEQ3EQ6;
    const availEQ4 = value - lowerEQ4;
    const availEQ5 = value - lowerEQ5;

    const maxEQ1 = MAX_SEVERITY.eq1[eq1] * step;
    const maxEQ2 = MAX_SEVERITY.eq2[eq2] * step;
    const maxEQ3EQ6 = MAX_SEVERITY.eq3eq6[eq3][eq6] * step;
    const maxEQ4 = MAX_SEVERITY.eq4[eq4] * step;

    let n = 0;
    let normEQ1 = 0, normEQ2 = 0, normEQ3EQ6 = 0, normEQ4 = 0, normEQ5 = 0;
    if (!isNaN(availEQ1)) { n++; normEQ1 = availEQ1 * (distEQ1 / maxEQ1); }
    if (!isNaN(availEQ2)) { n++; normEQ2 = availEQ2 * (distEQ2 / maxEQ2); }
    if (!isNaN(availEQ3EQ6)) { n++; normEQ3EQ6 = availEQ3EQ6 * (distEQ3EQ6 / maxEQ3EQ6); }
    if (!isNaN(availEQ4)) { n++; normEQ4 = availEQ4 * (distEQ4 / maxEQ4); }
    // EQ5 has no distance: a level of Exploit Maturity is a single step.
    if (!isNaN(availEQ5)) { n++; normEQ5 = 0; }

    const mean = n === 0 ? 0 : (normEQ1 + normEQ2 + normEQ3EQ6 + normEQ4 + normEQ5) / n;
    value -= mean;
    if (value < 0) value = 0;
    if (value > 10) value = 10;
    return Math.round(value * 10) / 10;
  }

  // Qualitative rating (spec §6), on tenths so 3.95-style float noise can't cross a band.
  function severity(s) {
    const t = Math.round(s * 10);
    if (t === 0) return "none";
    if (t < 40) return "low";
    if (t < 70) return "medium";
    if (t < 90) return "high";
    return "critical";
  }

  // Which score this is (spec §1.3): CVSS-B, -BT, -BE or -BTE.
  function nomenclature(m) {
    return "CVSS-B" + (m.E !== "X" ? "T" : "") + (ENV.some((k) => m[k] !== "X") ? "E" : "");
  }

  function defaults() {
    const m = {};
    for (const k of ORDER) m[k] = BASE.includes(k) ? null : "X";
    return m;
  }

  const complete = (m) => BASE.every((k) => m[k]);

  function vector(m) {
    const parts = ["CVSS:4.0"];
    for (const k of ORDER) if (m[k] && m[k] !== "X") parts.push(`${k}:${m[k]}`);
    return parts.join("/");
  }

  // Strict parser: CVSS:4.0 prefix, known metrics and values, specification order,
  // no duplicates, every base metric present.
  function parse(str) {
    const s = String(str).trim();
    if (s.length > MAX_VECTOR) throw new Error(`Too long for a CVSS 4.0 vector (${s.length} characters; the longest valid one has 199).`);
    if (/^CVSS:3\.[01]\//.test(s)) throw new Error("This is a CVSS 3.x vector. 4.0 uses different metrics, so it can't be converted or scored here.");
    if (!s.startsWith("CVSS:4.0/")) throw new Error('A vector has to start with "CVSS:4.0/".');
    const m = defaults();
    let last = -1;
    for (const part of s.slice(9).split("/")) {
      const [k, v, extra] = part.split(":");
      if (extra !== undefined || !k || !v || !VALUES[k]) throw new Error(`Unknown metric "${part}".`);
      const i = ORDER.indexOf(k);
      if (i === last) throw new Error(`Metric ${k} appears twice.`);
      if (i < last) throw new Error(`Metrics have to follow the order of the specification: ${k} comes before ${ORDER[last]}.`);
      if (!VALUES[k].includes(v)) throw new Error(`"${v}" is not a valid value for ${k}.`);
      last = i;
      m[k] = v;
    }
    const missing = BASE.filter((k) => !m[k]);
    if (missing.length) throw new Error(`Missing base metric${missing.length > 1 ? "s" : ""}: ${missing.join(", ")}.`);
    return m;
  }

  return { score, severity, nomenclature, macroVector, defaults, complete, vector, parse, BASE, THREAT, ENV, SUPP, VALUES };
})();

if (typeof document !== "undefined" && document.getElementById("cvss4")) {
  const CIA = [["H", "High"], ["L", "Low"], ["N", "None"]];
  const REQ = [["X", "Not defined"], ["H", "High"], ["M", "Medium"], ["L", "Low"]];
  const DEF = {
    AV: ["Attack Vector", "How remote the attacker can be.", [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]]],
    AC: ["Attack Complexity", "Whether the attacker has to defeat a security measure first, such as ASLR or a secret they can't simply obtain.", [["L", "Low"], ["H", "High"]]],
    AT: ["Attack Requirements", "Conditions of the target the attacker can't control, such as winning a race or a man-in-the-middle position.", [["N", "None"], ["P", "Present"]]],
    PR: ["Privileges Required", "Privileges the attacker needs before the attack.", [["N", "None"], ["L", "Low"], ["H", "High"]]],
    UI: ["User Interaction", "Whether someone other than the attacker has to take part. Passive: they only visit or view something. Active: they deliberately do something, such as open a file or click through a warning.", [["N", "None"], ["P", "Passive"], ["A", "Active"]]],
    VC: ["Confidentiality", "Impact on the confidentiality of the vulnerable system.", CIA],
    VI: ["Integrity", "Impact on the integrity of the vulnerable system.", CIA],
    VA: ["Availability", "Impact on the availability of the vulnerable system.", CIA],
    SC: ["Confidentiality", "Impact on the confidentiality of subsequent systems.", CIA],
    SI: ["Integrity", "Impact on the integrity of subsequent systems.", CIA],
    SA: ["Availability", "Impact on the availability of subsequent systems.", CIA],
    E: ["Exploit Maturity", "What is known about attacks against this vulnerability. Not defined is scored as Attacked, the worst case.", [["X", "Not defined"], ["A", "Attacked"], ["P", "Proof of concept"], ["U", "Unreported"]]],
    CR: ["Confidentiality Requirement", "How much confidentiality matters for this asset. Not defined is scored as High.", REQ],
    IR: ["Integrity Requirement", "How much integrity matters for this asset. Not defined is scored as High.", REQ],
    AR: ["Availability Requirement", "How much availability matters for this asset. Not defined is scored as High.", REQ],
    S: ["Safety", "Whether exploitation could injure people.", [["X", "Not defined"], ["N", "Negligible"], ["P", "Present"]]],
    AU: ["Automatable", "Whether an attacker can automate every step from reconnaissance to exploitation across many targets.", [["X", "Not defined"], ["N", "No"], ["Y", "Yes"]]],
    R: ["Recovery", "How the system recovers after an attack.", [["X", "Not defined"], ["A", "Automatic"], ["U", "User"], ["I", "Irrecoverable"]]],
    V: ["Value Density", "How much an attacker gains from one successful exploitation.", [["X", "Not defined"], ["D", "Diffuse"], ["C", "Concentrated"]]],
    RE: ["Vulnerability Response Effort", "How much work it takes to respond: deploy the fix or the mitigation.", [["X", "Not defined"], ["L", "Low"], ["M", "Moderate"], ["H", "High"]]],
    U: ["Provider Urgency", "The supplier's own urgency rating.", [["X", "Not defined"], ["Clear", "Clear"], ["Green", "Green"], ["Amber", "Amber"], ["Red", "Red"]]],
  };
  const SYS = { V: "vulnerable system", S: "subsequent system" };
  for (const k of ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]) {
    const [name, , opts] = DEF[k];
    const full = k[0] === "V" || k[0] === "S" ? `${name} (${SYS[k[0]]})` : name;
    DEF["M" + k] = [`Modified ${full}`, "Overrides the base value in your environment.", [["X", "Not defined"], ...opts]];
  }
  for (const k of ["MSI", "MSA"]) {
    DEF[k][1] = "Overrides the base value in your environment. Safety: the impact could injure people.";
    DEF[k][2].splice(1, 0, ["S", "Safety"]);
  }

  const B = CVSS40.BASE;
  const GROUPS = [
    ["exploitability", "Base: exploitability", "How the vulnerability is reached and what the attacker needs. Required.", B.slice(0, 5), false],
    ["vulnerable", "Base: vulnerable system impact", "Impact on the system that contains the vulnerability. Required.", B.slice(5, 8), false],
    ["subsequent", "Base: subsequent system impact", "Impact beyond it: other systems, components or users, such as a victim's browser. Required.", B.slice(8), false],
    ["threat", "Threat metrics", "What is known about attacks. Optional; left undefined, the score assumes the vulnerability is attacked.", CVSS40.THREAT, true],
    ["env", "Environmental metrics", "Specific to your environment. Optional; they can raise or lower the score.", CVSS40.ENV, true],
    ["supp", "Supplemental metrics", "Extra context for whoever acts on the finding. Optional; they never change the score.", CVSS40.SUPP, true],
  ];

  const $ = (sel) => document.querySelector(sel);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };

  let m = CVSS40.defaults();
  const metricsRoot = $("#cvss4-metrics");
  const input = $("#cvss4-vector");
  const status = $("#cvss4-status");

  for (const [id, title, hint, keys, collapsible] of GROUPS) {
    const grid = el("div", { className: "cvss-grid" });
    for (const k of keys) {
      const [name, desc, opts] = DEF[k];
      const optsBox = el("div", { className: "opts" });
      for (const [v, label] of opts) {
        const radio = el("input", { type: "radio", name: k, value: v });
        radio.addEventListener("change", () => { m[k] = v; update(true); });
        optsBox.append(el("label", { className: "opt" }, radio, el("span", { textContent: label === v ? label : `${label} (${v})` })));
      }
      grid.append(el("fieldset", { className: "metric" },
        el("legend", {}, name, " ", el("span", { className: "abbr", textContent: k })),
        el("p", { className: "hint", textContent: desc }),
        optsBox));
    }
    const head = el("p", { className: "cvss-group-hint", textContent: hint });
    if (collapsible) {
      metricsRoot.append(el("details", { className: "cvss-group", id: `cvss4-${id}` },
        el("summary", { textContent: title }), head, grid));
    } else {
      metricsRoot.append(el("section", { className: "cvss-group", id: `cvss4-${id}` },
        el("h2", { className: "cvss-group-title", textContent: title }), head, grid));
    }
  }

  function syncRadios() {
    for (const r of metricsRoot.querySelectorAll("input[type=radio]")) r.checked = m[r.name] === r.value;
  }

  function update(fromMetrics) {
    const done = CVSS40.complete(m);
    const box = $('[data-score="cvss4"]');
    const num = box.querySelector(".score-num");
    const sev = box.querySelector(".sev");
    box.querySelector(".score-label").textContent = CVSS40.nomenclature(m);
    if (done) {
      const s = CVSS40.score(m);
      const r = CVSS40.severity(s);
      num.textContent = s.toFixed(1);
      sev.hidden = false;
      sev.className = `sev sev--${r}`;
      sev.textContent = r;
      $('[data-sub="macro"]').textContent = CVSS40.macroVector(m).join("");
    } else {
      num.textContent = "—";
      sev.hidden = true;
      $('[data-sub="macro"]').textContent = "—";
    }
    if (fromMetrics) {
      input.value = done ? CVSS40.vector(m) : "";
      input.removeAttribute("aria-invalid");
      const left = CVSS40.BASE.filter((k) => !m[k]).length;
      status.textContent = done ? "" : `${left} base metric${left === 1 ? "" : "s"} left to choose.`;
    }
    const url = new URL(location.href);
    url.hash = done ? CVSS40.vector(m) : "";
    history.replaceState(null, "", url.hash ? url : url.pathname + url.search);
  }

  function load(str, quiet) {
    try {
      m = CVSS40.parse(str);
    } catch (e) {
      if (!quiet) {
        status.textContent = e.message;
        input.setAttribute("aria-invalid", "true");
      }
      return false;
    }
    syncRadios();
    update(true);
    for (const [id, keys] of [["threat", CVSS40.THREAT], ["env", CVSS40.ENV], ["supp", CVSS40.SUPP]]) {
      if (keys.some((k) => m[k] !== "X")) $(`#cvss4-${id}`).open = true;
    }
    return true;
  }

  input.addEventListener("keydown", (e) => { if (e.key === "Enter") load(input.value); });
  input.addEventListener("change", () => load(input.value));
  input.addEventListener("paste", () => setTimeout(() => load(input.value), 0));

  $("#cvss4-copy").addEventListener("click", async () => {
    if (!CVSS40.complete(m)) { status.textContent = "Choose all base metrics first."; return; }
    try {
      await navigator.clipboard.writeText(CVSS40.vector(m));
      status.textContent = "Vector copied.";
    } catch {
      input.select();
      status.textContent = "Press Ctrl+C to copy the selected vector.";
    }
  });

  $("#cvss4-reset").addEventListener("click", () => {
    m = CVSS40.defaults();
    syncRadios();
    update(true);
  });

  function fromHash() {
    let h = "";
    try { h = decodeURIComponent(location.hash.slice(1)); } catch { h = location.hash.slice(1); }
    if (CVSS40.complete(m) && h === CVSS40.vector(m)) return;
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
