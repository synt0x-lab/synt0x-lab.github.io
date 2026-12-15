// Secret finder and redactor. Finds credentials in pasted text (logs, configs, stack traces) with
// documented patterns and produces a redacted copy. Runs entirely in the browser: nothing is sent
// anywhere or stored, and found values are only ever shown masked. Output uses textContent only.
// The HAR sanitizer loads this file too and reuses SECRETS.

const SECRETS = (() => {
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const MAX_LEN = 4 * 1024 * 1024;
  const MAX_HITS = 5000;

  const PLACEHOLDER = /^(\[?redacted|\$\{|\$\(|\{\{|<|%\(?|\*+$|x{4,}$|\.{3}|changeme|change_me|password$|passwd$|secret$|null$|none$|nil$|true$|false$|undefined$|example|redacted|your[_-]|my[_-]?(password|secret|token)|placeholder|dummy|test$|todo)/i;
  const REFERENCE = /^(process\.env|os\.environ|os\.getenv|getenv|env\(|env\.|config\.|settings\.|secrets\.|vault:|ref\+|self\.|this\.|params\.|args\.|request\.|req\.)/i;
  const PASSWORDISH = /pass(word|wd)?|pwd/i;

  function entropy(s) {
    const freq = new Map();
    for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
    let h = 0;
    for (const n of freq.values()) { const p = n / s.length; h -= p * Math.log2(p); }
    return h;
  }

  // Each rule: id, name, severity, pattern (flags g + d), what it is and what to do. Order is
  // priority: header-shaped rules first (a Bearer header is reported as one, not as a bare JWT),
  // vendor patterns next, the guessing rule last.
  // The named group "s" marks the secret itself; without it, the whole match is the secret.
  const R = (id, name, sev, re, why, check) => ({ id, name, sev, re: new RegExp(re.source, `${re.flags.replace(/[gd]/g, "")}gd`), why, check });
  const RULES = [
    R("private-key", "Private key", "critical", /-----BEGIN[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----/, "A private key block. Whoever has it can sign, decrypt or log in as its owner. Treat it as compromised and replace the key pair."),
    R("cookie-header", "Cookie header", "medium", /^[ \t>]*(?:set-)?cookie\s*:\s*(?<s>\S.*)$/im, "Cookies usually carry the session. A copied Cookie header lets anyone resume the session until it ends."),
    R("bearer", "Bearer token", "high", /\bbearer\s+(?<s>[A-Za-z0-9._~+/-]{16,}=*)/i, "An access token from an Authorization header. Whoever holds it acts as the user until it expires."),
    R("basic-auth", "Basic authentication credentials", "high", /\bauthorization["']?\s*[:=]\s*["']?basic\s+(?<s>[A-Za-z0-9+/]{8,}=*)/i, "Base64 is an encoding, not encryption: this is a user name and password in plain text. Change the password."),
    R("url-credentials", "Password in a URL or connection string", "high", /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/'"<>]+:(?<s>[^\s@/'"<>]+)@[^\s/'"<>]+/i, "A user name and password embedded in a URL, typical of database connection strings. Change the password."),
    R("aws-access-key-id", "AWS access key ID", "high", /\b(?<s>(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b/, "Identifies an AWS key. On its own it isn't a secret, but it's rarely far from its secret key; search the surrounding text."),
    R("aws-secret-key", "AWS secret access key", "critical", /(?:aws_?secret_?access_?key|aws_?secret_?key|secret_?access_?key)["']?\s*[:=]\s*["']?(?<s>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])/i, "Together with the access key ID, this gives API access to the AWS account. Deactivate the key in IAM and check CloudTrail for its use."),
    R("github-token", "GitHub token", "critical", /\b(?<s>gh[pousr]_[A-Za-z0-9]{36,255})\b/, "A GitHub personal access, OAuth, app or refresh token. Revoke it in the GitHub settings of the account or app that issued it."),
    R("github-pat", "GitHub fine-grained token", "critical", /\b(?<s>github_pat_[A-Za-z0-9_]{82})\b/, "A fine-grained GitHub personal access token. Revoke it in the owner's developer settings."),
    R("gitlab-token", "GitLab token", "critical", /\b(?<s>gl(?:pat|dt|ptt|rt|cbt|soat)-[A-Za-z0-9_-]{20,})/, "A GitLab access, deploy, trigger or runner token. Revoke it in GitLab."),
    R("slack-token", "Slack token", "critical", /\b(?<s>xox[abposre]-[A-Za-z0-9-]{10,})/, "A Slack bot, user or app token. Revoke it in the Slack app settings."),
    R("slack-webhook", "Slack webhook URL", "high", /(?<s>https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9+/_-]{20,})/, "Anyone with the URL can post messages to the channel, which makes it a ready-made phishing channel. Regenerate it."),
    R("discord-webhook", "Discord webhook URL", "high", /(?<s>https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{30,})/, "Anyone with the URL can post to the channel. Delete and recreate the webhook."),
    R("stripe-secret", "Stripe secret key", "critical", /\b(?<s>(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})/, "A Stripe secret or restricted key. A live key can create charges and refunds and read customer data. Roll it in the Stripe dashboard."),
    R("google-api-key", "Google API key", "high", /\b(?<s>AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])/, "A Google Cloud API key. Some are meant to be public (Maps in a web page) and should then be restricted by referrer and API; unrestricted keys can run up bills or read data."),
    R("google-oauth-secret", "Google OAuth client secret", "critical", /\b(?<s>GOCSPX-[A-Za-z0-9_-]{28})(?![A-Za-z0-9_-])/, "The client secret of a Google OAuth app. Reset it in the Google Cloud console."),
    R("openai-key", "OpenAI API key", "critical", /\b(?<s>sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}))(?![A-Za-z0-9_-])/, "An OpenAI API key; usage is billed to its owner. Revoke it in the OpenAI dashboard."),
    R("anthropic-key", "Anthropic API key", "critical", /\b(?<s>sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})(?![A-Za-z0-9_-])/, "An Anthropic API key; usage is billed to its owner. Revoke it in the Anthropic Console."),
    R("sendgrid", "SendGrid API key", "critical", /\b(?<s>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])/, "Can send e-mail as the account's verified domains, the classic phishing asset. Delete the key in SendGrid."),
    R("twilio", "Twilio API key", "high", /\b(?<s>SK[0-9a-f]{32})\b/, "A Twilio API key SID; with its secret it can send messages and place calls. Check for the secret nearby."),
    R("npm", "npm access token", "critical", /\b(?<s>npm_[A-Za-z0-9]{36})\b/, "Can publish packages as its owner: a supply-chain risk for everyone who installs them. Revoke it on npmjs.com."),
    R("pypi", "PyPI token", "critical", /\b(?<s>pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})/, "Can upload packages to PyPI as its owner. Revoke it in the PyPI account settings."),
    R("docker-pat", "Docker Hub token", "critical", /\b(?<s>dckr_pat_[A-Za-z0-9_-]{27,})/, "Can push images to the owner's Docker Hub repositories. Revoke it in Docker Hub."),
    R("vault", "HashiCorp Vault token", "critical", /\b(?<s>hv[sbr]\.[A-Za-z0-9_-]{24,})/, "A Vault token: access to whatever secrets its policy allows. Revoke it with vault token revoke."),
    R("digitalocean", "DigitalOcean token", "critical", /\b(?<s>do[opr]_v1_[a-f0-9]{64})\b/, "A DigitalOcean API or OAuth token. Revoke it in the control panel."),
    R("shopify", "Shopify token", "critical", /\b(?<s>shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b/, "A Shopify access token or shared secret. Rotate it in the app settings."),
    R("telegram", "Telegram bot token", "high", /\b(?<s>\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])/, "Controls a Telegram bot, including reading the messages sent to it. Revoke it with BotFather."),
    R("azure-storage", "Azure storage account key", "critical", /AccountKey=(?<s>[A-Za-z0-9+/]{86}==)/, "Full access to the storage account. Rotate the key in the Azure portal."),
    R("jwt", "JSON Web Token", "high", /\b(?<s>eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)/, "A signed token, usually a session or API credential, valid until it expires. Check its exp with the JWT inspector."),
    R("generic", "Possible secret in an assignment", "medium",
      /(?<k>[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|token)[A-Za-z0-9_.-]*)["']?\s*(?::=|=>|[:=])\s*["']?(?<s>[^\s'"`,;)}{<>]{6,})/i,
      "A value assigned to a name that suggests a secret. This pattern guesses; check whether the value is real.",
      (m) => {
        const v = m.groups.s;
        if (PLACEHOLDER.test(v) || REFERENCE.test(v)) return false;
        if (PASSWORDISH.test(m.groups.k)) return true;
        return v.length >= 12 && entropy(v) >= 3.2;
      }),
  ];

  function lineIndex(text) {
    const starts = [0];
    for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
    return (off) => {
      let lo = 0, hi = starts.length - 1;
      while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= off) lo = mid; else hi = mid - 1; }
      return { line: lo + 1, col: off - starts[lo] + 1 };
    };
  }

  const UNPREFIXED = new Set(["cookie-header", "bearer", "basic-auth", "url-credentials", "aws-secret-key", "azure-storage", "generic", undefined]);

  function mask(value, id) {
    if (id === "private-key") return `${(value.match(/-----BEGIN[^-]*-----/) || ["private key"])[0]} … (${value.split("\n").length} lines)`;
    const v = value.trim();
    // The first characters are shown only where they are a fixed vendor prefix (ghp_, AKIA, sk_l…),
    // never for passwords, cookies or other free-form values.
    if (UNPREFIXED.has(id) || v.length < 12) return `${"•".repeat(8)} (${v.length} chars)`;
    return `${v.slice(0, 4)}…${"•".repeat(4)} (${v.length} chars)`;
  }

  // Scan with every rule, most specific first; a later rule never claims text an earlier one took.
  function scan(text) {
    const s = String(text);
    if (s.length > MAX_LEN) throw new Error("That's more than 4 MiB of text. Split it and scan the parts.");
    const taken = [];
    const overlaps = (a, b) => taken.some(([x, y]) => a < y && x < b);
    const hits = [];
    let truncated = false;
    for (const rule of RULES) {
      rule.re.lastIndex = 0;
      let m;
      while ((m = rule.re.exec(s))) {
        if (m[0] === "") { rule.re.lastIndex++; continue; }
        const [a, b] = m.indices.groups && m.indices.groups.s ? m.indices.groups.s : m.indices[0];
        if (overlaps(m.index, m.index + m[0].length) || overlaps(a, b)) continue;
        if (rule.check && !rule.check(m)) continue;
        taken.push([a, b]);
        hits.push({ rule: rule.id, name: rule.name, sev: rule.sev, why: rule.why, start: a, end: b, value: s.slice(a, b) });
        if (hits.length >= MAX_HITS) { truncated = true; break; }
      }
      if (truncated) break;
    }
    const pos = lineIndex(s);
    hits.sort((x, y) => x.start - y.start);
    for (const h of hits) Object.assign(h, pos(h.start), { masked: mask(h.value, h.rule) });
    hits.truncated = truncated;
    return hits;
  }

  const label = (id) => `[REDACTED:${id}]`;

  function redact(text, hits = scan(text)) {
    const s = String(text);
    let out = "", at = 0;
    for (const h of [...hits].sort((x, y) => x.start - y.start)) {
      out += s.slice(at, h.start) + label(h.rule);
      at = h.end;
    }
    return out + s.slice(at);
  }

  // Convenience for callers that redact many small strings (the HAR sanitizer).
  function redactString(s) {
    const hits = scan(s);
    return hits.length ? { text: redact(s, hits), hits } : { text: s, hits };
  }

  function summary(hits) {
    const by = new Map();
    for (const h of hits) {
      const e = by.get(h.rule) || { rule: h.rule, name: h.name, sev: h.sev, why: h.why, count: 0, lines: [] };
      e.count++;
      if (e.lines.length < 12) e.lines.push(h.line);
      by.set(h.rule, e);
    }
    return [...by.values()].sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev] || b.count - a.count);
  }

  return { scan, redact, redactString, summary, mask, entropy, RULES, SEV_ORDER };
})();

if (typeof module !== "undefined" && typeof document === "undefined") module.exports = SECRETS;

if (typeof document !== "undefined" && document.getElementById("secrets")) {
  // Built from parts so that the page source holds no complete token for other scanners to flag.
  // None of these values is real.
  const j = (...p) => p.join("");
  const EXAMPLE = [
    "2026-11-30T09:14:02Z INFO  starting worker, env=production",
    j("2026-11-30T09:14:02Z DEBUG db url: postgres://app:", "Wint3r-is-c0ming", "@db.internal:5432/orders"),
    j("2026-11-30T09:14:03Z DEBUG outgoing request headers: {'Authorization': 'Bearer ", "eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiJzdmMtd29ya2VyIiwiZXhwIjoxOTAwMDAwMDAwfQ", ".c2lnbmF0dXJlLW5vdC1yZWFs", "'}"),
    j("2026-11-30T09:14:03Z DEBUG aws_access_key_id=", "AKIA", "IOSFODNN7EXAMPLE"),
    j("2026-11-30T09:14:03Z DEBUG aws_secret_access_key=", "wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"),
    j("2026-11-30T09:14:04Z WARN  retrying webhook https://hooks.slack.com/services/", "T00000000/B00000000/", "XXXXXXXXXXXXXXXXXXXXXXXX"),
    j("2026-11-30T09:14:05Z ERROR payment failed: stripe key ", "sk_", "live_", "4eC39HqLyjWDarjtT1zdp7dc"),
    "2026-11-30T09:14:05Z INFO  config: retries=3 timeout=30s password=${DB_PASSWORD}",
    j("2026-11-30T09:14:06Z DEBUG smtp_password = \"", "hunter2-", "prod\""),
  ].join("\n");
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const n = Object.assign(document.createElement(tag), props);
    n.append(...kids);
    return n;
  };
  const input = $("secrets-input");
  const status = $("secrets-status");
  const out = $("secrets-out");
  let timer = 0;

  function render() {
    let hits;
    try {
      hits = SECRETS.scan(input.value);
    } catch (e) {
      out.hidden = true;
      status.textContent = e.message;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    input.removeAttribute("aria-invalid");
    status.textContent = "";
    if (!input.value.trim()) { out.hidden = true; return; }
    out.hidden = false;
    const groups = SECRETS.summary(hits);
    $("secrets-summary").textContent = hits.length
      ? `${hits.length} finding${hits.length === 1 ? "" : "s"} of ${groups.length} kind${groups.length === 1 ? "" : "s"}${hits.truncated ? " (stopped at the limit; split the text)" : ""}`
      : "Nothing matched. That doesn't prove the text is clean: see what the patterns can't catch, below.";
    $("secrets-groups").replaceChildren(...groups.map((g) => el("li", { className: "finding" },
      el("span", { className: `sev sev--${g.sev}`, textContent: g.sev }),
      el("div", {}, el("b", { textContent: `${g.name}${g.count > 1 ? ` × ${g.count}` : ""}` }),
        el("p", { textContent: `${g.why} Line${g.lines.length > 1 ? "s" : ""} ${g.lines.join(", ")}${g.count > g.lines.length ? ", …" : ""}.` })))));
    $("secrets-hits-block").hidden = hits.length === 0;
    $("secrets-hits").replaceChildren(...hits.slice(0, 500).map((h) => el("tr", {},
      el("td", { textContent: `${h.line}:${h.col}` }),
      el("td", { textContent: h.name }),
      el("td", { textContent: h.masked }))));
    $("secrets-redacted").value = SECRETS.redact(input.value, hits);
  }

  const later = () => { clearTimeout(timer); timer = setTimeout(render, 200); };
  input.addEventListener("input", later);
  $("secrets-example").addEventListener("click", () => { input.value = EXAMPLE; render(); });
  $("secrets-clear").addEventListener("click", () => { input.value = ""; render(); input.focus(); });
  $("secrets-copy").addEventListener("click", async () => {
    const btn = $("secrets-copy");
    try { await navigator.clipboard.writeText($("secrets-redacted").value); btn.textContent = "copied"; } catch { $("secrets-redacted").select(); btn.textContent = "select + copy"; }
    setTimeout(() => { btn.textContent = "copy"; }, 1500);
  });
}
