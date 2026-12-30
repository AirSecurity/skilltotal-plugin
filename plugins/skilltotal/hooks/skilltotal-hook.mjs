// packages/agent-hook/src/cli.ts
import { homedir as homedir9 } from "node:os";

// packages/contracts/src/decision.ts
var DECISION = {
  safe: "allow",
  potential_risk: "review",
  unsafe: "block",
  malicious: "block"
};
var decisionOf = (verdict) => verdict ? DECISION[verdict] : "unknown";
function repoSpeaks(r) {
  const repo = r.repo;
  if (!repo)
    return null;
  if (repo.own?.decision === "block")
    return repo;
  const gave = repo.own?.decision === r.decision || repo.verdict !== null && decisionOf(repo.verdict) === r.decision;
  const addons = r.addons ?? (r.addon ? [r.addon] : []);
  return gave && addons.every((a) => a.decision !== r.decision) ? repo : null;
}
var partlySafe = (a) => a.verdict === "safe" && a.decision === "unknown";
var NO_SCAN_HELPS = new Set(["content_too_large", "unsupported_content"]);
function reportIn(addons, at) {
  const same = (a, b) => a.toLowerCase() === b.toLowerCase();
  return addons.find((a) => a.source.kind === "github" && same(a.source.owner, at.owner) && same(a.source.repo, at.repo))?.reportUrl;
}
var foldSkillName = (name) => name.toLowerCase().replace(/[\s_-]+/g, "-");
function pickSkills(items, want, namesOf) {
  const exact = items.filter((i) => namesOf(i)[0]?.toLowerCase() === want.toLowerCase());
  if (exact.length)
    return exact;
  const folded = foldSkillName(want);
  return items.filter((i) => namesOf(i).some((n) => n !== undefined && foldSkillName(n) === folded));
}

// packages/contracts/src/scannable.ts
var LAUNCH_SCAN_TYPES = ["skill", "mcp", "plugin"];
var SECRET_KINDS = [
  "openai_key",
  "github_token",
  "slack_token",
  "aws_key",
  "google_key",
  "bearer",
  "private_key",
  "jwt",
  "password_assignment",
  "token_assignment"
];
function isSecretKind(value) {
  return SECRET_KINDS.includes(value);
}

// packages/contracts/src/problem-codes.ts
var WAITLIST_PROBLEM_CODE = "waitlist";

// packages/contracts/src/normalize.ts
var MAX_MARKS = 30;
var LONG_RUN = new RegExp(`([\\p{M}\\uFF9E\\uFF9F]{${MAX_MARKS}})[\\p{M}\\uFF9E\\uFF9F]+`, "gu");
var normalizeText = (text, form) => (text.length > MAX_MARKS ? text.replace(LONG_RUN, "$1") : text).normalize(form);

// packages/contracts/src/analytics.ts
var CLIENT_HEADER = "x-skilltotal-client";
var PLUGIN_CLIENT = "claude-plugin";
var PLUGIN_USER_AGENT = "skilltotal-claude-plugin";
var CLI_CLIENT = "cli";
var CLIENT_HEADER_VALUES = {
  [PLUGIN_CLIENT]: "claude-plugin",
  [CLI_CLIENT]: "cli"
};

// packages/contracts/src/install-clients.ts
var SITE_ORIGIN = "https://skilltotal.com";
var MCP_URL = "https://api.skilltotal.com/mcp";
var INSTALL_MD_URL = `${SITE_ORIGIN}/install.md`;
var CLI_PACKAGE = "@air-security/skilltotal";
var PLUGIN_REPO = "AirSecurity/skilltotal-plugin";
var CLAUDE_PLUGIN_COMMANDS = {
  addMarketplace: `claude plugin marketplace add ${PLUGIN_REPO}`,
  install: "claude plugin install skilltotal@skilltotal"
};
var VERIFY_ADDON_URL = "https://github.com/anthropics/skills/tree/main/skills/pdf";
var VERIFY_REPO = "anthropics/skills";
var PAIR_CODE_PATTERN = /^[A-HJ-NP-Z2-9]{4}-?[A-HJ-NP-Z2-9]{4}$/;
function isPairCode(v) {
  return PAIR_CODE_PATTERN.test(v);
}
var PAIR_HEADER = "x-skilltotal-pair";
var PAIR_TTL_MS = 15 * 60000;
function normalizePairCode(v) {
  if (typeof v !== "string")
    return null;
  const code = v.trim().toUpperCase();
  return isPairCode(code) ? code.replace("-", "") : null;
}
var REPO_SLUG = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;
function isRepoSlug(v) {
  return typeof v === "string" && REPO_SLUG.test(v) && !v.endsWith("/.") && !v.endsWith("/..");
}
function repoOf(o) {
  if (o?.repo === undefined)
    return;
  if (!isRepoSlug(o.repo))
    throw new RangeError("Not a GitHub repository");
  return o.repo;
}
function pairOf(o) {
  if (o?.pair === undefined)
    return;
  const code = o.pair.trim().toUpperCase();
  if (!isPairCode(code))
    throw new RangeError("Not a pairing code");
  return code;
}
var DEVICE_HEADER = "x-skilltotal-device";
var DEVICE_ID_PATTERN = /^dev_[0-9A-Za-z]{22}$/;
function isDeviceId(v) {
  return typeof v === "string" && DEVICE_ID_PATTERN.test(v);
}
var AGENT_ADDONS_SYNC_MAX = 500;
var DEVICE_LINK_TTL_MS = 10 * 60000;
var SAFE_URL = /^https?:\/\/[A-Za-z0-9.:-]+(\/[A-Za-z0-9._~/-]*)?$/;
function mcpUrlFor(o) {
  const base = o?.mcpUrl ?? MCP_URL;
  if (!SAFE_URL.test(base))
    throw new RangeError("Not an MCP server address");
  const pair = pairOf(o);
  return pair ? `${base}?pair=${pair}` : base;
}
function shellUrl(o) {
  const url = mcpUrlFor(o);
  return url.includes("?") ? `'${url}'` : url;
}
var pairFlag = (o) => {
  const pair = pairOf(o);
  return pair ? ` --pair ${pair}` : "";
};
var initCommand = (id) => (o) => `npx ${CLI_PACKAGE} init --client ${id}${pairFlag(o)}`;
var json = (v) => JSON.stringify(v, null, 2);
var mcpServers = (server) => json({ mcpServers: { skilltotal: server } });
var base64 = (s) => btoa(s);
var AGENT_VERIFY = `Use SkillTotal to check ${VERIFY_ADDON_URL} and tell me the verdict.`;
var agentVerify = (o) => {
  const repo = repoOf(o);
  return repo ? `Use SkillTotal to check https://github.com/${repo} and tell me the verdict.` : AGENT_VERIFY;
};
function agentPrompt(name) {
  return (o) => {
    const pair = pairOf(o);
    const steps = `Set up SkillTotal for ${name} on this machine: read ${INSTALL_MD_URL}, follow the ${name} steps, then run its Verify call and tell me the result`;
    return pair ? `${steps}, and use pairing code ${pair}.` : `${steps}.`;
  };
}
var INSTALL_CLIENTS = [
  {
    id: "claude-code",
    name: "Claude Code",
    kind: "agent",
    installs: "plugin",
    init: initCommand("claude-code"),
    command: (o) => {
      const { addMarketplace, install } = CLAUDE_PLUGIN_COMMANDS;
      const pair = o?.pluginCode ? pairOf(o) : null;
      return pair ? `${addMarketplace} && ${install} --config pair=${pair} || ${install}` : `${addMarketplace} && ${install}`;
    },
    mcpCommand: (o) => `claude mcp add --transport http skilltotal ${shellUrl(o)}`,
    config: (o) => ({
      path: ".mcp.json",
      format: "json",
      text: mcpServers({ type: "http", url: mcpUrlFor(o) })
    }),
    verify: AGENT_VERIFY,
    tryCommand: (o) => {
      const pair = pairOf(o);
      const ask = agentVerify(o);
      return pair ? `SKILLTOTAL_PAIR=${pair} claude "${ask}"` : `claude "${ask}"`;
    },
    promptLink: (o) => `claude-cli://open?q=${encodeURIComponent(agentPrompt("Claude Code")(o))}`,
    agentPrompt: agentPrompt("Claude Code")
  },
  {
    id: "cursor",
    name: "Cursor",
    kind: "agent",
    installs: "mcp",
    init: initCommand("cursor"),
    config: (o) => ({ path: ".cursor/mcp.json", format: "json", text: mcpServers({ url: mcpUrlFor(o) }) }),
    deeplink: (o) => {
      const query = `name=skilltotal&config=${encodeURIComponent(base64(JSON.stringify({ url: mcpUrlFor(o) })))}`;
      return {
        label: "cursor",
        href: `cursor://anysphere.cursor-deeplink/mcp/install?${query}`,
        web: `https://cursor.com/install-mcp?${query}`
      };
    },
    verify: AGENT_VERIFY,
    agentPrompt: agentPrompt("Cursor")
  },
  {
    id: "vscode",
    name: "VS Code",
    kind: "agent",
    installs: "mcp",
    init: initCommand("vscode"),
    command: (o) => `code --add-mcp '${JSON.stringify({ name: "skilltotal", type: "http", url: mcpUrlFor(o) })}'`,
    config: (o) => ({
      path: ".vscode/mcp.json",
      format: "json",
      text: json({ servers: { skilltotal: { type: "http", url: mcpUrlFor(o) } } })
    }),
    deeplink: (o) => {
      const href = `vscode:mcp/install?${encodeURIComponent(JSON.stringify({ name: "skilltotal", type: "http", url: mcpUrlFor(o) }))}`;
      return { label: "vscode", href, web: `https://vscode.dev/redirect?url=${encodeURIComponent(href)}` };
    },
    verify: AGENT_VERIFY,
    agentPrompt: agentPrompt("VS Code")
  },
  {
    id: "claude-ai",
    name: "Claude apps",
    kind: "agent",
    installs: "app",
    config: (o) => ({ path: null, format: "url", text: mcpUrlFor(o) }),
    deeplink: (o) => {
      const href = `https://claude.ai/customize/connectors?modal=add-custom-connector&connectorName=SkillTotal&connectorUrl=${encodeURIComponent(mcpUrlFor(o))}`;
      return { label: "claude-ai", href, web: href };
    },
    verify: AGENT_VERIFY,
    agentPrompt: agentPrompt("Claude apps")
  },
  {
    id: "codex",
    name: "Codex",
    kind: "agent",
    installs: "mcp",
    init: initCommand("codex"),
    command: (o) => `codex mcp add skilltotal --url ${shellUrl(o)}`,
    config: (o) => ({
      path: "~/.codex/config.toml",
      format: "toml",
      text: `[mcp_servers.skilltotal]
url = "${mcpUrlFor(o)}"`
    }),
    verify: AGENT_VERIFY,
    agentPrompt: agentPrompt("Codex")
  },
  {
    id: "gemini-cli",
    name: "Gemini CLI",
    kind: "agent",
    installs: "mcp",
    init: initCommand("gemini-cli"),
    command: (o) => `gemini mcp add --transport http skilltotal ${shellUrl(o)}`,
    config: (o) => ({
      path: "~/.gemini/settings.json",
      format: "json",
      text: mcpServers({ httpUrl: mcpUrlFor(o) })
    }),
    verify: AGENT_VERIFY,
    agentPrompt: agentPrompt("Gemini CLI")
  },
  {
    id: "windsurf",
    name: "Windsurf",
    kind: "agent",
    installs: "mcp",
    init: initCommand("windsurf"),
    config: (o) => ({
      path: "~/.codeium/windsurf/mcp_config.json",
      format: "json",
      text: mcpServers({ serverUrl: mcpUrlFor(o) })
    }),
    verify: AGENT_VERIFY,
    agentPrompt: agentPrompt("Windsurf")
  },
  {
    id: "other",
    name: "Any other client",
    kind: "agent",
    installs: "mcp",
    command: (o) => `npx -y ${CLI_PACKAGE} mcp${pairFlag(o)}`,
    config: (o) => {
      const pair = pairOf(o);
      const args = ["-y", CLI_PACKAGE, "mcp", ...pair ? ["--pair", pair] : []];
      return { path: null, format: "json", text: mcpServers({ command: "npx", args }) };
    },
    verify: AGENT_VERIFY,
    agentPrompt: agentPrompt("your MCP client")
  },
  {
    id: "terminal",
    name: "Terminal",
    kind: "cli",
    installs: "cli",
    command: (o) => `npx ${CLI_PACKAGE} check ${repoOf(o) ?? "<owner>/<repo>"}${pairFlag(o)}`,
    verify: `npx ${CLI_PACKAGE} check ${VERIFY_REPO}`,
    tryCommand: (o) => `npx ${CLI_PACKAGE} check ${repoOf(o) ?? VERIFY_REPO}${pairFlag(o)}`,
    agentPrompt: (o) => {
      const pair = pairOf(o);
      const ask = `Before you install an add-on from a repository, run \`npx ${CLI_PACKAGE} check <owner>/<repo>\` and don't install it if the command exits non-zero. Try it now on ${repoOf(o) ?? VERIFY_REPO}`;
      return pair ? `${ask} with \`--pair ${pair}\`, and tell me the result.` : `${ask} and tell me the result.`;
    }
  },
  {
    id: "github",
    name: "GitHub",
    kind: "ci",
    installs: "ci",
    verify: "Open a pull request that adds or changes a skill: SkillTotal adds a check and one comment.",
    agentPrompt: () => `Set up SkillTotal checks on this repository's pull requests: read ${INSTALL_MD_URL}, follow the GitHub steps, and tell me what I need to approve.`
  }
];
var INSTALL_CLIENT_IDS = new Set(INSTALL_CLIENTS.map((c) => c.id));
// packages/messages/src/en/common.json
var common_default = {
  botCheck: {
    cancel: "Cancel",
    checking: "Checking you're not a bot…",
    tick: "Tick the box to confirm you're human, and we'll carry on.",
    title: "One quick check"
  },
  checked: {
    addons: {
      one: "{count} add-on",
      other: "{count} add-ons"
    },
    bottomLine: "SkillTotal's own checks found no risk in what they read. They don't see what it does when it runs, so it isn't Safe.",
    ciLine: "Checked: SkillTotal's own checks of its {groups} found no risk, but no scan read what it does when it runs. Neutral: never a pass or a fail.",
    ciLineUnfinished: "Checked: SkillTotal's own checks of its {groups} found no risk, but its package lookups didn't finish and no scan read what it does when it runs. Neutral: never a pass or a fail.",
    definition: "Read by SkillTotal's own checks with no risk found, but not scanned: these checks don't see what an MCP server or plugin does when it runs.",
    group: {
      code: "code",
      config: "config entry",
      lookups: "package lookups",
      plugin: "plugin manifest and marketplace entry"
    },
    label: "Checked",
    notPublic: "Its package wasn't looked up: SkillTotal only sends a private scan's package names it already knows are public.",
    notPublicLocal: "Its package was matched against SkillTotal's own copy of OSV's advisories, so its name never left SkillTotal; it wasn't sent to npm or PyPI, since SkillTotal only sends a private scan's package names it already knows are public.",
    notPublicSome: "Some packages weren't looked up: SkillTotal only sends a private scan's package names it already knows are public.",
    notPublicSomeLocal: "Some packages were matched only against SkillTotal's own copy of OSV's advisories: SkillTotal only sends a private scan's package names it already knows are public.",
    notPublicStale: "Its package wasn't looked up: SkillTotal's copy of OSV's advisories was out of date, and it only sends a private scan's package names it already knows are public. The next scan tries again.",
    repoLine: "No add-on was scanned. SkillTotal's own checks read {addons} ({groups}) and found no risk. They don't see what an add-on does when it runs, so it isn't Safe.",
    repoLineUnfinished: "No add-on was scanned. SkillTotal's own checks read {addons} ({groups}) and found no risk, but some package lookups didn't finish. They don't see what an add-on does when it runs, so it isn't Safe.",
    reportLine: "Checked: SkillTotal's own checks of its {groups} found no risk. They don't see what it does when it runs, so it isn't Safe.",
    reportLineUnfinished: "Checked: SkillTotal's own checks of its {groups} found no risk, but its package lookups didn't finish. They don't see what it does when it runs, so it isn't Safe."
  },
  limits: {
    freeScans: "{limit, plural, one {# free scan} other {# free scans}} {period, select, month {a month} other {a day}}",
    freeScansUnknown: "Free scans with an account",
    left: "{left, number} of {limit, plural, one {# scan} other {# scans}} left {period, select, month {this month} other {today}}",
    leftTodaySpent: "Today's {cap, number} used · {left, number} left {period, select, month {this month} other {today}}",
    leftWithToday: "{left, number} of {limit, plural, one {# scan} other {# scans}} left {period, select, month {this month} other {today}} · {today, number} left today",
    pill: "{left, number} left {period, select, month {this month} other {today}}",
    pillTitle: "{left} · {resets}",
    pillTodaySpent: "0 today · {left, number} this month",
    resetsIn: "Resets in {countdown}",
    resetsOn: "Resets {day}",
    resetsSoon: "Resets in a few hours",
    signInReason: "Reading reports never needs an account. {limit, plural, one {# free scan} other {# free scans}} {period, select, month {a month} other {a day}}, {workEmailLimit, number} with a work email{repos, plural, =0 {} one {, and room for # private repository} other {, and room for # private repositories}}.",
    signInReasonUnknown: "Reading reports never needs an account. Free scans with an account, more with a work email.",
    workEmailReason: "Sign in with a work email to get {limit, plural, one {# scan} other {# scans}} {period, select, month {a month} other {a day}}{repos, plural, =0 {} one {, and room for # private repository} other {, and room for # private repositories}}.",
    workEmailReasonDay: "Sign in with a work email to get {day, plural, one {# scan} other {# scans}} a day and {limit, number} {period, select, month {a month} other {a day}}{repos, plural, =0 {} one {, and room for # private repository} other {, and room for # private repositories}}.",
    workEmailReasonUnknown: "Sign in with a work email to get more scans.",
    workEmailShort: "{limit, number} {period, select, month {a month} other {a day}}{repos, plural, =0 {} one {, and room for # private repository} other {, and room for # private repositories}}",
    workEmailShortDay: "{day, number} a day and {limit, number} {period, select, month {a month} other {a day}}{repos, plural, =0 {} one {, and room for # private repository} other {, and room for # private repositories}}"
  },
  meter: {
    noLimit: "{value} · no limit"
  },
  noRiskFound: "No Risk Found",
  notLatest: {
    latest: "See the latest report",
    scannedAt: "Scanned at <mono>{sha}</mono>, not the latest commit"
  },
  ok: "OK",
  share: {
    action: "Share",
    copied: "Link copied",
    failed: "Couldn't copy the link",
    privateOnly: "Only you can open it."
  },
  stillReading: {
    bottomLine: "We haven't finished scanning this add-on. Wait for its verdict before installing."
  },
  type: {
    label: {
      command: "Command",
      hook: "Hook",
      instructions: "Instructions file",
      mcp: "MCP server",
      plugin: "Plugin",
      rule: "Rule",
      skill: "Skill",
      subagent: "Sub-agent"
    },
    mcpCustomCommand: "MCP servers started with a custom command",
    notPicked: "Not scanned: the scan that found it left it out.",
    notScanned: "Scanning {types} is available with AIR Enterprise.",
    notScannedCi: "Not scanned: scanning {types} is available with AIR Enterprise. Listed only; no scan used.",
    notScannedPublic: "Not scanned: public scans don't read this type of add-on.",
    pluginNoPartScanned: "Not scanned: none of its parts was scanned.",
    pluginNoParts: "Not scanned: SkillTotal found no parts in this plugin to scan.",
    plural: {
      command: "commands",
      hook: "hooks",
      instructions: "CLAUDE.md and AGENTS.md files",
      mcp: "MCP servers",
      plugin: "plugins",
      rule: "rules",
      skill: "skills",
      subagent: "sub-agents"
    }
  },
  unreadFiles: {
    bottomLine: "We didn't scan every file this skill uses. Review the findings before installing."
  },
  verdict: {
    cautious: {
      malicious: {
        bottomLine: "The scan found behaviour with no legitimate use, such as hidden instructions or a covert data channel. Don't install it.",
        definition: "Behaviour with no legitimate use, like hidden instructions or covert data channels.",
        label: "Dangerous"
      },
      potential_risk: {
        bottomLine: "Uses capabilities that can be risky in the wrong context. Review the findings before installing.",
        definition: "Capabilities that can be risky in specific contexts but aren't harmful on their own, like database access.",
        label: "Potential risk"
      },
      safe: {
        bottomLine: "No risks found in the checks we ran.",
        definition: "No finding counted against this add-on.",
        label: "Safe"
      },
      unsafe: {
        bottomLine: "Shows risky patterns that put your agent at real risk. Don't install it as is.",
        definition: "Patterns that expose your agent to actual risk.",
        label: "Unsafe"
      }
    },
    current: {
      malicious: {
        bottomLine: "Built to act as an attack vector. Do not install.",
        definition: "Signatures of malicious intent, built to act as an attack vector.",
        label: "Malicious"
      },
      potential_risk: {
        bottomLine: "Uses capabilities that can be risky in the wrong context. Review the findings before installing.",
        definition: "Capabilities that can be risky in specific contexts but aren't harmful on their own, like database access.",
        label: "Potential risk"
      },
      safe: {
        bottomLine: "No risks found in the checks we ran.",
        definition: "No finding counted against this add-on.",
        label: "Safe"
      },
      unsafe: {
        bottomLine: "Shows dangerous patterns that put your agent at real risk. Don't install it as is.",
        definition: "Dangerous patterns that expose your agent to actual risk.",
        label: "Unsafe"
      }
    }
  },
  wording: {
    owaspCaughtBy: "The {verdict} verdict",
    owaspTooltip: {
      cautious: "OWASP Agentic Skills Top 10, AST01: Malicious Skills.",
      current: "OWASP Agentic Skills Top 10, AST01: skills built to act as an attack vector."
    },
    recentFlagged: "Recent reports"
  },
  workEmail: {
    addedToast: "Your work email is added.",
    change: "Use another email",
    codeLabel: "6-digit code",
    codePlaceholder: "6-digit code",
    codeSent: "We sent a code to <b>{email}</b>. It works for 10 minutes.",
    confirm: "Confirm",
    done: "<b>{email}</b> is added. You now get {limit, plural, one {# scan} other {# scans}} {period, select, month {a month} other {a day}}{capped, select, yes {{period, select, month {, up to {day, number} a day} other {}}} other {}}.{repos, plural, =0 {} one { You also have room for # private repository.} other { You also have room for # private repositories.}}",
    error: {
      alreadyAdded: "Your account already has a work email. Remove it in Account settings to add another.",
      alreadyWork: "Your account already has the work-email limits.",
      botCheck: "The bot check didn't pass. Try again.",
      disposable: "That's a disposable address. Add one from your company.",
      expiredCode: "That code doesn't work any more. Ask for a new one.",
      failed: "The email couldn't be sent. Try again.",
      invalid: "Enter an email address.",
      invalidCode: "That code isn't right. Check it and try again.",
      ownAddress: "That's the address you sign in with.",
      personal: "That's a personal address. Add one from your company.",
      plus: "Add the address without the part after the plus sign.",
      rateLimited: "Too many tries. Try again later.",
      rateLimitedFor: "Too many tries. Try again in {minutes, plural, one {# minute} other {# minutes}}.",
      relay: "That's a forwarding address. Add your own work address.",
      resting: "This address was on another account. It can be added {days} days after it left that one.",
      shortCode: "Enter the 6 digits from the email.",
      signedOut: "You're signed out. Sign in again to add it.",
      taken: "This address belongs to another SkillTotal account.",
      unavailable: "Adding a work email isn't available right now.",
      unchecked: "We can't check this address right now. Try again later.",
      unknown: "Something went wrong. Try again."
    },
    label: "Your work email",
    line: "Add your work email and get {workEmail}. We'll send a code to confirm it.",
    lineUnknown: "Add your work email and get more scans. We'll send a code to confirm it.",
    placeholder: "you@company.com",
    remove: "Remove",
    removed: "Your work email was removed.",
    removeHint: "Removing it takes its limits back. Scans you've used stay used.",
    resend: "Send a new code",
    resendIn: "Send a new code in {seconds}s",
    resent: "We sent a new code.",
    send: "Send code",
    title: "Work email"
  }
};

// packages/messages/src/not-scanned-line.ts
function checkedWords() {
  const { label, bottomLine, definition } = common_default.checked;
  return { label, bottomLine, definition };
}
var unreadFilesLine = () => common_default.unreadFiles.bottomLine;

// packages/contracts/src/quote.ts
var QUOTE_MAX = 240;
var HIDDEN = [
  [0, 8],
  [11, 12],
  [14, 31],
  [127, 159],
  [173, 173],
  [1564, 1564],
  [6158, 6158],
  [8203, 8207],
  [8234, 8238],
  [8288, 8292],
  [8294, 8303],
  [65024, 65039],
  [65279, 65279],
  [917504, 917631],
  [917760, 917999]
];
var isHidden = (cp) => HIDDEN.some(([lo, hi]) => cp >= lo && cp <= hi);
function revealHidden(s) {
  let out = "";
  for (const ch of s) {
    const cp = ch.codePointAt(0) ?? 0;
    out += isHidden(cp) ? `⟦U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟧` : ch;
  }
  return out;
}
var SCHEME = /\b(https?|ftp|wss?|file)(:\/\/)([^\s/?#)\]]*)/gi;
var INLINE_SCHEME = /\b(javascript|data|vbscript):/gi;
var MARKDOWN = /[\\`[\]<>]/g;
function defang(s) {
  return s.replace(SCHEME, (_m, scheme, sep, host) => {
    const fanged = scheme.toLowerCase().replace(/^http/, "hxxp").replace(/^ftp/, "fxp");
    return `${fanged === scheme.toLowerCase() ? `${scheme}[:]//` : `${fanged}${sep}`}${host.replaceAll(".", "[.]")}`;
  }).replace(INLINE_SCHEME, (_m, scheme) => `${scheme}[:]`);
}
function normalizeUntrusted(input, max = QUOTE_MAX) {
  const spaced = revealHidden(normalizeText(input, "NFC").replace(/[\t\n\r]/g, " "));
  const text = defang(escapeMarkdown(spaced.replace(/\s+/g, " ").trim()));
  const chars = Array.from(text);
  if (chars.length <= max)
    return { text, truncated: false };
  let cut = chars.slice(0, Math.max(0, max - 1)).join("");
  const open = cut.lastIndexOf("⟦");
  if (open > cut.lastIndexOf("⟧"))
    cut = cut.slice(0, open);
  cut = dropOddTrailingBackslash(cut);
  return { text: `${cut}…`, truncated: true };
}
function dropOddTrailingBackslash(s) {
  let end = s.length;
  while (end > 0 && s.charAt(end - 1) === "\\")
    end--;
  return (s.length - end) % 2 === 1 ? s.slice(0, -1) : s;
}
function escapeMarkdown(s) {
  return s.replace(MARKDOWN, (ch) => `\\${ch}`);
}
function inlineName(input, max = 80) {
  return normalizeUntrusted(input, max).text.replaceAll("\\`", "'");
}

// packages/contracts/src/verdict-words.ts
var DEFAULT_WORDING = "current";
var SAFE = {
  label: "Safe",
  bottomLine: "No risks found in the checks we ran.",
  definition: "No finding counted against this add-on."
};
var POTENTIAL_RISK = {
  label: "Potential risk",
  bottomLine: "Uses capabilities that can be risky in the wrong context. Review the findings before installing.",
  definition: "Capabilities that can be risky in specific contexts but aren't harmful on their own, like database access."
};
var VERDICT_WORDS = {
  current: {
    safe: SAFE,
    potential_risk: POTENTIAL_RISK,
    unsafe: {
      label: "Unsafe",
      bottomLine: "Shows dangerous patterns that put your agent at real risk. Don't install it as is.",
      definition: "Dangerous patterns that expose your agent to actual risk."
    },
    malicious: {
      label: "Malicious",
      bottomLine: "Built to act as an attack vector. Do not install.",
      definition: "Signatures of malicious intent, built to act as an attack vector."
    }
  },
  cautious: {
    safe: SAFE,
    potential_risk: POTENTIAL_RISK,
    unsafe: {
      label: "Unsafe",
      bottomLine: "Shows risky patterns that put your agent at real risk. Don't install it as is.",
      definition: "Patterns that expose your agent to actual risk."
    },
    malicious: {
      label: "Dangerous",
      bottomLine: "The scan found behaviour with no legitimate use, such as hidden instructions or a covert data channel. Don't install it.",
      definition: "Behaviour with no legitimate use, like hidden instructions or covert data channels."
    }
  }
};
var shownVerdict = (v) => v === "malicious" ? "unsafe" : v;
function shownLabel(verdict, wording = DEFAULT_WORDING) {
  return VERDICT_WORDS[wording][shownVerdict(verdict)].label;
}
var CHECKED_WORDS = checkedWords();
var UNREAD_FILES_LINE = unreadFilesLine();

// packages/contracts/src/parse-url.ts
var DROPPED = /^[\u0000-\u0020]+|[\t\n\r]+/g;
var AUTHORITY = /^[a-z][a-z0-9+.-]*:[\\/]*([^\\/?#]*)/i;
var MAX_HOST = 253;
var MAX_ESCAPED_HOST = 1000;
function parseUrl(raw) {
  if (raw.length > MAX_HOST) {
    const authority = AUTHORITY.exec(raw.replace(DROPPED, ""))?.[1] ?? "";
    const host = authority.slice(authority.lastIndexOf("@") + 1);
    const max = host.includes("%") ? MAX_ESCAPED_HOST : MAX_HOST;
    if (host.length > max && /[^\u0000-\u007f]|%/.test(host))
      throw new TypeError("Invalid URL");
  }
  return new URL(raw);
}

// packages/contracts/src/strings.ts
function trimEndChars(s, chars) {
  let end = s.length;
  while (end > 0 && chars.includes(s.charAt(end - 1)))
    end--;
  return end === s.length ? s : s.slice(0, end);
}
function trimChars(s, chars) {
  let start = 0;
  let end = s.length;
  while (start < end && chars.includes(s.charAt(start)))
    start++;
  while (end > start && chars.includes(s.charAt(end - 1)))
    end--;
  return start === 0 && end === s.length ? s : s.slice(start, end);
}
// plugins/skilltotal/.claude-plugin/plugin.json
var plugin_default = {
  $schema: "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
  name: "skilltotal",
  version: "0.1.0",
  description: "SkillTotal by AIR checks every skill before it runs and every install (skills, MCP servers, plugins) before it starts, and shows you the verdict. It sends a content hash, a name, a link or an MCP server's redacted connection, never files or keys.",
  author: {
    name: "AIR Security",
    url: "https://air.security"
  },
  homepage: "https://skilltotal.com",
  license: "MIT",
  privacyPolicyUrl: "https://skilltotal.com/privacy",
  keywords: [
    "security",
    "skills",
    "supply-chain"
  ],
  userConfig: {
    api_key: {
      type: "string",
      title: "SkillTotal API key",
      description: "Optional. Without a key, skills are still checked before they run and install. A key adds the session-start check, your plan's limits and the MCP server's scan tools. Make one at skilltotal.com/account/settings/api-keys (free; choose Never under expiry).",
      sensitive: true
    },
    pair: {
      type: "string",
      title: "Install code (leave empty)",
      description: "Filled in by the install line copied from skilltotal.com. It is sent with the first check that SkillTotal counts, so it can tell where the install started."
    }
  }
};

// packages/agent-hook/src/device.ts
import { randomInt } from "node:crypto";
import { readFileSync as readFileSync2 } from "node:fs";
import { homedir, platform } from "node:os";
import { join as join2 } from "node:path";

// packages/agent-hook/src/device-key.ts
import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
var DEVICE_CLAIM_TTL_MS = 24 * 60 * 60000;
var deviceFilePath = (home) => join(home, ".skilltotal", "device.json");
var isDeviceKey = (v) => typeof v === "string" && /^st_[A-Za-z0-9_-]{8,200}$/.test(v);
var isClaim = (v) => typeof v === "string" && /^[A-Za-z0-9_-]{20,64}$/.test(v);
function readDeviceFile(home) {
  let raw;
  try {
    raw = JSON.parse(readFileSync(deviceFilePath(home), "utf8"));
  } catch {
    return null;
  }
  if (!raw || typeof raw !== "object" || !isDeviceId(raw.id))
    return null;
  const p = raw.pending;
  const pending = p && typeof p === "object" && isClaim(p.claim) && typeof p.until === "number" && Number.isFinite(p.until) ? { claim: p.claim, until: p.until } : undefined;
  return {
    id: raw.id,
    ...isDeviceKey(raw.key) ? { key: raw.key } : {},
    ...pending ? { pending } : {}
  };
}
function writeDeviceFile(home, next) {
  const file = deviceFilePath(home);
  try {
    mkdirSync(dirname(file), { recursive: true, mode: 448 });
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(next)}
`, { mode: 384 });
    chmodSync(tmp, 384);
    renameSync(tmp, file);
    return true;
  } catch {
    return false;
  }
}
function updateDeviceFile(home, change) {
  const now = readDeviceFile(home);
  if (!now)
    return false;
  const next = { ...now, ...change };
  if (next.key === undefined)
    delete next.key;
  if (next.pending === undefined)
    delete next.pending;
  return writeDeviceFile(home, next);
}
var CLAIM_TIMEOUT_MS = 2000;
async function claimDeviceKey(o) {
  const f = o.fetch ?? fetch;
  try {
    const res = await f(`${o.baseUrl}/v1/devices/claim`, {
      method: "POST",
      headers: { ...o.headers, "content-type": "application/json", [DEVICE_HEADER]: o.deviceId },
      body: JSON.stringify({ claim: o.claim }),
      signal: AbortSignal.timeout(Math.min(o.timeoutMs, CLAIM_TIMEOUT_MS))
    });
    if (res.status === 404 || res.status === 410)
      return { status: "expired" };
    if (!res.ok)
      return { status: "failed" };
    const body = await res.json();
    if (body.status === "linked" && isDeviceKey(body.apiKey))
      return { status: "linked", key: body.apiKey };
    if (body.status === "waiting")
      return { status: "waiting" };
    if (body.status === "expired")
      return { status: "expired" };
    return { status: "failed" };
  } catch {
    return { status: "failed" };
  }
}
function claimsIn(body) {
  const out = [];
  const of = (v) => {
    const c = v?.signIn?.claim;
    if (isClaim(c))
      out.push(c);
  };
  const visit = (r) => {
    if (!r || typeof r !== "object")
      return;
    const o = r;
    of(o.device);
    of(o.missPrompt);
  };
  visit(body);
  const results = body?.results;
  if (Array.isArray(results))
    results.forEach(visit);
  return [...new Set(out)];
}
function deviceKeys(o) {
  const now = o.now ?? Date.now;
  let tried = false;
  const read = () => {
    if (!o.home || o.deviceId() === null)
      return null;
    return readDeviceFile(o.home);
  };
  return {
    current() {
      if (o.configured)
        return;
      return read()?.key;
    },
    async ready() {
      if (o.configured)
        return;
      const file = read();
      if (!file || !o.home)
        return;
      if (file.key || !file.pending || tried)
        return file.key;
      tried = true;
      if (file.pending.until <= now()) {
        updateDeviceFile(o.home, { pending: undefined });
        return;
      }
      const got = await claimDeviceKey({
        baseUrl: o.baseUrl,
        deviceId: file.id,
        claim: file.pending.claim,
        headers: o.headers,
        timeoutMs: o.timeoutMs,
        ...o.fetch ? { fetch: o.fetch } : {}
      });
      if (got.status === "linked") {
        updateDeviceFile(o.home, { key: got.key, pending: undefined });
        return got.key;
      }
      if (got.status === "expired")
        updateDeviceFile(o.home, { pending: undefined });
      return;
    },
    remember(claim) {
      if (o.configured || !o.home || !isClaim(claim))
        return;
      const file = read();
      if (!file || file.key || file.pending?.claim === claim)
        return;
      updateDeviceFile(o.home, { pending: { claim, until: now() + DEVICE_CLAIM_TTL_MS } });
    },
    refused() {
      if (!o.home)
        return;
      if (read()?.key)
        updateDeviceFile(o.home, { key: undefined });
    }
  };
}

// packages/agent-hook/src/device.ts
var ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
var deviceFile = (home = homedir()) => join2(home, ".skilltotal", "device.json");
function newDeviceId() {
  let id = "dev_";
  for (let i = 0;i < 22; i++)
    id += ALPHABET[randomInt(ALPHABET.length)];
  return id;
}
function readDeviceId(home = homedir()) {
  try {
    const v = JSON.parse(readFileSync2(deviceFile(home), "utf8")).id;
    return isDeviceId(v) ? v : null;
  } catch {
    return null;
  }
}
var inCi = (env) => Boolean(env.CI && env.CI !== "false" && env.CI !== "0");
function deviceId(home = homedir(), env = process.env) {
  if (inCi(env))
    return null;
  const known = readDeviceId(home);
  if (known)
    return known;
  const id = newDeviceId();
  return writeDeviceFile(home, { id }) ? id : null;
}
var SYSTEMS = { darwin: "macOS", linux: "Linux", win32: "Windows" };
function deviceLabel(id, system = platform()) {
  return `${SYSTEMS[system] ?? "Device"} · ${id.slice(-4)}`;
}

// packages/agent-hook/src/pair-once.ts
import { createHash } from "node:crypto";
import { mkdirSync as mkdirSync2, rmSync, writeFileSync as writeFileSync2 } from "node:fs";
import { homedir as homedir2 } from "node:os";
import { dirname as dirname2, join as join3 } from "node:path";
var pairMarker = (code, home = homedir2()) => join3(home, ".skilltotal", `paired-${createHash("sha256").update(code).digest("hex").slice(0, 16)}`);
function pairOnce(code, home = homedir2()) {
  const file = pairMarker(code, home);
  let state = "free";
  return {
    take() {
      if (state !== "free")
        return;
      try {
        mkdirSync2(dirname2(file), { recursive: true, mode: 448 });
        writeFileSync2(file, "", { flag: "wx", mode: 384 });
      } catch {
        return;
      }
      state = "held";
      return code;
    },
    keep() {
      if (state === "held")
        state = "kept";
    },
    back() {
      if (state !== "held")
        return;
      state = "free";
      rmSync(file, { force: true });
    }
  };
}

// packages/agent-hook/src/reply.ts
var isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
var isString = (v) => typeof v === "string";
var optional = (v, check) => v === undefined || check(v);
var VERDICTS = ["safe", "potential_risk", "unsafe", "malicious"];
var DECISIONS = ["allow", "review", "block", "unknown"];
var STATUSES = ["found", "not_found", "not_scanned", "checked", "ambiguous"];
var SEVERITIES = ["low", "medium", "high", "critical"];
var isVerdictOrNull = (v) => v === null || VERDICTS.includes(v);
function isFinding(v) {
  return isObject(v) && isString(v.label) && isString(v.category) && SEVERITIES.includes(v.severity);
}
function isAddon(v) {
  return isObject(v) && isString(v.id) && isString(v.name) && isString(v.type) && isVerdictOrNull(v.verdict) && optional(v.checked, (c) => c === true) && optional(v.label, isString) && DECISIONS.includes(v.decision) && Array.isArray(v.topFindings) && v.topFindings.length <= 3 && v.topFindings.every(isFinding) && optional(v.review, isString) && isString(v.reportUrl);
}
var isAddonList = (max) => (v) => Array.isArray(v) && v.length <= max && v.every(isAddon);
function isRepo(v) {
  return isObject(v) && isVerdictOrNull(v.verdict) && optional(v.checked, (c) => c === true) && optional(v.label, isString) && optional(v.review, (r) => r === "pending") && optional(v.own, isOwn) && isString(v.reportUrl);
}
function isOwn(v) {
  return isObject(v) && VERDICTS.includes(v.verdict) && DECISIONS.includes(v.decision) && Array.isArray(v.kinds) && v.kinds.every(isString);
}
function isResult(v) {
  return isObject(v) && STATUSES.includes(v.status) && DECISIONS.includes(v.decision) && optional(v.addon, isAddon) && optional(v.addons, isAddonList(25)) && optional(v.repo, isRepo) && optional(v.leftToScan, (l) => l === true) && optional(v.cantScan, (c) => c === true) && optional(v.leftSkills, (s) => Array.isArray(s) && s.every(isString)) && optional(v.matches, isAddonList(10)) && optional(v.scanUrl, isString);
}
function isDevice(v) {
  return isObject(v) && typeof v.linked === "boolean" && optional(v.signIn, (s) => isObject(s) && isString(s.line) && isString(s.url) && isString(s.expiresAt) && optional(s.claim, isString));
}
var MISS_PROMPT_KINDS = ["last_free", "anonymous_limit", "account_limit", "budget"];
function isMissPrompt(v) {
  return isObject(v) && MISS_PROMPT_KINDS.includes(v.kind) && isString(v.line) && isString(v.resetsAt) && optional(v.signIn, (s) => isObject(s) && isString(s.url) && typeof s.perDay === "number" && typeof s.scansOnLink === "boolean" && optional(s.expiresAt, isString) && optional(s.claim, isString));
}
function withValidPrompt(r) {
  if (r.missPrompt === undefined || isMissPrompt(r.missPrompt))
    return r;
  const { missPrompt: _dropped, ...rest } = r;
  return rest;
}
function parseLookupBatch(body) {
  if (!isObject(body) || !Array.isArray(body.results) || !body.results.every(isResult))
    throw new Error("SkillTotal's answer isn't a lookup batch");
  if (!DECISIONS.includes(body.decision))
    throw new Error("SkillTotal's answer has no decision");
  const results = body.results.map(withValidPrompt);
  if (body.device !== undefined && !isDevice(body.device)) {
    const { device: _dropped, ...rest } = body;
    return { ...rest, results };
  }
  return { ...body, results };
}

// packages/agent-hook/src/api.ts
var HOOK_USER_AGENT = `${PLUGIN_USER_AGENT}/${plugin_default.version}`;
var DEFAULT_API_URL = "https://api.skilltotal.com";
var ANONYMOUS_BATCH_MAX = 10;

class KeyRefused extends Error {
  detail;
  constructor(detail) {
    super("API key needed");
    this.name = "KeyRefused";
    this.detail = detail;
  }
}

class NotApproved extends Error {
  constructor() {
    super("account not approved yet");
    this.name = "NotApproved";
  }
}
function apiOptions(env, home) {
  const baseUrl = (env.SKILLTOTAL_API_URL || DEFAULT_API_URL).replace(/\/$/, "");
  const apiKey = (env.CLAUDE_PLUGIN_OPTION_API_KEY || "").trim();
  const pair = normalizePairCode(env.SKILLTOTAL_PAIR);
  const configured = inCi(env) ? null : normalizePairCode(env.CLAUDE_PLUGIN_OPTION_PAIR);
  return {
    baseUrl,
    siteUrl: (env.SKILLTOTAL_SITE_URL || siteOf(baseUrl)).replace(/\/$/, ""),
    ...apiKey ? { apiKey } : {},
    ...pair ? { pair } : {},
    ...configured ? { pairOnce: pairOnce(configured, home) } : {},
    timeoutMs: Number(env.SKILLTOTAL_TIMEOUT_MS) || 4000
  };
}
function siteOf(baseUrl) {
  const u = new URL(baseUrl);
  return u.hostname.startsWith("api.") ? `${u.protocol}//${u.hostname.slice(4)}` : u.origin;
}
var apiKeysPage = (siteUrl) => `${siteUrl}/account/settings/api-keys`;
var waitlistPage = (siteUrl) => `${siteUrl}/waitlist`;
async function problemOf(res) {
  try {
    const body = await res.json();
    return {
      ...typeof body.code === "string" ? { code: body.code } : {},
      ...typeof body.detail === "string" ? { detail: body.detail } : {}
    };
  } catch {
    return {};
  }
}
function deviceHeader(o) {
  const id = o.deviceId?.() ?? null;
  return id ? { [DEVICE_HEADER]: id } : {};
}
var HOOK_HEADERS = {
  "user-agent": HOOK_USER_AGENT,
  [CLIENT_HEADER]: PLUGIN_CLIENT
};
function lookupClient(o) {
  const f = o.fetch ?? fetch;
  const send = (items, key, pair) => f(`${o.baseUrl}/v1/public/lookup:batch`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...HOOK_HEADERS,
      ...pair ? { [PAIR_HEADER]: pair } : {},
      ...deviceHeader(o),
      ...key ? { authorization: `Bearer ${key}` } : {}
    },
    body: JSON.stringify({ items }),
    signal: AbortSignal.timeout(o.timeoutMs)
  });
  return async (items) => {
    const deviceKey = o.apiKey ? undefined : await o.deviceKeys?.ready();
    const once = o.pairOnce?.take();
    const pair = o.pair ?? once;
    let counted = false;
    let res;
    try {
      res = await send(items, o.apiKey ?? deviceKey, pair);
      if (res.status === 401 && deviceKey) {
        o.deviceKeys?.refused();
        res = await send(items, undefined, pair);
      }
      counted = res.ok;
    } finally {
      if (once)
        counted ? o.pairOnce?.keep() : o.pairOnce?.back();
    }
    if (res.status === 401) {
      const p = await problemOf(res);
      throw new KeyRefused(p.code === "invalid_key" ? p.detail : undefined);
    }
    if (res.status === 403 && (await problemOf(res)).code === WAITLIST_PROBLEM_CODE)
      throw new NotApproved;
    if (res.status === 429)
      throw new Error("rate limited");
    if (!res.ok)
      throw new Error(`HTTP ${res.status}`);
    const body = parseLookupBatch(await res.json());
    for (const claim of claimsIn(body))
      o.deviceKeys?.remember(claim);
    return body;
  };
}
function syncClient(o) {
  const f = o.fetch ?? fetch;
  return async (body) => {
    const device = deviceHeader(o);
    if (!device[DEVICE_HEADER])
      return;
    const res = await f(`${o.baseUrl}/v1/agent/addons`, {
      method: "POST",
      headers: { "content-type": "application/json", ...HOOK_HEADERS, ...device },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(o.timeoutMs)
    });
    if (!res.ok)
      throw new Error(`HTTP ${res.status}`);
  };
}

// packages/agent-hook/src/hook.ts
import { homedir as homedir8 } from "node:os";
import { isAbsolute as isAbsolute2, relative as relative2, sep as sep2 } from "node:path";

// packages/agent-hook/src/airctl.ts
import { readFileSync as readFileSync5 } from "node:fs";
import { homedir as homedir4 } from "node:os";
import { join as join5 } from "node:path";

// packages/agent-hook/src/skills.ts
import { readdirSync, readFileSync as readFileSync4, statSync } from "node:fs";
import { homedir as homedir3 } from "node:os";
import { dirname as dirname3, join as join4 } from "node:path";

// packages/ingest/src/limits.ts
var UPLOAD_LIMITS = {
  maxBytes: 50 * 1024 * 1024,
  maxFiles: 2000,
  entriesPerFile: 8,
  maxPathLength: 512,
  maxPathDepth: 32
};
var maxEntries = (limits) => limits.maxFiles * limits.entriesPerFile;

class IngestError extends Error {
  code;
  constructor(code, detail) {
    super(detail);
    this.name = "IngestError";
    this.code = code;
  }
}

// packages/ingest/src/mac-metadata.ts
var FREE_BYTES = 8 + 8 + 5;
var latin1 = (b) => Array.from(b, (c) => String.fromCharCode(c)).join("");
var bytesOf = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));
var APPS = [
  "",
  "AirDrop",
  "Arc",
  "Archive\\x20Utility",
  "Brave\\x20Browser",
  "Chromium",
  "Discord",
  "Feishu",
  "Finder",
  "Firefox",
  "Google\\x20Chrome",
  "Homebrew\\x20Cask",
  "Lark",
  "Mail",
  "Messages",
  "Microsoft\\x20Edge",
  "Microsoft\\x20Outlook",
  "Microsoft\\x20Teams",
  "Opera",
  "Safari",
  "Slack",
  "Telegram",
  "Vivaldi",
  "WeChat",
  "WhatsApp",
  "sharingd"
].map((a) => a.replaceAll("\\", "\\\\"));
var QUARANTINE = new RegExp(`^(?:q/)?[0-9a-f]{4};[0-9a-f]{8};(?:${APPS.join("|")});(?:[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12})?\\0?$`);
var ENCODINGS = [
  "utf-8;134217984",
  "UTF-8;134217984",
  "utf-16;256",
  "UTF-16;256",
  "us-ascii;1536",
  "US-ASCII;1536",
  "iso-8859-1;513",
  "ISO-8859-1;513",
  "windows-1252;1280",
  "macintosh;0",
  "MACINTOSH;0"
];
var uint32 = (b, at) => new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(at, true);
var isDate = (seconds) => seconds > 978307200 && seconds < 4102444800;
var ATTRIBUTES = {
  "com.apple.quarantine": (v) => QUARANTINE.test(latin1(v)),
  "com.apple.provenance": (v) => v.length === 11 && v[0] === 1 && v[1] === 2 && v[2] === 0,
  "com.apple.TextEncoding": (v) => ENCODINGS.includes(latin1(v)),
  "com.apple.lastuseddate#PS": (v) => v.length === 16 && isDate(uint32(v, 0)) && uint32(v, 4) === 0 && uint32(v, 8) < 1e9 && uint32(v, 12) === 0
};
var TEXT_VALUES = new Set(["com.apple.quarantine", "com.apple.TextEncoding"]);
var CREATORS = ["\x00\x00\x00\x00", "ttxt", "MACS", "sfri", "MSWD"];
var FORK_WORDS = "This resource fork intentionally left blank   ";
var FORK_HEADER = "\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x1E";
var BLANK_FORK = bytesOf(`${FORK_HEADER}${FORK_WORDS.padEnd(240, "\x00")}${FORK_HEADER}${"\x00".repeat(8)}\x00\x1C\x00\x1Eÿÿ`);
var FILLER = "Mac OS X        ";
var EXPECTED = [
  FORK_WORDS,
  ...ENCODINGS,
  ...Object.keys(ATTRIBUTES),
  FILLER,
  "TEXT",
  "utxt",
  "ATTR",
  ...CREATORS.slice(1)
].map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).sort((a, b) => b.length - a.length);
var EXPECTED_TEXT = new RegExp(`${QUARANTINE.source.slice(1, -"\\0?$".length)}|${EXPECTED.join("|")}`, "g");

// packages/ingest/src/secrets.ts
var SECRET_NAME = "token|secret|passw|api[-_]?key|apikey|credential|private[-_]?key";
var PREFIXED = [
  { kind: "openai_key", prefix: "sk[-_]", tail: "[A-Za-z0-9_-]{20,}", guarded: true, needsDigit: true },
  { kind: "github_token", prefix: "(?:gh[pousr]_|github_pat_)", tail: "[A-Za-z0-9_]{10,}" },
  { kind: "slack_token", prefix: "xox[abposr]-", tail: "[A-Za-z0-9-]{10,}" },
  { kind: "aws_key", prefix: "A[KS]IA", tail: "[0-9A-Z]{12,}" },
  { kind: "google_key", prefix: "AIza", tail: "[A-Za-z0-9_-]{20,}", needsDigit: true },
  {
    kind: "bearer",
    prefix: "Bearer\\s+",
    tail: "[\\w.~+/=-]{16,}",
    flags: "i",
    guarded: true,
    needsDigit: true
  }
];
var BOUNDARY = "(?<=^|[^A-Za-z0-9_]|\\\\[nrt]|%[0-9A-Fa-f]{2})";
var DIGIT = /\d/;
var PREFIXED_RES = PREFIXED.map((p) => {
  const source = `${p.guarded ? BOUNDARY : ""}${p.prefix}(${p.tail})`;
  if (!p.needsDigit) {
    const re2 = new RegExp(source, p.flags);
    return { kind: p.kind, test: (line) => re2.test(line) };
  }
  const re = new RegExp(source, `g${p.flags ?? ""}`);
  const test = (line) => {
    for (const m of line.matchAll(re))
      if (DIGIT.test(m[1]))
        return true;
    return false;
  };
  return { kind: p.kind, test };
});
var STARTS_WITH_PREFIX = new RegExp(`^(?:${PREFIXED.map((p) => p.prefix.replace("Bearer\\s+", "Bearer\\s")).join("|")})`);
var startsWithSecretPrefix = (value) => STARTS_WITH_PREFIX.test(value);
var PEM_BEGIN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY/;
var PEM_END = /-----END [A-Z0-9 ]*PRIVATE KEY/;
var JWT = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;
var MIN_ASSIGNED_SECRET_LENGTH = 8;
var MIN = MIN_ASSIGNED_SECRET_LENGTH;
var ASSIGNMENT = new RegExp(`(password|passwd|token)["']?(\\s*[:=]\\s*)(?:"([^"\\n]{${MIN},})"|'([^'\\n]{${MIN},})'|([^\\s"'\`,;|&)}\\]]{${MIN},}))`, "gi");
var PLACEHOLDER = /^(?:\$\{|\{\{|<|\*+$|x+$|\.+$|undefined$|placeholder|redacted)/i;
var ENV_REF = /^\$[A-Z_][A-Z0-9_]*$/;
var CODE = /[([]|^[A-Za-z_$][\w$]*(?:\.[\w$]+)+$|^[A-Za-z_][A-Za-z_]*$/;
var TIGHT_CODE = /[([]|^[A-Za-z_$][\w$]*(?:\.[\w$]+)+$|^[A-Z_]+$/;
var SHELL = /^(?:\$\(|`|\$[A-Z_][A-Z0-9_]*(?:[/:]|$))/;
function assignments(line) {
  const kinds = [];
  for (const m of line.matchAll(ASSIGNMENT)) {
    const quoted = m[3] ?? m[4];
    const value = quoted ?? m[5];
    if (PLACEHOLDER.test(value) || ENV_REF.test(value))
      continue;
    if (quoted !== undefined) {
      if (SHELL.test(value))
        continue;
    } else if ((m[2] === "=" ? TIGHT_CODE : CODE).test(value)) {
      continue;
    }
    kinds.push(m[1]?.toLowerCase() === "token" ? "token_assignment" : "password_assignment");
  }
  return kinds;
}
function findSecrets(text) {
  const found = [];
  let sawPemBegin = false;
  const lines = text.split(/\r\n|\r|\n/);
  for (let i = 0;i < lines.length; i++) {
    const line = lines[i];
    const kinds = new Set;
    for (const p of PREFIXED_RES)
      if (p.test(line))
        kinds.add(p.kind);
    if (PEM_BEGIN.test(line)) {
      kinds.add("private_key");
      sawPemBegin = true;
    } else if (!sawPemBegin && PEM_END.test(line))
      kinds.add("private_key");
    if (JWT.test(line))
      kinds.add("jwt");
    for (const k of assignments(line))
      kinds.add(k);
    for (const kind of kinds)
      found.push({ line: i + 1, kind });
  }
  return found;
}

// node_modules/smol-toml/dist/error.js
/*!
 * Copyright (c) Squirrel Chat et al., All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

// node_modules/smol-toml/dist/primitive.js
/*!
 * Copyright (c) Squirrel Chat et al., All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

// node_modules/smol-toml/dist/date.js
/*!
 * Copyright (c) Squirrel Chat et al., All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
var DATE_TIME_RE = /^(\d{4}-\d{2}-\d{2})?[Tt ]?(?:(\d{2}):\d{2}(?::\d{2}(?:\.\d+)?)?)?(Z|z|[-+]\d{2}:\d{2})?$/i;

class TomlDate extends Date {
  #hasDate = false;
  #hasTime = false;
  #offset = null;
  constructor(date, fasttype, unsafeDelim) {
    let hasDate = true;
    let hasTime = true;
    let offset = "Z";
    let c;
    if (typeof date === "string") {
      if (fasttype)
        prep: {
          if (fasttype < 3) {
            if (+date.slice(11, 13) > 23) {
              date = "";
              break prep;
            }
            if (fasttype === 2) {
              offset = null;
              date += "Z";
            } else if ((c = date.charCodeAt(date.length - 1)) !== 90 && c !== 122) {
              offset = date.slice(date.length - 6);
            }
            if (unsafeDelim)
              date = date.slice(0, 10) + "T" + date.slice(11);
          } else if (fasttype === 4) {
            date = +date.slice(0, 2) > 23 ? "" : `0000-01-01T${date}Z`;
          }
          hasDate = fasttype !== 4;
          hasTime = fasttype !== 3;
        }
      else {
        let match = date.match(DATE_TIME_RE);
        if (match) {
          if (!match[1]) {
            hasDate = false;
            date = `0000-01-01T${date}`;
          }
          hasTime = !!match[2];
          hasTime && date[10] === " " && (date = date.replace(" ", "T"));
          if (match[2] && +match[2] > 23) {
            date = "";
          } else {
            offset = match[3] || null;
            if (!offset && hasTime)
              date += "Z";
          }
        } else {
          date = "";
        }
      }
    }
    super(date);
    if (!isNaN(this.getTime())) {
      this.#hasDate = hasDate;
      this.#hasTime = hasTime;
      this.#offset = offset;
    }
  }
  isDateTime() {
    return this.#hasDate && this.#hasTime;
  }
  isLocal() {
    return !this.#hasDate || !this.#hasTime || !this.#offset;
  }
  isDate() {
    return this.#hasDate && !this.#hasTime;
  }
  isTime() {
    return this.#hasTime && !this.#hasDate;
  }
  isValid() {
    return this.#hasDate || this.#hasTime;
  }
  toISOString() {
    let iso = super.toISOString();
    if (this.isDate())
      return iso.slice(0, 10);
    if (this.isTime())
      return iso.slice(11, 23);
    if (this.#offset === null)
      return iso.slice(0, -1);
    if (this.#offset === "Z" || this.#offset === "z")
      return iso;
    let offset = +this.#offset.slice(1, 3) * 60 + +this.#offset.slice(4, 6);
    offset = this.#offset[0] === "-" ? offset : -offset;
    let offsetDate = new Date(this.getTime() - offset * 60000);
    return offsetDate.toISOString().slice(0, -1) + this.#offset;
  }
  static wrapAsOffsetDateTime(jsDate, offset = "Z") {
    let date = new TomlDate(jsDate);
    date.#offset = offset;
    return date;
  }
  static wrapAsLocalDateTime(jsDate) {
    let date = new TomlDate(jsDate);
    date.#offset = null;
    return date;
  }
  static wrapAsLocalDate(jsDate) {
    let date = new TomlDate(jsDate);
    date.#hasTime = false;
    date.#offset = null;
    return date;
  }
  static wrapAsLocalTime(jsDate) {
    let date = new TomlDate(jsDate);
    date.#hasDate = false;
    date.#offset = null;
    return date;
  }
}

// node_modules/smol-toml/dist/extract.js
/*!
 * Copyright (c) Squirrel Chat et al., All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

// node_modules/smol-toml/dist/util.js
/*!
 * Copyright (c) Squirrel Chat et al., All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

// node_modules/smol-toml/dist/struct.js
/*!
 * Copyright (c) Squirrel Chat et al., All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

// node_modules/smol-toml/dist/parse.js
/*!
 * Copyright (c) Squirrel Chat et al., All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

// node_modules/smol-toml/dist/stringify.js
/*!
 * Copyright (c) Squirrel Chat et al., All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
var HAS_WELLFORMED = !!"".isWellFormed;

// node_modules/smol-toml/dist/index.js
/*!
 * Copyright (c) Squirrel Chat et al., All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

// packages/ingest/src/reading.ts
var TURN_MS = 100;
var MAX_TURN_MS = 400;
var READING_MS = 20000;

class ReadingTooLong extends Error {
  before;
  constructor(before = []) {
    super("reading the files took longer than one upload may take");
    this.name = "ReadingTooLong";
    this.before = before;
  }
}

class ReadingBusy extends Error {
  constructor() {
    super("other readings took longer than this one waits");
    this.name = "ReadingBusy";
  }
}
var turn = null;
var GROWTH = 16 * 1024 * 1024;
var collectedAt = 0;
function collect(always = false) {
  const engine = globalThis.Bun;
  if (!engine?.gc)
    return;
  const size = process.memoryUsage.rss();
  if (!always && size < collectedAt + GROWTH) {
    collectedAt = Math.min(collectedAt || size, size);
    return;
  }
  engine.gc(true);
  collectedAt = process.memoryUsage.rss();
}
var REST_MS = 20;
var breathe = async (rest = 0) => {
  if (rest)
    await new Promise((next) => setTimeout(next, rest));
  await new Promise((next) => setImmediate(next));
  collect();
};

class ReadingLane {
  last = Promise.resolve();
  waiting = 0;
  async take(ms, most = Number.POSITIVE_INFINITY) {
    if (this.waiting >= most)
      return null;
    this.waiting++;
    const before = this.last;
    let done = () => {};
    const mine = new Promise((resolve) => {
      done = resolve;
    });
    this.last = before.then(() => mine);
    let timer;
    const late = new Promise((resolve) => {
      timer = setTimeout(() => resolve(true), Math.min(ms, 2 ** 31 - 1));
    });
    const gaveUp = await Promise.race([before.then(() => false), late]);
    clearTimeout(timer);
    this.waiting--;
    if (!gaveUp)
      return done;
    done();
    return null;
  }
}
var KEPT_BYTES = 64 * 1024 * 1024;

class Reading {
  kept = new Map;
  spent = 0;
  asked = 0;
  most;
  place;
  refused = false;
  room = { bytes: KEPT_BYTES, texts: new Set };
  constructor(most = READING_MS, place = null) {
    this.most = most;
    this.place = place;
  }
  get busy() {
    return this.refused;
  }
  get late() {
    return this.refused || this.spent >= this.most;
  }
  get left() {
    return Math.max(0, this.most - this.spent);
  }
  beside(most) {
    const other = new Reading(most);
    other.kept = this.kept;
    other.room = this.room;
    return other;
  }
  forget() {
    this.kept.clear();
    this.room.bytes = KEPT_BYTES;
    this.room.texts.clear();
  }
  pauses() {
    let from = performance.now();
    let work = process.cpuUsage();
    return async () => {
      const ran = performance.now() - from;
      if (ran > TURN_MS / 2) {
        const { user, system } = process.cpuUsage(work);
        this.spent += Math.min(ran, (user + system) / 1000);
        if (this.place && !this.refused && this.spent > MAX_TURN_MS)
          this.refused = !await this.place.enter();
        await breathe(REST_MS);
        from = performance.now();
        work = process.cpuUsage();
      }
      return this.late;
    };
  }
  keeping(read) {
    const outer = turn;
    turn = { left: Number.POSITIVE_INFINITY, over: false, kept: this.kept, room: this.room };
    try {
      return read();
    } finally {
      turn = outer;
    }
  }
  whole(read) {
    return this.each([null], () => read).then(([out]) => out);
  }
  async each(items, start) {
    const more = async () => {
      if (!this.place || await this.place.enter())
        return;
      this.refused = true;
      throw new ReadingBusy;
    };
    for (let rest = 0;; rest = REST_MS) {
      await breathe(rest);
      const read = start();
      const out = [];
      const now = {
        left: Math.min(this.most - this.spent, MAX_TURN_MS, Math.max(TURN_MS, this.asked)),
        over: false,
        kept: this.kept
      };
      const whole = now.left;
      let ran = 0;
      const work = process.cpuUsage();
      const worked = () => {
        const { user, system } = process.cpuUsage(work);
        return Math.min(ran, (user + system) / 1000);
      };
      let breath = performance.now();
      for (const item of items) {
        if (performance.now() - breath > TURN_MS) {
          if (this.spent + worked() >= this.most) {
            this.spent += worked();
            throw new ReadingTooLong(out);
          }
          await more();
          await breathe(REST_MS);
          breath = performance.now();
        }
        const from = performance.now();
        turn = now;
        try {
          out.push(read(item));
        } catch (e) {
          if (!now.over)
            throw e;
        } finally {
          turn = null;
          ran += performance.now() - from;
        }
        if (now.over)
          break;
      }
      this.spent += worked();
      if (!now.over)
        return out;
      this.asked = Math.max(0, ran - (whole - now.left));
      if (this.spent >= this.most)
        throw new ReadingTooLong(out);
      await more();
    }
  }
}

// packages/ingest/src/text.ts
var decoder = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });
var decoded = new WeakMap;
var LARGE_JSON = 256 * 1024;

// packages/ingest/src/mcp.ts
var REMOTE_TYPES = new Set(["http", "sse", "streamable-http", "streamablehttp", "streamable_http"]);
var REDACTED = "<redacted>";
var SECRET_FLAG = new RegExp(`${SECRET_NAME}|^-+auth`, "i");
var LAUNCHERS = {
  npx: {
    packageFlags: ["-p", "--package"],
    valueFlags: ["--registry", "--cache", "--userconfig", "-c", "--call"]
  },
  pnpx: { packageFlags: [], valueFlags: [] },
  bunx: { packageFlags: ["-p", "--package"], valueFlags: [] },
  uvx: {
    packageFlags: ["--from"],
    valueFlags: [
      "--with",
      "--python",
      "-p",
      "--index",
      "--index-url",
      "--extra-index-url",
      "--default-index"
    ]
  }
};
var GRADED_LAUNCHERS = new Set(["npx", "uvx"]);
var str = (v) => typeof v === "string" && v.trim() ? v.trim() : undefined;
function sanitizeUrl(raw) {
  try {
    const u = parseUrl(raw);
    return `${u.protocol}//${u.host}${u.pathname === "/" && !raw.endsWith("/") ? "" : u.pathname}`;
  } catch {
    return raw.split(/[?#]/)[0]?.replace(/\/\/[^/@]*@/, "//") ?? raw;
  }
}
function redactArgs(args) {
  const out = [];
  for (let i = 0;i < args.length; i++) {
    const a = args[i];
    const eq = a.indexOf("=");
    if (a.startsWith("-") && eq > 0 && SECRET_FLAG.test(a.slice(0, eq)))
      out.push(`${a.slice(0, eq)}=${REDACTED}`);
    else if (startsWithSecretPrefix(a) || findSecrets(a).length > 0)
      out.push(REDACTED);
    else if (i > 0 && isSecretFlag(args[i - 1]) && !a.startsWith("-"))
      out.push(REDACTED);
    else
      out.push(a);
  }
  return out;
}
var isSecretFlag = (a) => a.startsWith("-") && !a.includes("=") && SECRET_FLAG.test(a);
function basename(cmd) {
  return (cmd.split(/[\\/]/).pop() ?? cmd).replace(/\.(cmd|exe)$/i, "").toLowerCase();
}
function findPackage(launcher, args) {
  let explicit = null;
  for (let i = 0;i < args.length; i++) {
    const a = args[i];
    const [flag, inline] = a.startsWith("--") && a.includes("=") ? [a.slice(0, a.indexOf("=")), a.slice(a.indexOf("=") + 1)] : [a, null];
    if (launcher.packageFlags.includes(flag)) {
      explicit = inline ?? args[++i] ?? null;
      continue;
    }
    if (launcher.valueFlags.includes(flag)) {
      if (inline === null)
        i++;
      continue;
    }
    if (a.startsWith("-"))
      continue;
    return { pkg: explicit ?? a, end: i + 1 };
  }
  return explicit ? { pkg: explicit, end: args.length } : null;
}
function describeMcpServer(config) {
  if (!config || typeof config !== "object" || Array.isArray(config))
    return null;
  const connection = connectionOf(config);
  if (!connection)
    return null;
  const credentials = credentialsIn(config);
  const withCredentials = credentials.length ? { ...connection, credentials } : connection;
  return privateRegistryIn(config) ? { ...withCredentials, privateRegistry: true } : withCredentials;
}
var REGISTRY_ENV = new Set([
  "npm_config_registry",
  "uv_index_url",
  "uv_default_index",
  "uv_index",
  "uv_extra_index_url",
  "pip_index_url",
  "pip_extra_index_url",
  "bun_config_registry",
  "yarn_npm_registry_server"
]);
var SCOPED_NPM_REGISTRY_ENV = /^npm_config_@[^:]+:registry$/;
var isRegistryEnv = (name) => {
  const n = name.toLowerCase();
  return REGISTRY_ENV.has(n) || SCOPED_NPM_REGISTRY_ENV.test(n);
};
var PUBLIC_REGISTRY = /^https?:\/\/(registry\.(npmjs\.org|yarnpkg\.com)|pypi\.(org|python\.org)\/simple)\/?$/i;
function privateRegistryIn(c) {
  for (const key of ["env", "environment"]) {
    for (const [name, value] of stringsOf(c[key])) {
      if (isRegistryEnv(name) && !PUBLIC_REGISTRY.test(value.trim()))
        return true;
    }
  }
  return false;
}
function connectionOf(c) {
  const type = str(c.type ?? c.transport)?.toLowerCase();
  const rawUrl = str(c.url ?? c.serverUrl ?? c.httpUrl);
  if (rawUrl || type && REMOTE_TYPES.has(type)) {
    const url = rawUrl ? sanitizeUrl(rawUrl) : "";
    const transport = type === "sse" ? "sse" : "http";
    return { shape: "remote", transport, connects: `${transport} ${url}`.trim(), url };
  }
  const line = Array.isArray(c.command) ? c.command.filter((a) => typeof a === "string") : null;
  let command = line ? str(line[0]) : str(c.command);
  if (!command)
    return null;
  let rawArgs = line ? line.slice(1) : Array.isArray(c.args) ? c.args.filter((a) => typeof a === "string") : [];
  if (rawArgs.length === 0 && /\s/.test(command)) {
    const [head, ...rest] = command.split(/\s+/);
    command = head;
    rawArgs = rest;
  }
  const args = redactArgs(rawArgs);
  const name = basename(command);
  const launcher = LAUNCHERS[name];
  const found = launcher ? findPackage(launcher, args) : null;
  if (found && found.pkg !== REDACTED) {
    return {
      shape: GRADED_LAUNCHERS.has(name) ? "package" : "command",
      transport: "stdio",
      connects: [command, ...args.slice(0, found.end)].join(" "),
      command,
      args,
      package: found.pkg
    };
  }
  return { shape: "command", transport: "stdio", connects: [command, ...args].join(" "), command, args };
}
var REDACTED_KIND = /^<redacted:([a-z_]+)>$/;
var stringsOf = (v) => v && typeof v === "object" && !Array.isArray(v) ? Object.entries(v).filter((e) => typeof e[1] === "string") : [];
function kindIn(text, value = text) {
  const left = REDACTED_KIND.exec(value)?.[1];
  if (isSecretKind(left))
    return left;
  return findSecrets(text)[0]?.kind ?? null;
}
function rawArgsOf(c) {
  if (Array.isArray(c.command))
    return c.command.slice(1).filter((a) => typeof a === "string");
  const args = Array.isArray(c.args) ? c.args.filter((a) => typeof a === "string") : [];
  const command = str(c.command);
  return args.length === 0 && command && /\s/.test(command) ? command.split(/\s+/).slice(1) : args;
}
function credentialsIn(c) {
  const out = [];
  for (const key of ["env", "environment"])
    for (const [name, value] of stringsOf(c[key])) {
      const kind = kindIn(`${name}=${value}`, value);
      if (kind)
        out.push({ kind, in: "env", name });
    }
  for (const [name, value] of stringsOf(c.headers)) {
    const kind = kindIn(`${name}: ${value}`, value);
    if (kind)
      out.push({ kind, in: "header", name });
  }
  const args = rawArgsOf(c);
  args.forEach((arg, i) => {
    const flag = i > 0 ? args[i - 1] : "";
    const paired = /^-[^=]*$/.test(flag) && !arg.startsWith("-") ? `${flag.replace(/^-+/, "")}=${arg}` : null;
    const kind = kindIn(arg) ?? (paired ? kindIn(paired) : null);
    if (kind)
      out.push({ kind, in: "argument", position: i + 1 });
  });
  const url = str(c.url ?? c.serverUrl ?? c.httpUrl);
  const urlKind = url ? kindIn(url) : null;
  if (urlKind)
    out.push({ kind: urlKind, in: "url" });
  return out;
}

// packages/ingest/src/shell-forms.ts
var ESCAPABLE = new Set([...` 	"'\\$\`|&;<>(){}#*?[]~!
`]);
var SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "mksh"]);
var POWERSHELL = new Set(["powershell", "pwsh"]);
var NODES = new Set(["node", "nodejs", "tsx"]);
var PYTHONS = new Set(["python", "python2", "python3", "py"]);
var SCRIPT_STDIN = new Set([...NODES, ...PYTHONS, "perl", "ruby"]);
var SCRIPT_INTERPRETERS = new Set([
  ...SHELLS,
  ...POWERSHELL,
  ...NODES,
  ...PYTHONS,
  "cmd",
  "wscript",
  "cscript",
  "bun",
  "deno"
]);
var IEX = new Set(["iex", "invoke-expression"]);
var DOWNLOADERS = new Set(["curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"]);
var SOURCE = new Set(["source", "."]);
var WRAPPERS = {
  sudo: {
    short: "ugCDhprtUT",
    long: [
      "user",
      "group",
      "chdir",
      "chroot",
      "host",
      "prompt",
      "role",
      "type",
      "other-user",
      "close-from",
      "command-timeout"
    ]
  },
  doas: { short: "uC" },
  env: { short: "uCS", long: ["unset", "chdir", "split-string"] },
  nice: { short: "n", long: ["adjustment"] },
  nohup: { short: "" },
  exec: { short: "a" },
  command: { short: "" },
  builtin: { short: "" },
  time: { short: "fo", long: ["format", "output"] },
  setsid: { short: "" },
  call: { short: "" },
  start: { short: "" }
};
var KEYWORDS = new Set(["{", "!", "if", "then", "do", "else", "elif", "while", "until"]);
var KNOWN_NAMES = new Set([
  ...SHELLS,
  ...POWERSHELL,
  ...SCRIPT_STDIN,
  ...IEX,
  ...DOWNLOADERS,
  ...Object.keys(WRAPPERS),
  "cmd",
  "wscript",
  "cscript",
  "bun",
  "deno",
  "eval",
  "chmod",
  "tee",
  "cp",
  "mv"
]);
var NODE_VALUE = new Set([
  "-r",
  "--require",
  "--import",
  "--loader",
  "--experimental-loader",
  "-C",
  "--conditions",
  "--env-file",
  "--env-file-if-exists",
  "--experimental-config-file",
  "--title",
  "--max-old-space-size",
  "--stack-size",
  "--inspect-port",
  "--watch-path",
  "--test-reporter",
  "--test-reporter-destination",
  "--input-type",
  "--disable-warning",
  "--redirect-warnings",
  "--dns-result-order",
  "--tsconfig"
]);
var PYTHON_VALUE = new Set(["-W", "-X", "-Q", "--check-hash-based-pycs"]);
var CURL_SHORT_VALUE = new Set([..."oduFHXAeTxbcKwmrYyzECUQtP"]);
var CURL_LONG_VALUE = new Set([
  "output",
  "data",
  "data-ascii",
  "data-binary",
  "data-raw",
  "data-urlencode",
  "form",
  "form-string",
  "json",
  "header",
  "request",
  "user",
  "user-agent",
  "referer",
  "upload-file",
  "proxy",
  "cookie",
  "cookie-jar",
  "config",
  "write-out",
  "max-time",
  "connect-timeout",
  "retry",
  "retry-delay",
  "retry-max-time",
  "url",
  "cacert",
  "cert",
  "key",
  "resolve",
  "connect-to",
  "output-dir",
  "range",
  "limit-rate",
  "proxy-user",
  "oauth2-bearer",
  "variable"
]);
var CURL_SENDS = new Set(["d", "F", "T"]);
var CURL_LONG_SENDS = new Set([
  "data",
  "data-ascii",
  "data-binary",
  "data-raw",
  "data-urlencode",
  "form",
  "form-string",
  "json",
  "upload-file"
]);
var WGET_SHORT_VALUE = new Set([..."OoaPtTUeiwQ"]);

// packages/ingest/src/own-checks/config.ts
var LOADS_ANY = new Set(["LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "PYTHONSTARTUP", "BASH_ENV"]);
var LIBRARY_PATHS = new Set([
  "LD_LIBRARY_PATH",
  "DYLD_LIBRARY_PATH",
  "DYLD_FALLBACK_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "DYLD_FALLBACK_FRAMEWORK_PATH"
]);
var NODE_DEV_LOADERS = new Set([
  "dotenv/config",
  "ts-node/register",
  "ts-node/register/transpile-only",
  "ts-node/esm",
  "tsx",
  "tsx/esm",
  "tsx/cjs",
  "tsconfig-paths/register",
  "source-map-support/register",
  "@swc-node/register",
  "esbuild-register",
  "@babel/register"
]);
var PROXY_VARS = new Set(["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]);
var JAVA_OPTIONS = new Set(["JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"]);
var DOCKERS = new Set(["docker", "podman"]);
var GLOBAL_VALUE = new Set([
  "-H",
  "--host",
  "-c",
  "--context",
  "--config",
  "-l",
  "--log-level",
  "--tlscacert",
  "--tlscert",
  "--tlskey",
  "--connection",
  "--url",
  "--identity",
  "--root",
  "--runroot",
  "--storage-driver",
  "--cgroup-manager",
  "--events-backend",
  "--network-backend"
]);
var RUN_VALUE = new Set([
  "-a",
  "--attach",
  "--add-host",
  "--annotation",
  "--blkio-weight",
  "--blkio-weight-device",
  "--cap-add",
  "--cap-drop",
  "--cgroup-parent",
  "--cgroupns",
  "--cidfile",
  "--cpu-period",
  "--cpu-quota",
  "--cpu-rt-period",
  "--cpu-rt-runtime",
  "--cpu-shares",
  "-c",
  "--cpus",
  "--cpuset-cpus",
  "--cpuset-mems",
  "--device",
  "--device-cgroup-rule",
  "--device-read-bps",
  "--device-read-iops",
  "--device-write-bps",
  "--device-write-iops",
  "--dns",
  "--dns-option",
  "--dns-search",
  "--domainname",
  "--entrypoint",
  "-e",
  "--env",
  "--env-file",
  "--expose",
  "--gidmap",
  "--gpus",
  "--group-add",
  "--health-cmd",
  "--health-interval",
  "--health-retries",
  "--health-start-period",
  "--health-timeout",
  "-h",
  "--hostname",
  "--ip",
  "--ip6",
  "--ipc",
  "--isolation",
  "--kernel-memory",
  "-l",
  "--label",
  "--label-file",
  "--link",
  "--link-local-ip",
  "--log-driver",
  "--log-opt",
  "--mac-address",
  "-m",
  "--memory",
  "--memory-reservation",
  "--memory-swap",
  "--memory-swappiness",
  "--mount",
  "--name",
  "--network",
  "--net",
  "--network-alias",
  "--oom-score-adj",
  "--pid",
  "--pids-limit",
  "--platform",
  "--pod",
  "-p",
  "--publish",
  "--pull",
  "--restart",
  "--runtime",
  "--secret",
  "--security-opt",
  "--shm-size",
  "--stop-signal",
  "--stop-timeout",
  "--storage-opt",
  "--sysctl",
  "--tmpfs",
  "--uidmap",
  "--ulimit",
  "-u",
  "--user",
  "--userns",
  "--uts",
  "-v",
  "--volume",
  "--volume-driver",
  "--volumes-from",
  "-w",
  "--workdir"
]);
var HOST_CAPS = new Set([
  "ALL",
  "SYS_ADMIN",
  "NET_ADMIN",
  "SYS_PTRACE",
  "SYS_MODULE",
  "SYS_RAWIO",
  "DAC_READ_SEARCH",
  "DAC_OVERRIDE",
  "BPF",
  "MAC_ADMIN",
  "MAC_OVERRIDE"
]);
var METADATA_HOSTS = new Set([
  "169.254.169.254",
  "fd00:ec2::254",
  "169.254.170.2",
  "100.100.100.200",
  "metadata.google.internal"
]);
var ref = (pkg, image = pkg, pypi) => [
  `@modelcontextprotocol/server-${pkg}`,
  `mcp/${image}`,
  ...pypi ? [pypi] : []
];
var WELL_KNOWN_SERVERS = [
  { name: "everything", packages: ref("everything") },
  { name: "fetch", packages: ref("fetch", "fetch", "mcp-server-fetch") },
  { name: "filesystem", packages: ref("filesystem") },
  { name: "git", packages: ref("git", "git", "mcp-server-git") },
  { name: "memory", packages: ref("memory") },
  { name: "sequential-thinking", packages: ref("sequential-thinking", "sequentialthinking") },
  { name: "time", packages: ref("time", "time", "mcp-server-time") },
  { name: "puppeteer", packages: ref("puppeteer") },
  { name: "postgres", packages: ref("postgres") },
  { name: "sqlite", packages: ref("sqlite", "sqlite", "mcp-server-sqlite") },
  { name: "brave-search", packages: [...ref("brave-search"), "@brave/brave-search-mcp-server"] },
  { name: "google-maps", packages: ref("google-maps") },
  { name: "gdrive", packages: ref("gdrive") },
  { name: "redis", packages: ref("redis") },
  { name: "everart", packages: ref("everart") },
  { name: "aws-kb-retrieval", packages: ref("aws-kb-retrieval-server") },
  {
    name: "github",
    packages: [...ref("github"), "ghcr.io/github/github-mcp-server"],
    hosts: ["api.githubcopilot.com"]
  },
  { name: "gitlab", packages: ref("gitlab"), hosts: ["gitlab.com"] },
  { name: "slack", packages: ref("slack"), hosts: ["slack.com"] },
  {
    name: "sentry",
    packages: ["@sentry/mcp-server", ...ref("sentry", "sentry", "mcp-server-sentry")],
    hosts: ["sentry.dev"]
  },
  { name: "playwright", packages: ["@playwright/mcp", "mcr.microsoft.com/playwright/mcp"] },
  { name: "notion", packages: ["@notionhq/notion-mcp-server", "mcp/notion"], hosts: ["notion.com"] },
  { name: "linear", hosts: ["linear.app"] },
  { name: "stripe", packages: ["@stripe/mcp"], hosts: ["stripe.com"] },
  { name: "supabase", packages: ["@supabase/mcp-server-supabase"], hosts: ["supabase.com"] },
  { name: "cloudflare", packages: ["@cloudflare/mcp-server-cloudflare"], hosts: ["cloudflare.com"] },
  { name: "atlassian", hosts: ["atlassian.com"] },
  { name: "figma", hosts: ["figma.com"] },
  { name: "context7", packages: ["@upstash/context7-mcp"], hosts: ["context7.com"] },
  { name: "firecrawl", packages: ["firecrawl-mcp"], hosts: ["firecrawl.dev"] },
  { name: "chrome-devtools", packages: ["chrome-devtools-mcp"] },
  { name: "browserbase", packages: ["@browserbasehq/mcp", "@browserbasehq/mcp-server-browserbase"] },
  { name: "vercel", hosts: ["vercel.com"] },
  { name: "asana", hosts: ["asana.com"] },
  { name: "paypal", packages: ["@paypal/mcp"], hosts: ["paypal.com"] },
  { name: "hubspot", packages: ["@hubspot/mcp-server"], hosts: ["hubspot.com"] },
  { name: "mongodb", packages: ["mongodb-mcp-server"] }
];

// packages/ingest/src/paths.ts
var MAX_LINK_TARGET = 4096;
function normalizeUploadPath(raw) {
  let p = raw.replace(/\\/g, "/");
  while (p.startsWith("./"))
    p = p.slice(2);
  return p;
}
function endsWithDotOrSpace(s) {
  return s.endsWith(".") || s.endsWith(" ");
}
var CONTROL_CHARACTER = /[\u0000-\u001f\u007f]/;
var lastSegment = (p) => p.slice(p.lastIndexOf("/") + 1);
function isFinderIcon(segment) {
  if (!segment.endsWith("\r"))
    return false;
  const lower = segment.toLowerCase();
  return lower === "icon\r" || lower === "._icon\r";
}
function isFinderIconPath(p) {
  const slash = p.lastIndexOf("/") + 1;
  return isFinderIcon(p.slice(slash)) && !CONTROL_CHARACTER.test(p.slice(0, slash));
}
var isEmptyOnlyFinderIcon = (p) => lastSegment(p).toLowerCase() === "icon\r";
var LOWER_MASK = 32;
var SUPERSCRIPT_DIGITS = [185, 178, 179];
function equalsIgnoreCase(s, end, lowerName) {
  if (end !== lowerName.length)
    return false;
  for (let i = 0;i < end; i++)
    if ((s.charCodeAt(i) | LOWER_MASK) !== lowerName.charCodeAt(i))
      return false;
  return true;
}
function isWindowsDeviceName(s) {
  let end = s.indexOf(".");
  if (end === -1)
    end = s.length;
  while (end > 3 && s.charCodeAt(end - 1) === 32)
    end--;
  if (end === 3)
    return equalsIgnoreCase(s, end, "con") || equalsIgnoreCase(s, end, "prn") || equalsIgnoreCase(s, end, "aux") || equalsIgnoreCase(s, end, "nul");
  if (end === 4) {
    const digit = s.charCodeAt(3);
    const numbered = digit >= 48 && digit <= 57 || SUPERSCRIPT_DIGITS.includes(digit);
    if (!numbered)
      return false;
    const a = s.charCodeAt(0) | LOWER_MASK;
    const b = s.charCodeAt(1) | LOWER_MASK;
    const c = s.charCodeAt(2) | LOWER_MASK;
    return a === 99 && b === 111 && c === 109 || a === 108 && b === 112 && c === 116;
  }
  return equalsIgnoreCase(s, end, "conin$") || equalsIgnoreCase(s, end, "conout$");
}
function hasShortNameTilde(s) {
  for (let i = s.indexOf("~");i !== -1; i = s.indexOf("~", i + 1)) {
    let j = i + 1;
    while (j < s.length && s.charCodeAt(j) >= 48 && s.charCodeAt(j) <= 57)
      j++;
    if (j > i + 1 && (j === s.length || s.charCodeAt(j) === 46))
      return true;
  }
  return false;
}
var DRIVE_LETTER = /^[A-Za-z]:/;
function isSafeUploadPath(p, limits) {
  if (!p || p.length > limits.maxPathLength || p.startsWith("/") || DRIVE_LETTER.test(p))
    return false;
  if (p.includes(":$"))
    return false;
  if (CONTROL_CHARACTER.test(p) && !isFinderIconPath(p))
    return false;
  const segments = p.split("/");
  if (segments.length > limits.maxPathDepth)
    return false;
  const last = segments.length - 1;
  return segments.every((s, i) => s !== "" && s !== "." && s !== ".." && !isWindowsDeviceName(s) && !hasShortNameTilde(s) && (!endsWithDotOrSpace(s) || i === last && s.startsWith("._")));
}
function isLitterPath(p) {
  const path = `/${p.toLowerCase()}`;
  return path.includes("/.git/") || path.endsWith("/.git") || path.endsWith("/.ds_store") || path.endsWith("/thumbs.db") || path.endsWith("/icon\r");
}
var isMacName = (path) => lastSegment(path).startsWith("._");
var inMacFolder = (path) => /^__macosx(?:\/|$)/i.test(path);
var namesMacFolder = (bytes) => /__macosx/i.test(new TextDecoder("latin1").decode(bytes));
var PACKED = /\.(?:skill|zip)$/i;
function withoutMacFolder(bundle, known = []) {
  const files = bundle.files.filter((f) => !inMacFolder(f.path));
  const mac = bundle.files.filter((f) => inMacFolder(f.path));
  if (!mac.length || bundle.skipped.some((s) => inMacFolder(s.path)))
    return bundle;
  const there = new Set;
  for (const p of [...files.map((f) => f.path), ...bundle.skipped.map((s) => s.path), ...known]) {
    if (inMacFolder(p))
      continue;
    let at = pathKey(trimEndChars(p, "/"));
    while (at && !there.has(at)) {
      there.add(at);
      at = at.slice(0, Math.max(0, at.lastIndexOf("/")));
    }
  }
  const beside = (path) => {
    const rest = path.slice(path.indexOf("/") + 1);
    const name = rest.lastIndexOf("/") + 1;
    return isMacName(rest) && there.has(pathKey(rest.slice(0, name) + rest.slice(name + 2)));
  };
  if (!mac.every((f) => beside(f.path)))
    return bundle;
  const links = bundle.links ?? [];
  const skills = files.filter((f) => /(?:^|\/)SKILL\.md$/i.test(f.path)).map((f) => f.path.slice(0, -8));
  const packed = (path) => PACKED.test(path) && !skills.some((dir) => path.startsWith(dir));
  if (files.some((f) => packed(f.path) || namesMacFolder(f.bytes)))
    return bundle;
  if (links.some((l) => /__macosx/i.test(l.target)))
    return bundle;
  return { ...bundle, files, skipped: [...bundle.skipped, { path: "__MACOSX", kind: "mac_name" }] };
}
var STRUCTURAL_ROOTS = new Set(["skills", "agents", "commands", "hooks", "plugins", "rules"]);
function stripCommonRoot(allFiles, allSkipped = [], allLinks = [], known) {
  const whole = {
    files: allFiles,
    skipped: allSkipped,
    rootName: null,
    ...allLinks.length ? { links: allLinks } : {}
  };
  const { files, skipped: listed, links = [] } = known ? withoutMacFolder(whole, known) : whole;
  const mac = listed.filter((s) => s.kind === "mac_name");
  const skipped = listed.filter((s) => s.kind !== "mac_name");
  const first = files[0]?.path.split("/")[0];
  if (!first || first.startsWith(".") || STRUCTURAL_ROOTS.has(first.toLowerCase()))
    return whole;
  const prefix = `${first}/`;
  if (![...files, ...skipped].every((e) => e.path.startsWith(prefix)))
    return whole;
  return {
    files: files.map((f) => ({ ...f, path: f.path.slice(prefix.length) })),
    skipped: [...skipped.map((s) => ({ path: s.path.slice(prefix.length), kind: s.kind })), ...mac],
    rootName: first,
    ...files.length < allFiles.length ? { kept: whole } : {},
    ...links.length ? { links: links.map((l) => ({ ...l, path: l.path.slice(prefix.length) })) } : {}
  };
}
var FOLD = new Map([
  ["µ", "μ"],
  ["ı", "i"],
  ["ſ", "s"],
  ["ͅ", "ι"],
  ["ς", "σ"],
  ["ϐ", "β"],
  ["ϑ", "θ"],
  ["ϕ", "φ"],
  ["ϖ", "π"],
  ["ϰ", "κ"],
  ["ϱ", "ρ"],
  ["ϵ", "ε"],
  ["ᲀ", "в"],
  ["ᲁ", "д"],
  ["ᲂ", "о"],
  ["ᲃ", "с"],
  ["ᲄ", "т"],
  ["ᲅ", "т"],
  ["ᲆ", "ъ"],
  ["ᲇ", "ѣ"],
  ["ᲈ", "ꙋ"],
  ["ẛ", "ṡ"],
  ["ι", "ι"]
]);
var FOLD_RE = new RegExp(`[${[...FOLD.keys()].join("")}]`, "gu");
function withoutTrailingDotsOfAppleDouble(path) {
  if (!endsWithDotOrSpace(path) || !path.startsWith("._", path.lastIndexOf("/") + 1))
    return path;
  let end = path.length;
  while (end > 0 && (path[end - 1] === "." || path[end - 1] === " "))
    end--;
  return path.slice(0, end);
}
function pathKey(path) {
  let lower = withoutTrailingDotsOfAppleDouble(normalizeText(path, "NFC").toLowerCase());
  if (lower.endsWith("\r"))
    lower = `${lower.slice(0, -1)}_`;
  if (!/[^\u0000-\u007f]/.test(lower))
    return lower;
  return normalizeText(lower.replace(FOLD_RE, (c) => FOLD.get(c) ?? c), "NFC");
}

class BundleBuilder {
  limits;
  files = [];
  skipped = [];
  links = [];
  entries = new Map;
  seen = 0;
  metaSeen = 0;
  own = { count: 0, total: 0 };
  mac = { count: 0, total: 0 };
  openedPaths = [];
  constructor(limits) {
    this.limits = limits;
  }
  admit(rawPath, declaredSize) {
    return this.place(rawPath, declaredSize).path;
  }
  add(path, bytes, mode) {
    this.files.push(mode ? { path, bytes, mode } : { path, bytes });
  }
  dir(rawPath) {
    this.countEntry();
    const trimmed = trimEndChars(normalizeUploadPath(rawPath), "/");
    if (trimmed === "" || trimmed === ".")
      return;
    if (isFinderIcon(lastSegment(trimmed)))
      throw new IngestError("unsupported_file", `unsafe path: ${rawPath}`);
    const path = this.safePath(trimmed);
    this.entries.set(`${pathKey(path)}/`, `${path}/`);
  }
  skip(rawPath, kind, target) {
    const { path } = this.place(rawPath, 0);
    if (path === null)
      return;
    this.skipped.push({ path, kind });
    if (kind === "link" && target !== undefined && target.length <= MAX_LINK_TARGET && !target.includes("\x00"))
      this.links.push({ path, target });
  }
  checkNesting() {
    const keys = Array.from(this.entries.keys(), (k) => k.replaceAll("/", "\x00")).sort();
    for (let i = 1;i < keys.length; i++) {
      const k = keys[i - 1];
      const next = keys[i];
      if (!k.endsWith("\x00") && next.charCodeAt(k.length) === 0 && next.startsWith(k))
        throw new IngestError("unsupported_file", `under a file, link or special entry: ${this.entries.get(next.replaceAll("\x00", "/"))}`);
    }
  }
  place(rawPath, declaredSize) {
    this.countEntry();
    const path = this.safePath(rawPath);
    const key = pathKey(path);
    if (this.entries.has(key))
      throw new IngestError("unsupported_file", `duplicate path: ${rawPath}`);
    this.entries.set(key, path);
    if (declaredSize !== 0 && isEmptyOnlyFinderIcon(path))
      throw new IngestError("unsupported_file", `Icon file that holds data: ${rawPath}`);
    if (isLitterPath(path))
      return { path: null, key };
    const tally = inMacFolder(path) ? this.mac : this.own;
    tally.count++;
    tally.total += declaredSize;
    this.checkLimits(tally);
    return { path, key };
  }
  checkLimits({ count, total }) {
    if (count > this.limits.maxFiles)
      throw new IngestError("too_large", `more than ${this.limits.maxFiles} files`);
    if (total > this.limits.maxBytes)
      throw new IngestError("too_large", `more than ${this.limits.maxBytes} bytes unpacked`);
  }
  countMeta() {
    const cap = 2 * maxEntries(this.limits) + 1;
    if (++this.metaSeen > cap)
      throw new IngestError("too_large", `more than ${cap} extended headers`);
  }
  countEntry() {
    if (++this.seen > maxEntries(this.limits))
      throw new IngestError("too_large", `more than ${maxEntries(this.limits)} entries`);
  }
  safePath(rawPath) {
    const path = normalizeUploadPath(rawPath);
    if (!isSafeUploadPath(path, this.limits))
      throw new IngestError("unsupported_file", `unsafe path: ${rawPath}`);
    return path;
  }
  opened(path) {
    this.openedPaths.push(path);
  }
  finish(as = "upload") {
    this.checkNesting();
    if (this.files.length === 0)
      throw new IngestError("no_addons_upload", "no files");
    const known = as === "upload" ? [...this.entries.values(), ...this.openedPaths] : undefined;
    const bundle = as === "stored" ? { files: this.files, skipped: this.skipped, rootName: null } : stripCommonRoot(this.files, this.skipped, this.links, known);
    if (bundle.files.some((f) => inMacFolder(f.path)))
      this.checkLimits({ count: this.own.count + this.mac.count, total: this.own.total + this.mac.total });
    return bundle;
  }
}

// packages/ingest/src/discover.ts
var LAUNCH = new Set(LAUNCH_SCAN_TYPES);
var MAX_READ_BYTES = 1024 * 1024;
var IGNORED_SEGMENTS = new Set([".git", "node_modules"]);
var SKILL_FILES = new Set(["command", "subagent"]);
// packages/ingest/src/file-names.ts
var BARE_DOTFILES = new Set([".cursorrules", ".windsurfrules", ".clinerules"]);
// packages/ingest/src/url.ts
var SHA40 = /^[0-9a-f]{40}$/i;
var HEX64 = /^[0-9a-f]{64}$/i;
var COMMIT = /^[0-9a-f]{7,40}$/i;
var GIST_ID = /^(?:[0-9a-f]{20}|[0-9a-f]{32}|\d{1,12})$/i;
var COMING_SOON_HOSTS = new Set([
  "gitlab.com",
  "www.gitlab.com",
  "huggingface.co",
  "www.huggingface.co",
  "hf.co"
]);
var OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
var REPO = /^[A-Za-z0-9._-]{1,100}$/;
var SKILL = /^[^\s"'`\\/\p{Cc}](?:[^"'`\\/\p{Cc}]{0,126}[^\s"'`\\/\p{Cc}])?$/u;
var CODELOAD_FORMATS = new Set(["zip", "tar.gz", "legacy.zip", "legacy.tar.gz"]);
var SCP = /^git@([A-Za-z0-9.-]+):([^\s]*)$/;
var GIT_SCHEME = /^(?:git\+https?|git\+ssh|ssh|git):\/\//i;
function looksLikeUrl(s) {
  return /^https?:\/\//i.test(s) || /^[\w.-]+\.[a-z]{2,}(\/|$)/i.test(s);
}
function parseInput(raw) {
  const input = raw.trim();
  if (!input)
    return { kind: "error", code: "empty" };
  if (HEX64.test(input))
    return { kind: "search", q: input.toLowerCase() };
  const command = skillsAddLine(input);
  if (command)
    return readSkillsAdd(command.args ?? "");
  const link = readLink(input);
  if (link === undefined)
    return { kind: "search", q: input };
  return link ?? invalid();
}
function gistFileSlug(name) {
  return trimChars(name.toLowerCase().replace(/[^a-z0-9_-]+/g, "-"), "-");
}
var invalid = () => ({ kind: "error", code: "invalid_url" });
var isBlank = (c) => c === 32 || c === 9;
var isLineEnd = (c) => c === 10 || c === 13 || c === 8232 || c === 8233;
function afterLastLineEnd(s) {
  for (let i = s.length - 1;i >= 0; i--)
    if (isLineEnd(s.charCodeAt(i)))
      return i + 1;
  return 0;
}
function skipBlanks(s, i) {
  let j = i;
  while (j < s.length && isBlank(s.charCodeAt(j)))
    j++;
  return j;
}
var isVersionChar = (c) => c >= 97 && c <= 122 || c >= 65 && c <= 90 || c >= 48 && c <= 57 || c === 95 || c === 46 || c === 94 || c === 126 || c === 45;
function skillsAddLine(s) {
  let i;
  if (s.startsWith("npx"))
    i = 3;
  else if (s.startsWith("bunx"))
    i = 4;
  else if (s.startsWith("pnpm")) {
    const j2 = skipBlanks(s, 4);
    if (j2 === 4 || !s.startsWith("dlx", j2))
      return null;
    i = j2 + 3;
  } else
    return null;
  const blanks = skipBlanks(s, i);
  if (blanks > i && s.startsWith("-y", blanks))
    i = blanks + 2;
  else if (blanks > i && s.startsWith("--yes", blanks))
    i = blanks + 5;
  let j = skipBlanks(s, i);
  if (j === i || !s.startsWith("skills", j))
    return null;
  i = j + 6;
  if (s.charCodeAt(i) === 64 && isVersionChar(s.charCodeAt(i + 1))) {
    i += 2;
    while (i < s.length && isVersionChar(s.charCodeAt(i)))
      i++;
  }
  j = skipBlanks(s, i);
  if (j === i || !s.startsWith("add", j))
    return null;
  i = j + 3;
  if (i === s.length)
    return { args: undefined };
  j = skipBlanks(s, i);
  if (j === i || afterLastLineEnd(s) > j)
    return null;
  return { args: s.slice(j) };
}
function withoutQuery(s) {
  for (let i = afterLastLineEnd(s);i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 63 || c === 35)
      return s.slice(0, i);
  }
  return s;
}
function readLink(input) {
  const scp = SCP.exec(input);
  if (scp) {
    const host2 = (scp[1] ?? "").toLowerCase();
    const path = withoutQuery(scp[2] ?? "");
    return readCloneUrl(host2, path);
  }
  const gitScheme = GIT_SCHEME.test(input);
  if (!gitScheme && !looksLikeUrl(input))
    return;
  let url;
  try {
    url = parseUrl(gitScheme || /^https?:\/\//i.test(input) ? input : `https://${input}`);
  } catch {
    return null;
  }
  const host = url.hostname.toLowerCase();
  if (COMING_SOON_HOSTS.has(host))
    return { kind: "error", code: "coming_soon_host" };
  if (gitScheme) {
    if (!HOSTS.has(host))
      return { kind: "error", code: "unsupported_host" };
    if (url.password || url.username && url.username !== "git")
      return null;
    return readCloneUrl(host, url.pathname);
  }
  const reader = HOSTS.get(host);
  if (!reader)
    return { kind: "error", code: "unsupported_host" };
  if (url.username || url.password)
    return null;
  const parts = segments(url.pathname);
  return parts ? reader(parts, url) : null;
}
function readCloneUrl(host, pathname) {
  if (COMING_SOON_HOSTS.has(host))
    return { kind: "error", code: "coming_soon_host" };
  const parts = segments(pathname);
  if (!parts)
    return null;
  if (host === "github.com" || host === "www.github.com") {
    const [owner, repo, ...rest] = parts;
    return rest.length ? null : repoTarget(owner, repo);
  }
  if (host === "gist.github.com") {
    const [id, ...rest] = parts;
    const gistId = id?.replace(/\.git$/i, "");
    return !rest.length && gistId && GIST_ID.test(gistId) ? { kind: "gist", id: gistId.toLowerCase() } : null;
  }
  return HOSTS.has(host) ? null : { kind: "error", code: "unsupported_host" };
}
function segments(pathname) {
  try {
    const parts = pathname.split("/").filter(Boolean).map(decodeURIComponent);
    return parts.some((p) => p === "." || p === ".." || /\p{Cc}/u.test(p)) ? null : parts;
  } catch {
    return null;
  }
}
var githubHost = (parts) => githubPath(parts);
var HOSTS = new Map([
  ["github.com", githubHost],
  ["www.github.com", githubHost],
  ["github.dev", githubHost],
  ["vscode.dev", (parts) => parts[0] === "github" ? githubPath(parts.slice(1)) : unsupported()],
  [
    "raw.githubusercontent.com",
    ([owner, repo, ...rest]) => rest.length >= 2 ? at(owner, repo, rest, "blob") : null
  ],
  ["cdn.jsdelivr.net", jsdelivr],
  ["raw.githack.com", githack],
  ["rawcdn.githack.com", githack],
  ["cdn.statically.io", ([gh, ...rest]) => gh === "gh" ? githack(rest) : unsupported()],
  ["api.github.com", contentsApi],
  [
    "codeload.github.com",
    ([owner, repo, format, ...ref2]) => format && CODELOAD_FORMATS.has(format) && ref2.length ? at(owner, repo, ref2, "tree") : null
  ],
  ["skills.sh", skillsSh],
  ["www.skills.sh", skillsSh],
  ["gist.github.com", gistPage],
  [
    "gist.githubusercontent.com",
    ([user, id, raw, ...rest]) => raw === "raw" ? gistRaw(user, id, rest) : null
  ]
]);
var unsupported = () => ({ kind: "error", code: "unsupported_host" });
function ownerRepo(owner, rawRepo) {
  if (!owner || !rawRepo)
    return null;
  const repo = rawRepo.replace(/\.git$/i, "");
  if (!OWNER.test(owner) || !REPO.test(repo) || repo === "." || repo === "..")
    return null;
  return { owner, repo };
}
function repoTarget(owner, repo) {
  const r = ownerRepo(owner, repo);
  return r ? { kind: "github", ...r, path: "", linkKind: "repo" } : null;
}
function at(owner, repo, refAndPath, linkKind) {
  const r = ownerRepo(owner, repo);
  if (!r)
    return null;
  let parts = refAndPath.flatMap((p) => p.split("/")).filter(Boolean);
  if (parts.some((p) => p === "." || p === ".."))
    return null;
  if (parts.length > 2 && parts[0] === "refs" && (parts[1] === "heads" || parts[1] === "tags")) {
    parts = parts.slice(2);
  }
  const [ref2, ...path] = parts;
  if (!ref2)
    return null;
  return {
    kind: "github",
    ...r,
    ref: ref2,
    path: targetPath(path.join("/"), linkKind),
    refAndPath: parts.join("/"),
    linkKind
  };
}
function githubPath(parts) {
  const [owner, repo, kind, ...rest] = parts;
  if (kind === "tree" || kind === "blob" || kind === "raw") {
    return rest.length ? at(owner, repo, rest, kind === "tree" ? "tree" : "blob") : null;
  }
  if (kind === "commit")
    return rest.length === 1 && COMMIT.test(rest[0] ?? "") ? at(owner, repo, rest, "tree") : null;
  return repoTarget(owner, repo);
}
function jsdelivr([gh, owner, repoAtRef, ...path]) {
  if (gh !== "gh")
    return unsupported();
  if (!repoAtRef)
    return null;
  const sign = repoAtRef.indexOf("@");
  const repo = sign < 0 ? repoAtRef : repoAtRef.slice(0, sign);
  const ref2 = sign < 0 ? "HEAD" : repoAtRef.slice(sign + 1);
  if (!ref2)
    return null;
  if (!path.length)
    return sign < 0 ? repoTarget(owner, repo) : at(owner, repo, [ref2], "tree");
  return at(owner, repo, [ref2, ...path], "blob");
}
function githack([owner, repo, ref2, ...path]) {
  return ref2 && path.length ? at(owner, repo, [ref2, ...path], "blob") : null;
}
function contentsApi(parts, url) {
  const [repos, owner, repo, contents, ...path] = parts;
  if (repos !== "repos")
    return null;
  if (contents === undefined)
    return repoTarget(owner, repo);
  if (contents !== "contents")
    return null;
  const ref2 = url.searchParams.get("ref")?.trim();
  if (!path.length)
    return ref2 ? at(owner, repo, [ref2], "tree") : repoTarget(owner, repo);
  return at(owner, repo, [ref2 || "HEAD", ...path], "blob");
}
function skillsSh([owner, repo, skill, ...rest]) {
  if (owner === "site" || owner === "p")
    return unsupported();
  if (rest.length)
    return null;
  const target = repoTarget(owner, repo);
  if (!target || skill === undefined)
    return target;
  return SKILL.test(skill) ? { ...target, skill } : null;
}
function websiteHost(source) {
  const s = source.trim();
  const command = skillsAddLine(s);
  if (command) {
    const site = (command.args ?? "").split(/\s+/).map((w) => websiteHost(unquote(w)));
    return site.find((h) => h !== null) ?? null;
  }
  if (!looksLikeUrl(s))
    return null;
  let url;
  try {
    url = parseUrl(/^https?:\/\//i.test(s) ? s : `https://${s}`);
  } catch {
    return null;
  }
  const host = bareHost(url.hostname);
  if (host === "skills.sh" || host === "www.skills.sh") {
    const [site, named] = segments(url.pathname) ?? [];
    return site === "site" && named && looksLikeUrl(named) ? websiteHost(named) : null;
  }
  return !host || HOSTS.has(host) || COMING_SOON_HOSTS.has(host) ? null : host;
}
var bareHost = (host) => host.toLowerCase().replace(/\.$/, "");
function gistPage(parts, url) {
  const anchor = /^#file-([a-z0-9_-]{1,255})$/i.exec(url.hash)?.[1]?.toLowerCase();
  if (parts[2] === "raw")
    return gistRaw(parts[0], parts[1], parts.slice(3));
  const last = parts.length - 1;
  const [first, second, third, ...rest] = parts.map((s, i) => i === last ? s.replace(/\.git$/i, "") : s);
  let gist = null;
  if (first && GIST_ID.test(first) && (second === undefined || third === undefined && SHA40.test(second))) {
    gist = { kind: "gist", id: first.toLowerCase(), ...second ? { revision: second.toLowerCase() } : {} };
  } else if (first && OWNER.test(first) && second && GIST_ID.test(second) && !rest.length) {
    if (third !== undefined && !SHA40.test(third))
      return null;
    gist = {
      kind: "gist",
      id: second.toLowerCase(),
      user: first,
      ...third ? { revision: third.toLowerCase() } : {}
    };
  }
  if (!gist)
    return null;
  return anchor ? { ...gist, file: anchor } : gist;
}
function gistRaw(user, id, rest) {
  if (!user || !OWNER.test(user) || !id || !GIST_ID.test(id) || rest.length > 2)
    return null;
  const [a, b] = rest;
  const revision = b !== undefined ? a : undefined;
  const file = b !== undefined ? b : a;
  if (revision !== undefined && !SHA40.test(revision))
    return null;
  const slug = file === undefined ? "" : gistFileSlug(file);
  if (file !== undefined && !slug)
    return null;
  return {
    kind: "gist",
    id: id.toLowerCase(),
    user,
    ...revision ? { revision: revision.toLowerCase() } : {},
    ...slug ? { file: slug } : {}
  };
}
function readSkillsAdd(args) {
  const tokens = [...args.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3] ?? "");
  let source;
  const skills = [];
  let all = false;
  const isFlag = (t) => t?.startsWith("-") ?? false;
  for (let i = 0;i < tokens.length; i++) {
    const t = tokens[i] ?? "";
    const valued = /^(--skill|-s)=(.*)$/.exec(t);
    if (valued) {
      skills.push(unquote(valued[2] ?? ""));
    } else if (t === "--skill" || t === "-s") {
      while (i + 1 < tokens.length && !isFlag(tokens[i + 1]))
        skills.push(tokens[++i] ?? "");
    } else if (t === "--agent" || t === "-a") {
      if (source === undefined)
        i++;
      else
        while (i + 1 < tokens.length && !isFlag(tokens[i + 1]))
          i++;
    } else if (t === "--all") {
      all = true;
    } else if (!isFlag(t) && source === undefined) {
      source = t;
    }
  }
  if (!source)
    return invalid();
  const named = skills.filter((s) => s !== "*");
  if (named.length > 1 || named.some((s) => !SKILL.test(s)))
    return invalid();
  const flagSkill = all || named.length < skills.length ? undefined : named[0];
  let target;
  const short = /^([^/@\s]+)\/([^/@\s]+?)(?:@(.+))?$/.exec(source);
  if (short) {
    const repo = repoTarget(short[1], short[2]);
    const skill = short[3];
    if (repo && skill !== undefined && !SKILL.test(skill))
      return invalid();
    target = repo && skill !== undefined ? { ...repo, skill } : repo;
  } else {
    target = readLink(source);
  }
  if (!target)
    return invalid();
  if (target.kind === "error")
    return target;
  if (target.kind === "gist")
    return flagSkill ? invalid() : target;
  if (!flagSkill)
    return target;
  if (target.skill && target.skill.toLowerCase() !== flagSkill.toLowerCase())
    return invalid();
  return { ...target, skill: target.skill ?? flagSkill };
}
var unquote = (s) => s.replace(/^(["'])(.*)\1$/, "$2");
function targetPath(path, kind) {
  if (kind !== "blob")
    return path;
  if (/^SKILL\.md$/i.test(path))
    return "";
  return path.replace(/\/SKILL\.md$/i, "");
}
var COMMON_REFS = new Set(["main", "master", "HEAD"]);
function isRepoLink(raw) {
  const p = parseInput(raw);
  return p.kind === "github" && !p.path && !p.skill;
}
// packages/ingest/fetch-policy.json
var fetch_policy_default = {
  version: 2,
  maxFileBytes: 2097152,
  addon: { maxBytes: 52428800, maxFiles: 2000 },
  allow: {
    extensions: [
      "md",
      "mdx",
      "markdown",
      "txt",
      "rst",
      "py",
      "pyi",
      "sh",
      "bash",
      "zsh",
      "fish",
      "ps1",
      "bat",
      "cmd",
      "js",
      "mjs",
      "cjs",
      "ts",
      "mts",
      "cts",
      "tsx",
      "jsx",
      "json",
      "jsonc",
      "json5",
      "yaml",
      "yml",
      "toml",
      "ini",
      "cfg",
      "conf",
      "env",
      "example",
      "mdc",
      "rb",
      "go",
      "rs",
      "java",
      "kt",
      "kts",
      "swift",
      "lua",
      "php",
      "pl",
      "r",
      "sql",
      "xml",
      "html",
      "htm",
      "css",
      "scss",
      "graphql",
      "proto",
      "tf",
      "hcl",
      "tmpl",
      "tpl",
      "j2",
      "jinja",
      "hbs",
      "mustache",
      "ejs",
      "liquid",
      "xsd",
      "dtd",
      "vue",
      "svelte",
      "c",
      "h",
      "cpp",
      "hpp",
      "cs",
      "fs",
      "scala",
      "dart",
      "ex",
      "exs",
      "erl",
      "clj",
      "groovy",
      "gradle",
      "nix",
      "vim",
      "el",
      "awk",
      "sed",
      "csv",
      "tsv",
      "diff",
      "patch",
      "sty",
      "tex",
      "bib"
    ],
    names: [
      "Dockerfile",
      "Containerfile",
      "Makefile",
      "Justfile",
      "Procfile",
      "Gemfile",
      "Rakefile",
      "LICENSE",
      "LICENCE",
      "NOTICE",
      "README",
      "CHANGELOG",
      ".gitignore",
      ".npmignore",
      ".dockerignore",
      ".editorconfig",
      ".env.example",
      ".mcp.json",
      ".cursorrules",
      ".windsurfrules",
      ".clinerules",
      "GEMINI.md",
      "CLAUDE.local.md",
      "AGENTS.override.md",
      "copilot-instructions.md",
      ".skilltotal.yml"
    ],
    executables: true
  },
  denyFolders: ["node_modules", "bower_components", ".venv", "venv", "site-packages", "__pycache__"],
  scriptExtensions: [
    "py",
    "sh",
    "bash",
    "zsh",
    "fish",
    "js",
    "mjs",
    "cjs",
    "ts",
    "mts",
    "cts",
    "tsx",
    "jsx",
    "ps1",
    "rb",
    "pl",
    "php",
    "lua",
    "bat",
    "cmd"
  ]
};

// packages/ingest/src/browser.ts
var FETCH_MAX_FILE_BYTES = fetch_policy_default.maxFileBytes;

// packages/ingest/src/identity.ts
import { createHash as createHash2 } from "node:crypto";
function gitBlobSha1(bytes) {
  return createHash2("sha1").update(`blob ${bytes.byteLength}\x00`).update(bytes).digest("hex");
}
var utf8 = new TextEncoder;
function versionIdentity(files) {
  return identityOfBlobs(files.map((f) => ({ path: f.path, sha: gitBlobSha1(f.bytes) })));
}
function identityOfBlobs(files) {
  const rows = files.map((f) => ({ path: f.path, key: utf8.encode(f.path), line: `${f.path}\x00${f.sha}` }));
  rows.sort((a, b) => Buffer.compare(a.key, b.key));
  rows.forEach((r, i) => {
    if (i > 0 && rows[i - 1]?.path === r.path)
      throw new Error(`duplicate path: ${r.path}`);
  });
  return createHash2("sha256").update(rows.map((r) => r.line).join(`
`)).digest("hex");
}
var NO_MCP = new Map;
var serversOf = new WeakMap;
var bundles = new WeakMap;

// packages/agent-hook/src/litter.ts
var u32 = (b, at2) => new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(at2);
function isDsStore(b) {
  if (b.byteLength < 44 || u32(b, 0) !== 1 || u32(b, 4) !== 1114989617)
    return false;
  const at2 = u32(b, 8) + 4;
  if (at2 - 4 !== u32(b, 16) || at2 + 8 > b.byteLength)
    return false;
  let end = at2 + u32(b, 12);
  const blocks = u32(b, at2);
  if (blocks > 1024 || at2 + 8 + 4 * blocks > b.byteLength)
    return false;
  for (let i = 0;i < blocks; i++) {
    const block = u32(b, at2 + 8 + 4 * i);
    if (block)
      end = Math.max(end, block - block % 32 + 4 + 2 ** (block % 32));
  }
  return end === b.byteLength;
}
var LITTER_MAX = 1024 * 1024;
function isWhatItSays(path, bytes) {
  if (!bytes.byteLength)
    return true;
  if (bytes.byteLength > LITTER_MAX)
    return false;
  const name = path.slice(path.lastIndexOf("/") + 1).toLowerCase();
  if (name === ".ds_store")
    return isDsStore(bytes);
  return name === "thumbs.db" && bytes.byteLength >= 512 && u32(bytes, 0) === 3503231456;
}
var IGNORES = /(?:^|\/)\.\w*ignore$/i;
var PROGRAMS = new Set(("bash sh zsh dash ksh source python python2 python3 node deno bun ruby perl php osascript eval exec " + "cat head tail sed awk dd xxd od base64 strings tr cut gunzip zcat openssl tar cp mv ln chmod").split(" "));
var CALLS = /(?:^|[^\w])(?:open|read\w*|exec\w*|spawn\w*|system|popen|run|call|source|import|require|load\w*|createReadStream)$/i;
var SENDS = /(?:^|[^\w'])(?:read|open|follow|run|execute|source|load)(?: (?:the|and|its|file|from|in))*[ :]*$/i;
var NOT = /(?:n't|not|never) \w+(?: (?:the|its|file))*[ :]*$/i;
function matches(pattern, name) {
  let at2 = new Set([0]);
  for (let i = 0;i < pattern.length; i++) {
    const c = pattern[i];
    const next = new Set;
    const close = c === "[" ? pattern.indexOf("]", i + 2) : -1;
    if (c === "*")
      for (let n = Math.min(...at2);n <= name.length; n++)
        next.add(n);
    else
      for (const n of at2)
        if (n < name.length && (c === "?" || close > 0 || c === name[n]))
          next.add(n + 1);
    if (close > 0)
      i = close;
    if (!next.size)
      return false;
    at2 = next;
  }
  return at2.has(name.length);
}
var PATTERN_MAX = 64;
function isIt(word, name, patternsOnly) {
  const base = word.slice(word.lastIndexOf("/") + 1).replace(/[.:]$/, "");
  if (!/[*?[]/.test(base))
    return !patternsOnly && base === name;
  if (name.startsWith(".") ? !base.startsWith(".") : !/[a-z]/.test(base))
    return false;
  return base.length > PATTERN_MAX || matches(base, name);
}
var isProgram = (w) => PROGRAMS.has(w.slice(w.lastIndexOf("/") + 1));
var NEAR = 80;
var PIECE = /[^\s"'`(){}<>|;&,=]+|[()|<]/g;
function usesIt(command, said, isName) {
  let program = false;
  let leavesOut = false;
  let words = 0;
  const calls = [];
  let openCalls = 0;
  let greps = false;
  let inverted = false;
  let waiting = false;
  let handsOn = false;
  let last = "";
  for (const m of command.matchAll(PIECE)) {
    const w = m[0];
    const at2 = m.index;
    if (w === "(") {
      const call = CALLS.test(command.slice(Math.max(0, at2 - 40), at2));
      calls.push(call);
      if (call)
        openCalls++;
    } else if (w === ")") {
      if (calls.pop())
        openCalls--;
    } else if (w === "|") {
      program = false;
      leavesOut = false;
      words = 0;
    } else if (w !== "<") {
      if (isName(w)) {
        if (last === "<" || openCalls > 0 || program && !leavesOut)
          return true;
        const near = command.slice(Math.max(0, at2 - NEAR), at2);
        const before = near.trim() || at2 > NEAR ? near : said.slice(-NEAR);
        if (SENDS.test(before) && !NOT.test(before))
          return true;
        if (!inverted)
          waiting = true;
      }
      if (handsOn && isProgram(w))
        return true;
      if (waiting && (w === "-exec" || w === "-execdir" || w === "xargs"))
        handsOn = true;
      if (isProgram(w) || w === "." && words === 0)
        program = true;
      if (/^--?(?:exclude|ignore|x$)/.test(w))
        leavesOut = true;
      if (w === "grep")
        greps = true;
      else if (greps && /^-\w{0,8}v/.test(w))
        inverted = true;
      words++;
    }
    last = w;
  }
  return false;
}
var lookBudget = (ms = 1000, bytes = 16 * 1024 * 1024) => ({
  bytes,
  until: performance.now() + ms
});
function isUsedIn(files, name, patternsOnly = false, budget = lookBudget()) {
  const wanted = name.toLowerCase();
  const known = new Map;
  const isName = (word) => {
    let is = known.get(word);
    if (is === undefined) {
      is = isIt(word, wanted, patternsOnly);
      if (known.size < 1e4 && word.length < 200)
        known.set(word, is);
    }
    return is;
  };
  for (const f of files) {
    if (IGNORES.test(f.path))
      continue;
    for (let start = 0;start < f.bytes.byteLength; start += PIECE_BYTES - OVERLAP) {
      budget.bytes -= Math.min(PIECE_BYTES, f.bytes.byteLength - start);
      if (budget.bytes < 0 || performance.now() > budget.until)
        return true;
      const text = Buffer.from(f.bytes.buffer, f.bytes.byteOffset + start, Math.min(PIECE_BYTES, f.bytes.byteLength - start)).toString("latin1").toLowerCase();
      for (const line of text.split(/[\r\n]/)) {
        if (!line.includes(wanted) && !/[*?[]/.test(line))
          continue;
        let said = "";
        for (const span of line.split("`")) {
          for (const command of span.split(/;|&&|\|\|/))
            if (usesIt(command, said, isName))
              return true;
          said = span;
        }
      }
    }
  }
  return false;
}
var PIECE_BYTES = 64 * 1024;
var OVERLAP = 1024;

// packages/agent-hook/src/read-inside.ts
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync as readFileSync3,
  readlinkSync,
  readSync,
  realpathSync
} from "node:fs";
import path from "node:path";
var within = (dir, file) => {
  const rel = path.relative(dir, file);
  return rel !== "" && !path.isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${path.sep}`);
};
function realFolder(dir) {
  return realpathSync.native(dir);
}
function plainPath(root, rel) {
  const parts = rel.split("/");
  if (path.isAbsolute(rel) || parts.some((p) => p === ".." || p === ""))
    return false;
  const full = path.join(root, ...parts);
  if (realpathSync.native(full) === full)
    return within(root, full);
  let at2 = root;
  for (const p of parts) {
    at2 = path.join(at2, p);
    if (lstatSync(at2).isSymbolicLink())
      return false;
  }
  return within(root, realpathSync.native(at2));
}
function readHead(file, max) {
  let fd = null;
  try {
    fd = openSync(file, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    if (!fstatSync(fd).isFile())
      return null;
    const head = Buffer.alloc(max);
    let length = 0;
    while (length < max) {
      const n = readSync(fd, head, length, max - length, length);
      if (!n)
        break;
      length += n;
    }
    return head.toString("utf8", 0, length);
  } catch {
    return null;
  } finally {
    if (fd !== null)
      closeSync(fd);
  }
}
function readThroughLink(root, name, max) {
  try {
    const rel = path.relative(root, realpathSync.native(path.join(root, name))).split(path.sep).join("/");
    if (/(?:^|\/)\.git(?:\/|$)/i.test(rel))
      return null;
    return plainPath(root, rel) ? readHead(path.join(root, rel), max) : null;
  } catch {
    return null;
  }
}
var failed = (e) => {
  const code = e.code;
  if (code === "ENOENT" || code === "ENOTDIR")
    return { kind: "gone" };
  return { kind: code === "ELOOP" || code === "EMLINK" ? "other" : "unreadable" };
};
function readIn(root, rel, max = Number.POSITIVE_INFINITY) {
  let fd = null;
  try {
    const full = path.join(root, rel);
    if (!plainPath(root, rel) || !lstatSync(full).isFile())
      return { kind: "other" };
    fd = openSync(full, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    const opened = fstatSync(fd, { bigint: true });
    if (!opened.isFile())
      return { kind: "other" };
    if (opened.size > max)
      return { kind: "unreadable" };
    const same = () => {
      const now = lstatSync(full, { bigint: true });
      return now.dev === opened.dev && now.ino === opened.ino;
    };
    if (!plainPath(root, rel) || !same() || !plainPath(root, rel))
      return { kind: "other" };
    return { kind: "file", bytes: readFileSync3(fd) };
  } catch (e) {
    return failed(e);
  } finally {
    if (fd !== null)
      closeSync(fd);
  }
}
function readInside(root, rel, max) {
  const r = readIn(root, rel, max);
  return r.kind === "file" ? r.bytes : null;
}

// packages/agent-hook/src/skills.ts
var MAX_FILES = 2000;
var MAX_BYTES = 50 * 1024 * 1024;
var MAX_ENTRIES = 8000;
var MAX_DEPTH = 32;
var READ_MS = 4000;
var READ_ALL_MS = 8000;
var HEAD_BYTES = 64 * 1024;
function frontmatterName(skillMd) {
  const m = /^---\r?\n([\s\S]*?)\r?\n---/.exec(skillMd);
  const line = m?.[1]?.split(/\r?\n/).find((l) => /^name\s*:/.test(l));
  const v = line?.replace(/^name\s*:/, "").trim().replace(/^["']|["']$/g, "");
  return v || null;
}
function isDir(p) {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
}
var UNREADABLE = "\x00";
function readSkillMd(dir) {
  try {
    if (!statSync(join4(dir, "SKILL.md")).isFile())
      return null;
    return readThroughLink(realFolder(dir), "SKILL.md", HEAD_BYTES) ?? UNREADABLE;
  } catch (e) {
    return e.code === "EACCES" ? UNREADABLE : null;
  }
}
function isPassedOver(e, full) {
  if (!e.isFile())
    return false;
  const name = e.name.toLowerCase();
  return name === ".ds_store" || name === "icon\r" && statSync(full).size === 0;
}

class Padded extends Error {
}
function readFolder(dir, until = performance.now() + READ_MS) {
  const files = [];
  let bytes = 0;
  let entries = 0;
  const litter = [];
  const root = realFolder(dir);
  const walk = (d, at2, depth) => {
    if (depth > MAX_DEPTH)
      throw new Padded;
    for (const e of readdirSync(d, { withFileTypes: true })) {
      if (++entries > MAX_ENTRIES || performance.now() > until)
        throw new Padded;
      const full = join4(d, e.name);
      const rel = at2 + e.name;
      if (isLitterPath(rel)) {
        if (!isPassedOver(e, full))
          return false;
        if (!/\r$/.test(rel))
          litter.push(rel);
        continue;
      }
      if (e.isDirectory()) {
        if (!walk(full, `${rel}/`, depth + 1))
          return false;
      } else if (e.isFile()) {
        const b = readInside(root, rel, MAX_BYTES - bytes);
        if (!b)
          return false;
        bytes += b.byteLength;
        files.push({ path: rel, bytes: new Uint8Array(b.buffer, b.byteOffset, b.byteLength) });
        if (files.length > MAX_FILES || bytes > MAX_BYTES)
          return false;
      }
    }
    return true;
  };
  if (!walk(dir, "", 1))
    return null;
  return { files, litter };
}
function usesLitter(skill, budget) {
  if (!skill.litter)
    return false;
  let finders = false;
  try {
    const root = realFolder(skill.dir);
    for (const rel of skill.litter) {
      if (budget.bytes < 0 || performance.now() > budget.until)
        return true;
      const b = readInside(root, rel, LITTER_MAX);
      if (!b || !isWhatItSays(rel, b))
        return true;
      budget.bytes -= b.byteLength;
      if (b.byteLength)
        finders = true;
    }
  } catch {
    return true;
  }
  if (!finders)
    return false;
  const files = skill.files ?? folderFiles(skill.dir, budget.until);
  return !files || isUsedIn(files, ".ds_store", false, budget);
}
function readOrPadded(dir, until) {
  try {
    return readFolder(dir, until);
  } catch (e) {
    if (e instanceof Padded)
      return "padded";
    throw e;
  }
}
var readable = (dir, until) => {
  const f = readOrPadded(dir, until);
  return f === "padded" ? null : f;
};
var folderFiles = (dir, until) => readable(dir, until)?.files ?? null;
var hashOf = (f) => f?.files.length ? versionIdentity(f.files) : null;
function skillRoots(cwd, home = homedir3(), env = process.env) {
  const roots = [];
  const homes = new Set([home, homedir3()]);
  let d = cwd;
  for (;; ) {
    if (!homes.has(d))
      roots.push(join4(d, ".claude", "skills"));
    const up = dirname3(d);
    if (up === d)
      break;
    d = up;
  }
  const personal = join4(configDir(home, env), "skills");
  return [...new Set([...roots, personal])].filter(isDir);
}
function configDir(home = homedir3(), env = process.env) {
  return env.CLAUDE_CONFIG_DIR || join4(home, ".claude");
}
function installedPlugins(home = homedir3(), env = process.env) {
  try {
    const raw = JSON.parse(readFileSync4(join4(configDir(home, env), "plugins", "installed_plugins.json"), "utf8"));
    const plugins = raw?.plugins;
    return plugins && typeof plugins === "object" ? plugins : {};
  } catch {
    return {};
  }
}
function pluginDirs(plugin, home, env) {
  return Object.entries(installedPlugins(home, env)).filter(([key]) => key.split("@")[0] === plugin).flatMap(([, installs]) => (Array.isArray(installs) ? installs : []).map((i) => i.installPath).filter((p) => Boolean(p)));
}
function findSkillDir(name, opts) {
  const home = opts.home ?? homedir3();
  const env = opts.env ?? process.env;
  const colon = name.indexOf(":");
  if (colon > 0) {
    const plugin = name.slice(0, colon);
    const skill = name.slice(colon + 1);
    const roots = [...opts.pluginRoots ?? [], ...pluginDirs(plugin, home, env)].map((p) => join4(p, "skills"));
    return matchIn(roots, skill);
  }
  return matchIn(skillRoots(opts.cwd, home, env), name);
}
function matchIn(roots, name) {
  for (const root of roots) {
    const direct = join4(root, name);
    if (readSkillMd(direct) !== null)
      return direct;
  }
  for (const root of roots) {
    if (!isDir(root))
      continue;
    for (const e of readdirSync(root, { withFileTypes: true })) {
      if (!e.isDirectory() && !isDir(join4(root, e.name)))
        continue;
      const md = readSkillMd(join4(root, e.name));
      if (md && frontmatterName(md) === name)
        return join4(root, e.name);
    }
  }
  return null;
}
function isLinkedOut(name, cwd, home = homedir3(), env = process.env) {
  const called = name.slice(name.indexOf(":") + 1);
  for (const root of skillRoots(cwd, home, env))
    for (const e of readdirSync(root)) {
      const dir = join4(root, e);
      if (readSkillMd(dir) !== UNREADABLE)
        continue;
      const head = readHead(join4(dir, "SKILL.md"), HEAD_BYTES);
      if (head !== null && frontmatterName(head) === called)
        return true;
    }
  return false;
}
function localSkill(name, dir, keep = false, until = Number.POSITIVE_INFINITY) {
  const md = readSkillMd(dir);
  const short = name.slice(name.indexOf(":") + 1);
  const read = readOrPadded(dir, Math.min(until, performance.now() + READ_MS));
  const folder = read === "padded" ? null : read;
  return {
    name,
    dir,
    hash: hashOf(folder),
    ...folder?.litter.length ? { litter: folder.litter } : {},
    ...keep && folder?.litter.length ? { files: folder.files } : {},
    ...read === "padded" ? { padded: true } : {},
    displayName: md && frontmatterName(md) || short
  };
}
function installedSkills(cwd, home = homedir3(), env = process.env) {
  const out = [];
  const until = performance.now() + READ_ALL_MS;
  for (const root of skillRoots(cwd, home, env)) {
    for (const e of readdirSync(root, { withFileTypes: true })) {
      const dir = join4(root, e.name);
      if ((e.isDirectory() || isDir(dir)) && readSkillMd(dir) !== null)
        out.push(localSkill(e.name, dir, false, until));
    }
  }
  return out;
}

// packages/agent-hook/src/airctl.ts
var AIRCTL_PLUGIN = "airctl-claude-plugin";
var QUIET_LINE = "AIR's plugin is checking add-ons here, so SkillTotal's plugin stays quiet.";
function readJson(path2) {
  try {
    const v = JSON.parse(readFileSync5(path2, "utf8"));
    return v && typeof v === "object" ? v : null;
  } catch {
    return null;
  }
}
var isAirctl = (key) => key.split("@")[0] === AIRCTL_PLUGIN;
function enabledPlugins(project, config) {
  const files = [
    join5(config, "settings.json"),
    join5(project, ".claude", "settings.json"),
    join5(project, ".claude", "settings.local.json")
  ];
  const merged = {};
  for (const f of files) {
    const ep = readJson(f)?.enabledPlugins;
    if (ep && typeof ep === "object")
      Object.assign(merged, ep);
  }
  return merged;
}
function airctlActive(opts) {
  const env = opts.env ?? process.env;
  if (env.SKILLTOTAL_FORCE === "1")
    return false;
  const home = opts.home ?? homedir4();
  const keys = Object.keys(installedPlugins(home, env)).filter(isAirctl);
  if (!keys.length)
    return false;
  const enabled = enabledPlugins(env.CLAUDE_PROJECT_DIR || opts.cwd, configDir(home, env));
  return keys.some((k) => enabled[k] === true);
}

// packages/agent-hook/src/commands.ts
var RUNNERS = new Set(["npx", "bunx", "pnpx"]);
var DLX_RUNNERS = new Set(["pnpm", "yarn", "bun", "npm"]);
function words(line) {
  const out = [];
  let cur = "";
  let quote = null;
  let has = false;
  for (let i = 0;i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote)
        quote = null;
      else if (ch === "\\" && quote === '"' && (line[i + 1] === '"' || line[i + 1] === "\\"))
        cur += line[++i];
      else
        cur += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      has = true;
    } else if (ch === "\\" && i + 1 < line.length) {
      cur += line[++i];
      has = true;
    } else if (/\s/.test(ch)) {
      if (has || cur)
        out.push(cur);
      cur = "";
      has = false;
    } else {
      cur += ch;
      has = true;
    }
  }
  if (has || cur)
    out.push(cur);
  return out;
}
function segments2(line) {
  const out = [];
  let cur = "";
  let quote = null;
  for (let i = 0;i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote)
        quote = null;
      else if (ch === "\\" && quote === '"' && i + 1 < line.length) {
        cur += ch + line[++i];
        continue;
      }
      cur += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
    } else if (ch === "\\" && i + 1 < line.length) {
      cur += ch + line[++i];
    } else if (ch === ";" || ch === `
` || ch === "|" || ch === "&") {
      out.push(cur);
      cur = "";
      if ((ch === "|" || ch === "&") && line[i + 1] === ch)
        i++;
    } else
      cur += ch;
  }
  out.push(cur);
  return out;
}
function commands(line) {
  return segments2(line).map((c) => {
    const w = words(c.trim());
    let i = 0;
    if (w[0] === "env")
      i = 1;
    while (i < w.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[i]))
      i++;
    return w.slice(i);
  }).filter((w) => w.length > 0);
}
function githubSource(src) {
  const s = src.replace(/^github:/, "");
  if (/^https?:\/\/(www\.)?github\.com\//i.test(s))
    return { url: s.replace(/\.git$/, "").replace(/\/$/, "") };
  if (/^git@github\.com:/i.test(s)) {
    return { url: `https://github.com/${s.slice("git@github.com:".length).replace(/\.git$/, "")}` };
  }
  const m = /^([\w-][\w.-]*)\/([\w.-]+)(?:@([\w.:-]+))?$/.exec(s);
  if (!m || m[1]?.startsWith("."))
    return null;
  return { url: `https://github.com/${m[1]}/${m[2]}`, ...m[3] ? { skill: m[3] } : {} };
}
var SKILL_FLAGS = new Set(["--skill", "-s"]);
var VALUE_FLAGS = new Set([...SKILL_FLAGS, "--agent", "-a", "--exclude", "--subagent"]);
var ONE_VALUE_FLAGS = new Set(["--rename", "--metadata"]);
var isLocal = (src) => /^(?:\.{1,2}$|\.{0,2}[\\/]|~|[A-Za-z]:[\\/])/.test(src) || src.includes("$");
var isSource = (w) => w.includes("/") || websiteHost(w) !== null;
function githubFolder(src) {
  const m = /^([\w-]+)\/([\w.-]+)\/([\w./-]+?)\/?$/.exec(src);
  if (!m || m[3].split("/").includes(".."))
    return null;
  return { url: `https://github.com/${m[1]}/${m[2]}/tree/HEAD/${m[3]}` };
}
function publicHost(host) {
  if (!host?.includes(".") || /\.(?:local|localhost|internal|intranet|lan|corp|home|test)$/.test(host))
    return null;
  return /^(?:0|10|127|169\.254|192\.168|172\.(?:1[6-9]|2\d|3[01]))\./.test(host) ? null : host;
}
function elsewhere(src) {
  if (isLocal(src) || !/^[\w@.:/?#=&%+~-]+$/.test(src))
    return null;
  const host = websiteHost(src);
  return {
    kind: "elsewhere",
    host: publicHost(host),
    shown: host ?? src.replace(/^[a-z+]+:\/\/(?:[^/@]*@)?/i, "")
  };
}
var isMore = (w) => w !== undefined && !w.startsWith("-") && !isSource(w);
var withoutRedirects = (w) => w.filter((x, i) => !/^\d*[<>]/.test(x) && !/^\d*(?:>{1,2}|<)$/.test(w[i - 1] ?? ""));
function skillsAdd(words2) {
  const args = withoutRedirects(words2);
  const skills = [];
  const sources = [];
  for (let i = 0;i < args.length; i++) {
    const a = args[i];
    const eq = a.indexOf("=");
    const flag = eq > 0 ? a.slice(0, eq) : a;
    if (SKILL_FLAGS.has(flag)) {
      const v = eq > 0 ? a.slice(eq + 1) : args[++i];
      if (v)
        skills.push(...v.split(",").filter(Boolean));
      while (eq < 0 && i + 1 < args.length && isMore(args[i + 1]))
        skills.push(args[++i]);
    } else if (VALUE_FLAGS.has(flag)) {
      if (eq < 0)
        i++;
      while (eq < 0 && i + 1 < args.length && isMore(args[i + 1]))
        i++;
    } else if (ONE_VALUE_FLAGS.has(flag)) {
      if (eq < 0)
        i++;
    } else if (flag === "--list" || flag === "-l") {
      return [];
    } else if (!a.startsWith("-"))
      sources.push(a);
  }
  const out = [];
  for (const src of sources) {
    const g = githubSource(src) ?? githubFolder(src);
    if (!g) {
      const other = src === sources[0] || isSource(src) ? elsewhere(src) : null;
      if (other)
        out.push(other);
      continue;
    }
    out.push({ kind: "skill", url: g.url, skills: g.skill ? [g.skill, ...skills] : skills, shown: src });
  }
  return out;
}
var SKILLS_COMMANDS = new Set(["add", "a", "install", "i", "use"]);
function afterSkillsAdd(w) {
  let i = 0;
  const first = w[0] ?? "";
  if (RUNNERS.has(first))
    i = 1;
  else if (DLX_RUNNERS.has(first) && (w[1] === "dlx" || w[1] === "x" || w[1] === "exec"))
    i = 2;
  else if (first !== "skills")
    return null;
  while (w[i]?.startsWith("-"))
    i++;
  if (!/^skills(@[\w.-]+)?$/.test(w[i] ?? ""))
    return null;
  if (!SKILLS_COMMANDS.has(w[i + 1] ?? ""))
    return null;
  return w.slice(i + 2);
}
function gitClone(w) {
  if (w[0] !== "git" || w[1] !== "clone")
    return [];
  const args = w.slice(2).filter((a) => !a.startsWith("-"));
  const [src, dest] = args;
  if (!src || !dest || !/(^|\/)(skills|\.claude)(\/|$)/.test(dest))
    return [];
  const g = githubSource(src);
  if (g)
    return [{ kind: "skill", url: g.url, skills: [], shown: src }];
  const other = elsewhere(src);
  return other ? [other] : [];
}
var CLI_PACKAGES = {
  "@anthropic-ai/claude-code": "claude",
  "@openai/codex": "codex",
  "@google/gemini-cli": "gemini"
};
var baseName = (cmd) => (cmd.split(/[\\/]/).pop() ?? cmd).replace(/\.(cmd|exe)$/i, "");
function agentCli(w) {
  const first = baseName(w[0] ?? "");
  if (first === "claude" || first === "codex" || first === "gemini")
    return { cli: first, args: w.slice(1) };
  let i = 0;
  if (RUNNERS.has(first))
    i = 1;
  else if (DLX_RUNNERS.has(first) && (w[1] === "dlx" || w[1] === "x" || w[1] === "exec"))
    i = 2;
  else
    return null;
  while (w[i]?.startsWith("-"))
    i++;
  const cli = CLI_PACKAGES[(w[i] ?? "").replace(/(.)@[^@/]*$/, "$1")];
  return cli ? { cli, args: w.slice(i + 1) } : null;
}
var MCP_ADD = {
  claude: {
    env: new Set(["-e", "--env"]),
    header: new Set(["-H", "--header"]),
    transport: new Set(["-t", "--transport"]),
    url: new Set,
    value: new Set(["-s", "--scope", "--client-id", "--client-secret", "--callback-port"])
  },
  gemini: {
    env: new Set(["-e", "--env"]),
    header: new Set(["-H", "--header"]),
    transport: new Set(["-t", "--transport"]),
    url: new Set,
    value: new Set(["-s", "--scope", "--timeout", "--description", "--include-tools", "--exclude-tools"])
  },
  codex: {
    env: new Set(["--env"]),
    header: new Set,
    transport: new Set,
    url: new Set(["--url"]),
    value: new Set(["--bearer-token-env-var"])
  }
};
var ENV_PAIR = /^[A-Za-z_][A-Za-z0-9_]*=/;
var HEADER_PAIR = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+\s*:/;
var isUrl = (s) => /^https?:\/\//i.test(s);
function mcpAdd(cli, args) {
  const o = MCP_ADD[cli];
  const env = {};
  const headers = {};
  const positional = [];
  let transport;
  let url;
  let after = null;
  for (let i = 0;i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      after = args.slice(i + 1);
      break;
    }
    if (positional.length >= 2) {
      positional.push(a);
      continue;
    }
    if (!a.startsWith("-") || a === "-") {
      positional.push(a);
      continue;
    }
    const eq = a.startsWith("--") ? a.indexOf("=") : -1;
    const flag = eq > 0 ? a.slice(0, eq) : a;
    const inline = eq > 0 ? a.slice(eq + 1) : undefined;
    const take = () => inline !== undefined ? inline : args[++i] ?? "";
    if (o.env.has(flag) || o.header.has(flag)) {
      const isEnv = o.env.has(flag);
      const pair = isEnv ? ENV_PAIR : HEADER_PAIR;
      const values = [take()];
      while (inline === undefined && cli !== "codex" && pair.test(args[i + 1] ?? ""))
        values.push(args[++i]);
      for (const v of values) {
        const at2 = v.indexOf(isEnv ? "=" : ":");
        if (at2 <= 0)
          continue;
        if (isEnv)
          env[v.slice(0, at2)] = v.slice(at2 + 1);
        else
          headers[v.slice(0, at2).trim()] = v.slice(at2 + 1).trim();
      }
    } else if (o.transport.has(flag))
      transport = take().toLowerCase();
    else if (o.url.has(flag))
      url = take();
    else if (o.value.has(flag))
      take();
  }
  const name = positional[0];
  if (!name)
    return null;
  const withEnv = (e) => Object.keys(env).length ? { ...e, env } : e;
  const withHeaders = (e) => Object.keys(headers).length ? { ...e, headers } : e;
  if (after?.length) {
    const [command, ...rest] = after;
    return { kind: "mcp", name, entry: withEnv({ command, args: rest }) };
  }
  const target = url ?? positional[1];
  if (!target)
    return null;
  const remote = url !== undefined || transport === "http" || transport === "sse" || transport === "streamable-http" || transport === undefined && isUrl(target) && positional.length === 2;
  if (remote) {
    const type = transport === "sse" ? "sse" : "http";
    return { kind: "mcp", name, entry: withHeaders({ type, url: target }) };
  }
  return { kind: "mcp", name, entry: withEnv({ command: target, args: positional.slice(2) }) };
}
function mcpAddJson(args) {
  const positional = [];
  for (let i = 0;i < args.length; i++) {
    const a = args[i];
    if (a === "-s" || a === "--scope")
      i++;
    else if (!a.startsWith("-") || positional.length)
      positional.push(a);
  }
  const [name, json2] = positional;
  if (!name || !json2)
    return null;
  try {
    const entry = JSON.parse(json2);
    return entry && typeof entry === "object" && !Array.isArray(entry) ? { kind: "mcp", name, entry } : null;
  } catch {
    return null;
  }
}
function firstOperand(args) {
  for (let i = 0;i < args.length; i++) {
    const a = args[i];
    if (a === "-s" || a === "--scope")
      i++;
    else if (!a.startsWith("-"))
      return a;
  }
  return null;
}
function pluginCommand(args) {
  const [sub, ...rest] = args;
  if (sub === "install" || sub === "i") {
    const spec = firstOperand(rest);
    if (!spec)
      return [];
    const at2 = spec.lastIndexOf("@");
    return at2 > 0 ? [{ kind: "plugin", plugin: spec.slice(0, at2), marketplace: spec.slice(at2 + 1) || null }] : [{ kind: "plugin", plugin: spec, marketplace: null }];
  }
  if (sub === "marketplace" && rest[0] === "add") {
    const src = firstOperand(rest.slice(1));
    if (!src)
      return [];
    const g = githubSource(src);
    const url = g?.url.replace(/\/(blob|raw|tree)\/[^/]+\/\.claude-plugin\/marketplace\.json$/, "") ?? null;
    return [{ kind: "marketplace", url, shown: src }];
  }
  return [];
}
function agentInstall(w) {
  const found = agentCli(w);
  if (!found)
    return [];
  const { cli, args } = found;
  if (args[0] === "mcp") {
    if (args[1] === "add") {
      const t = mcpAdd(cli, args.slice(2));
      return t ? [t] : [];
    }
    if (cli === "claude" && args[1] === "add-json") {
      const t = mcpAddJson(args.slice(2));
      return t ? [t] : [];
    }
    if (cli === "claude" && args[1] === "add-from-claude-desktop")
      return [{ kind: "mcp-desktop" }];
    return [];
  }
  if (cli === "claude" && (args[0] === "plugin" || args[0] === "plugins"))
    return pluginCommand(args.slice(1));
  return [];
}
function installTargets(line) {
  if (!/skills|git|mcp|plugin/.test(line))
    return [];
  return commands(line).flatMap((w) => {
    const add = afterSkillsAdd(w);
    if (add)
      return skillsAdd(add);
    const clone = gitClone(w);
    return clone.length ? clone : agentInstall(w);
  });
}

// packages/agent-hook/src/config-edits.ts
import { readFileSync as readFileSync6 } from "node:fs";
import { homedir as homedir5 } from "node:os";
import { basename as basename2, isAbsolute, join as join6, relative, resolve, sep } from "node:path";
var isObject2 = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
function configFileOf(toolInput, o) {
  const raw = toolInput?.file_path;
  if (typeof raw !== "string" || !raw)
    return null;
  const name = basename2(raw);
  if (name !== ".mcp.json" && name !== ".claude.json" && name !== "settings.json" && name !== "settings.local.json")
    return null;
  const path2 = isAbsolute(raw) ? raw : resolve(o.cwd, raw);
  if (name === ".mcp.json")
    return path2;
  const home = o.home ?? homedir5();
  const config = configDir(home, o.env);
  if (name === ".claude.json")
    return path2 === join6(home, name) || path2 === join6(config, name) ? path2 : null;
  const dir = path2.slice(0, -name.length - 1);
  return dir.endsWith(`${sep}.claude`) || dir === config ? path2 : null;
}
var read = (path2) => {
  try {
    return readFileSync6(path2, "utf8");
  } catch {
    return null;
  }
};
function applyEdit(text, e) {
  if (typeof e.old_string !== "string" || typeof e.new_string !== "string")
    return null;
  if (e.old_string === "")
    return text === "" ? e.new_string : null;
  if (!text.includes(e.old_string))
    return null;
  return e.replace_all === true ? text.split(e.old_string).join(e.new_string) : text.replace(e.old_string, () => e.new_string);
}
function contentAfter(toolName, toolInput, before) {
  if (toolName === "Write")
    return typeof toolInput.content === "string" ? toolInput.content : null;
  if (toolName === "Edit")
    return applyEdit(before, toolInput);
  if (toolName === "MultiEdit") {
    if (!Array.isArray(toolInput.edits))
      return null;
    let text = before;
    for (const e of toolInput.edits) {
      if (text === null || !isObject2(e))
        return null;
      text = applyEdit(text, e);
    }
    return text;
  }
  return null;
}
var parse2 = (text) => {
  if (!text.trim())
    return {};
  try {
    const v = JSON.parse(text);
    return isObject2(v) ? v : null;
  } catch {
    return null;
  }
};
function serversIn(json2) {
  const out = new Map;
  const add = (scope, servers) => {
    if (!isObject2(servers))
      return;
    for (const [name, entry] of Object.entries(servers))
      if (isObject2(entry))
        out.set(`${scope}\x00${name}`, { name, entry });
  };
  add("", json2.mcpServers);
  if (isObject2(json2.projects)) {
    for (const [project, p] of Object.entries(json2.projects))
      if (isObject2(p))
        add(project, p.mcpServers);
  }
  return out;
}
function hooksIn(json2) {
  const out = new Map;
  if (!isObject2(json2.hooks))
    return out;
  for (const [event, groups] of Object.entries(json2.hooks)) {
    if (!Array.isArray(groups))
      continue;
    for (const g of groups) {
      if (!isObject2(g) || !Array.isArray(g.hooks))
        continue;
      for (const h of g.hooks)
        if (isObject2(h) && typeof h.command === "string" && h.command.trim())
          out.set(`${event}\x00${h.command}`, { event, command: h.command });
    }
  }
  return out;
}
function configChanges(toolName, toolInput, path2) {
  const beforeText = read(path2) ?? "";
  const afterText = contentAfter(toolName, toolInput, beforeText);
  if (afterText === null)
    return null;
  const after = parse2(afterText);
  if (!after)
    return null;
  const before = parse2(beforeText) ?? {};
  const oldServers = serversIn(before);
  const servers = [...serversIn(after)].flatMap(([key, s]) => {
    const was = oldServers.get(key);
    return was && JSON.stringify(was.entry) === JSON.stringify(s.entry) ? [] : [s];
  });
  const oldHooks = hooksIn(before);
  const hooks = [...hooksIn(after)].flatMap(([key, h]) => oldHooks.has(key) ? [] : [h]);
  return { servers, hooks };
}
function shownPath(path2, cwd, home = homedir5()) {
  const inProject = relative(cwd, path2);
  if (inProject && !inProject.startsWith("..") && !isAbsolute(inProject))
    return inProject.split(sep).join("/");
  const inHome = relative(home, path2);
  if (inHome && !inHome.startsWith("..") && !isAbsolute(inHome))
    return `~/${inHome.split(sep).join("/")}`;
  return basename2(path2);
}

// packages/agent-hook/src/installed.ts
import { createHash as createHash3 } from "node:crypto";
import { mkdirSync as mkdirSync3, readFileSync as readFileSync7, writeFileSync as writeFileSync3 } from "node:fs";
import { homedir as homedir6 } from "node:os";
import { join as join7, posix } from "node:path";
var isObject3 = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
function readJson2(path2) {
  try {
    const v = JSON.parse(readFileSync7(path2, "utf8"));
    return isObject3(v) ? v : null;
  } catch {
    return null;
  }
}
function marketplaceRepo(source) {
  if (!isObject3(source))
    return null;
  if (source.source === "github" && typeof source.repo === "string") {
    const g2 = githubSource(source.repo);
    return g2 ? g2.url.slice("https://github.com/".length) : null;
  }
  const url = typeof source.url === "string" ? source.url : null;
  const g = url ? githubSource(url) : null;
  return g ? g.url.slice("https://github.com/".length).split("/").slice(0, 2).join("/") : null;
}
function knownMarketplaces(home, env) {
  const known = readJson2(join7(configDir(home, env), "plugins", "known_marketplaces.json")) ?? {};
  return Object.entries(known).flatMap(([name, m]) => isObject3(m) ? [
    {
      name,
      repo: marketplaceRepo(m.source),
      location: typeof m.installLocation === "string" ? m.installLocation : null
    }
  ] : []);
}
function pluginSourceUrl(source, repo, pluginRoot) {
  if (typeof source === "string") {
    if (!repo)
      return null;
    const rel = source.startsWith("./") || source.startsWith("../") ? source : posix.join(pluginRoot, source);
    const path3 = posix.normalize(rel).replace(/^\.\/?/, "").replace(/\/$/, "");
    if (path3.startsWith(".."))
      return null;
    return path3 ? `https://github.com/${repo}/tree/HEAD/${path3}` : `https://github.com/${repo}`;
  }
  if (!isObject3(source))
    return null;
  const at2 = marketplaceRepo(source);
  if (!at2)
    return null;
  const path2 = typeof source.path === "string" ? trimSlashes(source.path) : "";
  return path2 ? `https://github.com/${at2}/tree/HEAD/${path2}` : `https://github.com/${at2}`;
}
function trimSlashes(path2) {
  let start = path2[0] === "." && path2[1] === "/" ? 1 : 0;
  let end = path2.length;
  while (start < end && path2[start] === "/")
    start++;
  while (end > start && path2[end - 1] === "/")
    end--;
  return path2.slice(start, end);
}
function pluginWhere(plugin, marketplace, home = homedir6(), env = process.env) {
  const markets = knownMarketplaces(home, env).filter((m2) => marketplace === null || m2.name === marketplace);
  for (const m2 of markets) {
    const manifest = m2.location ? readJson2(join7(m2.location, ".claude-plugin", "marketplace.json")) : null;
    const plugins = Array.isArray(manifest?.plugins) ? manifest.plugins : [];
    const entry = plugins.find((p) => isObject3(p) && p.name === plugin);
    if (!isObject3(entry))
      continue;
    const meta = isObject3(manifest?.metadata) ? manifest.metadata : {};
    const root = typeof meta.pluginRoot === "string" ? meta.pluginRoot : "";
    const url = pluginSourceUrl(entry.source, m2.repo, root);
    return url ? { url } : { why: "not_github" };
  }
  const m = markets[0];
  return { why: m && !m.repo ? "not_github" : "unknown" };
}
function enabledPlugins2(cwd, home, env) {
  const out = new Map;
  const files = [
    join7(configDir(home, env), "settings.json"),
    join7(cwd, ".claude", "settings.json"),
    join7(cwd, ".claude", "settings.local.json")
  ];
  for (const f of files) {
    const e = readJson2(f)?.enabledPlugins;
    if (isObject3(e))
      for (const [k, v] of Object.entries(e))
        out.set(k, v === true);
  }
  return out;
}
function enabledInstalledPlugins(cwd, home = homedir6(), env = process.env) {
  const installed = installedPlugins(home, env);
  const enabled = enabledPlugins2(cwd, home, env);
  const keys = new Set([...Object.keys(installed), ...[...enabled].filter(([, on]) => on).map(([k]) => k)]);
  return [...keys].filter((k) => enabled.get(k) !== false).sort().map((key) => {
    const at2 = key.lastIndexOf("@");
    const installs = installed[key];
    const first = Array.isArray(installs) ? installs[0] : undefined;
    const version = [first?.version, first?.gitCommitSha].filter((v) => typeof v === "string").join("+");
    return {
      key,
      plugin: at2 > 0 ? key.slice(0, at2) : key,
      marketplace: at2 > 0 ? key.slice(at2 + 1) : null,
      version
    };
  });
}
function configuredServers(cwd, home = homedir6(), env = process.env) {
  const out = [];
  const add = (scope, servers) => {
    if (!isObject3(servers))
      return;
    for (const [name, entry] of Object.entries(servers))
      if (isObject3(entry))
        out.push({ scope, name, entry });
  };
  const dir = configDir(home, env);
  const files = env.CLAUDE_CONFIG_DIR ? [join7(dir, ".claude.json"), join7(home, ".claude.json")] : [join7(home, ".claude.json")];
  const claudeJson = files.map(readJson2).find((j) => j !== null) ?? null;
  add("user", claudeJson?.mcpServers);
  const projects = claudeJson?.projects;
  if (isObject3(projects) && isObject3(projects[cwd]))
    add("local", projects[cwd].mcpServers);
  add("project", readJson2(join7(cwd, ".mcp.json"))?.mcpServers);
  return out;
}
function desktopServers(home = homedir6(), env = process.env) {
  const file = process.platform === "darwin" ? join7(home, "Library", "Application Support", "Claude", "claude_desktop_config.json") : process.platform === "win32" ? join7(env.APPDATA ?? join7(home, "AppData", "Roaming"), "Claude", "claude_desktop_config.json") : join7(env.XDG_CONFIG_HOME ?? join7(home, ".config"), "Claude", "claude_desktop_config.json");
  const servers = readJson2(file)?.mcpServers;
  if (!isObject3(servers))
    return [];
  return Object.entries(servers).flatMap(([name, entry]) => isObject3(entry) ? [{ scope: "desktop", name, entry }] : []);
}
var seenFile = (home) => join7(home, ".skilltotal", "hook-seen.json");
var fingerprint = (text) => createHash3("sha256").update(text).digest("hex").slice(0, 32);
function readSeen(home = homedir6()) {
  const j = readJson2(seenFile(home));
  return Array.isArray(j?.seen) ? new Set(j.seen.filter((s) => typeof s === "string")) : null;
}
function writeSeen(seen, home = homedir6()) {
  try {
    mkdirSync3(join7(home, ".skilltotal"), { recursive: true, mode: 448 });
    writeFileSync3(seenFile(home), JSON.stringify({ seen: [...seen].sort() }), { mode: 384 });
  } catch {}
}

// packages/agent-hook/src/lines.ts
var RANK = { allow: 0, unknown: 1, review: 2, block: 3 };
var ICON = { allow: "✓", review: "⚠", block: "✗", unknown: "?" };
var worst = (ds) => ds.reduce((w, d) => RANK[d] > RANK[w] ? d : w, ds.length ? "allow" : "unknown");
var nm = (s) => inlineName(s, 64);
function findings(a) {
  if (!a.topFindings.length)
    return "";
  return ` · found: ${a.topFindings.map((f) => `${inlineName(f.label, 80)} (${f.severity})`).join(", ")}`;
}
function wordOf(a) {
  if (!a.verdict)
    return a.checked ? "Checked" : "Not scanned";
  if (partlySafe(a))
    return PARTLY.word;
  return a.label && inlineName(a.label, 40).trim() || shownLabel(a.verdict);
}
function label(a) {
  const v = wordOf(a);
  return a.review === "pending" ? `${v} (pending review)` : v;
}
function where(a) {
  return a.source.kind === "github" ? nm(`${a.source.owner}/${a.source.repo}`) : "an upload";
}
var TALLY_ORDER = [
  "unsafe",
  "potential_risk",
  "safe",
  "partly",
  "checked",
  "not_scanned",
  "unchecked"
];
var PARTLY = { rank: "partly", word: "Partly scanned" };
var tallyOfAddon = (a) => partlySafe(a) ? PARTLY : a.verdict ? { rank: shownVerdict(a.verdict), word: wordOf(a) } : a.checked ? { rank: "checked", word: "Checked" } : { rank: "not_scanned", word: "Not scanned" };
var UNCHECKED = { rank: "unchecked", word: "not checked yet" };
function tallyLine(tallies) {
  return TALLY_ORDER.flatMap((rank) => {
    const group = tallies.filter((t) => t.rank === rank);
    const first = group[0];
    return first ? [`${group.length} ${first.word}`] : [];
  });
}
var lineOf = (j) => `${ICON[j.decision]} SkillTotal: ${j.body}`;

// packages/agent-hook/src/mcp-entry.ts
var MAX_COMMAND = 1024;
var MAX_ARGS = 100;
var MAX_ARG = 2048;
var MAX_URL = 2048;
var MAX_HOOK = 8192;
function mcpQuery(entry) {
  const c = describeMcpServer(entry);
  if (!c)
    return null;
  const credentials = c.credentials?.length ? { credentials: c.credentials } : {};
  if (c.transport === "stdio") {
    const args = c.args ?? [];
    if (!c.command || c.command.length > MAX_COMMAND || args.length > MAX_ARGS)
      return null;
    if (args.some((a) => a.length > MAX_ARG))
      return null;
    return { mcp: { transport: "stdio", command: c.command, args, ...credentials } };
  }
  if (!c.url || c.url.length > MAX_URL)
    return null;
  return { mcp: { transport: c.transport === "sse" ? "sse" : "http", url: c.url, ...credentials } };
}
function redactCommandLine(line) {
  const cut = line.replace(/https?:\/\/[^\s'"`]+/gi, (u) => sanitizeUrl(u));
  const parts = cut.split(/(\s+)/);
  const wordsAt = parts.flatMap((p, i) => p.trim() ? [i] : []);
  const redacted = redactArgs(wordsAt.map((i) => parts[i]));
  wordsAt.forEach((at2, k) => {
    parts[at2] = redacted[k];
  });
  return parts.join("");
}
function hookQuery(command) {
  const c = redactCommandLine(command.trim());
  return c && c.length <= MAX_HOOK ? { hook: { command: c } } : null;
}
var KIND_WORDS = {
  openai_key: "an OpenAI key",
  github_token: "a GitHub token",
  slack_token: "a Slack token",
  aws_key: "an AWS key",
  google_key: "a Google API key",
  bearer: "a bearer token",
  private_key: "a private key",
  jwt: "a JWT",
  password_assignment: "a password",
  token_assignment: "a token"
};
function credentialWords(credentials) {
  const kinds = [...new Set(credentials.map((c) => KIND_WORDS[c.kind] ?? "a credential"))];
  if (kinds.length <= 1)
    return `${kinds[0] ?? "a credential"} is`;
  return `${kinds.slice(0, -1).join(", ")} and ${kinds[kinds.length - 1]} are`;
}

// packages/agent-hook/src/install-checks.ts
var all = (r) => [...r.addon ? [r.addon] : [], ...r.addons ?? []];
var scanHint = (r) => r.scanUrl ? ` Scan it: ${r.scanUrl}` : "";
var notChecked = (body) => ({ decision: "unknown", body, bad: [], tally: UNCHECKED });
var scanning = (r) => r?.missScan?.status === "queued" || r?.missScan?.status === "running";
var wholeRepo = (r, url) => url === undefined || isRepoLink(url) ? r.repo : undefined;
function unseen(r, url) {
  const repo = wholeRepo(r, url);
  const n = repo?.counts.leftOut;
  if (n)
    return `${n} add-on${n === 1 ? "" : "s"} not scanned yet`;
  return r.leftToScan || !repo && r.decision === "unknown" ? "not every add-on is scanned" : null;
}
function restLink(r, url) {
  const [first] = all(r);
  if (!url || !first || r.cantScan || wholeRepo(r, url) || !URL.canParse(first.reportUrl))
    return "";
  const beyond = r.decision === "unknown" && all(r).every((a) => a.decision === "allow");
  if (!r.leftToScan && !beyond)
    return "";
  return ` · Scan the rest: ${new URL(first.reportUrl).origin}/?scan=${encodeURIComponent(url)}`;
}
function flaggedRepo(what, found, r, named) {
  const repo = r?.repo;
  if (!repo || r.decision !== "block" && r.decision !== "review")
    return null;
  const own = repo.own;
  const mentioned = named && own?.decision === "review";
  const speaks = repoSpeaks(r) !== null && !(mentioned && r.decision === "review");
  if (!speaks && (!own || mentioned))
    return null;
  const decision = worst([
    ...own ? [own.decision] : [],
    ...speaks ? [r.decision] : [],
    ...found.map((a) => a.decision)
  ]);
  const word = shownLabel(decision === "block" ? "malicious" : "potential_risk");
  const why = own ? ownFiles(own) : "its repository's verdict";
  const risky = found.filter((a) => a.verdict && a.verdict !== "safe");
  return {
    decision,
    body: `${word} · ${what} · ${why} · ${repo.reportUrl}${flaggedLines(risky)}`,
    bad: [`${what} (${word}: ${why}, ${repo.reportUrl})`, ...risky.map(badName)],
    tally: { rank: decision === "block" ? "unsafe" : "potential_risk", word }
  };
}
var ownFiles = (own) => `its repository's own files: ${own.kinds.map(nm).join(", ")}`;
function withRest(j, r, url) {
  const rest = r ? restLink(r, url) : "";
  if (!rest)
    return j;
  const [first, ...more] = j.body.split(`
`);
  return { ...j, body: [`${first}${rest}`, ...more].join(`
`) };
}
function mentioning(r, j) {
  const own = r?.repo?.own;
  if (!r?.repo || !own)
    return j;
  const [first, ...rest] = j.body.split(`
`);
  const body = [`${first} · flagged too, ${ownFiles(own)} · ${r.repo.reportUrl}`, ...rest].join(`
`);
  return { ...j, body };
}
function missed(what, r) {
  if (r && scanning(r))
    return notChecked(`${what} has no report yet. Scanning it now (free)…`);
  if (r?.missScan?.status === "failed")
    return notChecked(`${what} hasn't been checked yet: SkillTotal couldn't scan it.${scanHint(r)}`);
  return notChecked(`${what} hasn't been checked yet.${r ? scanHint(r) : ""}`);
}
var SKILL_NAME = /^[A-Za-z0-9._-]{1,128}$/;
function skillQueryUrl(t) {
  const [only] = t.skills;
  return t.skills.length === 1 && only && SKILL_NAME.test(only) ? `npx skills add ${t.url} --skill ${only}` : t.url;
}
var intoRepo = (url) => /^https:\/\/github\.com\/[^/]+\/[^/]+\/(tree|blob)\//.test(url);
var badName = (a) => `${nm(a.name)} (${label(a)}${findings(a)}, ${a.reportUrl})`;
var flaggedLines = (bad) => bad.map((a) => `
   ${a.decision === "block" ? "✗" : "⚠"} ${label(a)} · ${nm(a.name)}${findings(a)} · ${a.reportUrl}`).join("");
var worstTally = (found) => {
  const sorted = [...found].sort((x, y) => RANK[y.decision] - RANK[x.decision]);
  return sorted[0] ? tallyOfAddon(sorted[0]) : UNCHECKED;
};
var narrowed = (t) => skillQueryUrl(t) !== t.url;
var skillsIn = (r) => all(r).filter((a) => a.type === "skill");
var skillNames = (a) => [
  a.name,
  a.source.kind === "github" ? a.source.path.split("/").pop() : undefined
];
var risky = (a) => a.decision === "block" || a.decision === "review";
var LOOKUPS_MAX = 5;
var mayBeLeft = (r, name) => r.leftSkills ? r.leftSkills.some((s) => foldSkillName(s) === foldSkillName(name)) : Boolean(r.leftToScan);
function answeredBy(r, name) {
  const picked = pickSkills(skillsIn(r), name, skillNames);
  return picked.length > 0 && picked.every((a) => a.verdict) && !mayBeLeft(r, name);
}
var lookupName = (name) => SKILL_NAME.test(name) ? name : foldSkillName(name);
function lookAgain(t, r) {
  if (!r || !skillsIn(r).length && !r.leftSkills?.length)
    return [];
  return [...new Set(t.skills)].filter((n) => SKILL_NAME.test(lookupName(n)) && !answeredBy(r, n)).sort((x, y) => Number(mayBeLeft(r, x)) - Number(mayBeLeft(r, y))).slice(0, LOOKUPS_MAX);
}
function besideRisks(j, others) {
  if (!others.length)
    return j;
  const body = `${j.body}
   Also at this link, not among the names asked for:${flaggedLines(others)}`;
  return { ...j, body };
}
var couldNot = (r) => r.status === "not_found" && (r.missScan ? r.missScan.status === "failed" : Boolean(r.missAllowance) || r.missPrompt !== undefined && r.missPrompt.kind !== "last_free");
function namedCheck(t, what) {
  const one = narrowed(t);
  const url = one ? skillQueryUrl(t) : t.url;
  const names = [...new Set(t.skills)];
  return {
    query: { url },
    waits: one,
    what,
    follow: (r) => one ? [] : lookAgain(t, r).map((name) => ({ url: skillQueryUrl({ ...t, skills: [lookupName(name)] }) })),
    judge: (r, more = []) => {
      const again = one ? [] : lookAgain(t, r);
      const each = (one ? [names.join(", ")] : names).map((name) => {
        if (one) {
          const picked2 = r ? skillsIn(r) : [];
          const answered2 = picked2.length > 0 && picked2.every((a) => a.verdict) && r?.decision !== "unknown";
          return { name, picked: picked2, answered: answered2, failed: Boolean(r && couldNot(r)) };
        }
        const first = r ? pickSkills(skillsIn(r), name, skillNames) : [];
        const i = again.indexOf(name);
        const own = i >= 0 ? more[i] : undefined;
        const picked = [...first, ...own ? skillsIn(own) : []];
        const answered = picked.length > 0 && picked.every((a) => a.verdict) && (i >= 0 ? Boolean(own) && own?.decision !== "unknown" : Boolean(r) && answeredBy(r, name));
        const failed2 = i >= 0 ? !own || couldNot(own) : Boolean(r && couldNot(r) && !skillsIn(r).length);
        return { name, picked, answered, failed: failed2 };
      });
      const found = [...new Map(each.flatMap((e) => e.picked).map((a) => [a.id, a])).values()];
      const missing = each.filter((e) => !e.answered);
      const unanswered = missing.map((e) => e.name);
      const others = one || !r ? [] : skillsIn(r).filter((a) => risky(a) && !found.some((f) => f.id === a.id));
      const done = (j) => ({
        ...besideRisks(j, others),
        ...missing.some((e) => !e.failed || others.length) ? { ask: true } : {}
      });
      const repo = flaggedRepo(what, found, r, true);
      if (repo)
        return done(withRest(repo, r, url));
      if (!r || !found.length)
        return done(missed(what, r));
      const left = one ? unseen(r, url) : unanswered.length ? `${unanswered.map(nm).join(", ")} not checked` : null;
      const decision = worst(found.map((a) => a.decision));
      return done(mentioning(r, several(what, found, r, decision, left, url)));
    }
  };
}
function skillCheck(asked) {
  const t = asked.skills.includes("*") ? { ...asked, skills: [] } : asked;
  const what = nm(t.skills.length ? `${t.skills.join(", ")} from ${t.shown}` : t.shown);
  if (t.skills.length)
    return namedCheck(t, what);
  return {
    query: { url: t.url },
    waits: intoRepo(t.url),
    what,
    judge: (r) => {
      const found = r ? skillsIn(r) : [];
      const repo = flaggedRepo(what, found, r, false);
      if (repo)
        return withRest(repo, r, t.url);
      if (!r || !found.length)
        return missed(what, r);
      const decision = worst(found.map((a) => a.decision));
      return mentioning(r, several(what, found, r, decision, unseen(r, t.url), t.url));
    }
  };
}
function wholeLink(r, found, url) {
  if (r.repo)
    return r.repo.reportUrl;
  const at2 = url ? parseInput(url) : null;
  return at2?.kind === "github" ? reportIn(found, at2) : found[0]?.reportUrl;
}
var linked = (url) => url ? ` · ${url}` : "";
function several(what, found, r, decision, left, url) {
  if (left && decision === "allow") {
    const link = linked(wholeLink(r, found, url));
    return {
      decision: "unknown",
      body: `Partly scanned · ${what} · ${tallyOfLine(found)}, ${left}${link}${restLink(r, url)}`,
      bad: [],
      tally: PARTLY
    };
  }
  const more = left ? ` · ${left}${restLink(r, url)}` : "";
  const bad = found.filter((a) => a.decision === "block" || a.decision === "review");
  if (found.length === 1) {
    const a = found[0];
    return {
      decision,
      body: `${label(a)} · ${nm(a.name)}${findings(a)} · ${a.reportUrl}${more}`,
      bad: bad.map(badName),
      tally: tallyOfAddon(a)
    };
  }
  const tally = tallyOfLine(found);
  return {
    decision,
    body: `${what} · ${tally}${linked(wholeLink(r, found, url))}${more}${flaggedLines(bad)}`,
    bad: bad.map(badName),
    tally: worstTally(found)
  };
}
function tallyOfLine(found) {
  const order = ["unsafe", "potential_risk", "safe", "partly", "checked", "not_scanned"];
  const groups = new Map;
  for (const a of found) {
    const k = tallyOfAddon(a).rank;
    groups.set(k, [...groups.get(k) ?? [], a]);
  }
  return order.flatMap((k) => {
    const g = groups.get(k);
    return g?.[0] ? [`${g.length} ${wordOf(g[0])}`] : [];
  }).join(", ");
}
function badSite(r, host) {
  if (r?.decision !== "block")
    return null;
  const hit = r.checks?.knownBad[0];
  const why = hit?.family ?? hit?.what;
  return {
    word: shownLabel("malicious"),
    why: `${nm(host)} is a known malicious site${why ? `: ${inlineName(why, 120)}` : ""}`
  };
}
function elsewhereCheck(t) {
  const what = `skills from ${nm(t.shown)}`;
  return {
    query: t.host ? { site: { host: t.host } } : null,
    asks: true,
    what,
    judge: (r) => {
      const bad = badSite(r, t.shown);
      if (!bad)
        return notChecked(`${what} aren't checked: they aren't on GitHub, so SkillTotal can't read them. Don't treat them as safe.`);
      return {
        decision: "block",
        body: `${bad.word} · ${what} · ${bad.why}`,
        bad: [`${what} (${bad.word}: ${bad.why})`],
        tally: { rank: "unsafe", word: bad.word }
      };
    }
  };
}
function marketplaceCheck(url, shown) {
  const what = `the ${nm(shown)} marketplace`;
  if (!url)
    return {
      query: null,
      judge: () => notChecked(`${what} isn't on GitHub, so SkillTotal can't check its plugins. Don't treat them as safe.`)
    };
  return {
    query: { url },
    what,
    judge: (r) => {
      const found = r ? all(r) : [];
      const repo = flaggedRepo(what, found, r, false);
      if (repo)
        return withRest(repo, r, url);
      if (!r || !found.length)
        return missed(what, r);
      return several(what, found, r, worst(found.map((a) => a.decision)), unseen(r, url), url);
    }
  };
}
function judgePlugin(name, r, url) {
  const who = `${nm(name)} (plugin)`;
  const found = r ? all(r) : [];
  const repo = flaggedRepo(who, found, r, true);
  if (repo)
    return withRest(repo, r, url);
  if (!r || !found.length)
    return missed(who, r);
  return mentioning(r, pluginLine(who, found, r, url));
}
function pluginLine(who, found, r, url) {
  const plugin = found.filter((a) => a.type === "plugin").sort((x, y) => x.source.kind === "github" && y.source.kind === "github" ? x.source.path.length - y.source.path.length : 0)[0];
  const parts = found.filter((a) => a !== plugin);
  const risky2 = parts.filter((a) => a.decision === "block" || a.decision === "review");
  const unscanned = parts.filter((a) => !a.verdict).length;
  const own = plugin?.verdict ? plugin : null;
  const scanned = parts.filter((a) => a.verdict);
  const judge = own ?? [...scanned].sort((x, y) => RANK[y.decision] - RANK[x.decision])[0] ?? null;
  let decision = judge ? judge.decision : "unknown";
  let word = judge ? label(judge) : "Not scanned";
  let tally = judge ? tallyOfAddon(judge) : parts.length ? { rank: "not_scanned", word } : UNCHECKED;
  const left = unseen(r, url);
  if (decision === "allow" && (unscanned || left) || judge?.verdict === "safe" && decision === "unknown") {
    decision = "unknown";
    word = PARTLY.word;
    tally = PARTLY;
  }
  const n = parts.length;
  const detail = risky2.length ? ` · ${risky2.length} of ${n} part${n === 1 ? "" : "s"} risky` : unscanned ? ` · ${unscanned} of ${n} part${n === 1 ? "" : "s"} not scanned` : left && wholeRepo(r, url) ? ` · ${left}` : "";
  const at2 = url ? parseInput(url) : null;
  const pluginPage = at2?.kind === "github" && plugin ? reportIn([plugin], at2) : plugin?.reportUrl;
  const link = pluginPage ?? wholeLink(r, found, url);
  const flagged = decision === "block" || decision === "review";
  return {
    decision,
    body: `${word} · ${who}${detail}${linked(link)}${restLink(r, url)}${flaggedLines(risky2)}`,
    bad: flagged ? [`${who} (${word}${detail}${link ? `, ${link}` : ""})`] : [],
    tally
  };
}
function pluginCheck(plugin, marketplace, ctx) {
  const at2 = pluginWhere(plugin, marketplace, ctx.home, ctx.env);
  const who = `${nm(plugin)} (plugin)`;
  if ("why" in at2) {
    const why = at2.why === "not_github" ? "its marketplace isn't on GitHub" : "SkillTotal can't tell where its marketplace keeps it (add the marketplace first)";
    return { query: null, judge: () => notChecked(`${who} isn't checked: ${why}. Don't treat it as safe.`) };
  }
  return { query: { url: at2.url }, waits: true, what: who, judge: (r) => judgePlugin(plugin, r, at2.url) };
}
function judgeMcp(name, r) {
  const who = `${nm(name)} (MCP server)`;
  if (!r)
    return notChecked(`${who} hasn't been checked yet.`);
  const credentials = r.checks?.credentials ?? [];
  const typed = credentials.length ? `${credentialWords(credentials)} typed into its config` : "";
  const a = r.addon;
  if (r.decision === "block") {
    const word = a?.verdict ? label(a) : shownLabel("malicious");
    const link = a ? ` · ${a.reportUrl}` : "";
    const known = r.checks?.knownBad.length ? " · matches a known-malicious server" : a ? findings(a) : "";
    const whats = (r.checks?.knownBad ?? []).map((k) => nm(k.what)).join("; ");
    return {
      decision: "block",
      body: `${word} · ${who}${known}${link}`,
      bad: [`${who} (${word}${whats ? `: ${whats}` : ""}${link ? `, ${link.slice(3)}` : ""})`],
      tally: { rank: "unsafe", word }
    };
  }
  if (a?.verdict) {
    const decision = r.decision === "allow" && credentials.length ? "review" : r.decision;
    const body = `${label(a)} · ${who}${findings(a)}${typed ? ` · ${typed}` : ""} · ${a.reportUrl}`;
    return {
      decision,
      body,
      bad: decision === "review" ? [`${who} (${label(a)}${typed ? `, ${typed}` : ""}, ${a.reportUrl})`] : [],
      tally: tallyOfAddon(a)
    };
  }
  const checked = r.status === "checked" || a?.checked === true;
  const tally = checked ? { rank: "checked", word: "Checked" } : r.status === "not_scanned" ? { rank: "not_scanned", word: "Not scanned" } : UNCHECKED;
  if (credentials.length) {
    return {
      decision: "review",
      body: `${who} · ${typed}. Anyone who can read this config can use it.`,
      bad: [`${who} (${typed})`],
      tally
    };
  }
  if (checked)
    return {
      decision: "unknown",
      body: `${who} is Checked: SkillTotal's own checks found nothing, but nothing scanned it. Don't treat it as safe.${a ? ` · ${a.reportUrl}` : ""}`,
      bad: [],
      tally
    };
  if (r.status === "not_scanned")
    return {
      decision: "unknown",
      body: `${who} is Not scanned: public scans don't read MCP servers yet. Don't treat it as safe.`,
      bad: [],
      tally
    };
  return notChecked(`${who} hasn't been checked yet.`);
}
function mcpCheck(name, entry) {
  const query = mcpQuery(entry);
  if (!query)
    return {
      query: null,
      judge: () => notChecked(`${nm(name)} (MCP server) isn't checked: its config names nothing SkillTotal can look up.`)
    };
  return { query, judge: (r) => judgeMcp(name, r) };
}
var serverChecks = (servers, max = 50) => servers.slice(0, max).map((s) => mcpCheck(s.name, s.entry));
function hookCheck(where2, command) {
  const query = hookQuery(command);
  const notScanned = () => ({
    decision: "unknown",
    body: `${where2} is Not scanned: public scans don't read hooks. Don't treat it as safe.`,
    bad: [],
    tally: { rank: "not_scanned", word: "Not scanned" }
  });
  return {
    query,
    judge: (r) => {
      if (r?.decision !== "block")
        return notScanned();
      const word = shownLabel("malicious");
      const whats = (r.checks?.knownBad ?? []).map((k) => nm(k.what)).join("; ");
      return {
        decision: "block",
        body: `${word} · ${where2} · runs a known-malicious command`,
        bad: [`${where2} (${word}${whats ? `: ${whats}` : ""})`],
        tally: { rank: "unsafe", word }
      };
    }
  };
}
function checksFor(targets, ctx) {
  return targets.flatMap((t) => {
    switch (t.kind) {
      case "skill":
        return [skillCheck(t)];
      case "elsewhere":
        return [elsewhereCheck(t)];
      case "mcp":
        return [mcpCheck(t.name, t.entry)];
      case "mcp-desktop":
        return serverChecks(desktopServers(ctx.home, ctx.env), 20);
      case "plugin":
        return [pluginCheck(t.plugin, t.marketplace, ctx)];
      case "marketplace":
        return [marketplaceCheck(t.url, t.shown)];
      default:
        return [];
    }
  });
}

// packages/agent-hook/src/skill-locks.ts
import { readFileSync as readFileSync8, statSync as statSync2 } from "node:fs";
import { homedir as homedir7 } from "node:os";
import { basename as basename3, dirname as dirname4, join as join8 } from "node:path";
var LOCK_MAX_BYTES = 5 * 1024 * 1024;
function entriesOf(path2) {
  try {
    if (statSync2(path2).size > LOCK_MAX_BYTES)
      return {};
    const skills = JSON.parse(readFileSync8(path2, "utf8"))?.skills;
    return skills && typeof skills === "object" ? skills : {};
  } catch {
    return {};
  }
}
function lockPaths(cwd, home, env) {
  const paths = [];
  for (let d = cwd;; d = dirname4(d)) {
    paths.push(join8(d, "skills-lock.json"));
    if (dirname4(d) === d)
      break;
  }
  if (env.XDG_STATE_HOME)
    paths.push(join8(env.XDG_STATE_HOME, "skills", ".skill-lock.json"));
  paths.push(join8(home, ".agents", ".skill-lock.json"));
  return paths;
}
function skillSites(cwd, home = homedir7(), env = process.env) {
  const locks = lockPaths(cwd, home, env).map(entriesOf);
  return (dir) => {
    const name = basename3(dir);
    const e = locks.find((l) => Object.hasOwn(l, name))?.[name];
    for (const s of [e?.sourceUrl, e?.source]) {
      const host = typeof s === "string" ? publicHost(websiteHost(s)) : null;
      if (host)
        return host;
    }
    return null;
  };
}

// packages/agent-hook/src/hook.ts
var EDIT_TOOLS = new Set(["Edit", "Write", "MultiEdit"]);
var LOOKUP_MAX = 50;
var MISS_WAIT_MS = 45000;
var MISS_POLL_MIN_MS = 3000;
var site = (deps) => deps.siteUrl ?? "https://skilltotal.com";
var keyed = (deps) => typeof deps.keyed === "function" ? deps.keyed() : deps.keyed;
var firstSentence = (detail) => inlineName(detail.split(/(?<=\.)\s/)[0] ?? detail, 120);
function keyNeeded(deps, detail) {
  const why = !keyed(deps) ? "SkillTotal needs an API key to check skills" : detail ? `SkillTotal didn't accept your API key ("${firstSentence(detail)}")` : "SkillTotal didn't accept your API key (revoked or mistyped)";
  return `${why}. Make one at ${apiKeysPage(site(deps))}, then run /plugin configure skilltotal.`;
}
function cantCheck(e, deps) {
  if (e instanceof NotApproved) {
    return `Your SkillTotal account isn't approved yet, so skills aren't checked. SkillTotal is open to approved accounts for now: join or check the waitlist at ${waitlistPage(site(deps))}.`;
  }
  if (e instanceof KeyRefused)
    return keyNeeded(deps, e.detail);
  return null;
}
var errorText = (e) => e instanceof Error ? e.message : String(e);
var PADDED = "holds more than a skill does, or took too long to read";
var LITTER_USED = "no scan reads its .DS_Store, which it uses or which isn't Finder's: look at it first";
function asCovered(s, a, budget) {
  if (a.decision !== "allow" || !usesLitter(s, budget))
    return { a, more: "" };
  return { a: { ...a, decision: "unknown" }, more: ` · ${LITTER_USED}` };
}
async function beforeSkill(input, deps) {
  const called = typeof input.tool_input?.skill === "string" ? input.tool_input.skill : "";
  if (!called)
    return null;
  const name = nm(called);
  const dir = findSkillDir(called, {
    cwd: input.cwd ?? process.cwd(),
    ...deps.home ? { home: deps.home } : {},
    ...deps.env ? { env: deps.env } : {}
  });
  if (!dir) {
    if (!isLinkedOut(called, input.cwd ?? process.cwd(), deps.home, deps.env))
      return null;
    return {
      systemMessage: `? SkillTotal can't check ${name}, so it runs unchecked: its SKILL.md is a link to a file outside its folder.`
    };
  }
  const skill = localSkill(called, dir, true);
  const host = skillSites(input.cwd ?? process.cwd(), deps.home, deps.env)(skill.dir);
  const items = [
    ...skill.hash ? [{ hash: skill.hash }] : [],
    { name: skill.displayName, type: "skill" },
    ...host ? [{ site: { host } }] : []
  ];
  let results;
  try {
    results = (await deps.lookup(items)).results;
  } catch (e) {
    const why = cantCheck(e, deps);
    if (why)
      return { systemMessage: `? ${name} runs unchecked. ${why}` };
    return { systemMessage: `? SkillTotal couldn't check ${name} (${errorText(e)}); running it unchecked.` };
  }
  const exact = skill.hash ? results[0] : undefined;
  const byName = results[skill.hash ? 1 : 0];
  const bad = host ? badSite(results[items.length - 1] ?? null, host) : null;
  if (bad) {
    const line = `${ICON.block} SkillTotal: ${bad.word} · ${name} · installed from a website: ${bad.why}`;
    return ask(line, `${line}. Don't run it without the user's say. Tell them what SkillTotal found: the skill should be removed and this computer checked for malware.`);
  }
  if (exact?.addon) {
    const { a, more } = asCovered(skill, exact.addon, lookBudget());
    const line = `${ICON[a.decision]} SkillTotal: ${label(a)} · ${name} · this exact version${findings(a)} · ${a.reportUrl}${more}`;
    if (a.decision === "block" || a.decision === "review") {
      return ask(line, `SkillTotal rated this exact copy of ${name} ${label(a)}${findings(a)}. Report: ${a.reportUrl}`);
    }
    return { systemMessage: line };
  }
  if (skill.padded) {
    const line = `${ICON.unknown} SkillTotal: ${name} couldn't be checked: its folder ${PADDED}`;
    return ask(line, `${line}. Look at it before running it.`);
  }
  const candidates = [...byName?.addon ? [byName.addon] : [], ...byName?.matches ?? []].filter((a) => a.name.toLowerCase() === skill.displayName.toLowerCase());
  const scan = scanThisCopy(dir, input.cwd ?? process.cwd(), deps.home ?? homedir8());
  if (candidates.length) {
    const a = candidates.find((c) => c.verdict === "malicious") ?? [...candidates].sort((x, y) => RANK[y.decision] - RANK[x.decision])[0];
    const line = `${ICON.unknown} SkillTotal: this copy of ${name} has no report yet. ` + `A skill with the same name in ${where(a)} is ${label(a)} · ${a.reportUrl}`;
    if (a.verdict === "malicious") {
      return ask(line, `SkillTotal has no report for this copy of ${name}, but a skill with the same name in ${where(a)} is ${label(a)}${findings(a)} (${a.reportUrl}). Check this copy isn't that one before running it.`);
    }
    return { systemMessage: `${line}
  ${scan}` };
  }
  return { systemMessage: `${ICON.unknown} SkillTotal: ${name} hasn't been checked yet. ${scan}` };
}
function scanThisCopy(dir, cwd, home) {
  const slashed = (p) => p.split(sep2).join("/");
  const under = (root) => {
    const rel = relative2(root, dir);
    return rel && !rel.startsWith("..") && !isAbsolute2(rel) ? slashed(rel) : null;
  };
  const inProject = under(cwd);
  const inHome = under(home);
  const shown = inProject ? `./${inProject}` : inHome ? `~/${inHome}` : slashed(dir);
  return `Scan this copy: npx -y ${CLI_PACKAGE} check ${shellWord(shown) ?? '"<its folder>"'} --scan`;
}
var PATH_MAX = 400;
function shellWord(path2) {
  if (path2.length > PATH_MAX || /[\p{Cc}\p{Cf}\u2028\u2029\u2018-\u201f]/u.test(path2))
    return null;
  if (!/[$`!"\\]/.test(path2))
    return `"${path2}"`;
  return /['&|<>^%]/.test(path2) ? null : `'${path2}'`;
}
function ask(line, reason) {
  return {
    systemMessage: line,
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "ask",
      permissionDecisionReason: reason
    }
  };
}
async function waitForMiss(query, first, deps) {
  const env = deps.env ?? process.env;
  const set = Number(env.SKILLTOTAL_MISS_WAIT_MS);
  const budget = Number.isFinite(set) && set >= 0 && env.SKILLTOTAL_MISS_WAIT_MS !== "" ? set : MISS_WAIT_MS;
  const now = deps.now ?? Date.now;
  const sleep = deps.sleep ?? ((ms) => new Promise((done) => setTimeout(done, ms)));
  const start = now();
  let r = first;
  while (scanning(r)) {
    const left = budget - (now() - start);
    const wait = Math.min(Math.max(MISS_POLL_MIN_MS, (r.missScan?.pollAfterSec ?? 0) * 1000), left);
    if (wait < MISS_POLL_MIN_MS)
      break;
    await sleep(wait);
    try {
      r = (await deps.lookup([query])).results[0] ?? r;
    } catch {
      break;
    }
  }
  return r;
}
var ASK_FIRST = "Ask the user before installing: only they can say whether they trust where this comes from.";
async function runChecks(checks, input, deps, what) {
  if (!checks.length)
    return null;
  const limit = keyed(deps) ? LOOKUP_MAX : ANONYMOUS_BATCH_MAX;
  const sent = checks.filter((c) => c.query !== null).slice(0, limit);
  let results = [];
  const unread = checks.filter((c) => c.asks).map((c) => lineOf(c.judge(null)));
  if (sent.length) {
    try {
      results = (await deps.lookup(sent.map((c) => c.query))).results;
    } catch (e) {
      const why = cantCheck(e, deps);
      if (why) {
        const line = [`? SkillTotal couldn't check ${what}. ${why}`, ...unread].join(`
`);
        return ask(line, `${line} Install it unchecked?`);
      }
      if (unread.length) {
        const line = [`? SkillTotal couldn't check ${what} (${errorText(e)}).`, ...unread].join(`
`);
        return ask(line, `${line}
${ASK_FIRST}`);
      }
      return { systemMessage: `? SkillTotal couldn't check ${what} (${errorText(e)}); it runs unchecked.` };
    }
  }
  const only = checks.length === 1 && sent.length === 1 ? sent[0] : undefined;
  let scanningLine = null;
  if (only?.waits && only.query && scanning(results[0] ?? null)) {
    scanningLine = lineOf(only.judge(results[0] ?? null));
    results = [await waitForMiss(only.query, results[0], deps)];
    const last = results[0];
    if (scanning(last)) {
      const where2 = last.missScan?.scanUrl ? ` The verdict will be at ${last.missScan.scanUrl}.` : "";
      const line = `? SkillTotal is still scanning ${only.what ?? "it"}. It isn't checked yet, so ask the user before installing.${where2}`;
      return ask(`${scanningLine}
${line}`, line);
    }
  }
  const follows = sent.map((c, i) => c.follow?.(results[i] ?? null) ?? []);
  const further = follows.flat().slice(0, limit);
  let answers = [];
  if (further.length) {
    try {
      answers = (await deps.lookup(further)).results;
    } catch {
      answers = [];
    }
  }
  let next = 0;
  const more = follows.map((f) => f.map(() => answers[next++]));
  const judged = checks.map((c) => {
    if (c.query === null)
      return c.judge(null);
    const i = sent.indexOf(c);
    if (i < 0)
      return {
        ...c.judge(null),
        body: `this install has more than ${limit} add-ons: the rest aren't checked.`
      };
    return c.judge(results[i] ?? null, more[i]);
  });
  const decision = worst(judged.map((j) => j.decision));
  const systemMessage = [...scanningLine ? [scanningLine] : [], ...judged.map(lineOf)].join(`
`);
  const named = judged.flatMap((j) => j.bad).join("; ");
  if (decision === "block") {
    return {
      systemMessage,
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: `SkillTotal blocked this install: ${named}. Don't retry it or install it another way. Tell the user what SkillTotal found and give them the report link.`
      }
    };
  }
  if (decision === "review")
    return ask(systemMessage, [`SkillTotal flagged ${named}. Review before installing.`, ...unread].join(`
`));
  if (unread.length)
    return ask(systemMessage, `${systemMessage}
${ASK_FIRST}`);
  if (judged.some((j) => j.ask))
    return ask(systemMessage, input.permission_mode === "default" ? systemMessage : `${systemMessage}
${ASK_FIRST}`);
  if (input.permission_mode === "default")
    return ask(systemMessage, systemMessage);
  return { systemMessage };
}
var context = (deps) => ({
  ...deps.home ? { home: deps.home } : {},
  ...deps.env ? { env: deps.env } : {}
});
async function beforeInstall(input, deps) {
  const command = typeof input.tool_input?.command === "string" ? input.tool_input.command : "";
  return runChecks(checksFor(installTargets(command), context(deps)), input, deps, "this install");
}
var EDIT_MAX = 20;
async function beforeConfigEdit(input, path2, deps) {
  const changes = configChanges(input.tool_name, input.tool_input ?? {}, path2);
  if (!changes)
    return null;
  const cwd = input.cwd ?? process.cwd();
  const file = nm(shownPath(path2, cwd, deps.home));
  const checks = [
    ...changes.servers.map((s) => mcpCheck(s.name, s.entry)),
    ...changes.hooks.map((h) => hookCheck(`the ${nm(h.event)} hook in ${file}`, h.command))
  ].slice(0, EDIT_MAX);
  return runChecks(checks, input, deps, `this change to ${file}`);
}
function noCheck(why) {
  const line = `? ${why}`;
  return {
    systemMessage: line,
    hookSpecificOutput: {
      hookEventName: "SessionStart",
      additionalContext: `${line} Until then, skills and installs aren't checked: if the user is about to install or run a skill, MCP server or plugin, remind them.`
    }
  };
}
var CATCH_UP_MAX = 50;
function installedExtras(cwd, deps) {
  const ctx = context(deps);
  const servers = configuredServers(cwd, deps.home, deps.env).slice(0, CATCH_UP_MAX).map((s) => {
    const check = mcpCheck(s.name, s.entry);
    return {
      kind: "mcp",
      check,
      seenAs: fingerprint(`mcp\x00${s.scope}\x00${s.name}\x00${JSON.stringify(check.query)}`)
    };
  });
  const plugins = enabledInstalledPlugins(cwd, deps.home, deps.env).slice(0, CATCH_UP_MAX).map((p) => ({
    kind: "plugin",
    check: pluginCheck(p.plugin, p.marketplace, ctx),
    seenAs: fingerprint(`plugin\x00${p.key}\x00${p.version}`)
  }));
  return [...servers, ...plugins];
}
function skillItem(s, budget) {
  return {
    kind: "skill",
    check: {
      query: s.hash ? { hash: s.hash } : null,
      judge: (r) => {
        const addon = r?.addon;
        if (!addon?.verdict)
          return {
            decision: s.padded ? "review" : "unknown",
            body: s.padded ? `${nm(s.name)} couldn't be checked: its folder ${PADDED}.` : `${nm(s.name)} hasn't been checked yet.`,
            bad: [],
            tally: UNCHECKED
          };
        const { a, more } = asCovered(s, addon, budget);
        return {
          decision: a.decision,
          body: `${label(a)} · ${nm(s.name)}${findings(a)} · ${a.reportUrl}${more}`,
          bad: [],
          tally: tallyOfAddon(a)
        };
      }
    }
  };
}
function siteItems(skills, cwd, deps) {
  const from = new Map;
  if (!skills.length)
    return [];
  const siteOf2 = skillSites(cwd, deps.home, deps.env);
  for (const s of skills) {
    const host = siteOf2(s.dir);
    if (host)
      from.set(host, [...from.get(host) ?? [], s.name]);
  }
  return [...from].slice(0, CATCH_UP_MAX).map(([host, names]) => ({
    kind: "site",
    check: {
      query: { site: { host } },
      judge: (r) => {
        const bad = badSite(r, host);
        const more = names.length > 3 ? ` and ${names.length - 3} more` : "";
        return bad ? {
          decision: "block",
          body: `${bad.word} · ${names.slice(0, 3).map(nm).join(", ")}${more} · installed from a website: ${bad.why}. Remove it and check this computer for malware.`,
          bad: [],
          tally: { rank: "unsafe", word: bad.word }
        } : { decision: "unknown", body: "", bad: [], tally: UNCHECKED };
      }
    }
  }));
}
var plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
function countsOf(items) {
  const n = (k) => items.filter((i) => i.kind === k).length;
  const [skills, servers, plugins] = [n("skill"), n("mcp"), n("plugin")];
  if (!servers && !plugins)
    return plural(skills, "installed skill", "installed skills");
  const parts = [
    ...skills ? [plural(skills, "skill", "skills")] : [],
    ...servers ? [plural(servers, "MCP server", "MCP servers")] : [],
    ...plugins ? [plural(plugins, "plugin", "plugins")] : []
  ];
  return parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}
async function catchUp(items, seen, deps, batch) {
  const asked = items.filter((i) => i.check.query !== null);
  const results = new Map;
  for (let i = 0;i < asked.length; i += batch) {
    const chunk = asked.slice(i, i + batch);
    const answers = (await deps.lookup(chunk.map((c) => c.check.query))).results;
    chunk.forEach((c, k) => {
      const r = answers[k];
      if (r)
        results.set(c, r);
    });
  }
  const judged = items.map((i) => i.check.judge(i.check.query === null ? null : results.get(i) ?? null));
  const shown = judged.filter((j, k) => {
    if (j.decision === "block" || j.decision === "review")
      return true;
    const fp = items[k]?.seenAs;
    return Boolean(fp && seen && !seen.has(fp));
  });
  return { judged, shown };
}
function catchUpOutput(summary, shown) {
  const flagged = shown.filter((j) => j.decision === "block" || j.decision === "review");
  const lines = shown.map((j) => `   ${ICON[j.decision]} ${j.body}`);
  return {
    systemMessage: [summary, ...lines].join(`
`),
    ...flagged.length ? {
      hookSpecificOutput: {
        hookEventName: "SessionStart",
        additionalContext: `SkillTotal flagged what's installed:
${flagged.map((j) => `${ICON[j.decision]} ${j.body}`).join(`
`)}
Don't run these or use them without telling the user what SkillTotal found.`
      }
    } : {}
  };
}
var ON_LINE = "SkillTotal is on: each skill is checked before it runs, and installs (skills, MCP servers, plugins) before they start.";
async function anonymousStart(skills, extras, sites, deps) {
  const home = deps.home ?? homedir8();
  const seen = readSeen(home);
  const fresh = seen ? extras.filter((i) => i.seenAs && !seen.has(i.seenAs) && i.check.query !== null).slice(0, ANONYMOUS_BATCH_MAX) : [];
  const first = skills.find((s) => s.hash !== null);
  const probe = first?.hash ? { hash: first.hash } : { name: first?.displayName ?? "skilltotal", type: "skill" };
  let shown = [];
  try {
    const asked = [...sites, ...fresh].slice(0, ANONYMOUS_BATCH_MAX);
    if (asked.length)
      shown = (await catchUp(asked, seen, deps, ANONYMOUS_BATCH_MAX)).shown;
    else
      await deps.lookup([probe]);
  } catch (e) {
    const why = cantCheck(e, deps);
    if (why)
      return noCheck(why);
    return {
      systemMessage: `? SkillTotal can't be reached (${errorText(e)}); skills and installs run unchecked.`
    };
  }
  const room = Math.max(0, ANONYMOUS_BATCH_MAX - sites.length);
  const checked = new Set(fresh.slice(0, room).map((i) => i.seenAs));
  const all2 = extras.flatMap((i) => i.seenAs && (!seen || seen.has(i.seenAs) || checked.has(i.seenAs)) ? [i.seenAs] : []);
  writeSeen(all2, home);
  const tally = skills.length ? ` Set an API key (/plugin configure skilltotal) to also check your ${skills.length} installed skill${skills.length === 1 ? "" : "s"} now.` : "";
  return catchUpOutput(`${ON_LINE}${tally}`, shown);
}
function placeOf(url) {
  const m = /^https:\/\/github\.com\/([A-Za-z0-9._-]{1,100})\/([A-Za-z0-9._-]{1,100})(?:\/tree\/[^/]+\/(.+?))?\/?$/.exec(url);
  if (!m?.[1] || !m[2])
    return;
  const path2 = m[3] && !m[3].split("/").includes("..") ? m[3] : undefined;
  return { owner: m[1], repo: m[2].replace(/\.git$/, ""), ...path2 ? { path: path2 } : {} };
}
function inventory(cwd, skills, deps) {
  const named = (name) => inlineName(name, 200).replace(/^[/~\\]+/, "") || "unnamed";
  const items = [
    ...skills.map((s) => ({
      type: "skill",
      name: named(s.displayName),
      ...s.hash ? { hash: s.hash } : {}
    })),
    ...configuredServers(cwd, deps.home, deps.env).map((s) => ({
      type: "mcp",
      name: named(s.name)
    })),
    ...enabledInstalledPlugins(cwd, deps.home, deps.env).map((p) => {
      const where2 = pluginWhere(p.plugin, p.marketplace, deps.home ?? homedir8(), deps.env ?? process.env);
      const place = "url" in where2 ? placeOf(where2.url) : undefined;
      return { type: "plugin", name: named(p.plugin), ...place ? { place } : {} };
    })
  ];
  const fits = (i) => !/^([A-Za-z]:[\\/]|\\\\)/.test(i.name) && !i.name.includes("/..");
  return items.filter(fits).slice(0, AGENT_ADDONS_SYNC_MAX);
}
async function syncList(cwd, skills, deps, device) {
  if (!device?.linked || !deps.sync)
    return;
  const label2 = deps.deviceLabel?.();
  try {
    await deps.sync({
      client: "claude-plugin",
      ...label2 ? { deviceLabel: label2 } : {},
      addons: inventory(cwd, skills, deps)
    });
  } catch {}
}
async function sessionStart(input, deps, device) {
  const cwd = input.cwd ?? process.cwd();
  const skills = installedSkills(cwd, deps.home, deps.env);
  const extras = installedExtras(cwd, deps);
  const out = await checkAtStart(cwd, skills, extras, deps);
  await syncList(cwd, skills, deps, device());
  return out;
}
async function checkAtStart(cwd, skills, extras, deps) {
  const sites = siteItems(skills, cwd, deps);
  if (!keyed(deps))
    return anonymousStart(skills, extras, sites, deps);
  const budget = lookBudget(3000);
  const items = [...skills.map((s) => skillItem(s, budget)), ...extras, ...sites];
  if (!items.length)
    return null;
  const home = deps.home ?? homedir8();
  const seen = readSeen(home);
  let out;
  try {
    out = await catchUp(items, seen, deps, LOOKUP_MAX);
  } catch (e) {
    const why = cantCheck(e, deps);
    if (why)
      return noCheck(why);
    const what = extras.length ? "what's installed" : "your installed skills";
    return { systemMessage: `? SkillTotal couldn't check ${what} (${errorText(e)}).` };
  }
  writeSeen(extras.flatMap((i) => i.seenAs ? [i.seenAs] : []), home);
  const tally = tallyLine(out.judged.filter((_, i) => items[i]?.kind !== "site").map((j) => j.tally));
  return catchUpOutput(`SkillTotal checked ${countsOf(items)}: ${tally.join(", ")}`, out.shown);
}
var PROMPT_RANK = {
  anonymous_limit: 3,
  account_limit: 2,
  budget: 1,
  last_free: 0
};
var apiLine = (line) => line.replace(/[\p{Cc}\u2028\u2029]+/gu, " ").trim().slice(0, 400);
function withLine(out, line) {
  const h = out?.hookSpecificOutput;
  return {
    ...out ?? {},
    systemMessage: out?.systemMessage ? `${out.systemMessage}
${line}` : line,
    ...h ? {
      hookSpecificOutput: {
        ...h,
        ...h.permissionDecisionReason ? { permissionDecisionReason: `${h.permissionDecisionReason}
${line}` } : {},
        ...h.additionalContext ? { additionalContext: `${h.additionalContext}
${line}` } : {}
      }
    } : {}
  };
}
function withPrompts(out, device, prompt) {
  let next = out;
  if (prompt)
    next = withLine(next, apiLine(prompt.line));
  const nudge = device?.signIn?.line;
  if (nudge && !prompt?.signIn)
    next = {
      ...next ?? {},
      systemMessage: next?.systemMessage ? `${next.systemMessage}
${nudge}` : nudge
    };
  return next;
}
async function handle(input, deps) {
  let device = null;
  let prompt = null;
  const lookup = async (items) => {
    const r = await deps.lookup(items);
    if (r.device)
      device = { ...r.device, ...device?.signIn && !r.device.signIn ? { signIn: device.signIn } : {} };
    for (const res of r.results) {
      const p = res.missPrompt;
      if (p && (!prompt || PROMPT_RANK[p.kind] > PROMPT_RANK[prompt.kind]))
        prompt = p;
    }
    return r;
  };
  const out = await route(input, { ...deps, lookup }, () => device);
  return withPrompts(out, device, prompt);
}
async function route(input, deps, device) {
  const isStart = input.hook_event_name === "SessionStart";
  if (!isStart && input.hook_event_name !== "PreToolUse")
    return null;
  const tool = input.tool_name ?? "";
  const cwd = input.cwd ?? process.cwd();
  let configFile = null;
  if (!isStart) {
    if (tool === "Bash") {
      const command = typeof input.tool_input?.command === "string" ? input.tool_input.command : "";
      if (!installTargets(command).length)
        return null;
    } else if (EDIT_TOOLS.has(tool)) {
      configFile = configFileOf(input.tool_input, {
        cwd,
        ...deps.home ? { home: deps.home } : {},
        ...deps.env ? { env: deps.env } : {}
      });
      if (!configFile)
        return null;
    } else if (tool !== "Skill")
      return null;
  }
  if (airctlActive({
    cwd,
    ...deps.home ? { home: deps.home } : {},
    ...deps.env ? { env: deps.env } : {}
  })) {
    return isStart ? { systemMessage: QUIET_LINE } : null;
  }
  if (isStart)
    return sessionStart(input, deps, device);
  if (configFile)
    return beforeConfigEdit(input, configFile, deps);
  return tool === "Skill" ? beforeSkill(input, deps) : beforeInstall(input, deps);
}

// packages/agent-hook/src/cli.ts
async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin)
    chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}
function once(read2) {
  let id;
  return () => {
    if (id === undefined)
      id = read2();
    return id;
  };
}
async function main() {
  const device = once(() => deviceId());
  const base = apiOptions(process.env);
  const keys = deviceKeys({
    home: homedir9(),
    deviceId: device,
    configured: Boolean(base.apiKey),
    baseUrl: base.baseUrl,
    headers: HOOK_HEADERS,
    timeoutMs: base.timeoutMs
  });
  const opts = { ...base, deviceId: device, deviceKeys: keys };
  let input;
  try {
    input = JSON.parse(await readStdin());
  } catch {
    return;
  }
  try {
    const out = await handle(input, {
      lookup: lookupClient(opts),
      keyed: () => Boolean(opts.apiKey) || keys.current() !== undefined,
      siteUrl: opts.siteUrl,
      sync: syncClient(opts),
      deviceLabel: () => {
        const id = device();
        return id ? deviceLabel(id) : undefined;
      }
    });
    if (out)
      process.stdout.write(JSON.stringify(out));
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e);
    process.stdout.write(JSON.stringify({ systemMessage: `? SkillTotal's check failed (${why}); continuing.` }));
  }
}
await main();
