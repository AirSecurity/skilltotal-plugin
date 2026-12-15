// packages/contracts/src/scannable.ts
var LAUNCH_SCAN_TYPES = ["skill", "mcp", "plugin"];

// packages/contracts/src/problem-codes.ts
var WAITLIST_PROBLEM_CODE = "waitlist";

// packages/contracts/src/analytics.ts
var CLIENT_HEADER = "x-skilltotal-client";
var PLUGIN_CLIENT = "claude-plugin";
var PLUGIN_USER_AGENT = "skilltotal-claude-plugin";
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
    signInReason: "Reading reports never needs an account. {limit, plural, one {# free scan} other {# free scans}} {period, select, month {a month} other {a day}}, {workEmailLimit, number} with a work email.",
    signInReasonUnknown: "Reading reports never needs an account. Free scans with an account, more with a work email.",
    workEmailReason: "Sign in with a work email to get {limit, plural, one {# scan} other {# scans}} {period, select, month {a month} other {a day}}.",
    workEmailReasonUnknown: "Sign in with a work email to get more scans.",
    workEmailShort: "{limit, number} {period, select, month {a month} other {a day}}"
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
  }
};

// packages/messages/src/not-scanned-line.ts
function checkedWords() {
  const { label, bottomLine, definition } = common_default.checked;
  return { label, bottomLine, definition };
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
  const spaced = revealHidden(input.normalize("NFC").replace(/[\t\n\r]/g, " "));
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
  return isObject(v) && isVerdictOrNull(v.verdict) && optional(v.checked, (c) => c === true) && optional(v.label, isString) && optional(v.review, (r) => r === "pending") && isString(v.reportUrl);
}
function isResult(v) {
  return isObject(v) && STATUSES.includes(v.status) && DECISIONS.includes(v.decision) && optional(v.addon, isAddon) && optional(v.addons, isAddonList(25)) && optional(v.repo, isRepo) && optional(v.matches, isAddonList(10)) && optional(v.scanUrl, isString);
}
function parseLookupBatch(body) {
  if (!isObject(body) || !Array.isArray(body.results) || !body.results.every(isResult))
    throw new Error("SkillTotal's answer isn't a lookup batch");
  if (!DECISIONS.includes(body.decision))
    throw new Error("SkillTotal's answer has no decision");
  return body;
}

// packages/agent-hook/src/api.ts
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
function apiOptions(env) {
  const baseUrl = (env.SKILLTOTAL_API_URL || DEFAULT_API_URL).replace(/\/$/, "");
  const apiKey = (env.CLAUDE_PLUGIN_OPTION_API_KEY || "").trim();
  return {
    baseUrl,
    siteUrl: (env.SKILLTOTAL_SITE_URL || siteOf(baseUrl)).replace(/\/$/, ""),
    ...apiKey ? { apiKey } : {},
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
function lookupClient(o) {
  const f = o.fetch ?? fetch;
  return async (items) => {
    const res = await f(`${o.baseUrl}/v1/public/lookup:batch`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "user-agent": PLUGIN_USER_AGENT,
        [CLIENT_HEADER]: PLUGIN_CLIENT,
        ...o.apiKey ? { authorization: `Bearer ${o.apiKey}` } : {}
      },
      body: JSON.stringify({ items }),
      signal: AbortSignal.timeout(o.timeoutMs)
    });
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
    return parseLookupBatch(await res.json());
  };
}

// packages/agent-hook/src/airctl.ts
import { readFileSync as readFileSync2 } from "node:fs";
import { homedir as homedir2 } from "node:os";
import { join as join2 } from "node:path";

// packages/agent-hook/src/skills.ts
import { closeSync, openSync, readdirSync, readFileSync, readSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, sep } from "node:path";

// packages/ingest/src/secrets.ts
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
var MIN_ASSIGNED_SECRET_LENGTH = 8;
var MIN = MIN_ASSIGNED_SECRET_LENGTH;
var ASSIGNMENT = new RegExp(`(password|passwd|token)["']?(\\s*[:=]\\s*)(?:"([^"\\n]{${MIN},})"|'([^'\\n]{${MIN},})'|([^\\s"'\`,;|&)}\\]]{${MIN},}))`, "gi");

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

// packages/ingest/src/text.ts
var decoder = new TextDecoder("utf-8", { fatal: false });

// packages/ingest/src/mcp.ts
var REMOTE_TYPES = new Set(["http", "sse", "streamable-http", "streamablehttp", "streamable_http"]);
var GRADED_LAUNCHERS = new Set(["npx", "uvx"]);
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

// packages/ingest/src/discover.ts
var LAUNCH = new Set(LAUNCH_SCAN_TYPES);
var MAX_READ_BYTES = 1024 * 1024;
var IGNORED_SEGMENTS = new Set([".git", "node_modules"]);
var SKILL_FILES = new Set(["command", "subagent"]);
// packages/ingest/src/file-names.ts
var BARE_DOTFILES = new Set([".cursorrules", ".windsurfrules", ".clinerules"]);
// packages/ingest/src/url.ts
var SHA40 = /^[0-9a-f]{40}$/i;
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
function gistFileSlug(name) {
  return trimChars(name.toLowerCase().replace(/[^a-z0-9_-]+/g, "-"), "-");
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
  if (rest.length)
    return null;
  const target = repoTarget(owner, repo);
  if (!target || skill === undefined)
    return target;
  return SKILL.test(skill) ? { ...target, skill } : null;
}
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
function targetPath(path, kind) {
  if (kind !== "blob")
    return path;
  if (/^SKILL\.md$/i.test(path))
    return "";
  return path.replace(/\/SKILL\.md$/i, "");
}
var COMMON_REFS = new Set(["main", "master", "HEAD"]);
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
function isJunkPath(p) {
  const segments = p.toLowerCase().split("/");
  const base = segments[segments.length - 1] ?? "";
  return segments.includes("__macosx") || segments.includes(".git") || base === ".ds_store" || base === "thumbs.db" || isFinderIcon(base) || base.startsWith("._");
}
var STRUCTURAL_ROOTS = new Set(["skills", "agents", "commands", "hooks", "plugins", "rules"]);
function stripCommonRoot(files, skipped = [], links = []) {
  const withLinks = links.length ? { links } : {};
  const first = files[0]?.path.split("/")[0];
  if (!first || first.startsWith(".") || STRUCTURAL_ROOTS.has(first.toLowerCase()))
    return { files, skipped, rootName: null, ...withLinks };
  const prefix = `${first}/`;
  if (![...files, ...skipped].every((e) => e.path.startsWith(prefix)))
    return { files, skipped, rootName: null, ...withLinks };
  return {
    files: files.map((f) => ({ ...f, path: f.path.slice(prefix.length) })),
    skipped: skipped.map((s) => ({ path: s.path.slice(prefix.length), kind: s.kind })),
    rootName: first,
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
  let lower = withoutTrailingDotsOfAppleDouble(path.normalize("NFC").toLowerCase());
  if (lower.endsWith("\r"))
    lower = `${lower.slice(0, -1)}_`;
  if (!/[^\u0000-\u007f]/.test(lower))
    return lower;
  return lower.replace(FOLD_RE, (c) => FOLD.get(c) ?? c).normalize("NFC");
}

class BundleBuilder {
  limits;
  files = [];
  skipped = [];
  links = [];
  entries = new Map;
  seen = 0;
  metaSeen = 0;
  count = 0;
  total = 0;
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
    if (isJunkPath(path))
      return { path: null, key };
    if (++this.count > this.limits.maxFiles)
      throw new IngestError("too_large", `more than ${this.limits.maxFiles} files`);
    this.total += declaredSize;
    if (this.total > this.limits.maxBytes)
      throw new IngestError("too_large", `more than ${this.limits.maxBytes} bytes unpacked`);
    return { path, key };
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
  finish() {
    this.checkNesting();
    if (this.files.length === 0)
      throw new IngestError("no_addons_upload", "no files");
    return stripCommonRoot(this.files, this.skipped, this.links);
  }
}

// packages/ingest/src/browser.ts
var FETCH_MAX_FILE_BYTES = fetch_policy_default.maxFileBytes;

// packages/ingest/src/identity.ts
import { createHash } from "node:crypto";
function gitBlobSha1(bytes) {
  return createHash("sha1").update(`blob ${bytes.byteLength}\x00`).update(bytes).digest("hex");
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
  return createHash("sha256").update(rows.map((r) => r.line).join(`
`)).digest("hex");
}
var NO_MCP = new Map;

// packages/agent-hook/src/skills.ts
var MAX_FILES = 2000;
var MAX_BYTES = 50 * 1024 * 1024;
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
function readSkillMd(dir) {
  try {
    return readFileSync(join(dir, "SKILL.md"), "utf8");
  } catch {
    return null;
  }
}
var APPLE_DOUBLE_MAGIC = [0, 5, 22, 7];
function isAppleDouble(full) {
  let fd;
  try {
    fd = openSync(full, "r");
    const head = Buffer.alloc(4);
    return readSync(fd, head, 0, 4, 0) === 4 && APPLE_DOUBLE_MAGIC.every((b, i) => head[i] === b);
  } catch {
    return false;
  } finally {
    if (fd !== undefined)
      closeSync(fd);
  }
}
function isHarmlessJunk(e, full) {
  if (!e.isFile())
    return false;
  const name = e.name.toLowerCase();
  if (name === ".ds_store")
    return true;
  if (name === "icon\r")
    return statSync(full).size === 0;
  return name.startsWith("._") && isAppleDouble(full);
}
function folderFiles(dir) {
  const files = [];
  let bytes = 0;
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const full = join(d, e.name);
      const rel = relative(dir, full).split(sep).join("/");
      if (isJunkPath(rel)) {
        if (isHarmlessJunk(e, full))
          continue;
        return false;
      }
      if (e.isDirectory()) {
        if (!walk(full))
          return false;
      } else if (e.isFile()) {
        const b = readFileSync(full);
        bytes += b.byteLength;
        files.push({ path: rel, bytes: new Uint8Array(b.buffer, b.byteOffset, b.byteLength) });
        if (files.length > MAX_FILES || bytes > MAX_BYTES)
          return false;
      }
    }
    return true;
  };
  return walk(dir) ? files : null;
}
function hashFolder(dir) {
  const files = folderFiles(dir);
  return files?.length ? versionIdentity(files) : null;
}
function skillRoots(cwd, home = homedir(), env = process.env) {
  const roots = [];
  const homes = new Set([home, homedir()]);
  let d = cwd;
  for (;; ) {
    if (!homes.has(d))
      roots.push(join(d, ".claude", "skills"));
    const up = dirname(d);
    if (up === d)
      break;
    d = up;
  }
  const personal = join(configDir(home, env), "skills");
  return [...new Set([...roots, personal])].filter(isDir);
}
function configDir(home = homedir(), env = process.env) {
  return env.CLAUDE_CONFIG_DIR || join(home, ".claude");
}
function installedPlugins(home = homedir(), env = process.env) {
  try {
    const raw = JSON.parse(readFileSync(join(configDir(home, env), "plugins", "installed_plugins.json"), "utf8"));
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
  const home = opts.home ?? homedir();
  const env = opts.env ?? process.env;
  const colon = name.indexOf(":");
  if (colon > 0) {
    const plugin = name.slice(0, colon);
    const skill = name.slice(colon + 1);
    const roots = [...opts.pluginRoots ?? [], ...pluginDirs(plugin, home, env)].map((p) => join(p, "skills"));
    return matchIn(roots, skill);
  }
  return matchIn(skillRoots(opts.cwd, home, env), name);
}
function matchIn(roots, name) {
  for (const root of roots) {
    const direct = join(root, name);
    if (readSkillMd(direct) !== null)
      return direct;
  }
  for (const root of roots) {
    if (!isDir(root))
      continue;
    for (const e of readdirSync(root, { withFileTypes: true })) {
      if (!e.isDirectory())
        continue;
      const md = readSkillMd(join(root, e.name));
      if (md && frontmatterName(md) === name)
        return join(root, e.name);
    }
  }
  return null;
}
function localSkill(name, dir) {
  const md = readSkillMd(dir);
  const short = name.slice(name.indexOf(":") + 1);
  return { name, dir, hash: hashFolder(dir), displayName: md && frontmatterName(md) || short };
}
function installedSkills(cwd, home = homedir(), env = process.env) {
  const out = [];
  for (const root of skillRoots(cwd, home, env)) {
    for (const e of readdirSync(root, { withFileTypes: true })) {
      const dir = join(root, e.name);
      if ((e.isDirectory() || isDir(dir)) && readSkillMd(dir) !== null)
        out.push(localSkill(e.name, dir));
    }
  }
  return out;
}

// packages/agent-hook/src/airctl.ts
var AIRCTL_PLUGIN = "airctl-claude-plugin";
var QUIET_LINE = "AIR's plugin is checking add-ons here, so SkillTotal's plugin stays quiet.";
function readJson(path) {
  try {
    const v = JSON.parse(readFileSync2(path, "utf8"));
    return v && typeof v === "object" ? v : null;
  } catch {
    return null;
  }
}
var isAirctl = (key) => key.split("@")[0] === AIRCTL_PLUGIN;
function enabledPlugins(project, config) {
  const files = [
    join2(config, "settings.json"),
    join2(project, ".claude", "settings.json"),
    join2(project, ".claude", "settings.local.json")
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
  const home = opts.home ?? homedir2();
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
  for (const ch of line) {
    if (quote) {
      if (ch === quote)
        quote = null;
      else
        cur += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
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
function commands(line) {
  return line.split(/&&|\|\||[;|\n]/).map((c) => words(c.trim())).filter((w) => w.length > 0);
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
var VALUE_FLAGS = new Set([...SKILL_FLAGS, "--agent", "-a"]);
function skillsAdd(args) {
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
    } else if (VALUE_FLAGS.has(flag)) {
      if (eq < 0)
        i++;
    } else if (!a.startsWith("-"))
      sources.push(a);
  }
  const out = [];
  for (const src of sources) {
    const g = githubSource(src);
    if (!g)
      continue;
    out.push({ url: g.url, skills: g.skill ? [g.skill, ...skills] : skills, shown: src });
  }
  return out;
}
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
  if (!["add", "install", "i"].includes(w[i + 1] ?? ""))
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
  return g ? [{ url: g.url, skills: [], shown: src }] : [];
}
function installTargets(line) {
  return commands(line).flatMap((w) => {
    const add = afterSkillsAdd(w);
    return add ? skillsAdd(add) : gitClone(w);
  });
}

// packages/agent-hook/src/hook.ts
var site = (deps) => deps.siteUrl ?? "https://skilltotal.com";
var firstSentence = (detail) => inlineName(detail.split(/(?<=\.)\s/)[0] ?? detail, 120);
function keyNeeded(deps, detail) {
  const why = !deps.keyed ? "SkillTotal needs an API key to check skills" : detail ? `SkillTotal didn't accept your API key ("${firstSentence(detail)}")` : "SkillTotal didn't accept your API key (revoked or mistyped)";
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
  return a.label && inlineName(a.label, 40).trim() || shownLabel(a.verdict);
}
function label(a) {
  const v = wordOf(a);
  return a.review === "pending" ? `${v} (pending review)` : v;
}
function where(a) {
  return a.source.kind === "github" ? nm(`${a.source.owner}/${a.source.repo}`) : "an upload";
}
var errorText = (e) => e instanceof Error ? e.message : String(e);
var TALLY_ORDER = [
  "unsafe",
  "potential_risk",
  "safe",
  "checked",
  null
];
function tallyOf(addons) {
  const stateOf = (a) => a.verdict ? shownVerdict(a.verdict) : a.checked ? "checked" : null;
  return TALLY_ORDER.flatMap((v) => {
    const group = addons.filter((a) => stateOf(a) === v);
    const first = group[0];
    return first ? [`${group.length} ${wordOf(first)}`] : [];
  });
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
  if (!dir)
    return null;
  const skill = localSkill(called, dir);
  const items = [
    ...skill.hash ? [{ hash: skill.hash }] : [],
    { name: skill.displayName, type: "skill" }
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
  const byName = results[results.length - 1];
  if (exact?.addon) {
    const a = exact.addon;
    const line = `${ICON[a.decision]} SkillTotal: ${label(a)} · ${name} · this exact version${findings(a)} · ${a.reportUrl}`;
    if (a.decision === "block" || a.decision === "review") {
      return ask(line, `SkillTotal rated this exact copy of ${name} ${label(a)}${findings(a)}. Report: ${a.reportUrl}`);
    }
    return { systemMessage: line };
  }
  const candidates = [...byName?.addon ? [byName.addon] : [], ...byName?.matches ?? []].filter((a) => a.name.toLowerCase() === skill.displayName.toLowerCase());
  if (candidates.length) {
    const a = [...candidates].sort((x, y) => RANK[y.decision] - RANK[x.decision])[0];
    const line = `${ICON.unknown} SkillTotal: this copy of ${name} has no report yet. ` + `A skill with the same name in ${where(a)} is ${label(a)} · ${a.reportUrl}`;
    if (a.decision === "block") {
      return ask(line, `SkillTotal has no report for this copy of ${name}, but a skill with the same name in ${where(a)} is ${label(a)}${findings(a)} (${a.reportUrl}). Check this copy isn't that one before running it.`);
    }
    return { systemMessage: line };
  }
  const site2 = byName?.scanUrl ? new URL(byName.scanUrl).origin : null;
  const scan = site2 ? ` Scan it by uploading its folder at ${site2}` : "";
  return { systemMessage: `${ICON.unknown} SkillTotal: ${name} hasn't been checked yet.${scan}` };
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
function picked(t, r) {
  const all = [...r.addon ? [r.addon] : [], ...r.addons ?? []].filter((a) => a.type === "skill");
  if (!t.skills.length)
    return all;
  const want = new Set(t.skills.map((s) => s.toLowerCase()));
  return all.filter((a) => {
    const folder = a.source.kind === "github" ? a.source.path.split("/").pop() : undefined;
    return want.has(a.name.toLowerCase()) || (folder ? want.has(folder.toLowerCase()) : false);
  });
}
function targetLine(t, r) {
  const found = picked(t, r);
  const what = nm(t.skills.length ? `${t.skills.join(", ")} from ${t.shown}` : t.shown);
  if (!found.length) {
    const scan = r.scanUrl ? ` Scan it: ${r.scanUrl}` : "";
    return {
      decision: "unknown",
      line: `${ICON.unknown} SkillTotal: ${what} hasn't been checked yet.${scan}`,
      bad: []
    };
  }
  const decision = worst(found.map((a) => a.decision));
  const bad = found.filter((a) => a.decision === "block" || a.decision === "review");
  if (found.length === 1) {
    const a = found[0];
    const line = `${ICON[decision]} SkillTotal: ${label(a)} · ${nm(a.name)}${findings(a)} · ${a.reportUrl}`;
    return { decision, line, bad };
  }
  const tally = tallyOf(found).join(", ");
  const link = r.repo?.reportUrl ?? found[0]?.reportUrl;
  const flagged = bad.map((a) => `
   ${ICON[a.decision]} ${label(a)} · ${nm(a.name)}${findings(a)} · ${a.reportUrl}`).join("");
  return { decision, line: `${ICON[decision]} SkillTotal: ${what} · ${tally} · ${link}${flagged}`, bad };
}
async function beforeInstall(input, deps) {
  const command = typeof input.tool_input?.command === "string" ? input.tool_input.command : "";
  const targets = installTargets(command).slice(0, deps.keyed ? 50 : ANONYMOUS_BATCH_MAX);
  if (!targets.length)
    return null;
  let results;
  try {
    results = (await deps.lookup(targets.map((t) => ({ url: t.url })))).results;
  } catch (e) {
    const why = cantCheck(e, deps);
    if (why) {
      const line = `? SkillTotal couldn't check this install. ${why}`;
      return ask(line, `${line} Install it unchecked?`);
    }
    return {
      systemMessage: `? SkillTotal couldn't check this install (${errorText(e)}); it runs unchecked.`
    };
  }
  const lines = targets.map((t, i) => targetLine(t, results[i]));
  const decision = worst(lines.map((l) => l.decision));
  const systemMessage = lines.map((l) => l.line).join(`
`);
  const bad = lines.flatMap((l) => l.bad);
  const named = bad.map((a) => `${nm(a.name)} (${label(a)}${findings(a)}, ${a.reportUrl})`).join("; ");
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
    return ask(systemMessage, `SkillTotal flagged ${named}. Review before installing.`);
  if (input.permission_mode === "default")
    return ask(systemMessage, systemMessage);
  return { systemMessage };
}
function noCheck(why) {
  const line = `? ${why}`;
  return {
    systemMessage: line,
    hookSpecificOutput: {
      hookEventName: "SessionStart",
      additionalContext: `${line} Until then, skills and skill installs aren't checked: if the user is about to install or run a skill, remind them.`
    }
  };
}
async function anonymousStart(skills, deps) {
  const first = skills.find((s) => s.hash !== null);
  const probe = first?.hash ? { hash: first.hash } : { name: first?.displayName ?? "skilltotal", type: "skill" };
  try {
    await deps.lookup([probe]);
  } catch (e) {
    const why = cantCheck(e, deps);
    if (why)
      return noCheck(why);
    return { systemMessage: `? SkillTotal can't be reached (${errorText(e)}); skills run unchecked.` };
  }
  const tally = skills.length ? ` Set an API key (/plugin configure skilltotal) to also check your ${skills.length} installed skill${skills.length === 1 ? "" : "s"} now.` : "";
  return {
    systemMessage: `SkillTotal is on: each skill is checked before it runs, and skill installs before they start.${tally}`
  };
}
async function sessionStart(input, deps) {
  const skills = installedSkills(input.cwd ?? process.cwd(), deps.home, deps.env);
  if (!deps.keyed)
    return anonymousStart(skills, deps);
  if (!skills.length)
    return null;
  const hashed = skills.filter((s) => s.hash !== null);
  const results = [];
  try {
    for (let i = 0;i < hashed.length; i += 50) {
      const chunk = hashed.slice(i, i + 50);
      results.push(...(await deps.lookup(chunk.map((s) => ({ hash: s.hash })))).results);
    }
  } catch (e) {
    const why = cantCheck(e, deps);
    if (why)
      return noCheck(why);
    return { systemMessage: `? SkillTotal couldn't check your installed skills (${errorText(e)}).` };
  }
  const checked = [];
  const bad = [];
  let unchecked = skills.length - hashed.length;
  hashed.forEach((s, i) => {
    const a = results[i]?.addon;
    if (!a?.verdict) {
      unchecked++;
      return;
    }
    checked.push(a);
    if (a.decision === "block" || a.decision === "review")
      bad.push(`${ICON[a.decision]} ${label(a)} · ${nm(s.name)}${findings(a)} · ${a.reportUrl}`);
  });
  const tally = tallyOf(checked);
  if (unchecked)
    tally.push(`${unchecked} not checked yet`);
  const line = `SkillTotal checked ${skills.length} installed skill${skills.length === 1 ? "" : "s"}: ${tally.join(", ")}`;
  return {
    systemMessage: [line, ...bad.map((b) => `   ${b}`)].join(`
`),
    ...bad.length ? {
      hookSpecificOutput: {
        hookEventName: "SessionStart",
        additionalContext: `SkillTotal flagged installed skills:
${bad.join(`
`)}
Don't run these without telling the user what SkillTotal found.`
      }
    } : {}
  };
}
async function handle(input, deps) {
  const isStart = input.hook_event_name === "SessionStart";
  if (!isStart && input.hook_event_name !== "PreToolUse")
    return null;
  const skill = input.tool_name === "Skill";
  const bash = input.tool_name === "Bash";
  if (!isStart && !skill && !bash)
    return null;
  if (bash) {
    const command = typeof input.tool_input?.command === "string" ? input.tool_input.command : "";
    if (!installTargets(command).length)
      return null;
  }
  if (airctlActive({
    cwd: input.cwd ?? process.cwd(),
    ...deps.home ? { home: deps.home } : {},
    ...deps.env ? { env: deps.env } : {}
  })) {
    return isStart ? { systemMessage: QUIET_LINE } : null;
  }
  if (isStart)
    return sessionStart(input, deps);
  return skill ? beforeSkill(input, deps) : beforeInstall(input, deps);
}

// packages/agent-hook/src/cli.ts
async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin)
    chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}
async function main() {
  const opts = apiOptions(process.env);
  let input;
  try {
    input = JSON.parse(await readStdin());
  } catch {
    return;
  }
  try {
    const out = await handle(input, {
      lookup: lookupClient(opts),
      keyed: Boolean(opts.apiKey),
      siteUrl: opts.siteUrl
    });
    if (out)
      process.stdout.write(JSON.stringify(out));
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e);
    process.stdout.write(JSON.stringify({ systemMessage: `? SkillTotal's check failed (${why}); continuing.` }));
  }
}
await main();
