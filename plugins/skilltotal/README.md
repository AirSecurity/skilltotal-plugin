# SkillTotal for Claude Code

A Claude Code plugin that shows SkillTotal's verdict at the moments that matter, whether or not the model thinks to ask:

| When | What you see | What it changes |
|---|---|---|
| Before a skill runs | `✓ SkillTotal: Safe · pdf-tools · this exact version · <report>` | Unsafe or Potential risk asks first. A copy with no report that shares its name with a blocked skill asks first. |
| Before `npx skills add …` (or a `git clone` into `skills/` or `.claude/`) | `✗ SkillTotal: Unsafe · env-doctor · found: … · <report>` | Unsafe is denied, Potential risk asks. A skill named with `--skill` that SkillTotal has no verdict for (not found, not scanned yet) asks in every permission mode; when SkillTotal couldn't check it (a failed scan, no free scan left), it runs and says so; with several names, it asks instead when the repository holds a flagged skill no name matched. In the default permission mode the verdict is shown in the approval prompt. |
| Before a skill from anywhere but GitHub (`npx skills add https://docs.example.com`, GitLab) | `? SkillTotal: skills from docs.example.com aren't checked: they aren't on GitHub, so SkillTotal can't read them. Don't treat them as safe.` | Asks first, in every permission mode. A site SkillTotal knows as malicious is denied, and a skill that already came from one asks before it runs. |
| Before `claude mcp add …` (also `add-json`, `add-from-claude-desktop`, and `codex`/`gemini mcp add`) | `? SkillTotal: postgres (MCP server) is Not scanned: public scans don't read MCP servers yet. Don't treat it as safe.` | A server matching SkillTotal's known-malicious checks is denied. A key typed into its config asks. |
| Before `claude plugin install …` or `claude plugin marketplace add …` | `⚠ SkillTotal: Potential risk · foo (plugin) · 1 of 4 parts risky · <report>` | As for skills; a plugin whose parts aren't all scanned reads Partly scanned. |
| Before Claude edits `.mcp.json`, `.claude/settings*.json`, `~/.claude.json` or `~/.claude/settings.json` | one line per MCP server or hook the edit adds or changes | As for `claude mcp add`; a hook is Not scanned unless it matches a known-malicious command, which is denied. |
| At session start | `SkillTotal checked 14 skills, 3 MCP servers and 2 plugins: 13 Safe, 1 Potential risk, 3 Not scanned, 2 not checked yet` | Needs an API key. MCP servers and plugins new since the last session get a line each, so `/mcp add` and `/plugin install` are checked there. |

Verdicts read as they do on skilltotal.com: a skill the scan found built to attack is shown as Unsafe, as on its report page.

Safe and "not checked yet" never approve anything: Claude Code's own permissions still decide. If SkillTotal can't be reached, the tool runs and the line says it wasn't checked; a skill from a website still asks. With several `--skill` names, if only the follow-up lookup fails and the repository holds a flagged skill none of them matched, it asks.

**An API key is optional.** Claude Code asks for one when you enable the plugin. Without a key, the hook still checks skills before they run and before they install, under a small per-IP rate limit. A key adds the session-start check of the skills you already have, your plan's limits instead of the per-IP one, and signs in the plugin's MCP server (below). With a key SkillTotal refuses, or one that expired (the plugin says when), it asks you for a new one:
- at session start;
- each time a skill runs, which it lets run unchecked;
- before an install, which always asks "Install it unchecked?".

**Make the plugin's key with no expiry.** New keys last 90 days by default, and checks stop when the key expires. When you make the key, choose **Never** under expiry, or use your Default key, which never expires.

**Only a hash leaves your machine.** A skill is identified by its content hash (the same version identity an upload of its folder gets on skilltotal.com), never by sending its files. An install is sent as its GitHub link, or as the website's name alone (no path, query or credentials, and never a name on your own network). An MCP server is sent as its connection only (the URL without credentials or query, or the command with secret-looking arguments `<redacted>`) and the kind and place of any key typed into its config, never the key, its name, `env` or headers. A hook is sent as its command with secret-looking words redacted. The session-start check keeps a list of fingerprints of what it has seen in `~/.skilltotal/hook-seen.json` (hashes of the redacted forms, no config).

It also adds SkillTotal's MCP server (`check_addon` and friends), so Claude can look things up itself. A small skill (`skills/skilltotal/SKILL.md`) tells Claude when to: before it suggests, installs or configures an add-on, before it edits an MCP config, and when you ask whether something is safe. It also says that Not checked is not Safe. Your key also signs in the plugin's MCP server: its scan tools and your plan's limits. Without one, the MCP server's lookups work anonymously.

## When AIR's plugin is installed

If AIR's own plugin (`airctl-claude-plugin`, from any marketplace) is installed and enabled, it already checks add-ons, so this plugin stays quiet to give you one check, not two. The `PreToolUse` hooks do nothing (no output, no lookup), and session start shows one line: "AIR's plugin is checking add-ons here, so SkillTotal's plugin stays quiet."

"Installed" means an `airctl-claude-plugin@<marketplace>` entry in `~/.claude/plugins/installed_plugins.json`. "Enabled" means that same key is `true` in `enabledPlugins` after Claude Code's settings are merged: user (`~/.claude/settings.json`), then project (`.claude/settings.json`), then local (`.claude/settings.local.json`), where a later file overrides an earlier one. A missing entry counts as not enabled, so a doubtful case checks twice rather than not at all. Disable AIR's plugin (even for one project) and this plugin checks again.

Any plugin named `airctl-claude-plugin` silences the check, whichever marketplace it came from. Project and local settings are read from `CLAUDE_PROJECT_DIR` (the project root Claude Code gives hooks), and the user settings and installed plugins from `CLAUDE_CONFIG_DIR` when set, else `~/.claude`.

Set `SKILLTOTAL_FORCE=1` to keep SkillTotal's checks on regardless.

## Install

```
/plugin marketplace add AirSecurity/skilltotal-plugin
/plugin install skilltotal@skilltotal
```

Claude Code then asks for an API key: skip it, or make one at skilltotal.com/account/settings/api-keys (expiry: **Never**) and paste it. To add or change it later, run `/plugin configure skilltotal`.

## Settings

| Setting | Default | |
|---|---|---|
| `api_key` option (`/plugin configure skilltotal`) | none | Your API key, optional. It's kept in the system keychain, reaches the hook as `CLAUDE_PLUGIN_OPTION_API_KEY` and the MCP server as `Authorization: Bearer` |
| `pair` option, shown as "Install code (leave empty)" | none | An install code from skilltotal.com, set by the install line copied there (`--config pair=CODE`, Claude Code 2.1.147 and later). It goes with the first check that SkillTotal counts, so it can tell where the install started, and is never sent again, or from CI. Leave it empty when you set the plugin up by hand |
| `SKILLTOTAL_SITE_URL` | the API's host without `api.` | Where the "make a key" link points |
| `SKILLTOTAL_API_URL` | `https://api.skilltotal.com` | Points the hook at a local stack: `http://127.0.0.1:4300`. The MCP server always uses `https://api.skilltotal.com/mcp`, since Claude's plugin directory takes only a fixed `https://` address there |
| `SKILLTOTAL_TIMEOUT_MS` | `4000` | Per lookup |
| `SKILLTOTAL_FORCE` | none | `1` keeps the checks on even when AIR's plugin is installed and enabled |

## Development

The hook's source is `packages/agent-hook`. `hooks/skilltotal-hook.mjs` is its bundle, so the plugin runs on Node with nothing installed. It isn't minified, so you can read what it does. In the SkillTotal repository it isn't kept in git: build it with `bun run plugin:build`, then try it against a local stack with `claude --plugin-dir plugins/skilltotal` and `SKILLTOTAL_API_URL=http://127.0.0.1:4300`. For the local MCP server, add it yourself: `claude mcp add --transport http skilltotal-local http://127.0.0.1:4300/mcp`.

## License

MIT, see [LICENSE](LICENSE).
