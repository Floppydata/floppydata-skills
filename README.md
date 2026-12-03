# FloppyData skills

Agent skills for FloppyData proxies.

## floppydata-proxy-check

Finds why a FloppyData proxy does not work. Your AI agent
runs a small script on your machine, tests the proxy step by step and tells you
the cause, the fix and, when needed, a report for FloppyData support.

Works with Claude Code, Codex, Cursor, Gemini CLI and other agents that read
[Agent Skills](https://agentskills.io).

## Install

The easiest way: paste the text from [PROMPT.md](PROMPT.md) into your AI
assistant. It installs the skill and checks your proxy in one go.

Or install it yourself with the [skills CLI](https://github.com/vercel-labs/skills)
(needs Node.js). It installs into every agent it finds on your computer:

```bash
npx skills add Floppydata/floppydata-skills -g -y
```

Update later with `npx skills update`.

Claude Code:

```text
/plugin marketplace add Floppydata/floppydata-skills
/plugin install floppydata-proxy-check@floppydata
```

By hand: copy `skills/floppydata-proxy-check` into your agent's skills folder
(for Claude Code, `~/.claude/skills/`).

## Use

Tell your agent: "My FloppyData proxy doesn't work, check it" and paste your
proxy string. Add the website that fails, if there is one. Your FloppyData API
key is optional: with it the check also sees your balance and tests the proxy
from our side.

You can also run the script yourself (Python 3.8+, nothing to install):

```bash
FLOPPYDATA_PROXY='http://user-...:PASSWORD@geo.g-w.info:10080' \
  python3 skills/floppydata-proxy-check/scripts/proxy_check.py --site https://example.com/
```

## What it checks

- Internet without the proxy, and whether your machine finds `geo.g-w.info`.
- Ports 10080, 10443 and 10800, and a connection over HTTP, HTTPS and SOCKS5,
  each step timed.
- What the gateway answers: wrong login or password, no traffic, silence.
- Your proxy string, by the same rules as the "Fix a problem" page in the
  dashboard.
- The exit IP and its country, and whether a sticky session keeps its IP.
- A website directly and through the proxy: does the site refuse the proxy's IP?
- Response time per port.
- With an API key: your balance, our own check of the proxy, recent requests.

All verdicts are listed in
[references/verdicts.md](skills/floppydata-proxy-check/references/verdicts.md).

## Safety

- Read-only network tests: nothing is installed or changed.
- Your login and password go only to the FloppyData gateway (`geo.g-w.info`)
  and API (`api.floppydata.net`).
- The password and API key never appear in the output or the report.
- One run spends at most 1 MB of your proxy traffic.

## License

MIT

---

## For maintainers

This repository is published from the FloppyData monorepo folder
`packages/proxy-check-skill`, the source of truth. Do not edit it here.

- The string rules and verdict titles follow
  `packages/frontend/src/features/troubleshoot/diagnosis.ts` and
  `packages/common/src/biz/rotationCheck/parseProxyString.ts`. Change both
  together.
- The exit IP comes from our echo Worker, `packages/ip-echo`
  (https://fd-ip-echo.floppydata.workers.dev/).
- Keep `VERSION` in the script, `package.json` and `.claude-plugin/plugin.json`
  equal (a test checks it). Claude Code users get updates only when the version
  changes.
- Live run on the real gateway (spends a few hundred KB):
  `FLOPPYDATA_PROXY='<working string>' python3 tests/live_check.py`.
- Tests: `pnpm -F @fd/proxy-check-skill test` (unit tests, a fake local gateway
  and the plugin manifests).
