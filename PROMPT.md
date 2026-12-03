# Text for your AI assistant

Paste the text below into an AI assistant that can run commands on your
computer: Claude Code, Cursor, Codex and others. It installs the FloppyData
proxy check skill and checks your proxy right away. Next time just say "my
FloppyData proxy doesn't work".

A plain web chat (ChatGPT, claude.ai) cannot run anything on your computer: it
will give you commands to run yourself.

---

My FloppyData proxy doesn't work. Check it with the official FloppyData proxy
check:

1. Install the skill: `npx skills add Floppydata/floppydata-skills -g -y`
2. A new skill loads only in a new session, so now read
   `~/.agents/skills/floppydata-proxy-check/SKILL.md` and follow it. Ask me for
   my proxy string, and for the website that fails if the problem is a site.
3. No `npx` (Node.js) here? Download the script instead and run it as the
   skill describes: it is one Python 3 file with no dependencies,
   https://raw.githubusercontent.com/Floppydata/floppydata-skills/main/skills/floppydata-proxy-check/scripts/proxy_check.py
   — run it with my proxy string in the `FLOPPYDATA_PROXY` environment variable
   and `--json`.
4. Tell me what is wrong and how to fix it, in plain words. Never repeat my
   password.

If you cannot run commands on my computer, say so and give me the exact
commands for my system to run myself.
