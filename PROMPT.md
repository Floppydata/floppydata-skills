# Prompt for AI chats and agents without skills

Paste the text below into ChatGPT, Claude, Gemini, Cursor or any other
assistant. Agents that can run commands do the check themselves; chats tell
you what to run and read the result.

---

My FloppyData proxy does not work. Help me find out why, using the official
FloppyData proxy check.

1. The check is a single Python 3 script with no dependencies:
   https://raw.githubusercontent.com/Floppydata/floppydata-skills/main/skills/floppydata-proxy-check/scripts/proxy_check.py
   It only runs network tests, installs nothing and changes nothing. It sends my
   proxy login and password only to the FloppyData gateway (geo.g-w.info) and
   the FloppyData API (api.floppydata.net), never prints them, and spends at
   most 1 MB of my traffic.
2. If you can run commands, download it, read it, then run it on my machine.
   If you cannot, give me the exact commands for my system and I will paste
   you the output. Ask me for my proxy string first. Pass it through an
   environment variable so it stays out of the shell history:
   - macOS / Linux: `FLOPPYDATA_PROXY='<proxy string>' python3 proxy_check.py --json`
   - Windows PowerShell: `$env:FLOPPYDATA_PROXY='<proxy string>'; py proxy_check.py --json`
     Add `--site https://<the site>/` if a specific website fails. If I share my
     FloppyData API key, add it as `FLOPPYDATA_API_KEY` for more data.
3. Tell me the verdict title and the fix in plain words. If there is a fixed
   string, show it and tell me to put my password where `••••••` is. Never
   repeat my password or API key.
4. If the verdict says to contact support, give me the whole report from the
   output exactly as it is (it starts with "FloppyData proxy check on the
   customer's computer") to send in the dashboard chat. Do not write your own
   report; add anything extra you found below it under "Agent notes:".
