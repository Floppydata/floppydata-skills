---
name: floppydata-proxy-check
description: Finds why a FloppyData proxy does not work by testing it from the user's own machine (network, ports, login, exit IP and country, sticky session, a target website, speed), then gives a verdict, the fix and a report for FloppyData support. Use when the user says their FloppyData proxy (geo.g-w.info, ports 10080/10443/10800) fails, times out, is slow, shows the wrong country or IP, or a website blocks it.
license: MIT
---

# FloppyData proxy check

A script tests the proxy from this machine, step by step, and names the cause.
It only reads and runs network tests: it installs nothing and changes nothing.

## 1. Get what you need

- **The proxy string** (required). Any format from the Proxies page works:
  `http://user-…:PASSWORD@geo.g-w.info:10080`, `geo.g-w.info:10080:user-…:PASSWORD`
  and others. Ask the user to paste it if they have not.
- **The website that fails** (optional): ask "Which website does not work through
  the proxy?" if the problem is about a site.
- **The API key** (optional): it adds the balance, our own check of the proxy and
  recent requests. Mention it once; do not insist. Never ask for the account
  password.

## 2. Run the script

Requires Python 3.8+ (`python3`, or `python`/`py` on Windows). Pass secrets through
environment variables so they stay out of the shell history:

```bash
FLOPPYDATA_PROXY='<proxy string>' python3 scripts/proxy_check.py --json
FLOPPYDATA_PROXY='<proxy string>' python3 scripts/proxy_check.py --site https://example.com/ --json
FLOPPYDATA_PROXY='<proxy string>' FLOPPYDATA_API_KEY='<key>' python3 scripts/proxy_check.py --json
```

PowerShell: `$env:FLOPPYDATA_PROXY='<proxy string>'; py scripts/proxy_check.py --json`

The script path is relative to this skill's folder. A run takes up to a minute and
spends at most 1 MB of the account's traffic. Exit code 0 means the proxy works,
1 means a problem was found, 2 means the string could not be read.

## 3. Answer the user

From the JSON, use `verdict.title`, `verdict.fix` and, when present,
`verdict.fixed` (the corrected string, password hidden as `••••••`).

- Lead with the verdict title, then the fix in one or two plain sentences.
- If the verdict has an `action` (for `no_traffic`: Buy traffic), put it right
  after the title as a bold link, for example
  **[Buy traffic →](https://app.floppydata.com/proxies/buy)**. That is the whole
  answer: no report, no technical details.
- Mention `verdict.notes` when they relate to the user's problem (for example a
  country note when they complain about the country).
- If there is a `fixed` string, show it and tell the user to put their own
  password where `••••••` is. Never write the password out yourself.
- If the user asked you to fix their setup and you can see where the proxy is
  configured (a config file, environment variable, script), offer the change;
  make it only after they agree.
- For `proxy_down`, `gateway_error`, `sticky_changed`, `site_blocked_by_proxy`,
  `site_fails`, `wrong_country` (when the site shows the wrong country too) or
  anything you cannot explain, give the user the report and say: "Send this to
  FloppyData support in the dashboard chat."
- If the problem is a specific website, run the script with `--site` for it
  before you dig further, so the report covers it.

## The report for support

Give the report only for the verdicts above that need support, or when the user
asks for it. Do not offer it when the user can fix the problem alone
(`no_traffic`, `wrong_credentials`, `string_fix`, `port_blocked`,
`blocked_on_machine`, `ok`).

Support reads reports in one format, so always give the `report` text from the
JSON exactly as it is, in a code block. Do not rewrite, shorten or translate it,
and do not write your own report instead. It never contains the password or the
API key.

If you found more than the script did (for example, by trying other websites),
add it after the report under one heading, in plain English and without secrets:

```text
Agent notes:
- paypal.com and www.paypal.com refused (424); stripe.com and example.com open.
```

What each verdict means and how to explain it: [references/verdicts.md](references/verdicts.md).

## Rules

- The login and password go only to the FloppyData gateway and the FloppyData
  API. Do not send them, the API key or the report anywhere else.
- Do not print, log or repeat the password or the API key.
- Do not run the script in a loop: each run spends the user's traffic.
