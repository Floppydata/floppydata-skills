"""Live run against the real gateway: one working string, many broken copies.

    FLOPPYDATA_PROXY='<working proxy string>' python3 tests/live_check.py
    FLOPPYDATA_API_KEY='<key>' adds the API cases.

Prints one line per case: expected verdict, actual verdict, traffic, and
whether the password or API key leaked into the output or went anywhere but
our gateway and API. Spends a few hundred KB of the account's traffic.
"""

import os
import socket
import sys
import time

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(__file__), '..', 'skills', 'floppydata-proxy-check', 'scripts'
    ),
)

import proxy_check as pc  # noqa: E402

# Until fd-ip-echo is deployed the exit IP comes from ipinfo.io.
ECHO_URL = os.environ.get('ECHO_URL', 'https://ipinfo.io/json')
API_HOST = pc.API_URL.split('//')[1]

contacted = []
_create_connection = socket.create_connection


def _recording_create_connection(address, *args, **kwargs):
    contacted.append(address[0])
    return _create_connection(address, *args, **kwargs)


socket.create_connection = _recording_create_connection


def cases(base, api_key):
    https = base._replace(protocol='https', port=10443)
    user = https.username
    login = user.split('-')[1]
    rest = '-'.join(user.split('-')[2:])
    yield 'works over https 10443', https, {'ok'}, {}
    yield 'http 10080 (a VPN may stop it)', https._replace(protocol='http', port=10080), {'ok', 'blocked_on_machine'}, {}
    yield 'socks5 10800', https._replace(protocol='socks5', port=10800), {'ok', 'blocked_on_machine'}, {}
    yield 'wrong password', https._replace(password=https.password[:-1] + ('x' if https.password[-1] != 'x' else 'y')), {'wrong_credentials'}, {}
    yield 'typo: type-residental', https._replace(username=user.replace('type-residential', 'type-residental').replace('type-mobile', 'type-mobil')), {'string_fix'}, {}
    yield 'no "user-" prefix (the gateway accepts it)', https._replace(username=f'{login}-{rest}'), {'ok'}, {}
    yield 'wrong port 8080', https._replace(port=8080), {'string_fix'}, {}
    yield 'country-usa', https._replace(username=f'user-{login}-type-residential-country-usa'), {'string_fix'}, {}
    yield 'foreign host (must not get the password)', https._replace(host='proxy.example.com'), {'string_fix'}, {}
    yield 'website amazon.com', https, {'ok', 'site_refuses'}, {'site': 'https://www.amazon.com/'}
    yield 'website paypal.com (the gateway refuses it)', https, {'site_blocked_by_proxy', 'ok'}, {'site': 'https://www.paypal.com/'}
    if api_key:
        yield 'API: works', https, {'ok'}, {'api_key': api_key}
        yield 'API: wrong password', https._replace(password=https.password[:-1] + 'x'), {'wrong_credentials', 'no_traffic'}, {'api_key': api_key}


def main():
    text = os.environ.get('FLOPPYDATA_PROXY', '')
    base = pc.parse_proxy_string(text)
    if not base or not pc.is_rotating(base.username):
        print('Set FLOPPYDATA_PROXY to a working rotating proxy string.')
        return 2
    api_key = os.environ.get('FLOPPYDATA_API_KEY')
    secrets = [s for s in (base.password, api_key) if s]
    allowed = {pc.GATEWAY_HOST, API_HOST, '1.1.1.1', 'www.cloudflare.com',
               ECHO_URL.split('//')[1].split('/')[0], 'www.amazon.com', 'www.paypal.com', '127.0.0.1'}
    failed = 0

    unreadable = pc.parse_proxy_string('geo.g-w.info:10443') is None
    print(f"{'PASS' if unreadable else 'FAIL'}  unreadable string -> string_unreadable")
    failed += not unreadable

    for name, proxy, expected, extra in cases(base, api_key):
        contacted.clear()
        started = time.monotonic()
        run = pc.run_checks(proxy, timeout=8.0, echo_url=ECHO_URL, sticky_checks=2, **extra)
        output = pc.render_report(run) + pc.render_json(run)
        leaked = [s for s in secrets if s in output]
        strangers = sorted(set(contacted) - allowed)
        verdict = run['verdict']['id']
        ok = verdict in expected and not leaked and not strangers and run['traffic_bytes'] <= pc.BUDGET_BYTES
        failed += not ok
        problems = []
        if leaked:
            problems.append('SECRET IN OUTPUT')
        if strangers:
            problems.append(f'contacted {strangers}')
        print(
            f"{'PASS' if ok else 'FAIL'}  {name}: {verdict} (expected {'/'.join(sorted(expected))}), "
            f"{round(run['traffic_bytes'] / 1000)} KB, {round(time.monotonic() - started)} s"
            + (f"  [{'; '.join(problems)}]" if problems else '')
        )
        if verdict not in expected:
            print('      ' + run['verdict']['title'] + ' — ' + pc._mask(run['verdict']['fix'], run)[:200])

    print(f'\n{failed} failed' if failed else '\nAll passed')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
