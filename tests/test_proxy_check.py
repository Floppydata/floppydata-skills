"""Tests for the proxy check script. Run: python3 -m unittest discover tests"""

import json
import os
import socket
import sys
import threading
import unittest

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(__file__), '..', 'skills', 'floppydata-proxy-check', 'scripts'
    ),
)

import proxy_check as pc  # noqa: E402

GOOD = 'http://user-abc123-type-residential-country-us:s3cretPass@geo.g-w.info:10080'


def proxy(text=GOOD):
    parsed = pc.parse_proxy_string(text)
    assert parsed is not None, text
    return parsed


def ok_probe(**extra):
    return dict({'ok': True, 'status': 200, 'error': None, 'ms': {'total': 400}}, **extra)


def results(**overrides):
    """Everything worked: change one part to make one case."""
    base = {
        'internet': {'ok': True},
        'gateway_dns': {'ok': True},
        'ports': {p: {'open': True} for p in ('http', 'https', 'socks5')},
        'probes': {p: ok_probe() for p in ('http', 'https', 'socks5')},
        'exit': {'ip': '198.51.100.4', 'country': 'US', 'city': 'Austin', 'asn': 7922},
        'sticky': None,
        'site': None,
        'latency': {'http': 400, 'https': 450, 'socks5': 420},
        'api': None,
    }
    base.update(overrides)
    return base


class ParseProxyString(unittest.TestCase):
    def test_reads_every_format_the_proxies_page_offers(self):
        expected = ('http', 'geo.g-w.info', 10080, 'user-a-type-mobile', 'pw')
        for text in [
            'http://user-a-type-mobile:pw@geo.g-w.info:10080',
            'geo.g-w.info:10080:user-a-type-mobile:pw',
            'geo.g-w.info:10080@user-a-type-mobile:pw',
            'user-a-type-mobile:pw:geo.g-w.info:10080',
            'user-a-type-mobile:pw@geo.g-w.info:10080',
            '  "http://user-a-type-mobile:pw@geo.g-w.info:10080" ',
        ]:
            p = pc.parse_proxy_string(text)
            self.assertEqual(
                (p.protocol, p.host, p.port, p.username, p.password), expected, text
            )

    def test_takes_the_protocol_from_our_port(self):
        self.assertEqual(proxy('geo.g-w.info:10800:u:p').protocol, 'socks5')
        self.assertEqual(proxy('geo.g-w.info:10443:u:p').protocol, 'https')

    def test_refuses_what_it_cannot_read(self):
        for text in ['', 'geo.g-w.info:10080', 'ftp://u:p@h.com:1', 'a:b:c:d:e']:
            self.assertIsNone(pc.parse_proxy_string(text), text)

    def test_explains_why_like_the_cabinet(self):
        self.assertEqual(
            pc.explain_unreadable('geo.g-w.info:10080'),
            'It has 2 of the 4 parts a proxy string needs: host, port, username and password.',
        )
        self.assertEqual(
            pc.explain_unreadable('a:b:c:d'),
            'We cannot find the port in it. The port is a number, like 10080.',
        )


class StringIssues(unittest.TestCase):
    def issues(self, username, host='geo.g-w.info', port=10080):
        return pc.find_string_issues(
            pc.Proxy('http', host, port, username, 'pw')
        )

    def test_a_good_string_has_none(self):
        self.assertEqual(pc.find_string_issues(proxy()), [])

    def test_finds_what_the_cabinet_finds(self):
        self.assertEqual(self.issues('abc-type-residential'), [{'kind': 'prefix'}])
        self.assertEqual(
            self.issues('user-abc-type-residental'),
            [{'kind': 'value', 'key': 'type', 'found': 'residental', 'fixed': 'residential'}],
        )
        self.assertEqual(
            self.issues('user-abc-type-mobile-rotation15'),
            [{'kind': 'param', 'found': 'rotation15', 'fixed': 'rotation-15'}],
        )
        self.assertEqual(
            self.issues('user-abc-type-mobile-country-usa'),
            [{'kind': 'value', 'key': 'country', 'found': 'usa', 'fixed': 'us'}],
        )
        self.assertEqual(
            self.issues('user-abc-Type-mobile'),
            [{'kind': 'key', 'found': 'Type', 'fixed': 'type'}],
        )
        self.assertEqual(
            self.issues('user-abc-type-mobile', host='gate.example.com'),
            [{'kind': 'host', 'host': 'gate.example.com'}],
        )
        self.assertEqual(
            self.issues('user-abc-type-mobile', port=8080),
            [{'kind': 'port', 'protocol': 'http', 'port': 8080, 'expected': 10080}],
        )
        self.assertEqual(
            self.issues('user-abc-type-mobile-asn-7922-udp-1'),
            [{'kind': 'asn', 'value': '7922'}, {'kind': 'udp'}],
        )

    def test_static_ip_strings_are_not_read_as_rotating(self):
        self.assertEqual(self.issues('plainlogin', host='203.0.113.9', port=8000), [])

    def test_fixes_the_string(self):
        fixed = pc.fix_proxy(
            pc.Proxy('http', 'gate.example.com', 8080, 'abc-Type-residental-rotation15-asn-1', 'pw')
        )
        self.assertEqual(
            pc.format_proxy(fixed, hide_password=False),
            'http://user-abc-type-residential-rotation-15:pw@geo.g-w.info:10080',
        )

    def test_titles_match_the_cabinet(self):
        self.assertEqual(
            pc.fix_title([{'kind': 'prefix'}]),
            'The username in your string has to start with "user-"',
        )
        self.assertEqual(
            pc.fix_title([{'kind': 'value', 'key': 'type', 'found': 'x', 'fixed': 'mobile'}]),
            'A typo in your string: type-x should be type-mobile',
        )


class Verdicts(unittest.TestCase):
    def verdict(self, p=None, **overrides):
        return pc.classify(p or proxy(), results(**overrides))['id']

    def test_everything_works(self):
        self.assertEqual(self.verdict(), 'ok')

    def test_no_internet(self):
        self.assertEqual(self.verdict(internet={'ok': False}), 'no_internet')

    def test_our_echo_down_is_not_a_dead_internet(self):
        v = pc.classify(
            proxy(),
            results(internet={'ok': True, 'echo': False, 'error': 'tcp_timeout'}, exit=None),
        )
        self.assertEqual(v['id'], 'ok')
        self.assertIn('exit IP', v['notes'][0])

    def test_python_without_certificates(self):
        self.assertEqual(
            self.verdict(internet={'ok': True, 'echo': False, 'error': 'tls_verify'}),
            'local_certs',
        )

    def test_gateway_name_does_not_resolve(self):
        self.assertEqual(self.verdict(gateway_dns={'ok': False}), 'gateway_dns')

    def test_closed_port(self):
        closed = {'open': False, 'error': 'tcp_timeout'}
        failed = {'ok': False, 'status': None, 'error': 'tcp_timeout'}
        v = pc.classify(
            proxy(),
            results(
                ports={'http': closed, 'https': {'open': True}, 'socks5': {'open': True}},
                probes={'http': failed, 'https': ok_probe(), 'socks5': ok_probe()},
            ),
        )
        self.assertEqual(v['id'], 'port_blocked')
        self.assertIn('10443', v['fix'])

    def test_wrong_password(self):
        refused = {'ok': False, 'status': 407, 'error': None}
        self.assertEqual(
            self.verdict(probes={p: refused for p in ('http', 'https', 'socks5')}),
            'wrong_credentials',
        )

    def test_other_ports_tell_the_login_is_refused(self):
        v = pc.classify(
            proxy(),
            results(
                probes={
                    'http': {'ok': False, 'status': None, 'error': 'silent'},
                    'https': {'ok': False, 'status': 407, 'error': None},
                    'socks5': {'ok': False, 'status': None, 'error': 'rejected'},
                }
            ),
        )
        self.assertEqual(v['id'], 'wrong_credentials')
        self.assertIn('10080', v['fix'])

    def test_typo_in_the_login(self):
        refused = {'ok': False, 'status': 407, 'error': None}
        v = pc.classify(
            proxy('http://user-abc123-type-residental:pw@geo.g-w.info:10080'),
            results(probes={p: refused for p in ('http', 'https', 'socks5')}),
        )
        self.assertEqual(v['id'], 'string_fix')
        self.assertIn('type-residential', v['fixed'])

    def test_a_typo_the_gateway_lets_through_is_still_flagged(self):
        # Live: the gateway accepts type-residental and country-usa and
        # likely ignores them, so the IP may not be what was asked for.
        for username, fixed in [
            ('user-abc123-type-residental-country-us', 'type-residential'),
            ('user-abc123-type-residential-country-usa', 'country-us'),
        ]:
            v = pc.classify(proxy(f'http://{username}:pw@geo.g-w.info:10080'), results())
            self.assertEqual(v['id'], 'string_fix', username)
            self.assertIn('works', v['fix'])
            self.assertIn(fixed, v['fixed'])

    def test_a_missing_user_prefix_the_gateway_lets_through_is_a_note(self):
        v = pc.classify(
            proxy('http://abc123-type-residential-country-us:pw@geo.g-w.info:10080'), results()
        )
        self.assertEqual(v['id'], 'ok')
        self.assertIn('user-', v['notes'][0])

    def test_zero_balance_with_an_api_key(self):
        refused = {'ok': False, 'status': 407, 'error': None}
        self.assertEqual(
            self.verdict(
                probes={p: refused for p in ('http', 'https', 'socks5')},
                api={'balance_bytes': 0, 'check': None, 'error': None},
            ),
            'no_traffic',
        )

    def test_gateway_says_no_traffic(self):
        self.assertEqual(
            self.verdict(probes={'http': {'ok': False, 'status': 402, 'error': None}}),
            'no_traffic',
        )

    def test_no_traffic_leads_to_buying(self):
        # Live: a new account with no traffic gets 402 on CONNECT.
        v = pc.classify(proxy(), results(probes={'http': {'ok': False, 'status': 402, 'error': None}}))
        self.assertEqual(v['action'], {'label': 'Buy traffic', 'url': 'https://app.floppydata.com/proxies/buy'})
        self.assertNotIn('support', v['fix'])
        run = {'run_id': 'r4', 'proxy': proxy(), 'results': results(), 'verdict': v, 'traffic_bytes': 0}
        self.assertIn('Buy traffic: https://app.floppydata.com/proxies/buy', pc.render_report(run))

    def test_socks_refusal_in_words(self):
        r = results(probes={'http': ok_probe(), 'https': ok_probe(),
                            'socks5': {'ok': False, 'status': None, 'error': 'socks_5', 'ms': {}}})
        run = {'run_id': 'r5', 'proxy': proxy(), 'results': r, 'verdict': pc.classify(proxy(), r), 'traffic_bytes': 0}
        report = pc.render_report(run)
        self.assertIn('Port 10800: the proxy refused the connection', report)
        self.assertIn('socks5/10800: SOCKS5 reply 5 (connection refused)', report)

    def test_something_on_the_machine_swallows_http(self):
        silent = {'ok': False, 'status': None, 'error': 'silent'}
        v = pc.classify(
            proxy(),
            results(probes={'http': silent, 'https': silent, 'socks5': ok_probe()}),
        )
        self.assertEqual(v['id'], 'blocked_on_machine')
        self.assertIn('10800', v['fix'])
        self.assertIn('exclusions', v['fix'])
        self.assertIn('10800', v['fixed'])

    def test_failure_on_our_side(self):
        silent = {'ok': False, 'status': None, 'error': 'silent'}
        self.assertEqual(
            self.verdict(
                probes={p: silent for p in ('http', 'https', 'socks5')},
                api={'balance_bytes': 10 ** 9, 'check': {'ok': False}, 'error': None},
            ),
            'proxy_down',
        )

    def test_unknown_gateway_answer_is_reported_as_is(self):
        v = pc.classify(
            proxy(),
            results(probes={'http': {'ok': False, 'status': 503, 'error': None}}),
        )
        self.assertEqual(v['id'], 'gateway_error')
        self.assertIn('503', v['title'])

    def test_wrong_country_confirmed_by_our_check(self):
        self.assertEqual(
            self.verdict(
                exit={'ip': '198.51.100.4', 'country': 'DE'},
                api={'balance_bytes': 10 ** 9, 'check': {'ok': True, 'country': 'DE'}, 'error': None},
            ),
            'wrong_country',
        )

    def test_one_geo_database_alone_is_only_a_note(self):
        v = pc.classify(proxy(), results(exit={'ip': '198.51.100.4', 'country': 'NL'}))
        self.assertEqual(v['id'], 'ok')
        self.assertIn('NL', v['notes'][0])

    def test_sticky_session_changed_its_address(self):
        sticky = proxy('http://user-a-type-mobile-session-s1-rotation-15:pw@geo.g-w.info:10080')
        v = pc.classify(sticky, results(sticky={'ips': ['198.51.100.4', '198.51.100.9']}))
        self.assertEqual(v['id'], 'sticky_changed')

    def test_site_refuses_the_exit_address(self):
        self.assertEqual(
            self.verdict(
                site={
                    'url': 'https://shop.example/',
                    'direct': {'ok': True, 'status': 200},
                    'proxy': {'ok': True, 'status': 403, 'blocked': True},
                }
            ),
            'site_refuses',
        )

    def test_gateway_refuses_one_website(self):
        # Live: CONNECT to paypal.com answered 424 while other sites worked.
        v = pc.classify(
            proxy(),
            results(site={
                'url': 'https://www.paypal.com/',
                'direct': {'ok': True, 'status': 200},
                'proxy': {'ok': False, 'status': 424, 'error': None, 'blocked': False},
            }),
        )
        self.assertEqual(v['id'], 'site_blocked_by_proxy')
        self.assertIn('www.paypal.com', v['title'])

    def test_website_fails_through_the_proxy_for_another_reason(self):
        v = pc.classify(
            proxy(),
            results(site={
                'url': 'https://shop.example/',
                'direct': {'ok': True, 'status': 200},
                'proxy': {'ok': False, 'status': None, 'error': 'silent', 'blocked': False},
            }),
        )
        self.assertEqual(v['id'], 'site_fails')

    def test_slow_route(self):
        v = pc.classify(
            proxy(), results(latency={'http': 4200, 'https': 900, 'socks5': 4100})
        )
        self.assertEqual(v['id'], 'slow')
        self.assertIn('10443', v['fix'])


class Report(unittest.TestCase):
    def test_never_shows_the_password_or_the_api_key(self):
        run = {
            'run_id': 'r1',
            'proxy': proxy(),
            'api_key': 'fdk_secret_key_123',
            'results': results(),
            'verdict': pc.classify(proxy(), results()),
            'traffic_bytes': 12000,
        }
        text = pc.render_report(run) + pc.render_json(run)
        self.assertNotIn('s3cretPass', text)
        self.assertNotIn('fdk_secret_key_123', text)
        self.assertIn('user-abc123-type-residential-country-us', text)
        json.loads(pc.render_json(run))

    def test_a_short_password_does_not_garble_the_text(self):
        p = pc.Proxy('https', 'geo.g-w.info', 10443, 'user-a-type-mobile', 'x')
        run = {'run_id': 'r3', 'proxy': p, 'results': results(),
               'verdict': pc.classify(p, results()), 'traffic_bytes': 0}
        report = pc.render_report(run)
        self.assertIn('proxy', report)
        self.assertNotIn('pro••••••y', report)
        self.assertIn('user-a-type-mobile:••••••@', report)

    def test_reads_like_a_person_wrote_it(self):
        # The live case: a VPN swallows 10080, the other ports refuse the login.
        r = results(
            probes={
                'http': {'ok': False, 'status': None, 'error': 'silent', 'ms': {'tcp': 2}},
                'https': {'ok': False, 'status': 407, 'error': None, 'ms': {'tcp': 4}},
                'socks5': {'ok': False, 'status': None, 'error': 'rejected', 'ms': {'tcp': 2}},
            },
            exit=None,
            latency={},
        )
        run = {
            'run_id': 'ub7ebvvf6t',
            'started': '2026-12-03T08:51:10+00:00',
            'proxy': proxy(),
            'results': r,
            'verdict': pc.classify(proxy(), r),
            'traffic_bytes': 5000,
        }
        report = pc.render_report(run)
        human, technical = report.split('Technical details for support')
        self.assertTrue(report.startswith(
            "FloppyData proxy check on the customer's computer\n3 Dec 2026, 08:51 UTC"))
        self.assertIn('Result: The proxy refused your login or password', human)
        self.assertIn('✓ Internet works', human)
        self.assertIn('✓ The proxy server is reachable, all three ports are open', human)
        self.assertIn('✗ Port 10080: connects, but no answer', human)
        self.assertIn('✗ Ports 10443 and 10800: the proxy refused the login or password', human)
        self.assertNotIn('407', human)
        self.assertIn('Check ID: ub7ebvvf6t', technical)
        self.assertIn('https/10443: HTTP 407', technical)
        self.assertIn('socks5/10800: SOCKS5 login rejected', technical)

    def test_a_working_proxy_lists_what_was_found(self):
        r = results(
            sticky={'ips': ['198.51.100.4', '198.51.100.4']},
            site={
                'url': 'https://www.amazon.com/',
                'direct': {'ok': True, 'status': 200},
                'proxy': {'ok': True, 'status': 200, 'blocked': False},
            },
            latency={'http': 2100, 'https': 2200, 'socks5': 2150},
            api={'balance_bytes': 47_700_000_000, 'check': {'ok': True, 'country': 'US'}, 'error': None},
        )
        run = {'run_id': 'r2', 'proxy': proxy(), 'results': r,
               'verdict': pc.classify(proxy(), r), 'traffic_bytes': 60000}
        human = pc.render_report(run).split('Technical details for support')[0]
        self.assertIn('✓ Exit IP 198.51.100.4: US, Austin', human)
        self.assertIn('✓ The sticky session kept the same IP', human)
        self.assertIn('✓ www.amazon.com opens directly and through the proxy', human)
        self.assertIn('✓ Response time: about 2.1 seconds', human)
        self.assertIn('✓ Account: 47.7 GB of traffic left', human)


class FakeGateway:
    """A local server that plays one gateway behaviour."""

    def __init__(self, behaviour):
        self.behaviour = behaviour
        self.server = socket.socket()
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(5)
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            conn.recv(4096)
            if self.behaviour == '407':
                conn.sendall(b'HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n')
                conn.close()
            elif self.behaviour == 'silent':
                threading.Timer(5, conn.close).start()
            elif self.behaviour == 'connect_ok':
                conn.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
                conn.close()
            elif self.behaviour == 'socks_reject':
                conn.sendall(b'\x05\x02')
                conn.recv(4096)
                conn.sendall(b'\x01\x01')
                conn.close()

    def close(self):
        self.server.close()


class Probes(unittest.TestCase):
    def probe(self, behaviour, protocol='http'):
        gw = FakeGateway(behaviour)
        try:
            p = pc.Proxy(protocol, '127.0.0.1', gw.port, 'user-a-type-mobile', 'pw')
            return pc.probe(p, 'echo.example', 443, timeout=1.0, meter=pc.Meter())
        finally:
            gw.close()

    def test_reads_the_gateway_refusal(self):
        r = self.probe('407')
        self.assertEqual((r['ok'], r['status']), (False, 407))

    def test_tells_silence_after_connecting(self):
        r = self.probe('silent')
        self.assertEqual((r['ok'], r['error']), (False, 'silent'))

    def test_reads_a_socks_refusal(self):
        r = self.probe('socks_reject', protocol='socks5')
        self.assertEqual((r['ok'], r['error']), (False, 'rejected'))

    def test_tells_a_closed_port(self):
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        p = pc.Proxy('http', '127.0.0.1', port, 'u', 'pw')
        r = pc.probe(p, 'echo.example', 443, timeout=1.0, meter=pc.Meter())
        self.assertEqual((r['ok'], r['error']), (False, 'refused'))

    def test_counts_proxy_traffic(self):
        meter = pc.Meter()
        gw = FakeGateway('407')
        try:
            p = pc.Proxy('http', '127.0.0.1', gw.port, 'user-a-type-mobile', 'pw')
            pc.probe(p, 'echo.example', 443, timeout=1.0, meter=meter)
        finally:
            gw.close()
        self.assertGreater(meter.bytes, 50)


if __name__ == '__main__':
    unittest.main()


class Packaging(unittest.TestCase):
    """What `/plugin marketplace add` and `npx skills add` read."""

    root = os.path.join(os.path.dirname(__file__), '..')

    def read_json(self, *path):
        with open(os.path.join(self.root, *path), encoding='utf-8') as file:
            return json.load(file)

    def test_marketplace_points_at_this_plugin(self):
        market = self.read_json('.claude-plugin', 'marketplace.json')
        plugin = self.read_json('.claude-plugin', 'plugin.json')
        self.assertEqual(market['owner']['name'], 'FloppyData')
        [entry] = market['plugins']
        self.assertEqual(entry['name'], plugin['name'])
        self.assertEqual(entry['source'], './')

    def test_versions_agree(self):
        plugin = self.read_json('.claude-plugin', 'plugin.json')
        self.assertEqual(plugin['version'], pc.VERSION)
        # package.json exists only in the monorepo, not in the public copy.
        if os.path.exists(os.path.join(self.root, 'package.json')):
            self.assertEqual(self.read_json('package.json')['version'], pc.VERSION)

    def test_skill_front_matter(self):
        path = os.path.join(self.root, 'skills', 'floppydata-proxy-check', 'SKILL.md')
        with open(path, encoding='utf-8') as file:
            text = file.read()
        head = text.split('---')[1]
        self.assertIn('name: floppydata-proxy-check', head)
        self.assertIn('description: ', head)


class RunWithoutEcho(unittest.TestCase):
    """Our echo is down: the proxy is still checked on the tunnel alone."""

    def test_a_working_proxy_is_still_checked(self):
        gw = FakeGateway('connect_ok')
        real_tcp = pc.tcp_check
        originals = (pc.direct_get, pc.tcp_check)
        pc.direct_get = lambda url, timeout, cap=65536: {'ok': False, 'error': 'refused'}
        pc.tcp_check = lambda host, port, timeout: (
            {'open': True, 'ms': 1} if host == '1.1.1.1' else real_tcp(host, port, timeout)
        )
        try:
            p = pc.Proxy('http', '127.0.0.1', gw.port, 'plainuser', 'pw')
            run = pc.run_checks(p, timeout=1.0, echo_url='https://echo.invalid/')
        finally:
            pc.direct_get, pc.tcp_check = originals
            gw.close()
        self.assertEqual(run['verdict']['id'], 'ok')
        self.assertIn('exit IP', run['verdict']['notes'][0])
        pc.render_report(run)
