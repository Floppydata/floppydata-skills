#!/usr/bin/env python3
"""FloppyData proxy check: finds why a proxy does not work, from this machine.

Python 3.8+, standard library only, macOS / Linux / Windows.

    python3 proxy_check.py "http://user-...:PASSWORD@geo.g-w.info:10080"
    python3 proxy_check.py "<proxy>" --site https://example.com/ --json

The API key, when given, is read from FLOPPYDATA_API_KEY (or --api-key).

Safety: read-only network tests. The login and password go only to the
FloppyData gateway and the FloppyData API. The password and API key never
appear in the output. A run spends at most 1 MB of the account's traffic.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import random
import re
import socket
import ssl
import statistics
import string
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, NamedTuple, Optional
from urllib.parse import urlsplit

VERSION = '0.1.6'
GATEWAY_HOST = 'geo.g-w.info'
PROTOCOL_PORTS = {'http': 10080, 'https': 10443, 'socks5': 10800}
PROTOCOLS = ['http', 'https', 'socks5']
ECHO_URL = 'https://fd-ip-echo.floppydata.workers.dev/'
API_URL = 'https://api.floppydata.net'
BUY_URL = 'https://app.floppydata.com/proxies/buy'
BUDGET_BYTES = 1_000_000
SLOW_MS = 3000
HIDDEN = '••••••'
USER_AGENT = 'floppydata-proxy-check/' + VERSION


# ---------------------------------------------------------------------------
# The proxy string. Same rules as the cabinet's "Fix a problem" page
# (packages/common/src/biz/rotationCheck/parseProxyString.ts and
# packages/frontend/src/features/troubleshoot/diagnosis.ts).


class Proxy(NamedTuple):
    protocol: str
    host: str
    port: int
    username: str
    password: str


def _clean(text: str) -> str:
    return ''.join(ch for ch in text if not ch.isspace() and ch not in '"\'`')


def _is_host(value: str) -> bool:
    allowed = set(string.ascii_letters + string.digits + '.-')
    return bool(value) and set(value) <= allowed and ('.' in value or value == 'localhost')


def _to_port(value: str) -> Optional[int]:
    if not value.isdigit() or len(value) > 5:
        return None
    port = int(value)
    return port if 1 <= port <= 65535 else None


def _host_port(host: str, port: str):
    number = _to_port(port)
    return (host, number) if _is_host(host) and number else None


def _protocol_for_port(port: int) -> str:
    for protocol, number in PROTOCOL_PORTS.items():
        if number == port:
            return protocol
    return 'http'


def parse_proxy_string(text: str) -> Optional[Proxy]:
    """Reads protocol://user:pass@host:port, host:port:user:pass,
    host:port@user:pass, user:pass:host:port and user:pass@host:port."""
    rest = _clean(text or '')
    protocol = None
    if '://' in rest:
        scheme, rest = rest.split('://', 1)
        if scheme.lower() not in PROTOCOLS:
            return None
        protocol = scheme.lower()

    halves = rest.split('@')
    host_port = credentials = None
    if len(halves) == 2:
        left, right = halves[0].split(':'), halves[1].split(':')
        if len(left) != 2 or len(right) != 2:
            return None
        host_port, credentials = _host_port(*left), right
        if not host_port:
            host_port, credentials = _host_port(*right), left
    elif len(halves) == 1:
        parts = rest.split(':')
        if len(parts) != 4:
            return None
        host_port, credentials = _host_port(parts[0], parts[1]), parts[2:]
        if not host_port:
            host_port, credentials = _host_port(parts[2], parts[3]), parts[:2]

    if not host_port or not credentials:
        return None
    username, password = credentials
    if not username or not password:
        return None
    host, port = host_port
    return Proxy(protocol or _protocol_for_port(port), host, port, username, password)


def explain_unreadable(text: str) -> str:
    rest = _clean(text or '')
    if '://' in rest:
        rest = rest.split('://', 1)[1]
    parts = rest.replace('@', ':').split(':')
    if len(parts) < 4:
        return (
            f'It has {len(parts)} of the 4 parts a proxy string needs: '
            'host, port, username and password.'
        )
    if len(parts) > 4:
        return 'It has an extra ":" or "@". A proxy string has 4 parts: host, port, username and password.'
    if not any(part.isdigit() and len(part) <= 5 for part in parts):
        return 'We cannot find the port in it. The port is a number, like 10080.'
    return 'Paste it in one of the formats from the Proxies page.'


def format_proxy(proxy: Proxy, hide_password: bool = True) -> str:
    password = HIDDEN if hide_password else proxy.password
    return f'{proxy.protocol}://{proxy.username}:{password}@{proxy.host}:{proxy.port}'


PARAM_KEYS = ['type', 'country', 'state', 'city', 'asn', 'session', 'rotation', 'udp']
TYPES = ['mobile', 'residential', 'datacenter', 'isp']
COUNTRY_ALIASES = {
    'usa': 'us', 'america': 'us', 'gbr': 'gb', 'england': 'gb', 'britain': 'gb',
    'deu': 'de', 'ger': 'de', 'germany': 'de', 'fra': 'fr', 'france': 'fr',
    'esp': 'es', 'spain': 'es', 'ita': 'it', 'italy': 'it', 'nld': 'nl',
    'netherlands': 'nl', 'pol': 'pl', 'poland': 'pl', 'can': 'ca', 'canada': 'ca',
    'aus': 'au', 'australia': 'au', 'bra': 'br', 'brazil': 'br', 'ind': 'in',
    'india': 'in', 'jpn': 'jp', 'japan': 'jp', 'tur': 'tr', 'turkey': 'tr',
    'ukr': 'ua', 'ukraine': 'ua', 'mex': 'mx', 'mexico': 'mx',
}


def username_param(username: str, key: str) -> Optional[str]:
    """Same as the cabinet's usernameParam: the value after the first `key`."""
    parts = username.split('-')
    if key in parts[1:]:
        index = parts.index(key, 1)
        return parts[index + 1] if index + 1 < len(parts) else None
    return None


def is_rotating(username: str) -> bool:
    kind = username_param(username.lower(), 'type')
    return bool(kind) and kind != 'isp'


def _edit_distance(a: str, b: str) -> int:
    row = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        nxt = [i]
        for j in range(1, len(b) + 1):
            nxt.append(min(row[j] + 1, nxt[j - 1] + 1, row[j - 1] + (a[i - 1] != b[j - 1])))
        row = nxt
    return row[len(b)]


def _bad_value(key: str, value: str):
    lower = value.lower()
    if key == 'type' and lower not in TYPES:
        return {'fixed': next((t for t in TYPES if _edit_distance(t, lower) <= 2), None)}
    if key == 'rotation' and not value.lstrip('-').isdigit():
        digits = ''.join(ch for ch in value if ch.isdigit())
        return {'fixed': digits or None}
    if key == 'country' and not (len(lower) == 2 and lower.isalpha()):
        return {'fixed': COUNTRY_ALIASES.get(lower)}
    return None


def _read_params(username: str):
    issues: List[Dict[str, Any]] = []
    parts = username.split('-')
    if parts[0] != 'user':
        issues.append({'kind': 'prefix'})
        parts = ['user'] + parts
    kept = parts[:2]
    index = 2
    while index < len(parts):
        part = parts[index]
        value = parts[index + 1] if index + 1 < len(parts) else None
        name = part.lower()
        if name in PARAM_KEYS:
            if name != part:
                issues.append({'kind': 'key', 'found': part, 'fixed': name})
            if not value:
                issues.append({'kind': 'param', 'found': part})
            else:
                bad = _bad_value(name, value)
                if bad:
                    issue = {'kind': 'value', 'key': name, 'found': value}
                    if bad['fixed']:
                        issue['fixed'] = bad['fixed']
                    issues.append(issue)
                kept += [name, (bad or {}).get('fixed') or value]
                index += 1
            index += 1
            continue
        key = next((k for k in PARAM_KEYS if part.startswith(k)), None)
        glued = part[len(key):].lstrip('_=:.') if key else ''
        if key and glued:
            issues.append({'kind': 'param', 'found': part, 'fixed': f'{key}-{glued}'})
            kept += [key, glued]
        else:
            issues.append({'kind': 'param', 'found': part})
        index += 1
    return issues, '-'.join(kept)


def find_string_issues(proxy: Proxy) -> List[Dict[str, Any]]:
    """What in a rotating string makes it fail on its own."""
    if not is_rotating(proxy.username):
        return []
    issues, _ = _read_params(proxy.username)
    if proxy.host != GATEWAY_HOST:
        issues.append({'kind': 'host', 'host': proxy.host})
    elif proxy.port != PROTOCOL_PORTS[proxy.protocol]:
        issues.append({
            'kind': 'port', 'protocol': proxy.protocol, 'port': proxy.port,
            'expected': PROTOCOL_PORTS[proxy.protocol],
        })
    asn = username_param(proxy.username, 'asn')
    if asn:
        issues.append({'kind': 'asn', 'value': asn})
    if username_param(proxy.username, 'udp') == '1':
        issues.append({'kind': 'udp'})
    return issues


def _without_param(username: str, key: str) -> str:
    parts = username.split('-')
    if key in parts[1:]:
        index = parts.index(key, 1)
        del parts[index:index + 2]
    return '-'.join(parts)


def fix_proxy(proxy: Proxy) -> Proxy:
    """The same proxy without anything find_string_issues flags."""
    if not is_rotating(proxy.username):
        return proxy
    _, username = _read_params(proxy.username)
    username = _without_param(_without_param(username, 'asn'), 'udp')
    return proxy._replace(
        host=GATEWAY_HOST, port=PROTOCOL_PORTS[proxy.protocol], username=username
    )


def fix_title(issues: List[Dict[str, Any]]) -> str:
    """The cabinet's verdict title for the first issue (VerdictView.tsx)."""
    issue = issues[0]
    kind = issue['kind']
    if kind == 'port':
        return f"Wrong port in your string: it should be {issue['expected']}, not {issue['port']}"
    if kind == 'host':
        return f'Wrong host in your string: it should be {GATEWAY_HOST}'
    if kind == 'asn':
        return f"The network filter asn-{issue['value']} breaks your string"
    if kind == 'udp':
        return 'The udp-1 setting breaks your string'
    if kind == 'param':
        if issue.get('fixed'):
            return f"A typo in your string: {issue['found']} should be {issue['fixed']}"
        return f"Your string has an unknown part: {issue['found']}"
    if kind == 'value':
        if issue.get('fixed'):
            return f"A typo in your string: {issue['key']}-{issue['found']} should be {issue['key']}-{issue['fixed']}"
        return f"Wrong {issue['key']} in your string: {issue['found']}"
    if kind == 'key':
        return f"A typo in your string: {issue['found']} should be {issue['fixed']}"
    if kind == 'prefix':
        return 'The username in your string has to start with "user-"'
    return 'Your string needs a fix'


def holds_address(username: str) -> bool:
    """A sticky session: the exit address should not change within a run."""
    lower = username.lower()
    if username_param(lower, 'type') == 'isp':
        return True
    return bool(username_param(lower, 'session')) and username_param(lower, 'rotation') != '-1'


# ---------------------------------------------------------------------------
# Network. Raw sockets, so every phase is timed and every proxy byte counted.


class BudgetExceeded(Exception):
    pass


class Meter:
    """Bytes that went through the proxy: they are billed to the account."""

    def __init__(self, limit: int = BUDGET_BYTES):
        self.bytes = 0
        self.limit = limit

    def add(self, count: int):
        self.bytes += count
        if self.bytes > self.limit:
            raise BudgetExceeded()


class Closed(Exception):
    pass


class RawTransport:
    def __init__(self, sock: socket.socket, meter: Optional[Meter]):
        self.sock, self.meter = sock, meter

    def send(self, data: bytes):
        self.sock.sendall(data)
        if self.meter:
            self.meter.add(len(data))

    def recv(self, size: int = 16384) -> bytes:
        data = self.sock.recv(size)
        if self.meter:
            self.meter.add(len(data))
        return data


class TlsTransport:
    """TLS over any transport, so TLS can run inside a TLS proxy connection."""

    def __init__(self, lower, hostname: str):
        self.lower = lower
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ssl.create_default_context().wrap_bio(
            self.incoming, self.outgoing, server_hostname=hostname
        )
        while True:
            try:
                self.tls.do_handshake()
                self._flush()
                return
            except ssl.SSLWantReadError:
                self._flush()
                self._fill()

    def _flush(self):
        data = self.outgoing.read()
        if data:
            self.lower.send(data)

    def _fill(self):
        data = self.lower.recv()
        if not data:
            raise Closed()
        self.incoming.write(data)

    def send(self, data: bytes):
        self.tls.write(data)
        self._flush()

    def recv(self, size: int = 16384) -> bytes:
        while True:
            try:
                return self.tls.read(size)
            except ssl.SSLWantReadError:
                self._flush()
                try:
                    self._fill()
                except Closed:
                    return b''
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b''


def _read_head(transport) -> (int, Dict[str, str], bytes):
    buffer = b''
    while b'\r\n\r\n' not in buffer:
        chunk = transport.recv()
        if not chunk:
            raise Closed()
        buffer += chunk
        if len(buffer) > 65536:
            raise Closed()
    head, rest = buffer.split(b'\r\n\r\n', 1)
    lines = head.decode('latin-1').split('\r\n')
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        if ':' in line:
            name, value = line.split(':', 1)
            headers[name.strip().lower()] = value.strip()
    return status, headers, rest


def _read_body(transport, headers: Dict[str, str], rest: bytes, cap: int) -> bytes:
    length = headers.get('content-length')
    want = min(int(length), cap) if length and length.isdigit() else cap
    body = rest
    while len(body) < want:
        chunk = transport.recv()
        if not chunk:
            break
        body += chunk
    return body[:cap]


def _error_kind(error: BaseException, connected: bool) -> str:
    if isinstance(error, BudgetExceeded):
        raise error
    if isinstance(error, ConnectionRefusedError):
        return 'refused'
    if isinstance(error, socket.timeout):
        return 'silent' if connected else 'tcp_timeout'
    if isinstance(error, socket.gaierror):
        return 'dns'
    if isinstance(error, ssl.SSLCertVerificationError):
        return 'tls_verify'
    if isinstance(error, ssl.SSLError):
        return 'tls_error'
    if isinstance(error, ConnectionResetError):
        return 'reset'
    if isinstance(error, Closed):
        return 'closed'
    return 'network'


SOCKS_REPLIES = {
    1: 'general failure', 2: 'not allowed', 3: 'network unreachable',
    4: 'host unreachable', 5: 'connection refused', 6: 'TTL expired',
    7: 'command not supported', 8: 'address type not supported',
}


def _socks_handshake(transport, proxy: Proxy, host: str, port: int):
    transport.send(b'\x05\x01\x02')
    reply = transport.recv(2)
    if len(reply) < 2:
        raise Closed()
    if reply[1] != 2:
        return 'rejected'
    user, password = proxy.username.encode(), proxy.password.encode()
    transport.send(b'\x01' + bytes([len(user)]) + user + bytes([len(password)]) + password)
    reply = transport.recv(2)
    if len(reply) < 2:
        raise Closed()
    if reply[1] != 0:
        return 'rejected'
    name = host.encode()
    transport.send(b'\x05\x01\x00\x03' + bytes([len(name)]) + name + port.to_bytes(2, 'big'))
    reply = transport.recv(4)
    if len(reply) < 4:
        raise Closed()
    if reply[1] != 0:
        return f'socks_{reply[1]}'
    # The bound address: IPv4, domain or IPv6, then the port.
    size = {1: 4, 4: 16}.get(reply[3])
    if size is None:
        size = transport.recv(1)[0]
    left = size + 2
    while left > 0:
        left -= len(transport.recv(left))
    return None


def _http_request(transport, host: str, path: str, cap: int):
    transport.send(
        f'GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n'
        'Accept: */*\r\nConnection: close\r\n\r\n'.encode()
    )
    status, headers, rest = _read_head(transport)
    return status, headers, _read_body(transport, headers, rest, cap)


def probe(
    proxy: Proxy,
    target_host: str,
    target_port: int,
    timeout: float,
    meter: Meter,
    path: Optional[str] = None,
    use_tls: bool = True,
    cap: int = 4096,
) -> Dict[str, Any]:
    """Connects through the proxy step by step. Without a path it stops once
    the gateway has let the tunnel through."""
    ms: Dict[str, int] = {}
    started = time.monotonic()

    def lap(name):
        ms[name] = round((time.monotonic() - started) * 1000)

    result: Dict[str, Any] = {'ok': False, 'status': None, 'error': None, 'ms': ms}
    connected = False
    sock = None
    try:
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
        connected = True
        lap('tcp')
        transport = RawTransport(sock, meter)
        if proxy.protocol == 'socks5':
            refusal = _socks_handshake(transport, proxy, target_host, target_port)
            lap('tunnel')
            if refusal:
                result['error'] = refusal
                return result
        else:
            if proxy.protocol == 'https':
                transport = TlsTransport(transport, proxy.host)
                lap('proxy_tls')
            token = base64.b64encode(f'{proxy.username}:{proxy.password}'.encode()).decode()
            transport.send(
                f'CONNECT {target_host}:{target_port} HTTP/1.1\r\n'
                f'Host: {target_host}:{target_port}\r\n'
                f'Proxy-Authorization: Basic {token}\r\n'
                f'User-Agent: {USER_AGENT}\r\n\r\n'.encode()
            )
            status, _, _ = _read_head(transport)
            lap('tunnel')
            if status != 200:
                result['status'] = status
                return result
        result['status'] = 200
        if path is None:
            result['ok'] = True
            return result
        if use_tls:
            transport = TlsTransport(transport, target_host)
            lap('tls')
        status, headers, body = _http_request(transport, target_host, path, cap)
        lap('total')
        result.update(ok=True, response={'status': status, 'headers': headers, 'body': body})
        return result
    except BudgetExceeded:
        raise
    except Exception as error:  # noqa: BLE001 - every failure is a finding
        result['error'] = _error_kind(error, connected)
        return result
    finally:
        if sock:
            sock.close()


def direct_get(url: str, timeout: float, cap: int = 65536) -> Dict[str, Any]:
    """The same request without the proxy."""
    parts = urlsplit(url)
    use_tls = parts.scheme == 'https'
    port = parts.port or (443 if use_tls else 80)
    path = (parts.path or '/') + ('?' + parts.query if parts.query else '')
    started = time.monotonic()
    connected = False
    sock = None
    try:
        sock = socket.create_connection((parts.hostname, port), timeout=timeout)
        connected = True
        transport = RawTransport(sock, None)
        if use_tls:
            transport = TlsTransport(transport, parts.hostname)
        status, headers, body = _http_request(transport, parts.hostname, path, cap)
        return {
            'ok': True, 'status': status, 'headers': headers, 'body': body,
            'ms': round((time.monotonic() - started) * 1000),
        }
    except Exception as error:  # noqa: BLE001
        return {'ok': False, 'error': _error_kind(error, connected)}
    finally:
        if sock:
            sock.close()


def tcp_check(host: str, port: int, timeout: float) -> Dict[str, Any]:
    started = time.monotonic()
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return {'open': True, 'ms': round((time.monotonic() - started) * 1000)}
    except Exception as error:  # noqa: BLE001
        return {'open': False, 'error': _error_kind(error, False)}


BLOCK_MARKERS = [b'captcha', b'cf-chl', b'access denied', b'are you a robot', b'unusual traffic']


def looks_blocked(status: int, body: bytes) -> bool:
    if status in (401, 403, 407, 429, 451):
        return True
    lower = body[:65536].lower()
    return any(marker in lower for marker in BLOCK_MARKERS)


def api_call(api_key: str, method: str, path: str, timeout: float, payload=None):
    request = urllib.request.Request(
        API_URL + path,
        method=method,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={
            'X-Api-Key': api_key, 'Accept': 'application/json',
            'Content-Type': 'application/json', 'User-Agent': USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read() or b'null')
    except urllib.error.HTTPError as error:
        return error.code, None
    except Exception:  # noqa: BLE001
        return None, None


# ---------------------------------------------------------------------------
# The run.


def _with_protocol(proxy: Proxy, protocol: str) -> Proxy:
    return proxy._replace(protocol=protocol, port=PROTOCOL_PORTS[protocol])


def _exit_from(result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    response = result.get('response') or {}
    try:
        data = json.loads(response.get('body') or b'')
    except ValueError:
        return None
    return data if isinstance(data, dict) and data.get('ip') else None


def run_checks(
    proxy: Proxy,
    site: Optional[str] = None,
    api_key: Optional[str] = None,
    timeout: float = 10.0,
    echo_url: str = ECHO_URL,
    sticky_checks: int = 3,
    progress=lambda message: None,
) -> Dict[str, Any]:
    run_id = ''.join(random.choice(string.ascii_lowercase + string.digits) for _ in range(10))
    echo = urlsplit(echo_url)
    echo_path = f'{echo.path or "/"}?run={run_id}'
    meter = Meter()
    rotating = is_rotating(proxy.username)
    # Credentials go to our gateway only: a rotating string aimed elsewhere is
    # tested on the gateway with the fix applied.
    target = fix_proxy(proxy) if rotating else proxy
    protocols = PROTOCOLS if rotating else [proxy.protocol]
    variant = {p: _with_protocol(target, p) for p in protocols} if rotating else {proxy.protocol: proxy}

    results: Dict[str, Any] = {
        'internet': None, 'gateway_dns': None, 'ports': {}, 'probes': {},
        'exit': None, 'sticky': None, 'site': None, 'latency': {}, 'api': None,
    }
    run = {'run_id': run_id, 'proxy': proxy, 'api_key': api_key, 'results': results,
           'started': datetime.now(timezone.utc).isoformat(timespec='seconds')}
    try:
        progress('Internet without the proxy')
        own = direct_get(echo_url + ('&' if echo.query else '?') + f'run={run_id}', timeout)
        own_exit = _exit_from({'response': own}) if own['ok'] else None
        # Our echo being down must not read as a dead internet.
        echo_ok = bool(own_exit)
        internet = {
            'ok': echo_ok or tcp_check('1.1.1.1', 443, timeout)['open'],
            'echo': echo_ok,
            'error': own.get('error'),
        }
        if own_exit:
            internet['country'] = own_exit.get('country')
        results['internet'] = internet
        # Without the echo the tunnel alone shows whether the gateway lets us
        # through; nothing but the CONNECT goes to the fallback host.
        probe_host, probe_path = (echo.hostname, echo_path) if echo_ok else ('www.cloudflare.com', None)

        progress('Proxy server address')
        try:
            addresses = sorted({a[4][0] for a in socket.getaddrinfo(target.host, None)})
            results['gateway_dns'] = {'ok': True, 'addresses': addresses}
        except OSError:
            results['gateway_dns'] = {'ok': False}

        if results['gateway_dns']['ok']:
            for p, candidate in variant.items():
                progress(f'Port {candidate.port}')
                results['ports'][p] = tcp_check(candidate.host, candidate.port, timeout)
            for p, candidate in variant.items():
                progress(f'Connecting over {p} ({candidate.port})')
                result = probe(candidate, probe_host, 443, timeout, meter, path=probe_path)
                exit_info = _exit_from(result)
                # A tunnel-only probe (echo down) has no response to look at.
                echo_status = (result.get('response') or {}).get('status')
                if result['ok'] and echo_status not in (None, 200):
                    result['note'] = f'echo answered {echo_status}'
                result.pop('response', None)
                results['probes'][p] = result
                if exit_info and (results['exit'] is None or p == proxy.protocol):
                    results['exit'] = exit_info

        primary = results['probes'].get(proxy.protocol)
        if api_key:
            progress('Account data from the FloppyData API')
            api: Dict[str, Any] = {'balance_bytes': None, 'check': None, 'recent': None, 'error': None}
            status, data = api_call(api_key, 'GET', '/v2/account/balances', timeout)
            if status == 200 and isinstance(data, dict):
                rotating_balance = (data.get('proxy') or {}).get('rotating')
                api['balance_bytes'] = (
                    ((rotating_balance or {}).get('total') or {}).get('traffic') or {}
                ).get('availableBytes', 0)
            else:
                api['error'] = 'API key refused' if status in (401, 403) else f'API answered {status}'
            if not api['error']:
                status, data = api_call(api_key, 'POST', '/v2/proxy/check', timeout * 3, {
                    'host': target.host, 'port': target.port, 'username': target.username,
                    'password': target.password, 'protocol': target.protocol,
                })
                api['check'] = (
                    {'ok': True, 'ip': data.get('ip'),
                     'country': ((data.get('location') or {}).get('countryCode'))}
                    if status == 200 and isinstance(data, dict)
                    else {'ok': False, 'status': status}
                )
                status, data = api_call(api_key, 'GET', '/v2/proxy/rotating/requests?limit=20', timeout)
                if status == 200 and isinstance(data, dict):
                    events = data.get('events') or []
                    api['recent'] = {
                        'count': len(events),
                        'last': events[0].get('date') if events else None,
                        'hosts': sorted({e.get('host', '') for e in events})[:5],
                    }
            results['api'] = api

        if primary and primary['ok']:
            if holds_address(proxy.username) and results['exit']:
                progress('Sticky session')
                ips = [results['exit']['ip']]
                for _ in range(sticky_checks - 1):
                    time.sleep(3)
                    exit_info = _exit_from(probe(
                        variant[proxy.protocol], echo.hostname, 443, timeout, meter, path=echo_path))
                    if exit_info:
                        ips.append(exit_info['ip'])
                results['sticky'] = {'ips': ips}

            progress('Response time')
            for p, result in results['probes'].items():
                if not result['ok'] or not echo_ok:
                    continue
                times = [result['ms'].get('total', 0)]
                for _ in range(2):
                    again = probe(variant[p], echo.hostname, 443, timeout, meter, path=echo_path)
                    if again['ok']:
                        times.append(again['ms'].get('total', 0))
                results['latency'][p] = round(statistics.median(times))

            if site:
                progress(f'Website {site}')
                parts = urlsplit(site)
                use_tls = parts.scheme == 'https'
                path = (parts.path or '/') + ('?' + parts.query if parts.query else '')
                direct = direct_get(site, timeout)
                via = probe(variant[proxy.protocol], parts.hostname,
                            parts.port or (443 if use_tls else 80), timeout, meter,
                            path=path, use_tls=use_tls, cap=65536)
                response = via.pop('response', None)
                # No response: the gateway refused the tunnel; keep its answer.
                via_status = response['status'] if response else (
                    via['status'] if via['status'] != 200 else None)
                results['site'] = {
                    'url': site,
                    'direct': {'ok': direct['ok'], 'status': direct.get('status'),
                               'error': direct.get('error'), 'ms': direct.get('ms')},
                    'proxy': {'ok': via['ok'], 'status': via_status, 'error': via['error'],
                              'ms': via['ms'].get('total'),
                              'blocked': bool(response) and looks_blocked(via_status, response['body'])},
                }
    except BudgetExceeded:
        results['budget_stop'] = True

    run['traffic_bytes'] = meter.bytes
    run['verdict'] = classify(proxy, results)
    return run


# ---------------------------------------------------------------------------
# Verdicts. Titles match the cabinet's "Fix a problem" page where it has one.

BLOCKING_ISSUES = {'param', 'value', 'key', 'prefix'}


def _verdict(id_: str, title: str, fix: str, **extra) -> Dict[str, Any]:
    return dict({'id': id_, 'title': title, 'fix': fix}, **extra)


def _switch_to(proxy: Proxy, protocol: str) -> str:
    return format_proxy(_with_protocol(fix_proxy(proxy), protocol))


def classify(proxy: Proxy, results: Dict[str, Any]) -> Dict[str, Any]:
    notes: List[str] = []
    internet = results.get('internet') or {}
    if internet.get('error') == 'tls_verify':
        return _verdict(
            'local_certs', "Python on this machine can't check website certificates",
            'On macOS run "Install Certificates.command" from the Python folder in '
            'Applications, then run the check again.')
    if internet.get('ok') and internet.get('echo') is False:
        notes.append("Our IP check service didn't answer, so the exit IP, its country "
                     'and the sticky session were not checked.')
    if not internet.get('ok'):
        return _verdict(
            'no_internet', 'Your machine has no internet connection',
            'Connect to the internet first: websites do not open even without the proxy.')

    if not (results.get('gateway_dns') or {}).get('ok'):
        return _verdict(
            'gateway_dns', f"Your machine can't find the proxy server {GATEWAY_HOST}",
            'Your DNS does not resolve the proxy address. Switch DNS to 1.1.1.1 or 8.8.8.8, '
            'or try another network.')

    issues = find_string_issues(proxy)
    probes = results.get('probes') or {}
    ports = results.get('ports') or {}
    api = results.get('api') or {}
    primary = probes.get(proxy.protocol) or {}
    working = [p for p in PROTOCOLS if (probes.get(p) or {}).get('ok') and p != proxy.protocol]

    if any(issue['kind'] in ('host', 'port') for issue in issues):
        return _verdict('string_fix', fix_title(issues), 'Use the fixed string.',
                        fixed=format_proxy(fix_proxy(proxy)), issues=issues)

    if not primary.get('ok'):
        status, error = primary.get('status'), primary.get('error')
        # Another port that reached the gateway tells what it thinks of the
        # login when this one was swallowed on the way.
        swallowed = None
        if status is None and error not in ('rejected', 'refused', 'tcp_timeout'):
            for p in PROTOCOLS:
                other = probes.get(p) or {}
                if other.get('status') in (402, 407) or other.get('error') == 'rejected':
                    swallowed = PROTOCOL_PORTS.get(proxy.protocol, proxy.port)
                    status, error = other.get('status'), other.get('error')
                    break
        blocked_note = (f' Also, something on your machine stops port {swallowed}: '
                        'check your VPN or antivirus.') if swallowed else ''
        if status == 402 or (api.get('balance_bytes') == 0 and (status == 407 or error == 'rejected')):
            # Same words and button as the dashboard's no-traffic card.
            return _verdict('no_traffic', 'Your account is out of traffic',
                            'The proxy refuses connections because there is no traffic left on '
                            'the balance. Top up, and the same string works again.' + blocked_note,
                            action={'label': 'Buy traffic', 'url': BUY_URL})
        if any(issue['kind'] in BLOCKING_ISSUES for issue in issues):
            return _verdict('string_fix', fix_title(issues), 'Use the fixed string.',
                            fixed=format_proxy(fix_proxy(proxy)), issues=issues)
        if status == 407 or error == 'rejected':
            note = ('' if api else ' If they are right, your balance may be empty: '
                    'run the check with your API key to see it.')
            return _verdict(
                'wrong_credentials', 'The proxy refused your login or password',
                'Copy the login and password again from the Proxies page.' + note + blocked_note)
        if error in ('refused', 'tcp_timeout'):
            port = PROTOCOL_PORTS.get(proxy.protocol, proxy.port)
            closed = [str(PROTOCOL_PORTS[p]) for p in PROTOCOLS if not (ports.get(p) or {}).get('open', True)]
            if working:
                return _verdict(
                    'port_blocked', f'Your network blocks port {port}',
                    f'Use port {PROTOCOL_PORTS[working[0]]} instead: {_switch_to(proxy, working[0])}',
                    fixed=_switch_to(proxy, working[0]))
            return _verdict(
                'port_blocked', f"Your network blocks the proxy ports ({', '.join(closed) or port})",
                'A firewall, corporate network or provider blocks them. Try another network '
                'or ask your network admin to open these ports.')
        if error in ('silent', 'reset', 'closed', 'tls_error', 'tls_verify', 'network'):
            check = api.get('check') or {}
            if working or check.get('ok'):
                # Many users cannot turn their VPN off, so the working port
                # and a VPN exclusion come before "turn it off".
                fix = 'A VPN, antivirus, firewall or corporate network on your machine stops the proxy.'
                extra = {}
                if working:
                    port = PROTOCOL_PORTS[working[0]]
                    fix = (f'Port {PROTOCOL_PORTS.get(proxy.protocol, proxy.port)} is stopped on your machine, '
                           f'port {port} ({working[0]}) works: {_switch_to(proxy, working[0])} . '
                           'It is usually a VPN, antivirus or firewall.')
                    extra['fixed'] = _switch_to(proxy, working[0])
                fix += (f' To keep your current string, add {GATEWAY_HOST} to the exclusions of your VPN '
                        '(split tunneling) or antivirus, or turn them off for a moment.')
                return _verdict('blocked_on_machine', 'Something on your machine blocks the proxy', fix, **extra)
            if check:
                return _verdict(
                    'proxy_down', "We can't connect through this proxy either",
                    'The problem is likely on our side. Send this report to FloppyData support.')
            return _verdict(
                'proxy_down', "The proxy doesn't answer",
                f'If you use a VPN or antivirus, add {GATEWAY_HOST} to its exclusions (split '
                'tunneling) or turn it off for a moment, and check again. If it still fails, '
                'send this report to FloppyData support, or run the check with your API key.')
        if status:
            return _verdict('gateway_error', f'The proxy answered with error {status}',
                            'Send this report to FloppyData support.')
        return _verdict('proxy_down', "The proxy doesn't answer", 'Send this report to FloppyData support.')

    # The gateway lets some broken strings through (checked live): it seems
    # to skip a setting it cannot read, so the IP may not be what was asked.
    misread = [issue for issue in issues if issue['kind'] in ('param', 'value', 'key')]
    if misread:
        return _verdict(
            'string_fix', fix_title(misread),
            'The proxy works, but the gateway seems to skip the part it cannot read, so you '
            'may not get the IP type, country or session you asked for. Use the fixed string.',
            fixed=format_proxy(fix_proxy(proxy)), issues=issues, notes=notes)
    if any(issue['kind'] == 'prefix' for issue in issues):
        notes.append('Your username does not start with "user-". The gateway accepts it, '
                     'but the Proxies page writes it as user-<login>-…; keep that form to be safe.')

    asked = (username_param(proxy.username.lower(), 'country') or '').lower()
    exit_info = results.get('exit') or {}
    if asked and exit_info.get('country') and exit_info['country'].lower() != asked:
        # Geo databases disagree on many proxy IPs: one database alone is a
        # hint. Our own check (the gateway's geo data) makes it a verdict.
        ours = ((api.get('check') or {}).get('country') or '').lower()
        if ours and ours != asked:
            return _verdict(
                'wrong_country', 'The exit IP is in another country',
                f"You asked for {asked.upper()}, but the exit IP {exit_info.get('ip')} is in "
                f"{ours.upper()} by our data too. Send this report to FloppyData support.")
        if not ours:
            notes.append(
                f"You asked for {asked.upper()}; one geo database places the exit IP "
                f"{exit_info.get('ip')} in {exit_info['country']}. Geo databases often disagree "
                'on proxy IPs: check the country on the site you use, or run the check with '
                'your API key to compare with our data.')

    sticky = results.get('sticky') or {}
    if len(set(sticky.get('ips') or [])) > 1:
        return _verdict(
            'sticky_changed', 'The sticky session changed its IP',
            'The session lost its IP within seconds. Try a new session id; if it repeats, '
            'send this report to FloppyData support.', notes=notes)

    site = results.get('site')
    if site:
        via, direct = site.get('proxy') or {}, site.get('direct') or {}
        if via.get('blocked') and direct.get('ok') and not looks_blocked(direct.get('status') or 200, b''):
            return _verdict(
                'site_refuses', 'The proxy works. One website blocks it',
                'The website refuses this exit IP. Get a new IP (new session id) or try '
                'another proxy type, like mobile.', notes=notes)
        if not via.get('ok') and not direct.get('ok'):
            return _verdict('site_down', "The website doesn't open even without the proxy",
                            'The website itself is down or blocks your network.', notes=notes)
        host = urlsplit(site.get('url') or '').hostname or site.get('url')
        if not via.get('ok') and via.get('status') in (403, 424):
            # Checked live: the gateway answers 424 (once 403) for paypal.com
            # while other sites open. The dashboard reads 424 the same way.
            return _verdict(
                'site_blocked_by_proxy', f"The proxy doesn't connect to {host}",
                f"The proxy works, but it refuses to connect to {host} (it answered "
                f"{via['status']}): the website may be restricted on FloppyData proxies, or "
                'this location is unavailable for it. Send this report to FloppyData support.',
                notes=notes)
        if not via.get('ok'):
            return _verdict(
                'site_fails', f"{host} doesn't open through the proxy",
                f'{host} opens directly and other websites work through the proxy, but this one '
                'does not. Try again with a new session id; if it repeats, send this report to '
                'FloppyData support.', notes=notes)

    latency = results.get('latency') or {}
    mine = latency.get(proxy.protocol)
    if mine and mine > SLOW_MS:
        fastest = min(latency, key=latency.get)
        fix = f'A request takes {mine} ms.'
        extra = {}
        if fastest != proxy.protocol and latency[fastest] < mine * 0.6:
            fix += (f' {fastest} on port {PROTOCOL_PORTS[fastest]} takes {latency[fastest]} ms: '
                    f'{_switch_to(proxy, fastest)}')
            extra['fixed'] = _switch_to(proxy, fastest)
        else:
            fix += ' Try a country closer to you, or send this report to FloppyData support.'
        return _verdict('slow', 'The proxy works but answers slowly', fix, notes=notes, **extra)

    return _verdict('ok', 'The proxy works from your machine',
                    'If your app still fails, check the proxy settings in the app itself.',
                    notes=notes)


# ---------------------------------------------------------------------------
# Output.


def _mask(text: str, run: Dict[str, Any]) -> str:
    """Second line of defence: the output never prints secrets on purpose.
    A short secret is masked only as a whole word, so masking it does not
    garble ordinary words that contain it."""
    for secret in (run['proxy'].password, run.get('api_key')):
        if not secret:
            continue
        if len(secret) >= 8:
            text = text.replace(secret, HIDDEN)
        else:
            text = re.sub(rf'(?<![\w-]){re.escape(secret)}(?![\w-])', HIDDEN, text)
    return text


def _ports_phrase(ports: List[int]) -> str:
    if len(ports) == 1:
        return f'Port {ports[0]}'
    return 'Ports ' + ', '.join(str(p) for p in ports[:-1]) + f' and {ports[-1]}'


# What a failed connection means, in words. Codes go to the technical part.
def _probe_words(result: Dict[str, Any]) -> str:
    status, error = result.get('status'), result.get('error')
    if status == 407 or error == 'rejected':
        return 'the proxy refused the login or password'
    if status == 402:
        return 'the account is out of traffic'
    if status:
        return 'the proxy answered with an error'
    if (error or '').startswith('socks_'):
        return 'the proxy refused the connection'
    return {
        'silent': 'connects, but no answer — a VPN or antivirus is likely in the way',
        'reset': 'the connection is cut — a VPN or antivirus is likely in the way',
        'closed': 'the connection is cut — a VPN or antivirus is likely in the way',
        'refused': 'closed on this network',
        'tcp_timeout': 'closed on this network',
        'tls_error': 'the secure connection fails',
        'tls_verify': 'the secure connection fails',
    }.get(error, 'does not work')


def _probe_code(result: Dict[str, Any]) -> str:
    if result.get('ok'):
        return f"connected in {result['ms'].get('total', '?')} ms"
    if result.get('status'):
        return f"HTTP {result['status']}"
    error = result.get('error') or ''
    if error.startswith('socks_') and error[6:].isdigit():
        code = int(error[6:])
        return f'SOCKS5 reply {code} ({SOCKS_REPLIES.get(code, "unknown")})'
    return {
        'silent': 'connected, no answer (timeout)', 'rejected': 'SOCKS5 login rejected',
        'refused': 'connection refused', 'tcp_timeout': 'no TCP connection (timeout)',
    }.get(result.get('error'), str(result.get('error')))


def _when(run: Dict[str, Any]) -> str:
    try:
        moment = datetime.fromisoformat(run['started'])
    except (KeyError, ValueError):
        moment = datetime.now(timezone.utc)
    return f"{moment.day} {moment:%b %Y, %H:%M} UTC"


def _human_lines(run: Dict[str, Any]) -> List[str]:
    r = run['results']
    lines: List[str] = []

    def good(text):
        lines.append(f'✓ {text}')

    def bad(text):
        lines.append(f'✗ {text}')

    def info(text):
        lines.append(f'• {text}')

    internet = r.get('internet') or {}
    if internet.get('error') == 'tls_verify':
        bad("Python on this computer can't check website certificates")
    elif internet.get('ok'):
        good('Internet works')
    else:
        bad('No internet connection')
        return lines

    dns = r.get('gateway_dns') or {}
    if not dns.get('ok'):
        if dns:
            bad(f"This computer can't find the proxy server {GATEWAY_HOST}")
        return lines
    ports = r.get('ports') or {}
    number = lambda p: PROTOCOL_PORTS.get(p, run['proxy'].port)  # noqa: E731
    closed = [number(p) for p, port in ports.items() if not port.get('open')]
    if not closed:
        good('The proxy server is reachable, all three ports are open'
             if len(ports) == 3 else 'The proxy server is reachable')
    else:
        bad(f'{_ports_phrase(closed)}: closed on this network')

    groups: Dict[str, List[int]] = {}
    working: List[int] = []
    for p, result in (r.get('probes') or {}).items():
        if result.get('ok'):
            working.append(number(p))
        elif number(p) not in closed:
            groups.setdefault(_probe_words(result), []).append(number(p))
    if working and groups:
        good(f'{_ports_phrase(working)}: the proxy works')
    for words, group in groups.items():
        bad(f'{_ports_phrase(group)}: {words}')

    exit_info = r.get('exit')
    if exit_info:
        where = ', '.join(str(x) for x in [exit_info.get('country'), exit_info.get('city')] if x)
        good(f"Exit IP {exit_info['ip']}: {where}")
    elif working and internet.get('echo') is False:
        info("Exit IP not checked: our IP check service didn't answer")

    sticky = r.get('sticky')
    if sticky:
        ips = sticky['ips']
        if len(set(ips)) == 1:
            good('The sticky session kept the same IP')
        else:
            bad('The sticky session changed the IP: ' + ' → '.join(ips))

    site = r.get('site')
    if site:
        host = urlsplit(site['url']).hostname or site['url']
        direct, via = site['direct'], site['proxy']
        if via.get('ok') and not via.get('blocked'):
            good(f'{host} opens directly and through the proxy')
        elif via.get('blocked') and direct.get('ok'):
            bad(f'{host} opens directly, but blocks the proxy')
        elif not direct.get('ok'):
            bad(f"{host} doesn't open, even without the proxy")
        elif via.get('status') in (403, 424):
            bad(f'{host}: the proxy refuses to connect to it')
        else:
            bad(f"{host} doesn't open through the proxy")

    latency = (r.get('latency') or {}).get(run['proxy'].protocol)
    if latency:
        text = f'Response time: about {latency / 1000:.1f} seconds'
        (bad if latency > SLOW_MS else good)(text)

    api = r.get('api')
    if api:
        if api.get('error'):
            bad(f"FloppyData account: {api['error']}")
        else:
            gb = (api.get('balance_bytes') or 0) / 1e9
            (good if gb > 0 else bad)(f'Account: {gb:.1f} GB of traffic left')
            check = api.get('check') or {}
            if check.get('ok'):
                good(f"Check from FloppyData servers: works, exit {check.get('country') or '?'}")
            elif check:
                bad('Check from FloppyData servers: fails too')
    if r.get('budget_stop'):
        bad('Stopped early: reached the 1 MB traffic limit')
    return lines


def _technical_lines(run: Dict[str, Any]) -> List[str]:
    r = run['results']
    number = lambda p: PROTOCOL_PORTS.get(p, run['proxy'].port)  # noqa: E731
    lines = [
        f"Check ID: {run['run_id']}",
        f"Verdict: {run['verdict']['id']}",
        f'Script {VERSION} · Python {platform.python_version()} · {platform.system()} {platform.release()}',
    ]
    internet = r.get('internet') or {}
    lines.append(f"Internet: {'ok' if internet.get('ok') else 'fail'}"
                 + (f", echo {'ok' if internet.get('echo') else 'down'}" if 'echo' in internet else '')
                 + (f", customer in {internet['country']}" if internet.get('country') else '')
                 + (f", error {internet['error']}" if internet.get('error') else ''))
    ports = r.get('ports') or {}
    if ports:
        lines.append('Ports: ' + ' · '.join(
            f"{number(p)} " + (f"open {port.get('ms', '?')} ms" if port.get('open') else port.get('error', 'closed'))
            for p, port in ports.items()))
    for p, result in (r.get('probes') or {}).items():
        lines.append(f'{p}/{number(p)}: {_probe_code(result)}')
    exit_info = r.get('exit')
    if exit_info:
        lines.append('Exit: ' + ', '.join(str(exit_info[k]) for k in ('ip', 'country', 'region', 'city')
                                           if exit_info.get(k))
                     + (f", AS{exit_info['asn']} {exit_info.get('org') or ''}".rstrip() if exit_info.get('asn') else ''))
    if r.get('sticky'):
        lines.append('Sticky: ' + ' → '.join(r['sticky']['ips']))
    if r.get('latency'):
        lines.append('Latency: ' + ' · '.join(f'{p} {ms} ms' for p, ms in r['latency'].items()))
    site = r.get('site')
    if site:
        d, v = site['direct'], site['proxy']
        lines.append(f"Site {site['url']}: direct {d.get('status') or d.get('error')}, "
                     f"proxy {v.get('status') or v.get('error')}" + (' (blocked)' if v.get('blocked') else ''))
    api = r.get('api')
    if api:
        recent = api.get('recent') or {}
        lines.append(f"API: balance {api.get('balance_bytes')} B, check {api.get('check')}, "
                     f"recent {recent.get('count')} (last {recent.get('last')})"
                     + (f", error {api['error']}" if api.get('error') else ''))
    lines.append(f"Proxy traffic used: {round(run.get('traffic_bytes', 0) / 1000)} KB")
    return lines


def render_report(run: Dict[str, Any]) -> str:
    """The report the customer sends to support: plain words first, the
    details support needs below."""
    verdict = run['verdict']
    out = [
        "FloppyData proxy check on the customer's computer",
        _when(run),
        '',
        f"Result: {verdict['title']}",
        f"What to do: {verdict['fix']}",
    ]
    if verdict.get('fixed'):
        out.append(f"Fixed string: {verdict['fixed']} (put your password in place of {HIDDEN})")
    for note in verdict.get('notes') or []:
        out.append(f'Note: {note}')
    if verdict.get('action'):
        out.append(f"{verdict['action']['label']}: {verdict['action']['url']}")
    out += ['', 'What we checked:'] + _human_lines(run)
    out += ['', f"Proxy: {format_proxy(run['proxy'])}", '', '— Technical details for support —']
    out += _technical_lines(run)
    return _mask('\n'.join(out), run)


def render_json(run: Dict[str, Any]) -> str:
    data = {
        'run_id': run['run_id'],
        'version': VERSION,
        'proxy': format_proxy(run['proxy']),
        'verdict': run['verdict'],
        'results': run['results'],
        'traffic_bytes': run.get('traffic_bytes', 0),
        'report': render_report(run),
    }
    return _mask(json.dumps(data, indent=2, default=str, ensure_ascii=False), run)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Find why a FloppyData proxy does not work.')
    parser.add_argument('proxy', nargs='?', help='Proxy string; or set FLOPPYDATA_PROXY')
    parser.add_argument('--site', help='The website that fails through the proxy')
    parser.add_argument('--api-key', help='FloppyData API key; better set FLOPPYDATA_API_KEY')
    parser.add_argument('--json', action='store_true', help='Print JSON for an agent')
    parser.add_argument('--timeout', type=float, default=10.0)
    parser.add_argument('--echo-url', default=ECHO_URL, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    text = args.proxy or os.environ.get('FLOPPYDATA_PROXY', '')
    proxy = parse_proxy_string(text)
    if not proxy:
        message = "We can't read this proxy string. " + explain_unreadable(text)
        if args.json:
            print(json.dumps({'verdict': {'id': 'string_unreadable', 'title': message}}))
        else:
            print(message)
        return 2
    if args.site and urlsplit(args.site).scheme not in ('http', 'https'):
        args.site = 'https://' + args.site

    def progress(step):
        if not args.json:
            print(f'... {step}', file=sys.stderr, flush=True)

    run = run_checks(
        proxy, site=args.site,
        api_key=args.api_key or os.environ.get('FLOPPYDATA_API_KEY'),
        timeout=args.timeout, echo_url=args.echo_url, progress=progress,
    )
    print(render_json(run) if args.json else render_report(run))
    return 0 if run['verdict']['id'] == 'ok' else 1


if __name__ == '__main__':
    sys.exit(main())
