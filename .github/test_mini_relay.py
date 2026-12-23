"""Offline checks for mini-relay.sh. No network, real key or dispatch.

Run: python3 <this file>. It needs bash, curl, jq and openssl, as the relay does.
To also run the pinned actions/download-artifact, set DOWNLOAD_ARTIFACT to a checkout of it (needs Node).

A local server plays GitHub. Stand-ins for date and sleep share a simulated clock, so hours pass in seconds.
Keep this file identical in rcanoff/abridge and rcanoff/tailcat-rust.
"""
import base64
import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unittest
import zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

RELAY = Path(__file__).resolve().with_name('mini-relay.sh')
START = 1_800_000_000
SHA = 'a' * 40
RUN = 987654321
ACTIONS = '/repos/rcanoff/mini-ci/actions'
DISPATCH = ('POST', f'{ACTIONS}/workflows/build.yml/dispatches')
CANCEL = ('POST', f'{ACTIONS}/runs/{RUN}/cancel')
STATUS = ('GET', f'{ACTIONS}/runs/{RUN}')
LIST = ('GET', f'{ACTIONS}/workflows/build.yml/runs')
MINT = ('POST', '/app/installations/77/access_tokens')

# Every program that the relay starts goes through this, so leaks to a child are visible.
RECORD = """#!/bin/sh
{ printf '%s\\n' "$0" "$@"; env; } > "$SIMULATION/child-$$"
"""
CURL = """
for arg; do
  shift
  case $arg in https://api.github.com/*) arg=$FAKE_GITHUB${arg#https://api.github.com} ;; esac
  set -- "$@" "$arg"
done
exec "$REAL_CURL" "$@"
"""


def b64decode(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


class GitHub(BaseHTTPRequestHandler):
    """Enforces what GitHub does: token expiry, permissions and the JWT signature."""

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.handle_api('GET')

    def do_POST(self):
        self.handle_api('POST')

    def answer(self, status, body=None, headers=()):
        raw = body if isinstance(body, bytes) else b'' if body is None else json.dumps(body).encode()
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        if isinstance(body, dict):
            self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def handle_api(self, method):
        case = self.server.case
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        path = self.path.split('?')[0]
        now = case.now()
        bearer = self.headers.get('Authorization', '').split(' ')[-1]
        call = (method, path)
        with case.lock:
            case.calls.append((now, call, bearer, json.loads(body) if body else None))
            count = sum(seen[1] == call for seen in case.calls)
        if path == '/blob.zip':
            return self.answer(200, case.archive, [('Content-Type', 'application/zip')])
        override = case.override(call, count, now)
        if override:
            return self.answer(*override)
        if path == '/repos/rcanoff/mini-ci/installation' or call == MINT:
            if not case.valid_jwt(bearer, now):
                return self.answer(401, {'message': 'Bad JWT'})
            if call != MINT:
                return self.answer(200, case.installation)
            wanted = json.loads(body)
            token = f'ghs_{len(case.tokens)}_{os.urandom(12).hex()}.x-y'
            case.tokens[token] = (now, wanted['permissions']['actions'])
            expiry = datetime.fromtimestamp(now + 3600, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            return self.answer(201, {
                'token': token, 'expires_at': expiry, 'repository_selection': 'selected',
                'permissions': dict(wanted['permissions'], metadata='read'),
                'repositories': [{'full_name': f'rcanoff/{name}'} for name in wanted['repositories']]})
        minted, permission = case.tokens.get(bearer, (0, None))
        if now >= minted + 3600:
            return self.answer(401, {'message': 'Bad credentials'})
        if method == 'POST' and permission != 'write':
            return self.answer(403, {'message': 'Resource not accessible by integration'})
        if call == DISPATCH:
            case.builds.append(json.loads(body)['inputs']['request'])
            return self.answer(200, {'workflow_run_id': RUN})
        if call == CANCEL:
            return self.answer(202, {})
        if call == LIST:
            return self.answer(200, {'workflow_runs': [
                {'id': 5, 'display_title': 'Apple Silicon CI'}] + [
                {'id': RUN, 'display_title': title} for title in case.builds]})
        if call == STATUS:
            done = now - START >= case.duration
            return self.answer(200, dict({
                'id': RUN, 'run_attempt': 1, 'conclusion': 'success' if done else None,
                'display_title': case.builds[0]}, **(case.result if done else {})))
        if path == f'{ACTIONS}/runs/{RUN}/artifacts' and self.path.endswith('?name=npm-darwin-arm64'):
            return self.answer(200, {'total_count': 1, 'artifacts': [{
                'id': 42, 'name': 'npm-darwin-arm64', 'size_in_bytes': len(case.archive),
                'created_at': '2026-12-23T00:00:00Z',
                'digest': 'sha256:' + hashlib.sha256(case.archive).hexdigest()}]})
        if path == f'{ACTIONS}/artifacts/42/zip':
            return self.answer(302, None, [('Location', case.url + '/blob.zip')])
        return self.answer(404, {'message': 'Not Found'})


class RelayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        cls.key_file = Path(cls.keys.name, 'key.pem')
        cls.public = Path(cls.keys.name, 'public.pem')
        subprocess.run(['openssl', 'genrsa', '-out', cls.key_file, '2048'], check=True, capture_output=True)
        subprocess.run(['openssl', 'rsa', '-in', cls.key_file, '-pubout', '-out', cls.public],
                       check=True, capture_output=True)
        cls.key = cls.key_file.read_text()

    @classmethod
    def tearDownClass(cls):
        cls.keys.cleanup()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.clock = self.folder / 'clock'
        self.clock.write_text(str(START))
        self.output = self.folder / 'output'
        self.output.touch()
        self.lock = threading.Lock()
        self.calls, self.tokens, self.builds, self.jwts = [], {}, [], set()
        self.duration, self.result = 60, {}
        self.override = lambda call, count, now: None
        self.installation = {'id': 77, 'repository_selection': 'selected',
                             'permissions': {'actions': 'write', 'metadata': 'read'}}
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, 'w') as archive:
            archive.writestr('tailcat-darwin-arm64-1.0.0.tgz', 'package')
        self.archive = packed.getvalue()
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), GitHub)
        self.server.case = self
        self.url = f'http://127.0.0.1:{self.server.server_port}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.install_tools()

    def install_tools(self):
        tools = self.folder / 'bin'
        tools.mkdir()
        scripts = {
            'curl': CURL,
            'date': '[ "$*" = +%s ] && cat "$SIMULATION/clock"',
            # A hold lets a test interrupt a real wait. Otherwise time passes at once.
            'sleep': 'if [ -e "$SIMULATION/hold" ]; then exec /bin/sleep "$1"; fi\n'
                     'now=$(cat "$SIMULATION/clock"); echo $((now + $1)) > "$SIMULATION/clock"',
        }
        for name in ('jq', 'openssl'):
            scripts[name] = f'exec "{shutil.which(name)}" "$@"'
        for name, script in scripts.items():
            (tools / name).write_text(RECORD + script + '\n')
            (tools / name).chmod(0o755)

    def now(self):
        return int(self.clock.read_text() or START)

    def valid_jwt(self, jwt, now):
        self.jwts.add(jwt)
        signed, _, signature = jwt.rpartition('.')
        header, claims = (json.loads(b64decode(part)) for part in signed.split('.'))
        signature_file = self.folder / f'signature-{threading.get_ident()}'
        signature_file.write_bytes(b64decode(signature))
        verified = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', self.public, '-signature', signature_file],
                                  input=signed.encode(), capture_output=True).returncode == 0
        return (verified and header['alg'] == 'RS256' and claims['iss'] == '12345'
                and claims['iat'] <= now < claims['exp'] <= now + 600)

    def relay(self, task='macos', trace=False, **env):
        env = dict({
            'PATH': f'{self.folder}/bin:{os.environ["PATH"]}', 'SIMULATION': str(self.folder),
            'REAL_CURL': shutil.which('curl'), 'FAKE_GITHUB': self.url, 'RUNNER_TEMP': str(self.folder),
            'GITHUB_RUN_ID': '1234', 'GITHUB_RUN_ATTEMPT': '2', 'GITHUB_SHA': SHA, 'GITHUB_OUTPUT': str(self.output),
            'MINI_CI_APP_ID': '12345', 'MINI_CI_APP_PRIVATE_KEY': self.key}, **env)
        self.request = f'{task}:1234:2:{SHA}'
        self.process = subprocess.Popen(
            ['bash'] + ['-x'] * trace + [str(RELAY), task], env=env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            # A background shell can start this with SIGINT ignored, and bash cannot trap that.
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        try:
            self.log = self.process.communicate(timeout=120)[0]
        finally:
            self.process.kill()
        self.outputs = dict(line.split('=', 1) for line in self.output.read_text().splitlines())
        self.check_secrets()
        return self.process.returncode

    def check_secrets(self):
        # GitHub hides the masked value itself, so only that command may contain a token.
        lines = [line for line in self.log.splitlines() if not line.startswith('::add-mask::')]
        self.assertEqual({line[12:] for line in self.log.splitlines() if line.startswith('::add-mask::')},
                         set(self.tokens))
        children = [path.read_text(errors='replace') for path in self.folder.glob('child-*')]
        secrets = [line for line in self.key.splitlines() if 'KEY' not in line] + list(self.tokens) + list(self.jwts)
        for secret in secrets:
            self.assertNotIn(secret, '\n'.join(lines))
            self.assertFalse(any(secret in child for child in children), 'A child process received a secret')
        self.assertFalse(any('MINI_CI_APP' in child for child in children))
        self.assertEqual(list(self.folder.glob('mini.*')), [], 'The relay left files behind')

    def count(self, call):
        return sum(seen[1] == call for seen in self.calls)

    def interrupt(self, delay=0.0, number=signal.SIGINT):
        def send():
            time.sleep(delay)
            self.interrupted = time.time()
            self.process.send_signal(number)
        threading.Thread(target=send).start()

    def test_tokens_renew_exactly_ten_minutes_before_expiry(self):
        self.duration = 6840  # 114 minutes
        self.assertEqual(self.relay(), 0, self.log)
        minted = [when - START for when, _ in self.tokens.values()]
        self.assertEqual(minted, [0, 3000, 6000])
        polls = {when - START: token for when, call, token, _ in self.calls if call == STATUS}
        first, second, third = self.tokens
        self.assertEqual([polls[2980], polls[3000], polls[5980], polls[6000]], [first, second, second, third])
        self.assertEqual(self.count(DISPATCH), 1)
        self.assertEqual(self.builds, [self.request])
        self.assertEqual(self.count(CANCEL), 0)
        self.assertEqual(self.outputs, {'run': str(RUN)})

    def test_gives_up_and_cancels_after_115_minutes(self):
        self.duration = 10 ** 6
        self.assertEqual(self.relay(), 1)
        self.assertIn('Timed out', self.log)
        cancelled = [when - START for when, call, *_ in self.calls if call == CANCEL]
        self.assertEqual(cancelled, [6900])

    def test_failed_renewal_keeps_the_valid_token(self):
        self.duration = 3300
        self.override = lambda call, count, now: (
            (502, b'<html>') if call == MINT and START + 3000 <= now < START + 3200 else None)
        self.assertEqual(self.relay(), 0, self.log)
        self.assertEqual([when - START for when, _ in self.tokens.values()], [0, 3200])

    def test_revoked_token_is_replaced(self):
        self.override = lambda call, count, now: (401, {}) if call == STATUS and count == 1 else None
        self.assertEqual(self.relay(), 0, self.log)
        self.assertEqual(len(self.tokens), 2)

    def test_node_gets_a_fresh_read_only_token_and_downloads_the_package(self):
        self.duration = 2900
        self.assertEqual(self.relay('node'), 0, self.log)
        minted, permission = self.tokens[self.outputs['token']]
        self.assertEqual((minted - START, permission), (2900, 'read'))
        self.assertEqual(self.outputs['run'], str(RUN))
        # The same inputs as the download step in tailcat-rust's node.yml.
        inputs = {'repository': 'rcanoff/mini-ci', 'run-id': self.outputs['run'],
                  'github-token': self.outputs['token'], 'name': 'npm-darwin-arm64',
                  'path': 'node/artifacts', 'digest-mismatch': 'error'}
        action = os.environ.get('DOWNLOAD_ARTIFACT')
        if not action:
            print('(DOWNLOAD_ARTIFACT is not set, so the real download action did not run)')
            return
        env = {'PATH': os.environ['PATH'], 'HOME': str(self.folder), 'GITHUB_API_URL': self.url,
               'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_WORKSPACE': str(self.folder),
               'GITHUB_OUTPUT': str(self.folder / 'download-output'),
               'INPUT_MERGE-MULTIPLE': 'false', 'INPUT_SKIP-DECOMPRESS': 'false'}
        Path(env['GITHUB_OUTPUT']).touch()
        env.update({'INPUT_' + name.upper(): value for name, value in inputs.items()})
        done = subprocess.run(['node', Path(action, 'dist/index.js').resolve()], env=env, cwd=self.folder,
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn(self.outputs['token'], done.stdout + done.stderr)
        self.assertEqual((self.folder / 'node/artifacts/tailcat-darwin-arm64-1.0.0.tgz').read_text(), 'package')

    def test_only_the_exact_successful_build_passes(self):
        for result, message in (
                ({'conclusion': 'failure'}, 'MiniCI did not succeed'),
                ({'conclusion': 'cancelled'}, 'MiniCI cancelled'),
                ({'conclusion': 'skipped'}, 'MiniCI did not succeed'),
                ({'run_attempt': 2}, 'does not match'),
                ({'id': 6}, 'does not match'),
                ({'display_title': f'node:1234:1:{SHA}'}, 'does not match'),
                ({'display_title': '::warning::untrusted\n::error::title'}, 'does not match')):
            with self.subTest(result):
                self.setUp()
                self.result = result
                self.assertEqual(self.relay('node'), 1)
                self.assertIn(message, self.log)
                self.assertNotIn('untrusted', self.log)
                self.assertEqual(self.outputs, {})
                self.assertEqual({permission for _, permission in self.tokens.values()}, {'write'})
                self.assertEqual(self.count(CANCEL), 0)

    def test_cancellation_stops_the_build(self):
        for number in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(number):
                self.setUp()
                self.duration = 10 ** 6

                def override(call, count, now):
                    if call == STATUS and count == 160:  # 53 minutes, after a renewal
                        (self.folder / 'hold').touch()
                        self.interrupt(1, number)
                self.override = override
                self.assertEqual(self.relay(), 1)
                self.assertEqual(self.count(CANCEL), 1)
                self.assertEqual(self.calls[-1][2], list(self.tokens)[1])
                self.assertLess(time.time() - self.interrupted, 7)  # GitHub stops the step after 10

    def test_cancellation_during_a_request_does_not_mix_answers(self):
        def override(call, count, now):
            if call == STATUS:
                self.interrupt()
                time.sleep(1)
        self.override = override
        self.assertEqual(self.relay(), 1)
        self.assertEqual(self.count(CANCEL), 1)

    def test_cancellation_during_the_dispatch_stops_the_build(self):
        def override(call, count, now):
            if call == DISPATCH:
                self.interrupt()
                time.sleep(1)
        self.override = override
        self.assertEqual(self.relay(), 1)
        self.assertEqual((self.count(DISPATCH), self.count(CANCEL)), (1, 1))

    def test_cancellation_with_a_revoked_token_retries_with_a_new_one(self):
        self.duration = 10 ** 6

        def override(call, count, now):
            if call == STATUS:
                self.interrupt()
                time.sleep(.5)
            return (401, {}) if call == CANCEL and count == 1 else None
        self.override = override
        self.assertEqual(self.relay(), 1)
        self.assertEqual((self.count(CANCEL), len(self.tokens)), (2, 2))

    def test_unclear_dispatch_is_found_and_never_repeated(self):
        for answer in ((502, b'<html>'), (500, {}), (408, {}), (204,), (200, {})):
            with self.subTest(answer):
                self.setUp()

                def override(call, count, now):
                    if call == DISPATCH:
                        self.builds.append(self.request)
                        return answer
                    if call == LIST and count < 3:  # The title arrives late
                        return 200, {'workflow_runs': [{'id': RUN, 'display_title': 'Apple Silicon CI'}]}
                self.override = override
                self.assertEqual(self.relay(), 0, self.log)
                self.assertEqual(self.count(DISPATCH), 1)

    def test_unclear_dispatch_that_never_appears_fails(self):
        self.override = lambda call, count, now: (502, b'') if call == DISPATCH else None
        self.assertEqual(self.relay(), 1)
        self.assertIn('Cannot confirm the MiniCI dispatch', self.log)
        self.assertEqual((self.count(DISPATCH), self.count(CANCEL)), (1, 0))

    def test_refused_dispatch_fails_at_once(self):
        self.override = lambda call, count, now: (422, {'message': 'no'}) if call == DISPATCH else None
        self.assertEqual(self.relay(), 1)
        self.assertEqual((self.count(DISPATCH), self.count(LIST)), (1, 0))

    def test_lost_status_cancels_after_three_failures(self):
        self.override = lambda call, count, now: (503, b'') if call == STATUS else None
        self.assertEqual(self.relay(), 1)
        self.assertEqual((self.count(STATUS), self.count(CANCEL)), (3, 1))

    def test_app_with_other_access_is_refused_before_a_token_exists(self):
        for change in ({'permissions': {'actions': 'write', 'metadata': 'read', 'administration': 'write'}},
                       {'permissions': {'actions': 'read', 'metadata': 'read'}},
                       {'repository_selection': 'all'}):
            with self.subTest(change):
                self.setUp()
                self.installation.update(change)
                self.assertEqual(self.relay(), 1)
                self.assertEqual((self.tokens, self.builds), ({}, []))

    def test_missing_or_bad_credentials_fail_without_disclosure(self):
        self.assertNotEqual(self.relay(MINI_CI_APP_PRIVATE_KEY=''), 0)
        self.assertNotEqual(self.relay(MINI_CI_APP_ID=''), 0)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.relay(MINI_CI_APP_PRIVATE_KEY=self.key[:200]), 1)
        self.assertEqual(self.builds, [])

    def test_tracing_discloses_nothing(self):
        self.assertEqual(self.relay('node', trace=True), 0, self.log)


if __name__ == '__main__':
    unittest.main()
