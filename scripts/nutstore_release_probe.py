#!/usr/bin/env python3
"""Probe Nutstore MOVE Overwrite:F release receipts with same/different app passwords."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from dataclasses import dataclass
import getpass
import http.client
import sys
import threading
import time
import uuid
from urllib.parse import quote, urlsplit

HOST = 'dav.jianguoyun.com'
COLLISION = (409, 412)
SUCCESS = (200, 201, 204)
MAX_BODY = 8192
TIMEOUT = 20


class Incomplete(Exception):
    pass


class Failure(Exception):
    pass


@dataclass(frozen=True)
class Attempt:
    label: str
    status: int
    start: int
    end: int


def auth(user, password):
    return 'Basic ' + base64.b64encode(f'{user}:{password}'.encode('utf-8')).decode('ascii')


def log(message):
    print(message, flush=True)


def request(authorization, method, path, *, body=None, headers=None, connection=None):
    transport = (closing(http.client.HTTPSConnection(HOST, timeout=TIMEOUT))
                 if connection is None else nullcontext(connection))
    with transport as client:
        client.request(method, path, body, {
            'Authorization': authorization,
            'User-Agent': 'CredPivot-Nutstore-Release-Probe/1',
            'Cache-Control': 'no-cache',
            **(headers or {}),
        })
        response = client.getresponse()
        data = response.read(MAX_BODY + 1)
        if len(data) > MAX_BODY:
            raise Incomplete('Response exceeds probe size limit.')
        return response.status, data


def overlaps(a, b):
    return max(a.start, b.start) < min(a.end, b.end)


class Scenario:
    def __init__(self, directory, credentials, mode):
        self.prefix = f'credpivot-release-probe-{mode}-{uuid.uuid4().hex}'
        self.paths = {name: directory + self.prefix + '-' + suffix for name, suffix in (
            ('candidate-A', 'candidate-a.json'), ('candidate-B', 'candidate-b.json'),
            ('lock', 'publish.lock'), ('released-A', 'released-a.json'),
            ('released-B', 'released-b.json'))}
        self.payloads = {role: (f'{{"probe":"{self.prefix}","owner":"{role}",'
                                f'"lock_id":"{uuid.uuid4().hex}"}}\n').encode('ascii')
                         for role in ('A', 'B')}
        self.credentials = credentials
        self.uncertain = threading.Event()
        self.created = False

    def get(self, role, name):
        status, data = request(self.credentials[role], 'GET', self.paths[name])
        if status == 200:
            owner = next((r for r, v in self.payloads.items() if v == data), 'UNKNOWN')
            log(f'  {role} GET {name} HTTP 200 owner={owner} ({len(data)} bytes)')
        else:
            log(f'  {role} GET {name} HTTP {status}')
        return status, data

    def expect(self, role, name, owner):
        status, data = self.get(role, name)
        if status not in (200, 404):
            raise Incomplete(f'{role} GET {name}: unexpected HTTP {status}.')
        if owner is None:
            correct = status == 404
        else:
            correct = (status, data) == (200, self.payloads[owner])
        if not correct:
            raise Failure(f'{role} sees unexpected state for {name}; expected owner={owner or "ABSENT"}.')

    def check_both(self, name, owner):
        # Read with both credentials so a cached or credential-specific view is not enough.
        self.expect('A', name, owner)
        self.expect('B', name, owner)

    def mutate(self, role, method, name, *, body=None, headers=None, connection=None):
        try:
            status, _ = request(self.credentials[role], method, self.paths[name],
                                body=body, headers=headers, connection=connection)
        except (OSError, http.client.HTTPException, Incomplete, KeyboardInterrupt):
            self.uncertain.set()
            raise
        # Deferred, partial or server-error responses do not establish a final outcome.
        if status in (202, 207, 408, 425, 429) or status >= 500:
            self.uncertain.set()
            raise Incomplete(f'{role} {method} {name}: uncertain HTTP {status}.')
        return status

    def move(self, role, source, destination, label, connection=None):
        start = time.monotonic_ns()
        status = self.mutate(role, 'MOVE', source, connection=connection, headers={
            'Destination': f'https://{HOST}{self.paths[destination]}', 'Overwrite': 'F',
        })
        end = time.monotonic_ns()
        log(f'  {label}: MOVE {source} -> {destination} HTTP {status} ({(end-start)/1e6:.2f} ms)')
        return Attempt(label, status, start, end)

    @staticmethod
    def require_created(attempt):
        if attempt.status != 201:
            raise Incomplete(f'{attempt.label}: expected HTTP 201, observed {attempt.status}.')

    def setup(self):
        log(f'Temporary prefix: {self.prefix}')
        # No writes until every randomly named path has been confirmed absent.
        for name in self.paths:
            for role in ('A', 'B'):
                if self.get(role, name)[0] != 404:
                    raise Incomplete(f'Preflight: {name} was not confirmed absent via {role}.')
        self.created = True
        for role in ('A', 'B'):
            name = f'candidate-{role}'
            status = self.mutate(role, 'PUT', name, body=self.payloads[role],
                                 headers={'Content-Type': 'application/json'})
            log(f'  {role} PUT {name} HTTP {status}')
            if status not in SUCCESS:
                raise Incomplete(f'Cannot create {name}: HTTP {status}.')
            self.check_both(name, role)
        self.require_created(self.move('A', 'candidate-A', 'lock', 'A acquire'))
        self.check_both('lock', 'A')
        self.expect('A', 'candidate-A', None)

    def verify_b_holds(self):
        self.check_both('released-A', 'A')
        self.check_both('lock', 'B')
        self.expect('A', 'candidate-A', None)
        self.expect('B', 'candidate-B', None)
        self.check_both('released-B', None)

    def finish_b(self):
        self.require_created(self.move('B', 'lock', 'released-B', 'B normal release'))
        self.check_both('lock', None)
        self.check_both('released-A', 'A')
        self.check_both('released-B', 'B')

    def sequential(self):
        log('--- Test 1: normal release, reacquire, delayed duplicate release ---')
        self.setup()
        self.require_created(self.move('A', 'lock', 'released-A', 'A normal release'))
        self.check_both('lock', None)
        self.check_both('released-A', 'A')
        self.require_created(self.move('B', 'candidate-B', 'lock', 'B acquire after A release'))
        self.verify_b_holds()
        stale = self.move('A', 'lock', 'released-A', 'A stale release after B acquired')
        # Always read back before evaluating the response code.
        self.verify_b_holds()
        if 200 <= stale.status < 300:
            raise Failure('Stale release was reported successful although B owned the lock.')
        if stale.status not in COLLISION:
            raise Incomplete(f'Stale release expected 409/412, got {stale.status}.')
        log('PASS: stale release rejected; B lock and A receipt remained byte-identical.')
        self.finish_b()

    def concurrent(self, retries, retry_delay):
        log('--- Test 2: two A release requests racing with B acquisition ---')
        self.setup()
        barrier = threading.Barrier(3, timeout=TIMEOUT + 5)

        def worker(role, source, dest, label):
            connection = http.client.HTTPSConnection(HOST, timeout=TIMEOUT)
            try:
                connection.connect()
                barrier.wait()
                attempts = [self.move(role, source, dest, label, connection)]
                if role == 'B':
                    # Retry only a confirmed collision, with the same candidate path.
                    # Never recreate it or retry a request of unknown outcome.
                    for n in range(1, retries + 1):
                        if attempts[-1].status not in COLLISION or self.uncertain.is_set():
                            break
                        time.sleep(retry_delay)
                        attempts.append(self.move(role, source, dest, f'B acquire retry {n}'))
                return attempts
            except (OSError, http.client.HTTPException, Incomplete,
                    threading.BrokenBarrierError, KeyboardInterrupt):
                self.uncertain.set()
                barrier.abort()
                raise
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=3) as executor:
            jobs = [executor.submit(worker, *args) for args in (
                ('A', 'lock', 'released-A', 'A release #1'),
                ('A', 'lock', 'released-A', 'A release #2'),
                ('B', 'candidate-B', 'lock', 'B acquire #1'),
            )]
            results = []
            errors = []
            for job in jobs:
                try:
                    results.append(job.result())
                except (OSError, http.client.HTTPException, Incomplete, threading.BrokenBarrierError) as exc:
                    errors.append(str(exc) if isinstance(exc, Incomplete) else type(exc).__name__)
            if errors:
                raise Incomplete('Not all racing requests are confirmed: ' + ', '.join(errors))
        release1, release2, b_attempts = results[0][0], results[1][0], results[2]
        releases = (release1, release2)
        release_overlap = overlaps(release1, release2)
        b_overlap = any(overlaps(a, b) for a in releases for b in b_attempts)
        b_winner_overlap = any(overlaps(a, b) for a in releases for b in b_attempts if b.status == 201)
        gap = (max(release1.start, release2.start, b_attempts[0].start) -
               min(release1.start, release2.start, b_attempts[0].start)) / 1e6
        log(f'  Initial client start spread: {gap:.2f} ms')
        log(f'  Release requests overlap: {release_overlap}; B attempt overlaps release: {b_overlap}; '
            f'B successful acquisition overlaps release: {b_winner_overlap}')
        statuses = [a.status for a in releases]
        if all(200 <= s < 300 for s in statuses):
            # Both release requests must never be successful for a single receipt.
            self.get('A', 'released-A')
            self.get('B', 'lock')
            raise Failure(f'Both A releases returned success: {statuses}.')
        if statuses.count(201) != 1 or not any(s in (404, *COLLISION) for s in statuses):
            raise Incomplete(f'Expected one release 201 and one 404/409/412; observed {statuses}.')
        self.check_both('released-A', 'A')
        b_last = b_attempts[-1]
        if b_last.status in COLLISION:
            # If all concurrent acquisition attempts collided, check that both A
            # requests completed and the path is free before a final acquisition.
            self.check_both('lock', None)
            self.check_both('candidate-B', 'B')
            log('  B did not win during the race; performing post-race acquisition.')
            b_last = self.move('B', 'candidate-B', 'lock', 'B acquire after race')
        self.require_created(b_last)
        self.verify_b_holds()
        # Deterministic stale replay after the new owner has been verified.
        stale = self.move('A', 'lock', 'released-A', 'A replay after racing B acquired')
        self.verify_b_holds()
        if 200 <= stale.status < 300:
            raise Failure('Post-race stale release was reported successful.')
        if stale.status not in COLLISION:
            raise Incomplete(f'Post-race stale release expected 409/412, got {stale.status}.')
        self.finish_b()
        if not (release_overlap and b_overlap):
            raise Incomplete('Client request windows did not overlap as required for the race.')
        log('PASS: concurrent duplicate release and B acquisition preserved both lock identities.')
        if not b_winner_overlap:
            log('NOTE: B winning request did not overlap a release response window; '
                'race attempts overlapped, and the post-acquisition stale replay was separately verified.')
        return b_winner_overlap

    def cleanup(self):
        if not self.created:
            return True
        if self.uncertain.is_set():
            return False
        for name in self.paths:
            try:
                state_a = self.get('A', name)
                state_b = self.get('B', name)
                if state_a[0] == state_b[0] == 404:
                    continue
                if state_a != state_b or state_a[0] != 200 or state_a[1] not in self.payloads.values():
                    log(f'  Cleanup refused: unknown or inconsistent content for {name}.')
                    return False
                status = self.mutate('A', 'DELETE', name)
                log(f'  Cleanup DELETE {name} HTTP {status}')
                if status not in (200, 204, 404):
                    return False
                if self.get('A', name)[0] != 404 or self.get('B', name)[0] != 404:
                    return False
            except (OSError, http.client.HTTPException, Incomplete):
                return False
        log('Cleanup: confirmed.')
        return True


def run_scenario(directory, credentials, kind, args):
    scenario = Scenario(directory, credentials, kind)
    passed = False
    winner_overlap = None
    code = 2
    try:
        if kind == 'sequential':
            scenario.sequential()
        else:
            winner_overlap = scenario.concurrent(args.acquire_retries, args.retry_delay)
        passed = True
        code = 0
    except Failure as exc:
        log(f'FAIL: {exc}')
        code = 1
    except (Incomplete, OSError, http.client.HTTPException) as exc:
        log(f'INCONCLUSIVE: {str(exc) if isinstance(exc, Incomplete) else type(exc).__name__}')
    finally:
        # Preserve evidence on any failure or unconfirmed request. No blind retries.
        if passed:
            if not scenario.cleanup():
                log(f'INCONCLUSIVE: cleanup not confirmed; inspect {scenario.prefix}')
                code = 2
        elif scenario.created:
            log(f'Temporary files retained for inspection: {scenario.prefix}')
    return code, winner_overlap


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', help='Existing Nutstore WebDAV directory HTTPS URL')
    parser.add_argument('--auth-mode', choices=('same', 'separate', 'both'), default='separate',
                        help='same password, two different passwords, or both (default: separate)')
    parser.add_argument('--rounds', type=int, choices=range(1, 11), default=1,
                        help='Rounds per auth mode; each round includes both scenarios (default: 1)')
    parser.add_argument('--scenario', choices=('all', 'sequential', 'concurrent'), default='all',
                        help='Run both scenarios or one only (default: all)')
    parser.add_argument('--acquire-retries', type=int, choices=range(0, 11), default=4,
                        help='B retries after confirmed 409/412 in race (default: 4)')
    parser.add_argument('--retry-delay', type=float, default=0.10,
                        help='Seconds between B acquisition retries (default: 0.10)')
    args = parser.parse_args()
    try:
        url = urlsplit(args.directory)
        if (url.scheme != 'https' or url.hostname != HOST or url.port not in (None, 443)
                or url.username is not None or url.password is not None or url.query or url.fragment
                or not url.path.startswith('/dav/') or any(c in url.path for c in '\r\n')):
            parser.error('Use an existing https://dav.jianguoyun.com/dav/ directory, without credentials in URL.')
    except ValueError:
        parser.error('Invalid directory URL.')
    if not 0 <= args.retry_delay <= 5:
        parser.error('--retry-delay must be between 0 and 5 seconds.')
    if not sys.stdin.isatty():
        parser.error('Run interactively in a terminal to enter app passwords.')
    user = input('Nutstore account email: ').strip()
    password_a = getpass.getpass('App password A: ')
    password_b = (getpass.getpass('App password B (different, SAME account): ')
                  if args.auth_mode in ('separate', 'both') else password_a)
    if not user or ':' in user or not password_a or not password_b:
        parser.error('Account email and app passwords are required.')
    if args.auth_mode in ('separate', 'both') and password_a == password_b:
        parser.error('Separate mode requires two different app passwords.')
    a, b = auth(user, password_a), auth(user, password_b)
    del password_a, password_b
    directory = quote(url.path.rstrip('/'), safe='/%') + '/'
    modes = ('same', 'separate') if args.auth_mode == 'both' else (args.auth_mode,)
    kinds = ('sequential', 'concurrent') if args.scenario == 'all' else (args.scenario,)
    total = len(modes) * args.rounds * len(kinds)
    completed = 0
    concurrent_completed = 0
    winner_overlaps = 0
    try:
        for mode in modes:
            for n in range(1, args.rounds + 1):
                log(f'\n========== {mode.upper()} ROUND {n}/{args.rounds} ==========')
                credentials = {'A': a, 'B': a} if mode == 'same' else (
                    {'A': a, 'B': b} if n % 2 else {'A': b, 'B': a})
                if mode == 'separate':
                    log('Credential assignment: ' + ('A=1 B=2' if n % 2 else 'A=2 B=1'))
                for kind in kinds:
                    code, winner_overlap = run_scenario(directory, credentials, kind, args)
                    if code:
                        log(f'\nSTOP: {mode} round {n} {kind}: exit={code}; '
                            f'{completed}/{total} scenarios passed before stop.')
                        return code
                    completed += 1
                    if winner_overlap is not None:
                        concurrent_completed += 1
                        winner_overlaps += int(winner_overlap)
    except KeyboardInterrupt:
        log('\nInterrupted. Inspect the printed temporary prefix before removing any remaining files.')
        return 130
    log(f'\nSUMMARY: {completed}/{total} scenarios passed, cleanup confirmed.')
    if concurrent_completed:
        log(f'Concurrent scenarios with a B winning request overlapping release: '
            f'{winner_overlaps}/{concurrent_completed}.')
        if winner_overlaps == 0:
            log('NOTE: no successful B acquisition overlapped a release response window. '
                'Concurrent attempts and stale replay passed; successful-acquisition overlap not observed.')
    log('Observed client-side overlap is not proof of server-side execution order or a permanent guarantee.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
