#!/usr/bin/env python3
"""Test Nutstore MOVE + Overwrite: F contention with two app passwords."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
import getpass
import http.client
import sys
import threading
import time
import uuid
from urllib.parse import quote, urlsplit


HOST = "dav.jianguoyun.com"
WRITE_SUCCESS = (200, 201, 204)
COLLISION = (409, 412)
MAX_BODY = 8192


class ProbeIncomplete(Exception):
    pass


def make_authorization(username, password):
    raw = f"{username}:{password}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def request(authorization, method, path, *, body=None, headers=None, connection=None):
    transport = closing(http.client.HTTPSConnection(HOST, timeout=20)) if connection is None else nullcontext(connection)
    with transport as client:
        client.request(method, path, body, {
            "Authorization": authorization,
            "User-Agent": "CredPivot-Nutstore-MOVE-Dual-Probe/1",
            "Cache-Control": "no-cache",
            **(headers or {}),
        })
        response = client.getresponse()
        data = response.read(MAX_BODY + 1)
        if len(data) > MAX_BODY:
            raise ProbeIncomplete("Response exceeded the probe size limit.")
        return response.status, data


def read_file(authorization, path, label):
    status, data = request(authorization, "GET", path)
    if status == 200:
        print(f"{label} GET HTTP 200 ({len(data)} bytes)", flush=True)
    else:
        print(f"{label} GET HTTP {status}", flush=True)
    return status, data


def run_round(directory, authorization_a, authorization_b, round_index, rounds):
    prefix = f"credpivot-move-dual-{uuid.uuid4().hex}"
    name_a = f"{prefix}-a.txt"
    name_b = f"{prefix}-b.txt"
    name_target = f"{prefix}-publish-lock.txt"
    path_a = directory + name_a
    path_b = directory + name_b
    path_target = directory + name_target
    target_url = f"https://{HOST}{path_target}"

    payload_a = f"{prefix}\ncredential A\n{uuid.uuid4().hex}\n".encode("ascii")
    payload_b = f"{prefix}\ncredential B\n{uuid.uuid4().hex}\n".encode("ascii")
    payloads = (payload_a, payload_b)

    barrier = threading.Barrier(2, timeout=20)
    creation_attempted = False
    moves_in_flight = False
    cleanup_ok = True

    print(f"\n========== ROUND {round_index}/{rounds} ==========", flush=True)
    print(f"Temporary prefix: {prefix}", flush=True)
    print("Credential A and B use the same Nutstore account but different app passwords.", flush=True)

    def move(role, source, authorization):
        connection = http.client.HTTPSConnection(HOST, timeout=20)
        try:
            # Complete TCP/TLS setup before releasing both requests together.
            connection.connect()
            barrier.wait()
            started = time.monotonic_ns()
            status, _ = request(
                authorization,
                "MOVE",
                source,
                connection=connection,
                headers={
                    "Destination": target_url,
                    "Overwrite": "F",
                },
            )
            finished = time.monotonic_ns()
            return status, started, finished
        except (OSError, http.client.HTTPException, threading.BrokenBarrierError, ProbeIncomplete):
            barrier.abort()
            raise
        finally:
            connection.close()

    try:
        # Confirm the three random paths are unused from both credentials.
        for label, authorization, path in (
            ("A source", authorization_a, path_a),
            ("B source", authorization_b, path_b),
            ("target via A", authorization_a, path_target),
            ("target via B", authorization_b, path_target),
        ):
            status, _ = read_file(authorization, path, f"Preflight {label}")
            if status != 404:
                raise ProbeIncomplete(f"{label} was not confirmed absent (HTTP {status}).")

        creation_attempted = True
        status_a, _ = request(
            authorization_a,
            "PUT",
            path_a,
            body=payload_a,
            headers={"Content-Type": "text/plain; charset=utf-8"},
        )
        print(f"Create candidate A PUT HTTP {status_a}", flush=True)
        if status_a not in WRITE_SUCCESS:
            raise ProbeIncomplete(f"Could not create candidate A (HTTP {status_a}).")

        status_b, _ = request(
            authorization_b,
            "PUT",
            path_b,
            body=payload_b,
            headers={"Content-Type": "text/plain; charset=utf-8"},
        )
        print(f"Create candidate B PUT HTTP {status_b}", flush=True)
        if status_b not in WRITE_SUCCESS:
            raise ProbeIncomplete(f"Could not create candidate B (HTTP {status_b}).")

        # Confirm that both app passwords see the same remote namespace.
        if read_file(authorization_a, path_a, "A reads candidate A") != (200, payload_a):
            raise ProbeIncomplete("Credential A could not verify its candidate file.")
        if read_file(authorization_b, path_b, "B reads candidate B") != (200, payload_b):
            raise ProbeIncomplete("Credential B could not verify its candidate file.")
        if read_file(authorization_b, path_a, "B cross-reads candidate A") != (200, payload_a):
            raise ProbeIncomplete("Credential B cannot see candidate A; credentials may not share the same namespace.")
        if read_file(authorization_a, path_b, "A cross-reads candidate B") != (200, payload_b):
            raise ProbeIncomplete("Credential A cannot see candidate B; credentials may not share the same namespace.")

        # Both devices race to create the same previously absent lock path.
        moves_in_flight = True
        results = []
        with ThreadPoolExecutor(max_workers=2) as executor:
            jobs = [
                executor.submit(move, "A", path_a, authorization_a),
                executor.submit(move, "B", path_b, authorization_b),
            ]
            for role, job in zip(("A", "B"), jobs):
                try:
                    result = job.result()
                    print(f"MOVE {role} HTTP {result[0]}", flush=True)
                    results.append(result)
                except (OSError, http.client.HTTPException, threading.BrokenBarrierError, ProbeIncomplete) as exc:
                    print(f"MOVE {role} response not confirmed ({type(exc).__name__})", file=sys.stderr, flush=True)
        moves_in_flight = False

        if len(results) != 2:
            raise ProbeIncomplete("Both MOVE responses were not confirmed; temporary files are retained.")

        statuses = [result[0] for result in results]
        overlap = max(result[1] for result in results) < min(result[2] for result in results)
        start_gap_ms = abs(results[0][1] - results[1][1]) / 1_000_000
        print(f"Client start gap: {start_gap_ms:.2f} ms; response intervals {'overlap' if overlap else 'do not overlap'}.", flush=True)

        successes = [i for i, status in enumerate(statuses) if status in WRITE_SUCCESS]
        collisions = [i for i, status in enumerate(statuses) if status in COLLISION]

        if not overlap:
            raise ProbeIncomplete("Client-side request intervals did not overlap; this round does not prove concurrent exclusion.")
        if len(successes) == 2:
            print("FAIL: both MOVE requests were reported successful.", flush=True)
        elif len(successes) != 1 or len(collisions) != 1:
            raise ProbeIncomplete(f"Expected one success and one collision (409/412); observed {statuses}.")

        winner = successes[0]
        loser = 1 - winner
        winner_label = "A" if winner == 0 else "B"
        loser_label = "A" if loser == 0 else "B"

        source_a = read_file(authorization_a, path_a, "Read source A after MOVE")
        source_b = read_file(authorization_b, path_b, "Read source B after MOVE")
        target_a = read_file(authorization_a, path_target, "Read target via credential A")
        target_b = read_file(authorization_b, path_target, "Read target via credential B")

        expected_target = payloads[winner]
        expected_loser_source = payloads[loser]
        winner_source = source_a if winner == 0 else source_b
        loser_source = source_a if loser == 0 else source_b

        if target_a != (200, expected_target) or target_b != (200, expected_target):
            print("FAIL: target is not consistently visible with the winner's exact content.", flush=True)
            return 1
        if winner_source[0] != 404:
            print("FAIL: winning source still exists after MOVE.", flush=True)
            return 1
        if loser_source != (200, expected_loser_source):
            print("FAIL: losing source was not preserved unchanged.", flush=True)
            return 1

        if statuses[loser] == 409:
            print(f"PASS: {winner_label} won; {loser_label} received Nutstore's observed HTTP 409 collision.", flush=True)
        else:
            print(f"PASS WITH STATUS VARIANCE: {winner_label} won; {loser_label} received HTTP 412 instead of Nutstore's observed 409.", flush=True)

        return 0

    except (OSError, http.client.HTTPException, ProbeIncomplete) as exc:
        reason = str(exc) if isinstance(exc, ProbeIncomplete) else type(exc).__name__
        print(f"INCONCLUSIVE: {reason}", file=sys.stderr, flush=True)
        return 2

    finally:
        if moves_in_flight:
            print(f"MOVE outcome uncertain; retained files for inspection: {prefix}", file=sys.stderr, flush=True)
        elif creation_attempted:
            # Delete only files whose bytes still exactly match this round's payloads.
            for path, label in ((path_a, "source A"), (path_b, "source B"), (path_target, "target")):
                try:
                    status, data = request(authorization_a, "GET", path)
                    if status == 404:
                        continue
                    if status == 200 and data in payloads:
                        delete_status, _ = request(authorization_a, "DELETE", path)
                        if delete_status in (200, 202, 204, 404):
                            verify_a = request(authorization_a, "GET", path)[0]
                            verify_b = request(authorization_b, "GET", path)[0]
                            if verify_a == 404 and verify_b == 404:
                                continue
                    cleanup_ok = False
                    print(f"Cleanup not confirmed for {label}: {path.rsplit('/', 1)[-1]}", file=sys.stderr, flush=True)
                except (OSError, http.client.HTTPException, ProbeIncomplete):
                    cleanup_ok = False
                    print(f"Cleanup not confirmed for {label}: {path.rsplit('/', 1)[-1]}", file=sys.stderr, flush=True)
            if cleanup_ok:
                print("Cleanup: confirmed for this round.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", help="Existing Nutstore WebDAV directory HTTPS URL")
    parser.add_argument("--rounds", type=int, default=5, choices=range(1, 11), help="Rounds, default 5, maximum 10")
    args = parser.parse_args()

    try:
        url = urlsplit(args.directory)
        if (
            url.scheme != "https"
            or url.hostname != HOST
            or url.port not in (None, 443)
            or url.username is not None
            or url.query
            or url.fragment
            or not url.path.startswith("/dav/")
        ):
            parser.error("Use an HTTPS directory under https://dav.jianguoyun.com/dav/; do not put credentials in the URL.")
    except ValueError:
        parser.error("Invalid directory URL.")

    if not sys.stdin.isatty():
        parser.error("Run interactively so app passwords can be entered without echo.")

    username = input("Nutstore account email: ").strip()
    password_a = getpass.getpass("App password A: ")
    password_b = getpass.getpass("App password B (different app password, same account): ")

    if not username or ":" in username or not password_a or not password_b:
        parser.error("Enter an account email and both app passwords.")
    if password_a == password_b:
        parser.error("The two app passwords are identical; this would not test cross-credential behavior.")

    authorization_a = make_authorization(username, password_a)
    authorization_b = make_authorization(username, password_b)
    del password_a, password_b

    directory = quote(url.path.rstrip("/"), safe="/%") + "/"

    try:
        for index in range(1, args.rounds + 1):
            code = run_round(directory, authorization_a, authorization_b, index, args.rounds)
            if code != 0:
                print(f"\nStopped after round {index}; result code {code}.", flush=True)
                return code
    except KeyboardInterrupt:
        return 130

    print(f"\nAll {args.rounds} cross-credential rounds passed.", flush=True)
    print("This only confirms the observed behavior in these rounds; it is not a permanent server guarantee.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
