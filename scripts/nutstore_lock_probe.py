#!/usr/bin/env python3
"""Nutstore WebDAV LOCK probe v3: compare shared and distinct app passwords."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import getpass
import hashlib
import http.client
import re
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from urllib.parse import quote, unquote, urlsplit

HOST = "dav.jianguoyun.com"
NS = {"d": "DAV:"}
DAV = "{DAV:}"
SUCCESS = (200, 201, 204)
CONFLICT = (409, 412, 423)
LIMIT = 65536
PROPS = b'''<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:"><D:prop><D:supportedlock/><D:lockdiscovery/></D:prop></D:propfind>'''


class Incomplete(Exception):
    pass


def log(message):
    print(message, flush=True)


def normalize_token(value):
    if not value:
        return None
    value = value.strip()
    if value.startswith("<") and value.endswith(">"):
        value = value[1:-1]
    if not re.fullmatch(r"[\x21-\x3b\x3d\x3f-\x7e]{1,2048}", value):
        return None
    # The state token is an opaque URI. Never interpret its contents.
    if not re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", value):
        return None
    return f"<{value}>"


def fingerprint(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()[:12] if token else "none"


def xml_root(body):
    # No DTD or entity declarations are needed for DAV replies.
    if b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper():
        return None
    try:
        return ET.fromstring(body)
    except ET.ParseError:
        return None


def text_at(node, path):
    return (node.findtext(path, default="", namespaces=NS) or "").strip()


def known_tag(node, parent, choices):
    el = node.find(parent, NS)
    if el is None:
        return "missing"
    for choice in choices:
        if el.find(DAV + choice) is not None:
            return choice
    return "other"


def timeout_value(raw):
    if raw.lower() == "infinite":
        return "Infinite", None
    match = re.fullmatch(r"Second-([0-9]{1,10})", raw, re.I)
    if match and int(match.group(1)) <= 4294967295:
        value = int(match.group(1))
        return f"Second-{value}", value
    return ("missing" if not raw else "unrecognized"), None


def same_resource(href, path):
    if not href:
        return False
    try:
        parsed = urlsplit(href)
        if parsed.hostname and parsed.hostname.lower() != HOST:
            return False
        return unquote(parsed.path) == unquote(path)
    except ValueError:
        return False


@dataclass
class LockDetail:
    token: str | None
    scope: str
    kind: str
    depth: str
    owner: str
    timeout: str
    seconds: int | None
    root: str


def parse_active(node):
    out = []
    if node is None:
        return out
    for active in node.iter(DAV + "activelock"):
        owner = active.find("d:owner", NS)
        owner_text = "" if owner is None else "".join(owner.itertext()).strip()
        timeout, seconds = timeout_value(text_at(active, "d:timeout"))
        depth = text_at(active, "d:depth").lower()
        out.append(LockDetail(
            normalize_token(text_at(active, "d:locktoken/d:href")),
            known_tag(active, "d:lockscope", ("exclusive", "shared")),
            known_tag(active, "d:locktype", ("write",)),
            depth if depth in ("0", "infinity") else "missing/other",
            owner_text, timeout, seconds, text_at(active, "d:lockroot/d:href"),
        ))
    return out


def log_details(label, details, path, owners):
    log(f"{label}: {len(details)} activelock(s), "
        f"{sum(d.token is not None for d in details)} visible token(s)")
    for i, d in enumerate(details, 1):
        owner = next((name for name, uri in owners.items() if uri == d.owner), None)
        owner = owner or ("other" if d.owner else "missing")
        root = "match" if same_resource(d.root, path) else ("other" if d.root else "missing")
        log(f"  #{i} scope={d.scope} type={d.kind} depth={d.depth} "
            f"owner={owner} timeout={d.timeout} root={root} token_sha256={fingerprint(d.token)}")


def lock_body(owner):
    # owner is generated internally as a urn:uuid, not user input.
    return (f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>'
            f'<D:locktype><D:write/></D:locktype><D:owner><D:href>{owner}</D:href>'
            f'</D:owner></D:lockinfo>').encode("ascii")


@dataclass
class Response:
    status: int
    headers: dict
    body: bytes


def request(auth, method, path, body=None, headers=None):
    # Each call uses a separate verified HTTPS connection; no redirects or retries.
    conn = http.client.HTTPSConnection(HOST, timeout=20)
    try:
        conn.request(method, path, body=body, headers={
            "Authorization": auth,
            "User-Agent": "CredPivot-WebDAV-Lock-Probe/3",
            "Cache-Control": "no-cache",
            **(headers or {}),
        })
        r = conn.getresponse()
        data = r.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise Incomplete("response exceeded diagnostic size limit")
        return Response(r.status, {k.lower(): v for k, v in r.getheaders()}, data)
    finally:
        conn.close()


def prop_status(node):
    match = re.search(r"\b([1-5][0-9]{2})\b", text_at(node, "d:status"))
    return int(match.group(1)) if match else None


def propfind_details(response, path, label, owners):
    root = xml_root(response.body)
    details = []
    supported = []
    statuses = {"supportedlock": [], "lockdiscovery": []}
    if root is None:
        log(f"{label}: invalid or missing XML ({len(response.body)} bytes)")
        return details
    # Restrict property observations to the exact probe resource and 200 propstat.
    matches = [el for el in root.iter(DAV + "response")
               if same_resource(text_at(el, "d:href"), path)]
    log(f"{label}: matching DAV:response={len(matches)}")
    for item in matches:
        for ps in item.findall("d:propstat", NS):
            status = prop_status(ps)
            prop = ps.find("d:prop", NS)
            if prop is None:
                continue
            for name in statuses:
                el = prop.find(DAV + name)
                if el is None:
                    continue
                statuses[name].append(status)
                if status != 200:
                    continue
                if name == "supportedlock":
                    for entry in el.iter(DAV + "lockentry"):
                        supported.append((known_tag(entry, "d:lockscope", ("exclusive", "shared")),
                                          known_tag(entry, "d:locktype", ("write",))))
                else:
                    details.extend(parse_active(el))
    for key, value in statuses.items():
        log(f"{label} {key} propstat: {value if value else 'not returned'}")
    log(f"{label} supported locks: {supported if supported else 'not confirmed'}")
    log_details(f"{label} lockdiscovery", details, path, owners)
    return details


@dataclass
class Grant:
    status: int
    token: str | None
    start: float
    end: float
    detail: LockDetail | None

    def within_lease(self):
        return (self.detail is None or self.detail.seconds is None or
                time.monotonic() < self.start + self.detail.seconds)


class Round:
    def __init__(self, directory, auth, args):
        self.path = directory + f"credpivot-lock-probe-{uuid.uuid4().hex}.txt"
        self.auth = auth
        self.args = args
        self.owners = {role: f"urn:uuid:{uuid.uuid4()}" for role in ("A", "B")}
        self.bodies = {label: (self.path.rsplit('/', 1)[-1] + '\n' + label + '\n').encode('ascii')
                       for label in ("initial", "baseline-B", "B-no-token", "B-wrong-token",
                                     "A-before-B", "A-after-B", "B-own-token", "A-final",
                                     "A-stale-token", "B-valid", "B-expired-token", "A-reacquired")}
        self.expected = None
        self.owned = {}  # token -> credential role(s), only for this unique probe file
        self.attempted = set()
        self.created = False
        self.unsafe = False
        self.failures = []
        self.unknowns = []
        self.warnings = []
        self.expiry = "not tested"
        self.observations = {}

    def call(self, role, label, method, body=None, headers=None):
        mutation = method in ("PUT", "LOCK", "UNLOCK", "DELETE")
        try:
            r = request(self.auth[role], method, self.path, body, headers)
        except BaseException:
            # A timed-out or interrupted mutation may still be processed remotely.
            # Do not race it by automatically deleting the resource.
            if mutation:
                self.unsafe = True
            raise
        log(f"{role} {label} {method} HTTP {r.status}")
        return r

    def fail(self, message):
        self.failures.append(message)
        log(f"FAIL: {message}")

    def unknown(self, message):
        self.unknowns.append(message)
        log(f"INCONCLUSIVE: {message}")

    def warn(self, message):
        self.warnings.append(message)
        log(f"NOTE: {message}")

    def remember(self, role, token):
        if token:
            self.owned.setdefault(token, set()).add(role)

    def discover(self, role, label):
        r = self.call(role, label, "PROPFIND", PROPS,
                      {"Depth": "0", "Content-Type": "application/xml; charset=utf-8"})
        if r.status not in (200, 207):
            log(f"{role} {label}: property discovery unavailable")
            return []
        return propfind_details(r, self.path, f"{role} {label}", self.owners)

    def verify(self, role, label, expected):
        r = self.call(role, label, "GET")
        if r.status != 200:
            raise Incomplete(f"GET verification returned HTTP {r.status}")
        observed = next((key for key, data in self.bodies.items() if data == r.body), None)
        log(f"  content={observed or 'unexpected'} expected={expected}")
        if observed is None:
            self.fail("probe content was replaced by an unexpected value")
            raise Incomplete("refusing further writes to unexpected content")
        self.expected = observed
        if expected is not None and observed != expected:
            self.fail(f"content mismatch: expected {expected}, got {observed}")
        return observed

    def write(self, role, label, payload, token=None, should_succeed=True, grant=None):
        if grant is not None:
            self.lease_check(grant, label)
        before = self.expected
        headers = {"Content-Type": "text/plain; charset=utf-8"}
        if token:
            headers["If"] = f"({token})"
        r = self.call(role, label, "PUT", self.bodies[payload], headers)
        expected = payload if should_succeed else before
        observed = self.verify("A", f"readback of {label}", None)
        if grant is not None:
            self.lease_check(grant, label)
        if should_succeed:
            if r.status in SUCCESS and observed == payload:
                return True
            if r.status in CONFLICT or (r.status in SUCCESS and observed != payload):
                self.fail(f"{label}: authorized write failed or incorrect readback")
            else:
                self.unknown(f"{label}: HTTP {r.status}; authorized write not confirmed")
            return False
        if r.status in SUCCESS or observed != expected:
            self.fail(f"{label}: write was accepted or changed the file")
            return False
        if r.status not in CONFLICT:
            self.unknown(f"{label}: HTTP {r.status} does not establish a lock rejection")
            return False
        return True

    def acquire(self, role, label, refresh=None):
        headers = {"Timeout": f"Second-{self.args.lock_timeout}"}
        if refresh is None:
            headers.update({"Depth": "0", "Content-Type": "application/xml; charset=utf-8"})
            body = lock_body(self.owners[role])
        else:
            headers["If"] = f"({refresh})"
            body = None
        self.attempted.add(role)
        start = time.monotonic()
        r = self.call(role, label, "LOCK", body, headers)
        end = time.monotonic()
        root = xml_root(r.body)
        details = parse_active(root)
        raw = r.headers.get("lock-token")
        header = normalize_token(raw)
        log(f"  Lock-Token header={'present' if header else ('invalid' if raw else 'missing')} "
            f"sha256={fingerprint(header)}; XML={'parsed' if root is not None else 'missing/invalid'}")
        log_details(f"{role} {label} XML", details, self.path, self.owners)
        if r.status not in SUCCESS:
            return Grant(r.status, None, start, end, None)
        tokens = {d.token for d in details if d.token}
        if header:
            self.remember(role, header)
        for d in details:
            if d.owner == self.owners[role] and d.token:
                self.remember(role, d.token)
        token = header
        if not token and len(tokens) == 1:
            token = next(iter(tokens))
            self.remember(role, token)
            self.warn(f"{role}: using token from LOCK XML, not response header")
        elif not token and len(tokens) > 1:
            self.unknown(f"{role}: multiple tokens in LOCK reply without a header")
        if header and tokens and header not in tokens:
            self.unknown(f"{role}: header and XML token mismatch")
        detail = next((d for d in details if token and d.token == token), None)
        if detail is None and len(details) == 1 and not details[0].token:
            detail = details[0]
        # If the LOCK result omitted metadata, use only an exact known token or
        # an unambiguously matching owner to recover it (never grab another lock).
        if not token or detail is None or detail.timeout == "missing":
            discovered = self.discover(role, f"{label} fallback")
            matches = [d for d in discovered if d.token and (
                d.token == token if token else d.owner == self.owners[role])]
            if len(matches) == 1:
                d = matches[0]
                if token is None:
                    token = d.token
                    self.remember(role, token)
                    self.warn(f"{role}: recovered token via matching owner in PROPFIND")
                if detail is None or detail.timeout == "missing":
                    detail = d
        if refresh is not None:
            # Refresh responses need not repeat the Lock-Token header. The old
            # token remains the identity; verify it through XML/discovery.
            if token != refresh:
                self.unknown(f"{role}: refresh did not confirm the original token")
        if token is None:
            self.unknown(f"{role}: LOCK success without recoverable token")
        if detail is None:
            self.unknown(f"{role}: granted lock scope/type not confirmed")
        else:
            if detail.scope == "shared":
                self.fail(f"{role}: requested exclusive but server granted shared lock")
            elif detail.scope != "exclusive" or detail.kind != "write":
                self.unknown(f"{role}: exclusive write grant not confirmed")
            if detail.depth != "0":
                self.unknown(f"{role}: granted Depth: 0 not confirmed")
            if detail.root and not same_resource(detail.root, self.path):
                self.unknown(f"{role}: lockroot does not match probe resource")
            if detail.seconds == 0:
                self.unknown(f"{role}: zero-length lease")
        if detail is None or detail.seconds is None:
            self.warn(f"{role}: finite lease not confirmed; expiry/concurrent validity may be uncertain")
        log(f"  selected token_sha256={fingerprint(token)}; request duration={end-start:.3f}s")
        return Grant(r.status, token, start, end, detail)

    def lease_check(self, grant, label):
        if not grant.within_lease():
            raise Incomplete(f"known lease elapsed during {label}; no simultaneous-lock conclusion")

    def unlock(self, role, token, label):
        r = self.call(role, label, "UNLOCK", headers={"Lock-Token": token})
        log(f"  token_sha256={fingerprint(token)}")
        if r.status in SUCCESS:
            self.owned.pop(token, None)
            return True
        return False

    def cleanup(self):
        if not self.created:
            return not self.unsafe
        if self.unsafe:
            log("Cleanup skipped: a mutation had an unknown result. Inspect the named temporary file.")
            return False
        try:
            # Recover only tokens explicitly identified by this round's unique owners.
            for role in self.attempted:
                for d in self.discover(role, "cleanup discovery"):
                    if d.token and d.owner == self.owners[role] and same_resource(d.root, self.path):
                        self.remember(role, d.token)
            for token, roles in list(self.owned.items()):
                for role in sorted(roles):
                    if self.unlock(role, token, "cleanup"):
                        break
            r = self.call("A", "cleanup ownership check", "GET")
            if r.status == 404:
                return self.call("B", "cleanup verification", "GET").status == 404
            if r.status != 200 or r.body not in self.bodies.values():
                log("Cleanup refused: probe file identity/content not confirmed.")
                return False
            self.call("A", "cleanup", "DELETE")
            a = self.call("A", "cleanup verification", "GET").status
            b = self.call("B", "cleanup verification", "GET").status
            return a == b == 404
        except (OSError, http.client.HTTPException, Incomplete):
            return False

    def run(self):
        log(f"Temporary file: {self.path.rsplit('/', 1)[-1]}")
        if self.call("A", "confirm unused path", "GET").status != 404:
            raise Incomplete("random path is not confirmed unused")
        if self.call("B", "confirm unused path", "GET").status != 404:
            raise Incomplete("B does not see the same unused path")
        self.created = True
        r = self.call("A", "create temporary file", "PUT", self.bodies["initial"],
                      {"Content-Type": "text/plain; charset=utf-8"})
        if r.status not in SUCCESS:
            raise Incomplete("could not create probe file")
        if self.verify("A", "initial content", "initial") != "initial":
            raise Incomplete("initial content not confirmed")
        if self.verify("B", "cross-credential visibility", "initial") != "initial":
            raise Incomplete("B cannot see A's content")
        # Establish that B can write in the absence of a lock. Otherwise a later
        # rejection may be an ACL issue rather than lock enforcement.
        baseline = self.call("B", "unlocked baseline", "PUT", self.bodies["baseline-B"],
                             {"Content-Type": "text/plain; charset=utf-8"})
        if baseline.status not in SUCCESS:
            raise Incomplete(f"B's unlocked baseline write was not confirmed: HTTP {baseline.status}")
        if self.verify("A", "B baseline readback", "baseline-B") != "baseline-B":
            raise Incomplete("A cannot verify B's unlocked write")
        for role in ("A", "B"):
            r = self.call(role, "capabilities", "OPTIONS")
            dav = r.headers.get("dav", "")
            classes = re.findall(r"(?:^|[,\s])([123])(?=$|[,\s])", dav)
            allow = r.headers.get("allow", "")
            methods = [m for m in ("LOCK", "UNLOCK", "PROPFIND", "PUT") if m in
                       {x.strip().upper() for x in allow.split(",")}]
            log(f"  DAV classes={classes}; Allow contains={methods}")
            self.discover(role, "before LOCK")
        a = self.acquire("A", "acquire exclusive")
        self.observations["A_LOCK"] = a.status
        if a.status not in SUCCESS:
            if a.status in (405, 501):
                self.fail("LOCK method rejected")
            else:
                self.unknown(f"A could not acquire lock: HTTP {a.status}")
            return
        if a.token is None:
            raise Incomplete("no token to test A's lock")
        time.sleep(self.args.settle_seconds)
        self.discover("A", "after A LOCK")
        self.discover("B", "after A LOCK")
        self.lease_check(a, "discovery")
        self.observations["B_no_token_rejected"] = self.write("B", "without token", "B-no-token", should_succeed=False, grant=a)
        self.lease_check(a, "no-token test")
        self.observations["B_wrong_token_rejected"] = self.write("B", "wrong token", "B-wrong-token",
                                                                    f"<urn:uuid:{uuid.uuid4()}>", False, grant=a)
        self.lease_check(a, "wrong-token test")
        self.observations["A_token_before_B"] = self.write("A", "valid token before B LOCK", "A-before-B", a.token, grant=a)
        self.lease_check(a, "A token test")
        b = self.acquire("B", "attempt LOCK while A holds it")
        self.observations["B_LOCK"] = b.status
        self.observations["tokens_equal"] = (a.token == b.token) if b.token else None
        log(f"Token comparison: A={fingerprint(a.token)} B={fingerprint(b.token)} equal={self.observations['tokens_equal']}")
        self.lease_check(a, "B LOCK attempt")
        if b.status in SUCCESS:
            # Do not abort here: distinguish token reuse, replacement, and two
            # tokens actually accepting writes on the same disposable resource.
            if a.detail and (a.detail.seconds is not None or a.detail.timeout == "Infinite"):
                self.fail("B LOCK returned success during A's reported exclusive lease")
            else:
                self.unknown("B LOCK returned success; A's lease duration was not established")
            self.discover("A", "after B LOCK success")
            self.discover("B", "after B LOCK success")
            av = self.write("A", "A token after B LOCK", "A-after-B", a.token, grant=a)
            self.observations["A_token_after_B"] = av
            if b.token:
                bv = self.write("B", "B own token", "B-own-token", b.token, grant=b)
                self.observations["B_own_token"] = bv
                if av and bv:
                    again = self.write("A", "A token again", "A-final", a.token, grant=a)
                    self.observations["A_token_again"] = again
                    if again:
                        self.fail("both credential roles accepted their LOCK-returned tokens; A/B/A writes succeeded")
            return
        if b.status not in CONFLICT:
            self.unknown(f"B LOCK rejection HTTP {b.status} is not a confirmed lock conflict")
            return
        if not self.write("A", "valid token after B rejection", "A-after-B", a.token, grant=a):
            return
        self.lease_check(a, "post-contention write")
        refreshed = self.acquire("A", "refresh original lock", refresh=a.token)
        if refreshed.status != 200 or refreshed.token != a.token:
            self.unknown("refresh did not verify the original lock")
        if not self.unlock("A", a.token, "release lock"):
            raise Incomplete("A UNLOCK not confirmed")
        b = self.acquire("B", "acquire after A release")
        if b.status not in SUCCESS or not b.token:
            self.unknown("B could not acquire usable lock after A released it")
            return
        if b.token == a.token:
            self.fail("new lock reused A's released token")
        self.write("A", "released A token while B holds lock", "A-stale-token", a.token, False, grant=b)
        self.lease_check(b, "released-token test")
        self.write("B", "valid new token", "B-valid", b.token, grant=b)
        self.lease_check(b, "B valid token")
        if self.args.skip_expiry:
            self.expiry = "skipped by option"
        elif not b.detail or b.detail.seconds is None:
            self.expiry = "not confirmed: no finite lease"
        else:
            # Wait until a full reported lease has elapsed since receiving LOCK.
            # (Conservative relative to unknown server start time.)
            delay = max(0.0, b.end + b.detail.seconds + 2 - time.monotonic())
            if delay > self.args.max_expiry_wait:
                self.expiry = "not confirmed: exceeds wait limit"
            else:
                log(f"Expiry: waiting {delay:.1f}s for reported lease to elapse")
                time.sleep(delay)
                rejected = self.write("B", "expired token", "B-expired-token", b.token, False)
                new = self.acquire("A", "acquire after B expiry")
                if new.status in SUCCESS and new.token and new.token != b.token:
                    self.owned.pop(b.token, None)
                    usable = self.write("A", "new token after expiry", "A-reacquired", new.token, grant=new)
                    released = self.unlock("A", new.token, "release after expiry")
                    self.expiry = "passed" if rejected and usable and released else "not passed"
                    if not released:
                        self.unknown("final UNLOCK not confirmed")
                    return
                self.expiry = "not passed"
                self.unknown("reacquisition after expiry not confirmed")
        if not self.unlock("B", b.token, "release B lock"):
            self.unknown("B UNLOCK not confirmed (possibly expired)")


def run_round(directory, auth, args):
    test = Round(directory, auth, args)
    try:
        test.run()
    except Incomplete as exc:
        test.unknown(str(exc))
    except (OSError, http.client.HTTPException) as exc:
        test.unknown(f"HTTPS request not confirmed ({type(exc).__name__})")
    finally:
        clean = test.cleanup()
        if not clean:
            log(f"CLEANUP NOT CONFIRMED: {test.path.rsplit('/', 1)[-1]}")
    log(f"Observations: {test.observations}")
    log(f"Expiry test: {test.expiry}")
    log(f"Cleanup: {'confirmed' if clean else 'not confirmed'}")
    if test.failures:
        result = "FAIL"
    elif test.unknowns or not clean:
        result = "INCONCLUSIVE"
    else:
        result = "PASS_CORE"
    log(f"Round result: {result}; failures={len(test.failures)} unknowns={len(test.unknowns)} notes={len(test.warnings)}")
    return result, clean, test.expiry


def basic(username, password):
    return "Basic " + base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")


def directory_path(value):
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or parsed.hostname != HOST or parsed.port not in (None, 443)
            or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment
            or not parsed.path.startswith("/dav/")):
        raise ValueError("expected a Nutstore HTTPS /dav/ directory without credentials, query or fragment")
    decoded = unquote(parsed.path)
    if any(seg in (".", "..") for seg in decoded.split("/")) or any(ord(c) < 32 for c in decoded):
        raise ValueError("unsafe path")
    return quote(decoded.rstrip("/"), safe="/") + "/"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", help="Existing disposable Nutstore HTTPS WebDAV test directory")
    parser.add_argument("--auth-mode", choices=("same", "separate", "both"), default="same",
                        help="same: one app password; separate: two; both: compare both (default: same)")
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=1,
                        help="Rounds PER mode, 1-10 (default: 1)")
    parser.add_argument("--lock-timeout", type=int, default=60, help="Requested lease in seconds (default: 60)")
    parser.add_argument("--settle-seconds", type=float, default=2.0, help="Delay after A LOCK (default: 2)")
    parser.add_argument("--max-expiry-wait", type=int, default=90, help="Maximum expiry wait per round (default: 90)")
    parser.add_argument("--skip-expiry", action="store_true", help="Compare core lock behavior without waiting for expiry")
    args = parser.parse_args()
    try:
        directory = directory_path(args.directory)
    except ValueError as exc:
        parser.error(str(exc))
    if not 1 <= args.lock_timeout <= 3600 or not 0 <= args.settle_seconds < args.lock_timeout or args.max_expiry_wait < 0:
        parser.error("invalid lock timeout, settle delay or maximum expiry wait")
    if not sys.stdin.isatty():
        parser.error("run in an interactive terminal; credentials must not be passed as arguments")
    username = input("Nutstore account email: ").strip()
    p1 = getpass.getpass("App password A: ")
    if not username or ":" in username or not p1:
        parser.error("account and app password required")
    auth1 = basic(username, p1)
    auth2 = None
    if args.auth_mode in ("separate", "both"):
        p2 = getpass.getpass("App password B (different, SAME account): ")
        if not p2 or p2 == p1:
            parser.error("B must be a different app password for the same account")
        auth2 = basic(username, p2)
        del p2
    del p1, username
    modes = ("same", "separate") if args.auth_mode == "both" else (args.auth_mode,)
    results = []
    stop = False
    for mode in modes:
        for i in range(args.rounds):
            log(f"\n========== {mode.upper()} ROUND {i+1}/{args.rounds} ==========")
            # Alternate which app password is A in separate mode.
            pair = (auth1, auth1) if mode == "same" else ((auth1, auth2) if i % 2 == 0 else (auth2, auth1))
            if mode == "separate":
                log(f"Credential assignment: A={'1' if i%2==0 else '2'}, B={'2' if i%2==0 else '1'}")
            result, clean, expiry = run_round(directory, dict(zip(("A", "B"), pair)), args)
            results.append((mode, i+1, result, clean, expiry))
            if not clean:
                log("Stopping all remaining rounds because cleanup is unconfirmed.")
                stop = True
                break
        if stop:
            break
    log("\n========== SUMMARY ==========")
    for mode in modes:
        subset = [x for x in results if x[0] == mode]
        counts = {k: sum(x[2] == k for x in subset) for k in ("PASS_CORE", "FAIL", "INCONCLUSIVE")}
        log(f"{mode}: {len(subset)}/{args.rounds} rounds; {counts}")
        for _, i, result, clean, expiry in subset:
            log(f"  round {i}: {result}, cleanup={'OK' if clean else 'UNKNOWN'}, expiry={expiry}")
    log("PASS_CORE is an observed core behavior pass, not a service-wide guarantee.")
    if any(x[2] == "FAIL" for x in results):
        return 1
    if stop or len(results) != len(modes) * args.rounds or any(x[2] != "PASS_CORE" for x in results):
        return 2
    if not args.skip_expiry and any(x[4] != "passed" for x in results):
        log("Core tests passed; expiry behavior was not fully confirmed.")
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log("Interrupted. Check the last named probe file if cleanup was not confirmed.")
        sys.exit(130)
