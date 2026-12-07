#!/usr/bin/env python3
"""Probe Nutstore's DAV If header on one disposable file using the Debug connection."""

import argparse
import base64
import getpass
import http.client
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit


def debug_connection(prompt_password):
    settings_path = Path.home() / ".credpivot-debug" / "settings.json"
    settings = json.loads(settings_path.read_text())["webdav"]
    root = urlsplit(settings["root"])
    if (root.scheme, root.hostname, root.port or 443) != ("https", "dav.jianguoyun.com", 443):
        raise ValueError("Debug WebDAV is not configured for Nutstore HTTPS")
    if root.username or root.password or root.query or root.fragment:
        raise ValueError("Unexpected components in the Debug WebDAV URL")
    if prompt_password:
        if not sys.stdin.isatty():
            raise ValueError("--prompt-password requires an interactive terminal")
        password = getpass.getpass("Nutstore WebDAV app password: ")
    else:
        item = subprocess.run(
            ["/usr/bin/security", "find-generic-password", "-s", "io.credpivot.webdav.debug",
             "-a", settings["location"], "-w"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
        )
        if item.returncode != 0:
            raise ValueError(f"Debug WebDAV Keychain lookup failed ({item.returncode}); use --prompt-password")
        password = item.stdout.decode("utf-8").removesuffix("\n")
    if not password:
        raise ValueError("WebDAV app password is empty")
    credentials = f"{settings['username']}:{password}".encode("utf-8")
    return root, "Basic " + base64.b64encode(credentials).decode("ascii")


def probe(root, authorization):
    stamp = time.time_ns() // 1_000_000
    directory = root.path.rstrip("/") + "/"
    source = directory + f"credpivot_{stamp}_{uuid.uuid4()}.ovb"
    destination = directory + f"credpivot_{stamp}_{uuid.uuid4()}.ovb"
    content = f"CredPivot temporary condition probe {uuid.uuid4()}".encode("ascii")
    wrong_etag = f'"credpivot-invalid-{uuid.uuid4()}"'
    origin = f"https://{root.hostname}"

    def request(stage, method, path, headers=None, body=None):
        connection = http.client.HTTPSConnection(root.hostname, timeout=15)
        try:
            connection.request(method, path, body, {
                "Authorization": authorization,
                "User-Agent": "CredPivot/1",
                "Content-Type": "application/octet-stream",
                "Cache-Control": "no-cache",
                **(headers or {}),
            })
            response = connection.getresponse()
            print(f"{stage}: {response.status}", flush=True)
            return response.status, response.getheader("ETag"), response.read(1025)
        finally:
            connection.close()

    def tag_from(reply):
        status, etag, data = reply
        if status != 200 or data != content or not etag or etag.upper().startswith("W/"):
            raise ValueError("The temporary file or its strong ETag could not be verified")
        return etag if etag.startswith('"') else f'"{etag}"'

    if (request("source_before", "GET", source)[0] != 404 or
            request("destination_before", "GET", destination)[0] != 404):
        raise ValueError("The temporary paths were not both empty")

    cleanup_failed = False
    try:
        if request("create", "PUT", source, body=content)[0] not in (200, 201, 204):
            raise ValueError("Could not create the temporary file")
        etag = tag_from(request("source_created", "GET", source))
        move_headers = {"Destination": origin + destination, "Overwrite": "F"}
        move_condition = f"<{origin + source}>"
        wrong = request("move_wrong_etag", "MOVE", source,
                        {**move_headers, "If": f"{move_condition} ([{wrong_etag}])"})[0]
        source_after = request("source_after_wrong_move", "GET", source)
        destination_after = request("destination_after_wrong_move", "GET", destination)
        if source_after[0] == 404 and destination_after[2] == content:
            print("MOVE result: moved despite the incorrect source ETag", flush=True)
            current, etag = destination, tag_from(destination_after)
        elif destination_after[0] == 404 and tag_from(source_after) == etag:
            correct = request("move_correct_etag", "MOVE", source,
                              {**move_headers, "If": f"{move_condition} ([{etag}])"})[0]
            source_after = request("source_after_correct_move", "GET", source)
            destination_after = request("destination_after_correct_move", "GET", destination)
            if source_after[0] == 404 and destination_after[2] == content:
                print(f"MOVE result: wrong ETag rejected ({wrong}), correct ETag moved ({correct})", flush=True)
                current, etag = destination, tag_from(destination_after)
            elif destination_after[0] == 404 and tag_from(source_after) == etag:
                print("MOVE result: conditional MOVE could not move the temporary file", flush=True)
                current = source
            else:
                raise ValueError("The temporary paths changed unexpectedly during correct-ETag MOVE")
        else:
            raise ValueError("The temporary paths changed unexpectedly during wrong-ETag MOVE")

        wrong = request("delete_wrong_etag", "DELETE", current, {"If": f"([{wrong_etag}])"})[0]
        after_delete = request("file_after_wrong_delete", "GET", current)
        if after_delete[0] == 404:
            print(f"DELETE result: file disappeared with the wrong ETag ({wrong})", flush=True)
        elif tag_from(after_delete) == etag:
            correct = request("delete_correct_etag", "DELETE", current, {"If": f"([{etag}])"})[0]
            after_delete = request("file_after_correct_delete", "GET", current)
            if (wrong, correct) in ((412, 200), (412, 204)) and after_delete[0] == 404:
                print("DELETE result: wrong ETag rejected, correct ETag deleted", flush=True)
            else:
                print(f"DELETE result: conditional-delete check failed ({wrong}, {correct}, {after_delete[0]})", flush=True)
        else:
            raise ValueError("The temporary file changed unexpectedly during wrong-ETag DELETE")
    finally:
        for path in (source, destination):
            try:
                status, _, data = request("cleanup_read", "GET", path)
                if status == 404:
                    continue
                if status == 200 and data == content:
                    request("cleanup_delete", "DELETE", path)
                    if request("cleanup_verify", "GET", path)[0] == 404:
                        continue
            except (OSError, http.client.HTTPException):
                pass
            cleanup_failed = True
            print(f"Temporary path not confirmed removed: {path.rsplit('/', 1)[1]}", file=sys.stderr)
    if cleanup_failed:
        raise ValueError("Temporary file cleanup could not be confirmed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prompt-password", action="store_true", help="read the app password without echo")
    args = parser.parse_args()
    try:
        probe(*debug_connection(args.prompt_password))
    except (OSError, http.client.HTTPException, subprocess.TimeoutExpired, KeyError) as error:
        sys.exit(f"Probe could not complete: {type(error).__name__}")
    except ValueError as error:
        sys.exit(f"Probe could not complete: {error}")
