#!/usr/bin/env python3
"""Check whether two MOVE requests can both claim an empty Nutstore path."""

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


class ProbeIncomplete(Exception):
    pass


def request(authorization, method, path, *, body=None, headers=None, connection=None):
    transport = closing(http.client.HTTPSConnection(HOST, timeout=15)) if connection is None else nullcontext(connection)
    with transport as client:
        client.request(method, path, body, {
            "Authorization": authorization,
            "User-Agent": "CredPivot-WebDAV-Move-Probe/1",
            "Cache-Control": "no-cache",
            **(headers or {}),
        })
        response = client.getresponse()
        data = response.read(8193)
        if len(data) > 8192:
            raise ProbeIncomplete("响应超过探测文件的大小限制。")
        return response.status, data


def run_round(directory, authorization):
    prefix = f"credpivot-move-probe-{uuid.uuid4().hex}"
    names = [f"{prefix}-{role}.txt" for role in ("a", "b", "target")]
    paths = [directory + name for name in names]
    sources, target = paths[:2], paths[2]
    payloads = [f"{prefix}\nsource {role}\n".encode("ascii") for role in ("A", "B")]
    barrier = threading.Barrier(2, timeout=20)
    creation_attempted = False
    moves_in_flight = False
    verdict = 2
    cleanup_ok = True

    def readback(path):
        status, data = request(authorization, "GET", path)
        label = "A" if data == payloads[0] else "B" if data == payloads[1] else "其他内容"
        if status == 200:
            print(f"{path.rsplit('/', 1)[-1]} GET {status}，内容 {label}", flush=True)
        else:
            print(f"{path.rsplit('/', 1)[-1]} GET {status}", flush=True)
        return status, data

    def move(source):
        connection = http.client.HTTPSConnection(HOST, timeout=15)
        try:
            # TCP/TLS 握手完成后再同时放行，减少建连时间造成的先后差异。
            connection.connect()
            barrier.wait()
            started = time.monotonic_ns()
            status, _ = request(authorization, "MOVE", source, connection=connection, headers={
                "Destination": f"https://{HOST}{target}", "Overwrite": "F",
            })
            return status, started, time.monotonic_ns()
        except (OSError, http.client.HTTPException, threading.BrokenBarrierError, ProbeIncomplete):
            barrier.abort()
            raise
        finally:
            connection.close()

    try:
        print(f"临时文件前缀 {prefix}", flush=True)
        for path in paths:
            if request(authorization, "GET", path)[0] != 404:
                raise ProbeIncomplete("三个临时路径必须均返回 404。")

        creation_attempted = True
        for path, payload in zip(sources, payloads):
            status, _ = request(authorization, "PUT", path, body=payload,
                                headers={"Content-Type": "text/plain; charset=utf-8"})
            if status not in WRITE_SUCCESS or request(authorization, "GET", path) != (200, payload):
                raise ProbeIncomplete(f"无法确认源文件创建成功，PUT HTTP {status}。")
        if request(authorization, "GET", target)[0] != 404:
            raise ProbeIncomplete("发送 MOVE 前目标路径不为空。")

        moves_in_flight = True
        with ThreadPoolExecutor(max_workers=2) as executor:
            jobs = [executor.submit(move, source) for source in sources]
            results = []
            for role, job in zip(("A", "B"), jobs):
                try:
                    result = job.result()
                    print(f"MOVE {role} HTTP {result[0]}", flush=True)
                    results.append(result)
                except (OSError, http.client.HTTPException, threading.BrokenBarrierError, ProbeIncomplete) as exc:
                    print(f"MOVE {role} 响应未确认（{type(exc).__name__}）", flush=True)
        if len(results) != 2:
            raise ProbeIncomplete("无法确认两条 MOVE 均已处理完毕。")
        moves_in_flight = False

        statuses = [result[0] for result in results]
        double_success = all(status in WRITE_SUCCESS for status in statuses)
        if double_success:
            verdict = 1
            print("未通过。两条 MOVE 都被报告为成功。")

        source_state = [readback(path) for path in sources]
        target_state = readback(target)
        overlap = max(result[1] for result in results) < min(result[2] for result in results)
        gap_ms = abs(results[0][1] - results[1][1]) / 1_000_000
        print(f"客户端发起间隔 {gap_ms:.2f} ms，等待响应区间{'重叠' if overlap else '不重叠'}。")

        if double_success:
            return verdict
        elif not overlap:
            raise ProbeIncomplete("这轮客户端请求区间未重叠，无法据此判断并发互斥。")
        elif statuses.count(201) != 1 or not any(status in (409, 412) for status in statuses):
            raise ProbeIncomplete("未观察到一条 201 和一条 409 或 412 的组合。")
        else:
            winner = statuses.index(201)
            loser = 1 - winner
            if any(status not in (200, 404) for status, _ in [*source_state, target_state]):
                raise ProbeIncomplete("读回请求出现其他 HTTP 状态，无法确认移动结果。")
            if (target_state == (200, payloads[winner]) and source_state[winner][0] == 404
                    and source_state[loser] == (200, payloads[loser])):
                verdict = 0
                print(f"本轮通过。{'AB'[winner]} 获胜，目标内容正确，失败方源文件保持原样。")
            else:
                verdict = 1
                print("未通过。目标内容或两份源文件的回读状态与单赢家预期不符。")
    except (OSError, http.client.HTTPException, ProbeIncomplete) as exc:
        reason = str(exc) if isinstance(exc, ProbeIncomplete) else type(exc).__name__
        print(f"未确认。{reason}", file=sys.stderr)
    finally:
        if moves_in_flight:
            print(f"有 MOVE 响应未确认，已保留本轮临时文件供检查。前缀 {prefix}。", file=sys.stderr)
        elif creation_attempted:
            for path in paths:
                try:
                    status, data = request(authorization, "GET", path)
                    if status == 404:
                        continue
                    if status == 200 and data in payloads:
                        request(authorization, "DELETE", path)
                        if request(authorization, "GET", path)[0] == 404:
                            continue
                except (OSError, http.client.HTTPException, ProbeIncomplete):
                    pass
                cleanup_ok = False
                print(f"临时文件清理未确认。{path.rsplit('/', 1)[-1]}", file=sys.stderr)
    return 2 if verdict == 0 and not cleanup_ok else verdict


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", help="已存在的坚果云 WebDAV 目录 HTTPS URL")
    parser.add_argument("--rounds", type=int, default=1, choices=range(1, 11), help="轮数，默认 1")
    args = parser.parse_args()
    try:
        url = urlsplit(args.directory)
        if (url.scheme != "https" or url.hostname != HOST or url.port not in (None, 443)
                or url.username is not None or url.query or url.fragment or not url.path.startswith("/dav/")):
            parser.error("请填写 https://dav.jianguoyun.com/dav/ 下的目录 URL，且不要在 URL 中放凭据。")
    except ValueError:
        parser.error("目录 URL 无效。")
    if not sys.stdin.isatty():
        parser.error("请在终端交互输入 WebDAV 应用密码。")
    username = input("坚果云账号邮箱: ").strip()
    password = getpass.getpass("WebDAV 应用密码: ")
    if not username or ":" in username or not password:
        parser.error("请填写账号邮箱和 WebDAV 应用密码。")
    authorization = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    del password
    directory = quote(url.path.rstrip("/"), safe="/%") + "/"
    try:
        for index in range(args.rounds):
            print(f"第 {index + 1}/{args.rounds} 轮", flush=True)
            code = run_round(directory, authorization)
            if code != 0:
                return code
    except KeyboardInterrupt:
        return 130
    print(f"{args.rounds} 轮均通过。结果只覆盖本次观测到的请求。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
