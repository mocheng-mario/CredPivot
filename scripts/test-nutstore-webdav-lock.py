#!/usr/bin/env python3
"""Check exclusive WebDAV write locking on one disposable Nutstore file."""

import argparse
import base64
import getpass
import http.client
import re
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from urllib.parse import quote, urlsplit


HOST = "dav.jianguoyun.com"
LOCK_INFO = b'''<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
</D:lockinfo>'''
NAMESPACES = {"d": "DAV:"}
SUCCESS = (200, 201, 204)
LOCK_REJECTED = (412, 423)


class ProbeResult(Exception):
    def __init__(self, message, exit_code=2):
        super().__init__(message)
        self.exit_code = exit_code


def read_timeout(body, token):
    try:
        document = ET.fromstring(body)
    except ET.ParseError:
        return None
    for lock in document.findall(".//d:activelock", NAMESPACES):
        href = lock.findtext("d:locktoken/d:href", "", NAMESPACES).strip()
        if href != token[1:-1]:
            continue
        timeout = lock.findtext("d:timeout", "", NAMESPACES).strip()
        match = re.fullmatch(r"Second-([1-9][0-9]{0,8})", timeout, re.IGNORECASE)
        return int(match[1]) if match else None
    return None


def probe(directory, authorization, expiry_wait):
    filename = f"credpivot-lock-probe-{uuid.uuid4().hex}.txt"
    path = directory + filename
    bodies = {label: f"{filename}\n{label}\n".encode("ascii") for label in (
        "initial", "valid-token", "no-token", "wrong-token", "expired-token",
    )}
    tokens = set()
    creation_attempted = False
    cleanup_ok = True

    def request(step, method, headers=None, body=None):
        # A and B share the account but issue separate HTTPS requests, as two devices would.
        connection = http.client.HTTPSConnection(HOST, timeout=15)
        try:
            connection.request(method, path, body, {
                "Authorization": authorization,
                "User-Agent": "CredPivot-WebDAV-Lock-Probe/1",
                "Cache-Control": "no-cache",
                **(headers or {}),
            })
            response = connection.getresponse()
            print(f"{step} HTTP {response.status}", flush=True)
            content = response.read(65537)
            if len(content) > 65536:
                raise ProbeResult(f"{step} 的响应超过大小限制。")
            return response.status, response.getheader("Lock-Token"), content
        finally:
            connection.close()

    def lock(step):
        status, token, body = request(step, "LOCK", {
            "Depth": "0", "Timeout": "Second-30", "Content-Type": "application/xml; charset=utf-8",
        }, LOCK_INFO)
        if status in SUCCESS:
            if token is None or not re.fullmatch(r"<[\x21-\x3b\x3d\x3f-\x7e]{1,512}>", token):
                raise ProbeResult(f"{step} 返回成功，但没有可用的 Lock-Token。")
            tokens.add(token)
        return status, token, body

    def acquire(step):
        status, token, body = lock(step)
        if status in (405, 501):
            raise ProbeResult(f"服务端拒绝 LOCK 方法，HTTP {status}。", 1)
        if status not in SUCCESS:
            raise ProbeResult(f"{step} 未取得排他锁，HTTP {status}。")
        return token, body

    def unlock(step, token):
        status, _, _ = request(step, "UNLOCK", {"Lock-Token": token})
        if status in SUCCESS:
            tokens.discard(token)
        return status

    def check_body(step, expected):
        status, _, body = request(step, "GET")
        if status != 200:
            raise ProbeResult(f"{step} 无法读回临时文件，HTTP {status}。")
        if body != bodies[expected]:
            raise ProbeResult(f"{step} 读回内容与预期不符。", 1)

    def check_lease(step, deadline):
        if deadline is not None and time.monotonic() >= deadline:
            raise ProbeResult(f"{step} 未能在确认的租期内完成。")

    def rejected_put(step, label, expected, token=None, deadline=None):
        headers = {"If": f"({token})"} if token else None
        status, _, _ = request(step, "PUT", headers, bodies[label])
        check_lease(step, deadline)
        check_body(f"{step} 后回读", expected)
        if status in SUCCESS:
            raise ProbeResult(f"{step} 被报告为成功，锁检查未通过。", 1)
        if status not in LOCK_REJECTED:
            raise ProbeResult(f"{step} 返回 HTTP {status}，无法确认是否因锁被拒绝。")

    print(f"临时文件 {filename}", flush=True)
    try:
        if request("确认临时路径未占用", "GET")[0] != 404:
            raise ProbeResult("无法确认随机临时路径为空，未创建文件。")
        creation_attempted = True
        if request("建立临时文件", "PUT", body=bodies["initial"])[0] not in SUCCESS:
            raise ProbeResult("无法创建临时文件，请核对目录和写入权限。")
        check_body("确认初始内容", "initial")

        started = time.monotonic()
        token_a, body = acquire("A 取得排他锁")
        granted = read_timeout(body, token_a)
        deadline = started + granted if granted is not None else None
        status, _, _ = lock("A 持锁时 B 尝试加锁")
        check_lease("B 尝试加锁", deadline)
        if status in SUCCESS:
            raise ProbeResult("A 持锁时 B 也取得了锁，排他检查失败。", 1)
        if status not in LOCK_REJECTED:
            raise ProbeResult(f"B 返回 HTTP {status}，无法确认排他条件。")

        rejected_put("B 无令牌写入", "no-token", "initial", deadline=deadline)
        rejected_put("B 错误令牌写入", "wrong-token", "initial", f"<urn:uuid:{uuid.uuid4()}>", deadline)
        status, _, _ = request("A 持有效令牌写入", "PUT", {"If": f"({token_a})"}, bodies["valid-token"])
        check_lease("A 持有效令牌写入", deadline)
        if status not in SUCCESS:
            raise ProbeResult("持有效令牌的写入被拒绝。", 1 if status in LOCK_REJECTED else 2)
        check_body("确认有效令牌写入的内容", "valid-token")
        print("排他加锁和写入令牌校验通过。", flush=True)

        status, _, body = request("A 续期", "LOCK", {"If": f"({token_a})", "Timeout": "Second-30"})
        if status != 200:
            raise ProbeResult("排他和令牌校验已通过，续期未确认。")
        try:
            refreshed = ET.fromstring(body)
        except ET.ParseError:
            raise ProbeResult("续期返回成功，但无法解析锁状态。") from None
        if not any(href.text and href.text.strip() == token_a[1:-1]
                   for href in refreshed.findall(".//d:locktoken/d:href", NAMESPACES)):
            raise ProbeResult("续期返回成功，但锁状态中没有原令牌。")
        if unlock("A 释放锁", token_a) not in SUCCESS:
            raise ProbeResult("无法确认 A 已释放锁。")
        token_b, body = acquire("A 释放后 B 取得锁")

        granted = read_timeout(body, token_b)
        if granted is None or granted + 2 > expiry_wait:
            raise ProbeResult("排他锁、令牌校验、续期和解锁已确认。服务端未返回可在等待上限内核验的有限租期，过期行为未确认。")
        print(f"等待 {granted + 2} 秒核对过期行为。", flush=True)
        time.sleep(granted + 2)
        rejected_put("B 使用过期令牌写入", "expired-token", "valid-token", token_b)
        token_a, _ = acquire("B 租期结束后 A 重新取得锁")
        tokens.discard(token_b)
        if unlock("A 释放最后一把锁", token_a) not in SUCCESS:
            raise ProbeResult("无法确认最后一把锁已释放。")
    finally:
        for token in list(tokens):
            try:
                if unlock("清理本脚本取得的锁", token) not in (200, 204, 404, 409, 412):
                    cleanup_ok = False
            except (OSError, http.client.HTTPException, ProbeResult):
                cleanup_ok = False
        if creation_attempted:
            try:
                status, _, body = request("清理前核对临时文件", "GET")
                if status == 200 and body in bodies.values():
                    request("移除本脚本的临时文件", "DELETE")
                    cleanup_ok &= request("确认临时文件已移除", "GET")[0] == 404
                elif status != 404:
                    cleanup_ok = False
            except (OSError, http.client.HTTPException, ProbeResult):
                cleanup_ok = False
        if not cleanup_ok:
            print(f"临时资源清理未确认，请检查 {filename}。", file=sys.stderr)
    print("通过。排他锁、写入令牌、续期、释放和租期结束后的行为均已核验。")
    return 0 if cleanup_ok else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", help="已存在的坚果云 WebDAV 目录 HTTPS URL")
    parser.add_argument("--max-expiry-wait", type=int, default=90, help="等待租期结束的上限（秒，默认 90）")
    args = parser.parse_args()
    try:
        url = urlsplit(args.directory)
        if (url.scheme != "https" or url.hostname != HOST or url.port not in (None, 443)
                or url.username is not None or url.query or url.fragment or not url.path.startswith("/dav/")):
            parser.error("请填写 https://dav.jianguoyun.com/dav/ 下的目录 URL，且不要在 URL 中放凭据。")
    except ValueError:
        parser.error("目录 URL 无效。")
    if args.max_expiry_wait < 0 or not sys.stdin.isatty():
        parser.error("请在终端交互输入应用密码，且等待上限不能为负数。")
    username = input("坚果云账号邮箱: ").strip()
    password = getpass.getpass("WebDAV 应用密码: ")
    if not username or ":" in username or not password:
        parser.error("请填写账号邮箱和 WebDAV 应用密码。")
    authorization = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    del password
    try:
        directory = quote(url.path.rstrip("/"), safe="/%") + "/"
        return probe(directory, authorization, args.max_expiry_wait)
    except ProbeResult as exc:
        label = "未通过" if exc.exit_code == 1 else "未确认"
        print(f"{label}。{exc}", file=sys.stderr)
        return exc.exit_code
    except (OSError, http.client.HTTPException) as exc:
        print(f"未确认。HTTPS 通信未完成（{type(exc).__name__}）。", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
