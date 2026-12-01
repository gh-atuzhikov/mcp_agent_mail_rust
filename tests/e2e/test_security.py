#!/usr/bin/env python3
"""Real-process security probes with synthetic data in retained .slop fixtures.

Run only against explicitly selected locally built binaries. This is transport
evidence, not a browser-engine, TLS-proxy or hostile-filesystem qualification.
"""

import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import selectors
import socket
import subprocess
import time


def require(condition, message):
    if not condition:
        raise AssertionError(message)


@contextlib.contextmanager
def child(command, env, cwd, log):
    with log.open("w") as stderr:
        process = subprocess.Popen(
            command, env=env, cwd=cwd, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=stderr,
        )
        try:
            yield process
        finally:
            if process.stdin and not process.stdin.closed:
                process.stdin.close()
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=15)


class Stdio:
    def __init__(self, process):
        self.process = process
        self.request_id = 0
        self.pending = b""

    def rpc(self, method, params):
        self.request_id += 1
        request = {"jsonrpc": "2.0", "id": self.request_id,
                   "method": method, "params": params}
        self.process.stdin.write(json.dumps(request).encode() + b"\n")
        self.process.stdin.flush()
        deadline = time.monotonic() + 30
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                while b"\n" in self.pending:
                    line, self.pending = self.pending.split(b"\n", 1)
                    response = json.loads(line)
                    if response.get("id") == self.request_id:
                        if method == "initialize" and "result" in response:
                            self.process.stdin.write(json.dumps({
                                "jsonrpc": "2.0", "method": "notifications/initialized",
                            }).encode() + b"\n")
                            self.process.stdin.flush()
                        return response
                require(selector.select(max(0, deadline - time.monotonic())),
                        f"stdio timeout: {method}")
                chunk = os.read(self.process.stdout.fileno(), 65536)
                require(chunk, f"stdio exited: {method}")
                self.pending += chunk
        raise AssertionError(f"stdio timeout: {method}")


def tool(rpc, name, arguments, success=True, error_type=None):
    response = rpc("tools/call", {"name": name, "arguments": arguments})
    result = response.get("result", {})
    failed = "error" in response or result.get("isError", False)
    require(failed != success, f"unexpected {name} outcome: {response}")
    if not success:
        if error_type:
            require(error_type in json.dumps(response),
                    f"{name} failed for an unexpected reason: {response}")
        return response
    text = result["content"][0]["text"]
    return json.loads(text)


def initialize(rpc):
    response = rpc("initialize", {
        "protocolVersion": "2024-11-05", "capabilities": {},
        "clientInfo": {"name": "isolated-security-probe", "version": "1"},
    })
    require("result" in response, f"initialize failed: {response}")


def run(args):
    root = Path.cwd().resolve()
    work = root / ".slop" / "security-e2e" / secrets.token_hex(8)
    work.mkdir(parents=True, mode=0o700)
    project = work / "approved-project"
    outside = work / "unapproved-project"
    home = work / "home"
    for directory in (project, outside, home):
        directory.mkdir(mode=0o700)
    # Avoid ambient operator/project configuration. Preserve only tool lookup
    # and platform runtime essentials; all mailbox authority is fixture-local.
    env = {key: value for key, value in os.environ.items()
           if key in ("PATH", "SYSTEMROOT", "WINDIR", "DYLD_LIBRARY_PATH")}
    env.update({
        "HOME": str(home), "XDG_CONFIG_HOME": str(home / "config"),
        "DATABASE_URL": f"sqlite://{work / 'mail.sqlite3'}",
        "STORAGE_ROOT": str(work / "archive"),
        "PROJECT_ALLOWED_ROOTS": str(project),
        "AM_ALLOW_EPHEMERAL_PROJECT_ROOTS": "1",
        "MESSAGING_SESSION_IDENTITY": "true",
        "MESSAGING_FAIL_CLOSED_SEND_PROFILE": "true",
        "HTTP_RBAC_ENABLED": "true", "HTTP_JWT_ENABLED": "false",
        "HTTP_ALLOW_LOCALHOST_UNAUTHENTICATED": "false",
        "HTTP_RATE_LIMIT_ENABLED": "false", "RUST_LOG": "error",
    })
    am = str(Path(args.am_binary).resolve())
    binary = str(Path(args.binary).resolve())
    identity = {"project_key": str(project), "program": "security-test",
                "model": "synthetic", "name": "BlueLake",
                "return_registration_token": True}
    checks = []
    with child([am, "serve-stdio"], env, work, work / "stdio-first.log") as process:
        rpc = Stdio(process).rpc
        initialize(rpc)
        tool(rpc, "ensure_project", {"human_key": str(outside)}, success=False,
             error_type="PROJECT_ACCESS_DENIED")
        tool(rpc, "ensure_project", {"human_key": str(project)})
        owner = tool(rpc, "register_agent", identity)
        credential = owner.get("registration_token")
        require(isinstance(credential, str) and credential, "missing retained ownership proof")
        checks.append("stdio approved-root enforcement and first registration")
    with child([am, "serve-stdio"], env, work, work / "stdio-reconnect.log") as process:
        rpc = Stdio(process).rpc
        initialize(rpc)
        tool(rpc, "register_agent", identity, success=False,
             error_type="SESSION_IDENTITY_MISMATCH")
        tool(rpc, "register_agent", dict(identity, registration_token=credential))
        checks.append("stdio rejects name takeover and accepts retained proof")

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    token = secrets.token_hex(32)
    origin = f"http://127.0.0.1:{port}"
    env["HTTP_BEARER_TOKEN"] = token
    env["HTTP_CORS_ORIGINS"] = origin
    env["HTTP_HOST"] = "127.0.0.1"
    env["HTTP_PORT"] = str(port)
    rejected_archive = work / "rejected-http-archive"
    rejected_database = work / "rejected-http.sqlite3"
    rejected = subprocess.run(
        [binary, "serve", "--host", "127.0.0.1", "--port", str(port)],
        env=dict(env, HTTP_BEARER_TOKEN="", STORAGE_ROOT=str(rejected_archive),
                 DATABASE_URL=f"sqlite://{rejected_database}"),
        cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=30, check=False,
    )
    (work / "http-rejected.log").write_bytes(rejected.stderr)
    require(rejected.returncode != 0 and b"HTTP requires" in rejected.stderr,
            "unauthenticated HTTP startup did not fail at the security policy")
    require(not rejected_archive.exists() and not rejected_database.exists(),
            "rejected HTTP startup admitted mailbox storage")
    checks.append("HTTP refuses unauthenticated startup before mailbox admission")

    def request(method, path, headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    with child([binary, "serve", "--host", "127.0.0.1", "--port", str(port)],
               env, work, work / "http.log") as process:
        deadline = time.monotonic() + 60
        while True:
            require(process.poll() is None, "HTTP process exited before readiness")
            try:
                if request("GET", "/health/readiness")[0] == 200:
                    break
            except OSError:
                pass
            require(time.monotonic() < deadline, "HTTP readiness timeout")
            time.sleep(0.1)
        bearer = {"Authorization": f"Bearer {token}"}
        require(request("GET", "/mail/api/unified-inbox")[0] == 401,
                "anonymous browser read admitted")
        require(request("GET", f"/mail/api/unified-inbox?token={token}")[0] == 401,
                "query credential admitted")
        require(request("GET", "/mail/api/unified-inbox",
                        dict(bearer, Origin="https://untrusted.invalid"))[0] == 403,
                "foreign Origin admitted with valid bearer")
        login_headers = dict(bearer, Origin=origin, **{"Content-Type": "application/json"})
        status, headers, _ = request("POST", "/mail/auth/session", login_headers, "{}")
        require(status == 200, f"browser login failed: {status}")
        cookie_header = headers.get("set-cookie", "")
        require("HttpOnly" in cookie_header and "SameSite=Strict" in cookie_header
                and "Path=/mail" in cookie_header and token not in cookie_header,
                "unsafe browser cookie")
        cookie = cookie_header.split(";", 1)[0]
        require(request("GET", "/mail/api/unified-inbox", {"Cookie": cookie})[0] == 200,
                "valid browser session rejected")
        require(request("POST", "/api/", {"Cookie": cookie,
                        "Content-Type": "application/json"}, "{}")[0] == 401,
                "browser cookie authorized MCP")
        require(request("GET", "/mail/api/unified-inbox",
                        {"Cookie": cookie, "Authorization": "Bearer invalid"})[0] == 401,
                "invalid explicit credentials fell back to cookie")
        require(request("POST", "/mail/auth/logout", {
            "Cookie": cookie, "Origin": origin, "Content-Type": "application/json",
        }, "{}")[0] == 200, "logout failed")
        require(request("GET", "/mail/api/unified-inbox", {"Cookie": cookie})[0] == 401,
                "revoked browser cookie admitted")
        checks.append("HTTP bearer, Origin, query rejection and browser cookie isolation/revocation")
    receipt = {"checks": checks, "fixture": str(work),
               "limitations": ["No browser engine or TLS proxy", "Synthetic private mailbox only"]}
    (work / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--am-binary", required=True)
    run(parser.parse_args())
