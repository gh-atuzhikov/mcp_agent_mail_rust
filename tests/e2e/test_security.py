#!/usr/bin/env python3
"""Real-process security probes with synthetic data in retained .slop fixtures.

Run only against explicitly selected locally built binaries. This is transport
evidence, not a browser-engine, TLS-proxy or hostile-filesystem qualification.
"""

import argparse
import base64
import contextlib
import hashlib
import hmac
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
def child(command, env, cwd, log, stdout_log=None, input_stream=subprocess.PIPE):
    with log.open("w") as stderr, contextlib.ExitStack() as outputs:
        stdout = outputs.enter_context(stdout_log.open("wb")) if stdout_log else subprocess.PIPE
        process = subprocess.Popen(
            command, env=env, cwd=cwd, stdin=input_stream,
            stdout=stdout, stderr=stderr,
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
        project_info = tool(rpc, "ensure_project", {"human_key": str(project)})
        project_slug = project_info["slug"]
        owner = tool(rpc, "register_agent", identity)
        credential = owner.get("registration_token")
        require(isinstance(credential, str) and credential, "missing retained ownership proof")
        seed_receipt = tool(rpc, "send_message", {
            "project_key": str(project), "sender_name": "BlueLake", "to": ["BlueLake"],
            "subject": "operator-boundary seed", "body_md": "synthetic private seed body",
        })
        seed_message_id = seed_receipt["message_id"]
        require(isinstance(seed_message_id, int) and seed_message_id > 0,
                "seed send did not return a real message id")
        require("synthetic private seed body" not in json.dumps(seed_receipt),
                "secure send receipt disclosed its message body")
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
    operator_token = secrets.token_hex(32)
    origin = f"http://127.0.0.1:{port}"
    env["HTTP_BEARER_TOKEN"] = token
    env["HTTP_CORS_ORIGINS"] = origin
    env["HTTP_HOST"] = "127.0.0.1"
    env["HTTP_PORT"] = str(port)
    rejected_archive = work / "rejected-http-archive"
    rejected_database = work / "rejected-http.sqlite3"
    rejected = subprocess.run(
        [binary, "serve", "--no-tui", "--host", "127.0.0.1", "--port", str(port)],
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

    for case, invalid_operator in (("short", "short"), ("equal", token)):
        rejected_archive = work / f"rejected-operator-{case}-archive"
        rejected_database = work / f"rejected-operator-{case}.sqlite3"
        rejected = subprocess.run(
            [binary, "serve", "--no-tui", "--host", "127.0.0.1", "--port", str(port)],
            env=dict(env, HTTP_OPERATOR_BEARER_TOKEN=invalid_operator,
                     STORAGE_ROOT=str(rejected_archive),
                     DATABASE_URL=f"sqlite://{rejected_database}"),
            cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30, check=False,
        )
        (work / f"http-rejected-operator-{case}.log").write_bytes(rejected.stderr)
        require(rejected.returncode != 0 and b"operator" in rejected.stderr.lower(),
                f"{case} operator token did not fail at its security policy")
        require(not rejected_archive.exists() and not rejected_database.exists(),
                f"{case} operator token admitted mailbox storage")
    checks.append("HTTP refuses short/equal operator credentials before mailbox admission")
    jwt_secret = secrets.token_hex(32)
    env.update({
        "HTTP_OPERATOR_BEARER_TOKEN": operator_token,
        "HTTP_JWT_ENABLED": "true", "HTTP_JWT_SECRET": jwt_secret,
        "HTTP_JWT_ISSUER": "isolated-security-probe",
        "HTTP_JWT_AUDIENCE": "isolated-agent-mail",
        "HTTP_JWT_ALGORITHMS": "HS256",
        "HTTP_RBAC_READER_ROLES": "reader,writer", "HTTP_RBAC_WRITER_ROLES": "writer",
    })

    def jwt_for_role(role):
        def encode(value):
            return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=")
        now = int(time.time())
        signing_input = encode({"alg": "HS256", "typ": "JWT"}) + b"." + encode({
            "iss": "isolated-security-probe", "aud": "isolated-agent-mail",
            "sub": f"synthetic-{role}", "iat": now, "exp": now + 600, "role": role,
        })
        signature = hmac.new(jwt_secret.encode(), signing_input, hashlib.sha256).digest()
        return (signing_input + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")).decode()

    def request(method, path, headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    with child([binary, "serve", "--no-tui", "--host", "127.0.0.1", "--port", str(port)],
               env, work, work / "http.log", stdout_log=work / "http.stdout.log",
               input_stream=subprocess.DEVNULL) as process:
        deadline = time.monotonic() + 60
        last_readiness = "no response"
        while True:
            require(process.poll() is None, "HTTP process exited before readiness")
            try:
                status, _, response_body = request("GET", "/health/readiness")
                last_readiness = f"HTTP {status}: {response_body[:1024]!r}"
                if status == 200:
                    break
            except OSError as error:
                last_readiness = f"{type(error).__name__}: {error}"
            require(time.monotonic() < deadline, f"HTTP readiness timeout ({last_readiness})")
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

        def browser_login(auth, label):
            status, login_response, response_body = request(
                "POST", "/mail/auth/session",
                dict(auth, Origin=origin, **{"Content-Type": "application/json"}), "{}",
            )
            require(status == 200 and json.loads(response_body).get("authenticated") is True,
                    f"{label} browser login failed: {status}")
            header = login_response.get("set-cookie", "")
            require("HttpOnly" in header and "SameSite=Strict" in header and "Path=/mail" in header
                    and token not in header and operator_token not in header,
                    f"{label} unsafe browser cookie")
            return {"Cookie": header.split(";", 1)[0]}

        def mcp_read(auth, method, params):
            status, _, body = request("POST", "/api/", dict(auth, **{
                "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
            }), json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            require(status == 200, f"writer MCP request failed: {status}")
            result = json.loads(body)
            require("result" in result, f"writer MCP request rejected: {method}")
            return result["result"]

        def inbox(auth):
            status, _, body = request("GET", "/mail/api/unified-inbox?limit=100", auth)
            require(status == 200, f"authenticated inbox read failed: {status}")
            messages = json.loads(body)["messages"]
            # Relative age is rendered at request time. Keep all content and
            # receipt fields when comparing durable state across refusals.
            for message in messages:
                message.pop("created_relative", None)
            return {message["id"]: message for message in messages}

        def roster():
            result = mcp_read(bearer, "resources/read", {"uri": f"resource://agents/{project_slug}"})
            return json.loads(result["contents"][0]["text"])["agents"]

        jwt_writer = {"Authorization": f"Bearer {jwt_for_role('writer')}"}
        jwt_cookie = browser_login(jwt_writer, "JWT writer")
        for auth in (bearer, jwt_writer):
            mcp_read(auth, "initialize", {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "writer-boundary-probe", "version": "1"},
            })
        operator = {"Authorization": f"Bearer {operator_token}"}
        operator_cookie = browser_login(operator, "operator")
        for label, auth in (("operator bearer", operator), ("operator cookie", operator_cookie)):
            status, _, body = request("POST", "/api/", dict(auth, **{
                "Content-Type": "application/json",
            }), json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
            require(status == 401 and b"unauthorized" in body.lower(),
                    f"{label} authorized MCP or missed its authentication boundary: {status}")

        send_route = f"/mail/{project_slug}/overseer/send"
        read_route = f"/mail/{project_slug}/inbox/BlueLake/mark-read"
        before = inbox(bearer)
        require(seed_message_id in before and before[seed_message_id]["recipient_read"]["BlueLake"] is False,
                "real seed message missing or unexpectedly read")
        require(not any(agent["name"] == "HumanOverseer" for agent in roster()),
                "unexpected HumanOverseer identity before negative probes")
        for label, auth in (("writer bearer", bearer), ("writer cookie", {"Cookie": cookie}),
                            ("JWT writer bearer", jwt_writer), ("JWT writer cookie", jwt_cookie)):
            require(request("GET", "/mail/api/unified-inbox", auth)[0] == 200,
                    f"{label} lacks the positive mail-read control")
            headers = dict(auth, Origin=origin, **{"Content-Type": "application/json"})
            for route, payload in ((send_route, {
                "intent": "human_overseer_send", "recipients": ["BlueLake"],
                "subject": f"forbidden {label}", "body_md": "must not deliver",
                "reason": "synthetic operator-boundary negative",
            }), (read_route, {"message_ids": [seed_message_id]})):
                status, _, body = request("POST", route, headers, json.dumps(payload))
                require(status == 403 and b"operator" in body.lower(),
                        f"{label} mutation failed outside the operator gate: {status}")
        after = inbox(bearer)
        require(after == before,
                "writer refusals changed durable messages or receipt state")
        require(not any(agent["name"] == "HumanOverseer" for agent in roster()),
                "writer refusal created the privileged system identity")
        checks.append("writer bearer/cookie and JWT writer bearer/cookie cannot mutate operator mail state")

        for label, auth in (("operator bearer", operator), ("operator cookie", operator_cookie)):
            headers = dict(auth, Origin=origin, **{"Content-Type": "application/json"})
            subject = f"synthetic {label} delivery"
            status, _, body = request("POST", send_route, headers, json.dumps({
                "intent": "human_overseer_send", "recipients": ["BlueLake"],
                "subject": subject, "body_md": f"private {label} body",
                "reason": "synthetic operator-boundary positive",
            }))
            require(status == 200, f"{label} real overseer send failed: {status}")
            receipt = json.loads(body)
            message_id = receipt.get("message_id")
            require(receipt.get("success") is True and isinstance(message_id, int) and message_id > 0,
                    f"{label} send did not produce a canonical message id")
            delivered = inbox(bearer)
            require(message_id in delivered and delivered[message_id]["sender"] == "HumanOverseer"
                    and delivered[message_id]["subject"] == subject
                    and delivered[message_id]["recipient_read"]["BlueLake"] is False,
                    f"{label} send not visible as unread durable mail")
            status, _, body = request("POST", read_route, headers,
                                      json.dumps({"message_ids": [message_id]}))
            require(status == 200 and json.loads(body).get("marked_count") == 1,
                    f"{label} real mark-read failed: {status}")
            require(inbox(bearer)[message_id]["recipient_read"]["BlueLake"] is True,
                    f"{label} did not persist the read receipt")
        checks.append("separate operator bearer/cookie send and mark-read reach real DB-backed routes")
        checks.append("operator bearer and operator cookie never authorize MCP")

        reader_cookie = browser_login({"Authorization": f"Bearer {jwt_for_role('reader')}"},
                                      "JWT reader")
        require(request("GET", "/mail/api/unified-inbox", reader_cookie)[0] == 200,
                "read-only browser session cannot read mail")
        status, _, body = request("POST", read_route,
                                  dict(reader_cookie, Origin=origin, **{"Content-Type": "application/json"}),
                                  json.dumps({"message_ids": [seed_message_id]}))
        require(status == 403 and any(reason in body.lower() for reason in (b"operator", b"read", b"role")),
                f"read-only cookie mutation missed its authorization gate: {status}")
        require(inbox(bearer)[seed_message_id]["recipient_read"]["BlueLake"] is False,
                "read-only cookie refusal changed the durable receipt")
        checks.append("read-only JWT cookie retains read access and cannot mutate mail")
        for label, auth in (("operator", operator_cookie), ("JWT writer", jwt_cookie),
                            ("JWT reader", reader_cookie)):
            require(request("POST", "/mail/auth/logout",
                            dict(auth, Origin=origin, **{"Content-Type": "application/json"}), "{}")[0] == 200,
                    f"{label} logout failed")
            require(request("GET", "/mail/api/unified-inbox", auth)[0] == 401,
                    f"revoked {label} cookie admitted")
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
