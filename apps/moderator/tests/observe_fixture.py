"""Exercise the sandbox on loopback and serve a dashboard with sanitized fixture exchanges."""

import argparse
import base64
from collections import defaultdict, deque
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
from threading import Thread
from urllib.parse import urlsplit

ANCHOR = "/v0/anchor/grant"
ISSUE = "/v0/moderator/issue"
PDF = "/v0/protected/kitten.pdf"
ACTIVITY = "/v0/moderator/activity"
PROTOCOL_FIELDS = re.compile(
    r'\b(challenge-0001|redeem-0002|credential-request-0001|response-0001|'
    r'presentation-0001|update-0001|recovery-0001)="?([A-Za-z0-9_-]*)'
)
EXPECTED = {
    "redemptions": 3,
    "spends": 6,
    "issue_rejections": 3,
    "invalid_issue_envelopes": 3,
    "repeated_presentations": 3,
    "recovered_updates": 3,
    "unavailable_updates": 3,
}
ANCHOR_EXPECTED = {"completed_grants": 3, "endorsements_issued": 3}


def base64url_decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def field_sizes(header):
    return {
        name: len(base64url_decode(value))
        for name, value in PROTOCOL_FIELDS.findall(header or "")
    }


class Scenario:
    def __init__(self, worker_port):
        self.worker_port = worker_port
        self.records = defaultdict(lambda: deque(maxlen=3))
        self.anchor_counts = dict.fromkeys(ANCHOR_EXPECTED, 0)
        self.presentations = []
        self.snapshot = None

    def observe(self, method, path, authorization, request, status, headers, response):
        fields = {name.lower(): value for name, value in headers}
        record = {
            "method": method,
            "path": path,
            "status": status,
            "requestBodyBytes": len(request),
            "responseBodyBytes": len(response),
        }
        for label, header in (
            ("authorizationFields", authorization),
            ("challengeFields", fields.get("www-authenticate")),
            ("credentialFields", fields.get("mole-credential")),
        ):
            if parsed := field_sizes(header):
                record[label] = parsed

        if path == ANCHOR and status == 200 and len(request) != 2:
            # GrantResponses is a QUIC-length-prefixed vector. Each pinned
            # P256-SHA256 EC-IHAT ResponseMessage contains three 32-byte scalars.
            width = 1 << (response[0] >> 6)
            length = int.from_bytes(response[:width], "big") & ((1 << (8 * width - 2)) - 1)
            assert length == len(response) - width and length > 0 and length % 96 == 0
            record.update(requestMessage="GrantChallenges", responseMessage="GrantResponses",
                          endorsementsIssued=length // 96)
            self.anchor_counts["completed_grants"] += 1
            self.anchor_counts["endorsements_issued"] += length // 96
            self.records["completed_grants"].append(record)
            self.records["endorsements_issued"].append(record)
        elif path == PDF:
            kind = {200: "spends", 401: "challenges", 409: "repeated_presentations"}.get(status)
            if kind:
                self.records[kind].append(record)
            if status == 200:
                self.presentations.append((authorization, fields["mole-credential"]))
        elif path == ISSUE:
            names = record.get("authorizationFields", {})
            if "recovery-0001" in names:
                kind = {200: "recovered_updates", 404: "unavailable_updates"}.get(status)
            elif "credential-request-0001" in names:
                kind = {200: "redemptions", 400: "issue_rejections", 401: "issue_rejections"}.get(status)
            else:
                kind = "invalid_issue_envelopes" if status == 400 else None
            if kind:
                self.records[kind].append(record)

    def exchange(self, path, method="GET", authorization=None):
        headers = {"Authorization": authorization} if authorization is not None else {}
        status, fields, response = send(self.worker_port, method, path, headers, b"")
        self.observe(method, path, authorization, b"", status, fields, response)
        return status, dict(fields), response

    def complete(self):
        assert self.anchor_counts == ANCHOR_EXPECTED
        assert len(self.presentations) == 6
        for presentation, update in self.presentations[::2]:
            status, headers, content = self.exchange(PDF, authorization=presentation)
            assert status == 409 and headers["Mole-Credential"] == update
            assert not content.startswith(b"%PDF")
            raw = base64url_decode(dict(PROTOCOL_FIELDS.findall(presentation))["presentation-0001"])
            # The wire format starts with the 32-byte key ID followed by the
            # 32-byte EC-ACT spend nullifier (pinned ec-act wire.rs).
            handle = base64.urlsafe_b64encode(raw[:64] + hashlib.sha256(raw).digest()).decode().rstrip("=")
            status, headers, _ = self.exchange(ISSUE, "POST", f'Mole recovery-0001="{handle}"')
            assert status == 200 and headers["Mole-Credential"] == update
        self.presentations.clear()

        for _ in range(3):
            assert self.exchange(ISSUE, "POST")[0] == 400
            assert self.exchange(ISSUE, "POST", 'Mole redeem-0002="", credential-request-0001=""')[0] == 400
            missing = f'Mole recovery-0001="{"A" * 128}"'
            assert self.exchange(ISSUE, "POST", missing)[0] == 404
        counts = json.loads(self.exchange(ACTIVITY)[2])
        compared = {key: count for key, count in counts.items() if key != "challenges"}
        assert compared == EXPECTED, counts
        # A greased presentation can elicit a second real challenge.
        assert 9 <= counts["challenges"] <= 10, counts
        assert all(3 <= count <= 10 for count in (*counts.values(), *self.anchor_counts.values()))
        assert set(self.records) == set(counts) | set(self.anchor_counts)
        assert all(len(records) == 3 for records in self.records.values())
        self.snapshot = {
            "anchorCounts": self.anchor_counts,
            "moderatorCounts": counts,
            "records": {key: list(reversed(rows)) for key, rows in self.records.items()},
        }
        print(json.dumps({"anchor": self.anchor_counts, "moderator": counts}), flush=True)


def send(port, method, path, headers, body):
    connection = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read()
    finally:
        connection.close()


def handler(scenario):
    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.handle_exchange()

        def do_POST(self):
            self.handle_exchange()

        def handle_exchange(self):
            url = urlsplit(self.path)
            if url.scheme:
                if scenario.snapshot is not None or url.scheme != "http" or url.hostname != "127.0.0.1" or not url.port:
                    self.send_error(400, "Loopback fixture only")
                    return
                route = url.path + (f"?{url.query}" if url.query else "")
                request = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                headers = {
                    key: value for key, value in self.headers.items()
                    if key.lower() not in ("connection", "proxy-connection", "accept-encoding")
                }
                status, fields, response = send(url.port, self.command, route, headers, request)
                scenario.observe(self.command, url.path, self.headers.get("Authorization"),
                                 request, status, fields, response)
            elif self.command == "GET" and scenario.snapshot is not None:
                allowed = ("/", "/v0/", ACTIVITY, "/v0/fonts/geist.woff2", "/v0/fonts/geist-mono.woff2")
                if self.path not in allowed:
                    self.send_error(404)
                    return
                if self.path == ACTIVITY:
                    status, fields = 200, [("Content-Type", "application/json")]
                    response = json.dumps(scenario.snapshot["moderatorCounts"]).encode()
                else:
                    status, fields, response = send(scenario.worker_port, "GET", self.path, {}, b"")
                if self.path in ("/", "/v0/"):
                    encoded = json.dumps(scenario.snapshot).replace("<", r"\u003c")
                    data = f'<script type="application/json" id="fixture-exchanges">{encoded}</script>'
                    response = response.replace(b"  <script>", data.encode() + b"\n  <script>", 1)
            else:
                self.send_error(404)
                return
            self.send_response_only(status)
            for key, value in fields:
                if key.lower() not in ("connection", "transfer-encoding", "content-length"):
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    return Relay


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker-port", type=int, default=18799)
    parser.add_argument("--preview-port", type=int, default=18800)
    args = parser.parse_args()
    scenario = Scenario(args.worker_port)
    if any(json.loads(scenario.exchange(ACTIVITY)[2]).values()):
        parser.error("use a fresh local Worker with empty activity counters")
    with ThreadingHTTPServer(("127.0.0.1", args.preview_port), handler(scenario)) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        preview = f"http://127.0.0.1:{server.server_port}"
        env = dict(os.environ, HTTP_PROXY=preview, http_proxy=preview, NO_PROXY="", no_proxy="",
                   TEST_MOLE_WORKER_ORIGIN=f"http://127.0.0.1:{args.worker_port}")
        try:
            for _ in range(3):
                subprocess.run(
                    ["cargo", "test", "--manifest-path", "apps/Cargo.toml", "--locked", "-p",
                     "mole-plugin", "--test", "e2e", "versioned_anchor_and_protected_kitten", "--", "--ignored"],
                    env=env, check=True,
                )
            scenario.complete()
            print(f"Local fixture preview: {preview}/v0/", flush=True)
            thread.join()
        finally:
            server.shutdown()


if __name__ == "__main__":
    main()
