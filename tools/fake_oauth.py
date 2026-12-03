# A tiny fake OAuth 2.0 provider for testing Topolio's SNS login flow.
import base64, hashlib, json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, urlencode

codes = {}  # code -> code_challenge
PROFILES = {
    "google": {"sub": "g-1001", "email": "tester@gmail.example", "name": "구글 테스터"},
    "kakao": {"id": 777, "kakao_account": {"profile": {"nickname": "카카오 테스터"}}},
}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): sys.stderr.write("fake: " + (a[0] % a[1:]) + "\n")
    def send_json(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        u = urlparse(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}
        provider = u.path.split("/")[1]
        if u.path.endswith("/authorize"):
            assert q["response_type"] == "code" and q["code_challenge_method"] == "S256", q
            code = f"code-{len(codes)}"
            codes[code] = (q["code_challenge"], provider)
            self.send_response(302)
            self.send_header("Location", q["redirect_uri"] + "?" + urlencode({"code": code, "state": q["state"]}))
            self.end_headers()
        elif u.path.endswith("/userinfo"):
            token = self.headers.get("Authorization", "")
            if not token.startswith("Bearer tok-"): return self.send_json(401, {"error": "bad token"})
            self.send_json(200, PROFILES[token.split("tok-")[1]])
        else:
            self.send_json(404, {})
    def do_POST(self):
        u = urlparse(self.path)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
        challenge, provider = codes.pop(form.get("code"), (None, None))
        verifier = form.get("code_verifier", "")
        expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        if challenge is None or expected != challenge or form.get("client_secret") != "secret":
            return self.send_json(400, {"error": "invalid_grant", "error_description": "PKCE or code mismatch"})
        self.send_json(200, {"access_token": f"tok-{provider}", "token_type": "bearer"})

HTTPServer(("127.0.0.1", 8091), H).serve_forever()
