import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
B="http://127.0.0.1:8766"
AS={"issuer":B,"authorization_endpoint":B+"/authorize","token_endpoint":B+"/token","registration_endpoint":B+"/register",
    "response_types_supported":["code"],"code_challenge_methods_supported":["S256"],"grant_types_supported":["authorization_code"]}
PR={"resource":B+"/mcp","authorization_servers":[B]}
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def send(self,c,o,h=None):
        b=json.dumps(o).encode(); self.send_response(c); self.send_header("Content-Type","application/json")
        for k,v in (h or {}).items(): self.send_header(k,v)
        self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def route(self):
        p=self.path.split("?")[0]
        if p.startswith("/.well-known/oauth-authorization-server") or p.startswith("/.well-known/openid-configuration"): return self.send(200,AS)
        if p.startswith("/.well-known/oauth-protected-resource"): return self.send(200,PR)
        if p=="/mcp": return self.send(401,{"error":"unauthorized"},{"WWW-Authenticate":'Bearer resource_metadata="%s/.well-known/oauth-protected-resource"'%B})
        if p=="/token": return self.send(400,{"error":"invalid_grant"},{"Cache-Control":"no-store"})
        if p=="/register": return self.send(400,{"error":"invalid_client_metadata"})
        return self.send(400,{"error":"invalid_request"})
    do_GET=do_POST=route
ThreadingHTTPServer(("127.0.0.1",8766),H).serve_forever()
