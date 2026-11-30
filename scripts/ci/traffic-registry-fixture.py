"""Read-only, loop-local test registry with one deterministic image and no credentials."""
import gzip
import hashlib
import io
import json
import random
import tarfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def encoded(obj):
    return json.dumps(obj, separators=(",", ":")).encode()
def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()
archive = io.BytesIO()
payload = random.Random(1).randbytes(1024 * 1024)
with tarfile.open(fileobj=archive, mode="w") as tar:
    info = tarfile.TarInfo("fixture.bin")
    info.size = len(payload)
    tar.addfile(info, io.BytesIO(payload))
raw = archive.getvalue()
layer = gzip.compress(raw, mtime=0)
config = encoded({"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[digest(raw)]}})
def descriptor(media, data):
    return {"mediaType":media,"digest":digest(data),"size":len(data)}
media = "application/vnd.docker.distribution.manifest.v2+json"
manifest = encoded({"schemaVersion":2,"mediaType":media,"config":descriptor("application/vnd.docker.container.image.v1+json",config),
                    "layers":[descriptor("application/vnd.docker.image.rootfs.diff.tar.gzip",layer)]})
class Registry(BaseHTTPRequestHandler):
    def serve(self, send):
        path = self.path
        if path == "/v2/":
            data, typ = b"{}", "application/json"
        elif path in ("/v2/fixture/manifests/test","/v2/fixture/manifests/"+digest(manifest)):
            data, typ = manifest, media
        elif path == "/v2/fixture/blobs/"+digest(config):
            data, typ = config,"application/octet-stream"
        elif path == "/v2/fixture/blobs/"+digest(layer):
            data, typ = layer,"application/octet-stream"
        else:
            self.send_error(404);return
        self.send_response(200)
        self.send_header("Docker-Distribution-Api-Version","registry/2.0")
        self.send_header("Content-Type",typ)
        self.send_header("Docker-Content-Digest",digest(data))
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        if send:self.wfile.write(data)
    def do_HEAD(self): self.serve(False)
    def do_GET(self): self.serve(True)
ThreadingHTTPServer(("198.51.100.2",5000),Registry).serve_forever()
