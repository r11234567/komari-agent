"""Three separate service cgroups, one local TCP hop and one Unix stream hop."""
import errno
import os
import socket
import sys

root, directory = sys.argv[1:]
def enter(unit):
    with open(os.path.join(root, unit + ".service", "cgroup.procs"), "w") as f:
        f.write(str(os.getpid()))
def read(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        assert chunk
        data += chunk
    return data

def finish_writes(sock):
    # Read peer data afterwards, so the connection remains available for pairing.
    sock.shutdown(socket.SHUT_WR)
    for _ in range(2):
        try:
            sock.send(b"not transferred", socket.MSG_NOSIGNAL)
        except OSError as exc:
            assert exc.errno == errno.EPIPE, exc
        else:
            raise AssertionError("write after SHUT_WR succeeded")

request, response = b"q" * 1024, b"r" * 1573
unix = os.path.join(directory, "backend.sock")
def child(unit, run):
    rd, wr = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(rd)
        enter(unit)
        run(wr)
        os._exit(0)
    os.close(wr)
    assert os.read(rd, 1) == b"1"
    os.close(rd)
    return pid
def backend(wr):
    s = socket.socket(socket.AF_UNIX); s.bind(unix); s.listen()
    os.write(wr, b"1")
    conn, _ = s.accept()
    assert read(conn, len(request)) == request
    conn.sendall(response)
def nginx(wr):
    s = socket.socket(); s.bind(("127.0.0.1", 32193)); s.listen()
    os.write(wr, b"1")
    conn, _ = s.accept()
    upstream = socket.socket(socket.AF_UNIX); upstream.connect(unix)
    upstream.sendall(read(conn, len(request)))
    finish_writes(upstream)
    conn.sendall(read(upstream, len(response)))
back = child("backend", backend)
web = child("nginx", nginx)
enter("entry")
s = socket.create_connection(("127.0.0.1", 32193), 3)
s.sendall(request)
finish_writes(s)
assert read(s, len(response)) == response
for pid in (web, back):
    assert os.waitpid(pid, 0)[1] == 0
