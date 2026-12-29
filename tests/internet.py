"""A small internet for vpn_test.sh: web, UDP echo, DNS and a SOCKS5 server.

Everything a client reaches directly sees DIRECT as its address, everything
through the SOCKS server sees PROXY, so leaks show up by address.
"""

import socket
import struct
import sys
import threading

PROXY4, PROXY6 = "203.0.113.77", "2001:db8:f::77"
LOG = open(sys.argv[1], "a", buffering=1)


def spawn(f, *a):
    threading.Thread(target=f, args=a, daemon=True).start()


def tcp(port, handler):
    s = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True, backlog=128)
    while True:
        c, a = s.accept()
        spawn(handler, c, a[0].removeprefix("::ffff:"))


def web(c, peer):
    with c:
        req = c.recv(4096)
        if b"/big" in req:
            body = bytes(range(256)) * 4096 * 32  # 32 MiB
        else:
            body = peer.encode()
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + (b"" if req.startswith(b"HEAD") else body))


def udp(port, handler):
    # One socket per local address, so that replies come from the address asked.
    for fam, addrs in ((socket.AF_INET, ["198.51.100.10", "203.0.113.53", "1.1.1.1", "9.9.9.9"]), (socket.AF_INET6, ["2001:db8:9::10", "2001:db8:f::53"])):
        for a in addrs:
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.bind((a, port))
            spawn(loop, s, handler)


def loop(s, handler):
    while True:
        d, a = s.recvfrom(65535)
        r = handler(d, a[0], s.getsockname()[0])
        if r:
            s.sendto(r, a)


def answer(q, peer, how):
    p, name = 12, []
    while q[p]:
        name.append(q[p + 1:p + 1 + q[p]].decode())
        p += q[p] + 1
    t = struct.unpack(">H", q[p + 1:p + 3])[0]
    LOG.write("%s %s %s %d\n" % (peer, how, ".".join(name), t))
    data = {1: socket.inet_aton("198.51.100.10"), 28: socket.inet_pton(socket.AF_INET6, "2001:db8:9::10")}.get(t)
    rr = b"\xc0\x0c" + struct.pack(">HHIH", t, 1, 60, len(data)) + data if data else b""
    return q[:2] + b"\x81\x80\x00\x01" + struct.pack(">H", bool(data)) + b"\0\0\0\0" + q[12:p + 5] + rr


def dns_tcp(c, peer):
    with c:
        f = c.makefile("rb")
        while len(h := f.read(2)) == 2:
            r = answer(f.read(struct.unpack(">H", h)[0]), peer, "tcp")
            c.sendall(struct.pack(">H", len(r)) + r)


def pipe(a, b):
    try:
        while d := a.recv(65536):
            b.sendall(d)
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def addr(f, t):
    host = socket.inet_ntoa(f.read(4)) if t == 1 else socket.inet_ntop(socket.AF_INET6, f.read(16)) if t == 4 else f.read(f.read(1)[0]).decode()
    if t == 3:
        host = "198.51.100.10"
    return host, struct.unpack(">H", f.read(2))[0]


def socks(c, peer):
    with c:
        f = c.makefile("rb", buffering=0)
        f.read(f.read(2)[1])
        c.sendall(b"\5\0")
        _, cmd, _, t = f.read(4)
        host, port = addr(f, t)
        if cmd == 3:
            r4, r6 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            local = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            me = c.getsockname()[0].removeprefix("::ffff:")
            local.bind((me, 0)), r4.bind((PROXY4, 0)), r6.bind((PROXY6, 0))
            client = []

            def out():
                import io
                while True:
                    d, a = local.recvfrom(65535)
                    client[:] = [a]
                    b = io.BytesIO(d[4:])
                    to = addr(b, d[3])
                    try:
                        (r6 if ":" in to[0] else r4).sendto(b.read(), to)
                    except OSError:
                        pass

            def back(s, t, fam):
                while True:
                    d, a = s.recvfrom(65535)
                    local.sendto(b"\0\0\0" + bytes([t]) + socket.inet_pton(fam, a[0]) + struct.pack(">H", a[1]) + d, client[0])
            spawn(out), spawn(back, r4, 1, socket.AF_INET), spawn(back, r6, 4, socket.AF_INET6)
            c.sendall(b"\5\0\0\1" + socket.inet_aton(me) + struct.pack(">H", local.getsockname()[1]))
            c.recv(1)
            return
        try:
            up = socket.create_connection((host, port), 5, source_address=(PROXY6 if ":" in host else PROXY4, 0))
        except OSError:
            c.sendall(b"\5\4\0\1" + b"\0" * 6)
            return
        up.settimeout(None)
        c.sendall(b"\5\0\0\1" + b"\0" * 6)
        spawn(pipe, up, c)
        pipe(c, up)
        up.close()


def http_proxy(c, peer):
    """An HTTP proxy that only serves requests carrying the test's payload header."""
    with c:
        req = b""
        while b"\r\n\r\n" not in req:
            d = c.recv(4096)
            if not d:
                return
            req += d
        if b"X-Test: 1" not in req:
            c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        host, port = req.split()[1].decode().rsplit(":", 1)
        up = socket.create_connection((host, int(port)), 5)
        up.settimeout(None)
        c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        spawn(pipe, up, c)
        pipe(c, up)
        up.close()


udp(7, lambda d, peer, me: peer.encode() + b" " + d)
udp(53, lambda d, peer, me: answer(d, peer, "udp"))
spawn(tcp, 53, dns_tcp)
spawn(tcp, 853, web)
spawn(tcp, 1080, socks)
spawn(tcp, 8080, http_proxy)
print("ready", flush=True)
tcp(80, web)
