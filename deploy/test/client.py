# Test client for deploy/test. Every target is the local testbed container.
import socket, ssl, struct, sys, urllib.request

def rawdns(server, name):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(q, (server, 53))
    print("rawdns", name, len(s.recv(1500)), "bytes")

args = sys.argv[1:]
while args:
    a = args.pop(0)
    try:
        if a == "lookup":
            n = args.pop(0)
            try:
                print("lookup", n, socket.gethostbyname(n))
            except Exception as e:
                print("lookup", n, "failed", e)
        elif a == "rawdns":
            rawdns(args.pop(0), args.pop(0))
        elif a == "http":
            u = args.pop(0)
            print("http", urllib.request.urlopen(u, timeout=3).read().decode().strip())
        elif a == "https":
            name, ip = args.pop(0), args.pop(0)
            ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, 443), timeout=3) as raw:
                with ctx.wrap_socket(raw, server_hostname=name) as s:
                    s.sendall(b"GET /secret-path HTTP/1.1\r\nHost: " + name.encode() + b"\r\nConnection: close\r\n\r\n")
                    print("https", name, s.recv(200).split(b"\r\n")[0])
        elif a == "tcp":
            ip, port = args.pop(0), int(args.pop(0))
            try:
                socket.create_connection((ip, port), timeout=2).close(); print("tcp", ip, port, "open")
            except Exception as e:
                print("tcp", ip, port, e)
        elif a == "udp":
            ip, port = args.pop(0), int(args.pop(0))
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            s.sendto(b"x", (ip, port)); print("udp", ip, port)
        elif a == "udpfan":
            ip, n = args.pop(0), int(args.pop(0))
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for i in range(n):
                s.sendto(b"x", (ip, 20000 + i))
            print("udpfan", n)
        elif a == "udpspray":
            ip, n = args.pop(0), int(args.pop(0))
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for i in range(n):
                s.sendto(b"x", (ip, 40000 + (i % 5)))
            print("udpspray", n)
    except Exception as e:
        print(a, "error", e)
