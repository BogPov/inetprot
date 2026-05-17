import argparse
import socket
import os
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import as_completed
import ctypes

UDP_PROBES = {
    "NTP": b"\x1b" + b"\x00" * 47,
    "DNS": (
        b"\x12\x34"
        b"\x01\x00"
        b"\x00\x01"
        b"\x00\x00"
        b"\x00\x00"
        b"\x00\x00"
        b"\x07example\x03com\x00"
        b"\x00\x01"
        b"\x00\x01"
    ),
}

TCP_SIGNATURES = {
    "SMTP": [b"220", b"SMTP", b"ESMTP", b"MAIL FROM", b"RCPT TO"],
    "POP3": [b"+OK", b"POP3", b"USER", b"PASS"],
    "IMAP": [b"* OK", b"IMAP", b"LOGIN", b"SELECT"],
    "HTTP": [b"HTTP/1.0", b"HTTP/1.1", b"HTTP/2", b"Server:", b"Content-Type:"],
}

TCP_PROBES = {
    "HTTP": b"GET / HTTP/1.0\r\n\r\n",
    "SMTP": b"EHLO example.com\r\n",
    "POP3": b"USER test\r\n",
    "IMAP": b"a001 LOGIN test test\r\n",
}

def is_admin():
    # Windows
    if os.name == "nt":
        try:
            return ctypes.windll.shell32.IsUserAnAdmin()
        except:
            return False

    # Linux
    else:
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False

def scan_tcp(ip: str, port: int, timeout=2.0) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            try:
                banner = s.recv(1024)
                if banner:
                    return banner.decode(errors="ignore")
            except:
                pass
            # если сразу не получили баннер, о отправляем пробы
            for probe in TCP_PROBES.values():
                try:
                    s.sendall(probe)
                    data = s.recv(1024)
                    if data:
                        return data.decode(errors="ignore")
                except:
                    continue

            return ""

    except ConnectionRefusedError:
        return "closed"
    except Exception:
        return ""

def udp_scan(ip: str, port: int, timeout=2.0) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        got_any_response = False
        for proto, probe in UDP_PROBES.items():
            try:
                s.sendto(probe, (ip, port))
                data, _ = s.recvfrom(4096)
                if data:
                    return proto

                got_any_response = True

            except socket.timeout:
                continue

            except ConnectionRefusedError:
                return "closed"

        if got_any_response:
            return "open"
        else:
            return "filtered"

def detect_protocol(data: str) -> str:
    if not data:
        return ""

    data_bytes = data.lower().encode()

    for proto, signatures in TCP_SIGNATURES.items():
        for sig in signatures:
            if sig.lower() in data_bytes:
                return proto

    return ""


def scan_port(ip, port, scan_tcp_flag, scan_udp_flag):
    results = []

    if scan_tcp_flag:
        banner = scan_tcp(ip, port)
        if banner != "closed":
            proto = detect_protocol(banner)
            line = f"TCP {port}"
            if proto:
                line += f" {proto}"
            results.append(line)

    if scan_udp_flag:
        result = udp_scan(ip, port)
        if result not in ("closed", "filtered"):
            line = f"UDP {port}"
            if result:
                line += f" {result}"
            results.append(line)

    return results

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("ip")
    parser.add_argument("-t", action="store_true", help="scan TCP")
    parser.add_argument("-u", action="store_true", help="scan UDP")
    parser.add_argument("-p", "--ports", type=int, nargs=2, required=True)

    args = parser.parse_args()

    ip = args.ip
    ports_range = range(args.ports[0], args.ports[1] + 1)

    if not args.t and not args.u:
        print("Укажите -t и/или -u")
        return

    # предупреждение про права
    if not is_admin():
        print("Запусти из под админа!")
        return

    # многопоточность
    with ThreadPoolExecutor(max_workers=100) as executor:
        futures = [
            executor.submit(scan_port, ip, port, args.t, args.u)
            for port in ports_range
        ]

        for future in as_completed(futures):
            res = future.result()
            for line in res:
                print(line, flush=True)


if __name__ == "__main__":
    main()