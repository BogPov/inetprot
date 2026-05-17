import argparse
import socket
import struct
import time
import os
import sys
import ctypes
import re
import ipaddress

def validate_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        try:
            return socket.gethostbyname(ip)
        except socket.gaierror:
            print(f'{ip} is invalid')
            exit(1)

def is_local_ip(ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True
        return False
    except ValueError:
        # Некорректный IP-адрес
        return False

def run_as_admin() -> None:
    # Windows
    if os.name == "nt":
        import ctypes, sys
        if ctypes.windll.shell32.IsUserAnAdmin():
            return True
        else:
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, " ".join(sys.argv), None, 1
            )
            sys.exit()
    else:
        # Linux
        if os.geteuid() != 0:
            print("Запустите скрипт с sudo!")
            exit(1)

def get_icmp_checksum(data: bytes) -> int:
    checksum = 0

    # Если длина нечётная — добавляем нулевой байт
    if len(data) % 2:
        data += b'\x00'

    # Складываем по 16 бит
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        checksum += word
        checksum &= 0xffffffff

    # Складываем переносы (carry)
    while (checksum >> 16):
        checksum = (checksum & 0xffff) + (checksum >> 16)

    # Инверсия (ones' complement)
    checksum = ~checksum & 0xffff

    return checksum

def parse_whois(data: str):
    netname = "-"
    country = "-"
    asn = "-"

    for line in data.splitlines():
        line_lower = line.lower()
        if line_lower.startswith("netname:"):
            netname = line.split(":", 1)[1].strip()
        elif line_lower.startswith("country:"):
            country = line.split(":", 1)[1].strip()
        elif "origin" in line_lower:
            match = re.search(r"AS\d+", line)
            if match:
                asn = match.group()
    return netname, asn, country

def get_whois_server(ip: str) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3)
    sock.connect(("whois.iana.org", 43))

    query = ip + "\r\n"
    sock.send(query.encode())

    response = b""
    while True:
       data = sock.recv(4096)
       if not data:
           break
       response += data

    sock.close()

    for line in response.decode(errors="ignore").splitlines():
        if line.lower().startswith("refer:"):
            return line.split(":", 1)[1].strip()
    
def whois_query(ip: str) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3)
    sock.connect((get_whois_server(ip), 43))

    query = ip + "\r\n"
    sock.send(query.encode())

    response = b""
    while True:
        data = sock.recv(4096)
        if not data:
            break
        response += data

    sock.close()
    return response.decode(errors="ignore")

def create_pkt(seq: int) -> bytes:
    icmp_type = 8
    icmp_code = 0
    checksum = 0
    identifier = 0x1234
    sequence = seq
    data = b'hello'
    temp_pkt = struct.pack('!BBHHH', icmp_type, icmp_code, checksum, identifier, sequence) + data
    checksum = get_icmp_checksum(temp_pkt)
    return struct.pack('!BBHHH', icmp_type, icmp_code, checksum, identifier, sequence) + data

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('ip')
    args = parser.parse_args()
    HOST = validate_ip(args.ip)
    MAX_HOPS = 30

    run_as_admin()
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    sock.bind(("", 0))
    sock.settimeout(5)

    for ttl in range(1, MAX_HOPS + 1):
        # переопределяем ttl для сокета
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        pkt = create_pkt(ttl)
        sock.sendto(pkt, (HOST, 0))
        start_time = time.time()

        try:
            response, addr = sock.recvfrom(1024)
            elapsed = (time.time() - start_time) * 1000
            ip_header_len = (response[0] & 0x0F) * 4
            icmp_header = response[ip_header_len:ip_header_len + 8]
            icmp_type, _, _, _, _ = struct.unpack('!BBHHH', icmp_header)
            ip = addr[0]
            if is_local_ip(ip):
                print(f"{ttl}. {ip}\nlocal\n")
                continue
            whois_data = whois_query(ip)
            netname, asn, country = parse_whois(whois_data)

            if icmp_type == 0:
                print(f"{ttl}.\t{addr[0]}\t\t{elapsed:.2f}ms (Достигнут)")
                break
            elif icmp_type == 11:
                print(f"{ttl}. {addr[0]}\r\n{netname}, {asn}, {country}\r\n")
            else:
                print(f"{ttl}\t{addr[0]}\t\t{elapsed:.2f}ms (Type={icmp_type})")

        except socket.timeout:
            print(f"{ttl}. *\n")
