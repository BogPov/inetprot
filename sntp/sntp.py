import socket
import struct
import time
import argparse
from concurrent.futures import ThreadPoolExecutor

NTP_DELTA = 2208988800  # разница между 1900 и 1970

def system_to_ntp_time(t):
    return t + NTP_DELTA

def to_ntp_bytes(t):
    seconds = int(t)
    fraction = int((t - seconds) * (2**32))
    return struct.pack('!II', seconds, fraction)

def build_response(data, delay):
    recv_time = system_to_ntp_time(time.time())

    # парсим первый байт клиента
    first_byte = data[0]
    client_vn = (first_byte >> 3) & 0x7

    li = 0
    vn = client_vn
    mode = 4  # server
    first = (li << 6) | (vn << 3) | mode

    stratum = 2
    poll = 4
    precision = 0xFA  # -6
    root_delay = 0
    root_dispersion = 0
    ref_id = b'LOCL'

    ref_time = system_to_ntp_time(time.time() + delay)
    orig_time = data[40:48]  # transmit timestamp клиента -> наш originate
    tx_time = system_to_ntp_time(time.time() + delay)

    packet = struct.pack('!B B B b II 4s',
                         first, stratum, poll, struct.unpack('!b', bytes([precision]))[0],
                         root_delay, root_dispersion, ref_id)
    packet += to_ntp_bytes(ref_time)
    packet += orig_time
    packet += to_ntp_bytes(recv_time)
    packet += to_ntp_bytes(tx_time)
    return packet

def handle(sock, data, addr, delay):
    print(f'Подключение: {addr[0]}')
    if len(data) < 48:
        return
    response = build_response(data, delay)
    sock.sendto(response, addr)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('-d', type=int, default=0)
    parser.add_argument('--port', '-p', type=int, default=123)
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    port = args.port if args.port else 123  
    sock.bind(('0.0.0.0', port))
    print(f'SNTP-сервер стартовал на порту {port}, delay = {args.d} секунд')

    pool = ThreadPoolExecutor(max_workers=16)
    try:
        while True:
            data, addr = sock.recvfrom(1024)
            pool.submit(handle, sock, data, addr, args.d)
    except KeyboardInterrupt:
        print('Stopped')
    finally:
        sock.close()

if __name__ == '__main__':
    main()