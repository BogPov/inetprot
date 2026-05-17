import socket
import argparse
import getpass
import ssl
import re

tag_counter = 1
# глобальный буфер для сокета
recv_buf = b""

## ВАЙБ КОД
## МОДЕЛЬ claude opus-4.7
## ПРОМТ: напиши код на python для декадирования загловков ответа сервера 
##        IMAP FROM/SUBJECT в формате =?charset?encoding?encoded-text?=

import base64
import quopri

def decode_mime_word(charset, encoding, text):
    try:
        if encoding.upper() == 'B':
            data = base64.b64decode(text)
        elif encoding.upper() == 'Q':
            # в Q-кодировке '_' означает пробел
            data = quopri.decodestring(text.replace('_', ' '))
        else:
            return text
        return data.decode(charset, errors='replace')
    except Exception:
        return text


def decode_header_value(value):
    # склеиваем folding: продолжение строки начинается с пробела/таба
    value = re.sub(r"\r?\n[ \t]+", " ", value)

    pattern = re.compile(r"=\?([^?]+)\?([BbQq])\?([^?]*)\?=")
    result = []
    pos = 0
    prev_was_encoded = False

    for m in pattern.finditer(value):
        between = value[pos:m.start()]
        # если между двумя encoded-words только пробелы — их нужно убрать
        if prev_was_encoded and between.strip() == "":
            pass
        else:
            result.append(between)
        result.append(decode_mime_word(m.group(1), m.group(2), m.group(3)))
        pos = m.end()
        prev_was_encoded = True

    result.append(value[pos:])
    return "".join(result)

## КОНЕЦ ВАЙБ КОДА

def next_tag():
    global tag_counter
    tag = f"A{tag_counter:03d}"
    tag_counter += 1
    return tag

def send_cmd(sock, cmd):
    tag = next_tag()
    full_cmd = f"{tag} {cmd}\r\n"
    sock.sendall(full_cmd.encode())
    return read_response(sock, tag)

def parse_bodystructure(bs):
    attachments = []

    def walk(part):
        if isinstance(part, list):
            # multipart
            if len(part) > 0 and isinstance(part[0], list):
                for p in part:
                    walk(p)
            else:                    
                disposition = None
                filename = None
                size = None

                # размер обычно на позиции 6 или 7
                for item in part:
                    if isinstance(item, int):
                        size = item

                # ищем filename
                for item in part:
                    if isinstance(item, list):
                        for i in range(len(item) - 1):
                            if isinstance(item[i], str) and item[i].upper() in ("NAME", "FILENAME"):
                                filename = item[i + 1]

                # ищем ATTACHMENT / INLINE
                for item in part:
                    if isinstance(item, list) and len(item) > 0:
                        if isinstance(item[0], str) and item[0].upper() in ("ATTACHMENT", "INLINE"):
                            disposition = item[0]
                if filename:
                    attachments.append((filename, size))

    walk(bs)
    return attachments

def parse_bs_string(s):
    # заменяем NIL → None
    s = s.replace("NIL", "None")

    # добавляем кавычки где нужно (упрощённо)
    tokens = re.findall(r'\(|\)|"[^"]*"|[^\s()]+', s)

    def parse(tokens):
        res = []
        while tokens:
            t = tokens.pop(0)
            if t == '(':
                res.append(parse(tokens))
            elif t == ')':
                return res
            else:
                if t.startswith('"'):
                    res.append(t.strip('"'))
                elif t.isdigit():
                    res.append(int(t))
                else:
                    res.append(t)
        return res
    return parse(tokens)


def divide_host_port(domain: str, use_ssl: bool):
    if ':' not in domain:
        if use_ssl: return domain, 993
        else: return domain, 143
    parts = domain.split(':')
    if len(parts) != 2:
        print(f' Неверный формат --server\n Ожидается: строка:число\n Получено: {domain}')
        exit(1)
    try:
        ip, port = str(parts[0]), int(parts[1])
        return ip, port
    except:
        print(f' Неверный формат --server\n Ожидается: строка:число\n Получено: {domain}')
        exit(1)


def recv_line(sock):
    global recv_buf
    while b"\r\n" not in recv_buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise Exception("Соединение закрыто")
        recv_buf += chunk
    line, _, recv_buf = recv_buf.partition(b"\r\n")
    return (line + b"\r\n").decode(errors="replace")

def recv_exact(sock, n):
    global recv_buf
    while len(recv_buf) < n:
        chunk = sock.recv(4096)
        if not chunk:
            raise Exception("Соединение закрыто")
        recv_buf += chunk
    data, recv_buf = recv_buf[:n], recv_buf[n:]
    return data.decode(errors="replace")


def read_response(sock, tag):
    lines = []
    while True:
        line = recv_line(sock)
        while True:
            match = re.search(r"\{(\d+)\}\r\n$", line)
            if not match:
                break
            size = int(match.group(1))
            lines.append(line)
            data = recv_exact(sock, size)
            lines.append(data)
            # после literal сервер продолжает ту же логическую строку
            line = recv_line(sock)

        lines.append(line)

        if line.startswith(tag + " "):
            break
    return lines


def status_ok(resp, tag):
    # ищем строку с тегом и проверяем OK
    for line in resp:
        if line.startswith(tag + " "):
            return " OK " in line
    return False


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='IMAP-клиент для чтения писем из ящика')
    parser.add_argument('--ssl', action='store_true',
        help='разрешить использование SSL, становится порт по умолчанию 993')
    parser.add_argument('-s', '--server', required=True,
        help='адрес или доменное имя IMAP-сервера [address:port] порт по умолчанию 143')
    parser.add_argument('-n', nargs='+', type=int, metavar='N',
        help='диапазон писем от N1 до N2 (по умолчанию все)')
    parser.add_argument('-u', '--user', required=True,
        help='имя пользователя (пароль будет спрошен позже)')
    args = parser.parse_args()

    SSL_FLAG = args.ssl
    HOST, PORT = divide_host_port(args.server, SSL_FLAG)
    USER = args.user

    if args.n:
        if len(args.n) == 1:
            N1, N2 = args.n[0], args.n[0]
        else:
            N1, N2 = args.n[0], args.n[1]
    else:
        N1, N2 = None, None

    with open('password.txt', 'r', encoding='utf-8') as f:
        PASSWORD = f.read().strip()
    ##PASSWORD = getpass.getpass(f"Пароль для {USER}@{HOST}: ")

    sock = socket.create_connection((HOST, PORT))
    if SSL_FLAG:
        context = ssl.create_default_context()
        sock = context.wrap_socket(sock, server_hostname=HOST)
    sock.settimeout(30)

    # читаем приветствие
    greeting = recv_line(sock)
    print("S:", greeting.rstrip())

    # логин
    safe_user = USER.replace('\\', '\\\\').replace('"', '\\"')
    safe_pass = PASSWORD.replace('\\', '\\\\').replace('"', '\\"')
    login_tag = f"A{tag_counter:03d}"
    resp = send_cmd(sock, f'LOGIN "{safe_user}" "{safe_pass}"')
    if not status_ok(resp, login_tag):
        print("Ошибка логина:")
        for l in resp: print(l.rstrip())
        sock.close()
        exit(1)
    print("Логин OK")

    # SELECT INBOX
    sel_tag = f"A{tag_counter:03d}"
    resp = send_cmd(sock, "SELECT INBOX")
    if not status_ok(resp, sel_tag):
        print("Ошибка SELECT:")
        for l in resp: print(l.rstrip())
        send_cmd(sock, "LOGOUT")
        sock.close()
        exit(1)

    exists = 0
    for line in resp:
        m = re.search(r"\* (\d+) EXISTS", line)
        if m:
            exists = int(m.group(1))
    print(f"Всего писем: {exists}")

    if exists == 0:
        send_cmd(sock, "LOGOUT")
        sock.close()
        exit(0)

    # определяем диапазон
    if N1 is None:
        start, end = 1, exists
    else:
        start = N1
        end = min(exists, N2)

    if start > end:
        print("Пустой диапазон")
        send_cmd(sock, "LOGOUT")
        sock.close()
        exit(0)

    # FETCH заголовков для каждого письма
    for i in range(start, end + 1):
        print("\n" + "=" * 60)
        print(f"Письмо #{i}")
        # размер
        resp = send_cmd(sock, f"FETCH {i} RFC822.SIZE")
        for line in resp:
            m = re.search(r"RFC822\.SIZE (\d+)", line)
            if m:
                print(f"Размер: {m.group(1)} байт")

        # заголовки From, To, Subject, Date
        resp = send_cmd(sock, f'FETCH {i} BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE)]')
        # ответ содержит literal с заголовками
        for j, line in enumerate(resp):
            if re.search(r"\{(\d+)\}\r\n$", line) and j + 1 < len(resp):
                headers = resp[j + 1]
                headers = re.sub(r"\r\n[ \t]+", " ", headers)

                for hline in headers.split("\r\n"):
                    if not hline.strip():
                        continue
                    if ":" in hline:
                        name, value = hline.split(":", 1)
                        value = decode_header_value(value.strip())
                        print(f"{name}: {value}")
                break
                
        ## получаем аттачи
        resp = send_cmd(sock, f"FETCH {i} BODYSTRUCTURE")
        bs_data = ""
        for line in resp:
            if "BODYSTRUCTURE" in line:
                bs_data += line

        if bs_data:
            try:
                bs_start = bs_data.find("BODYSTRUCTURE")
                bs_str = bs_data[bs_start + len("BODYSTRUCTURE"):].strip()
                bs = parse_bs_string(bs_str)

                attachments = parse_bodystructure(bs)

                print(f"Вложений: {len(attachments)}")
                for name, size in attachments:
                    print(f"  - {name} ({size} байт)")
            except Exception as e:
                print("Ошибка разбора вложений:", e)

    # LOGOUT
    send_cmd(sock, "LOGOUT")
    sock.close()



