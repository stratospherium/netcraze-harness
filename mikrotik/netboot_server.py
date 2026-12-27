#!/usr/bin/env python3
"""
Netboot-сервер для RouterBOOT (MikroTik RB2011): ответ BOOTP/DHCP + TFTP ровно одному
клиенту — роутеру по MAC. Отдаёт один образ один раз и выходит.

Зачем так (проверено по первоисточникам, см. mikrotik/openwrt-rb2011/README.md):
  * RouterBOOT в режиме boot-protocol=bootp (заводской) шлёт классические BOOTP-запросы,
    DHCP-сервер Keenetic их игнорирует — нет гонки предложений; при boot-protocol=dhcp
    он шлёт DHCPDISCOVER (vendor class "Mips_boot") и принимает ответ любого DHCP-сервера.
  * Ответ: yiaddr — адрес роутера, siaddr — TFTP-сервер (этот ПК), file — имя образа;
    дальше RouterBOOT забирает файл по TFTP (RRQ → DATA → ACK, блоки 512 байт).

Правила («автоматика без ошибок»):
  * таймаут на всё: общий срок работы, ретрансляции TFTP, зависшие передачи;
  * отвечает ТОЛЬКО на перечисленные MAC роутера (BOOTP) и только на его IP (TFTP); чужим — ничего.
    ВАЖНО: RouterBOOT представляется БАЗОВЫМ MAC платы (на RB2011 это MAC порта sfp1),
    а не MAC ether1 — задавайте оба (--client-mac можно повторять);
  * DHCP-ответы (OFFER/ACK) по умолчанию ВЫКЛЮЧЫ: их даёт только --dhcp. Иначе сервер
    отвечает на обычный DHCPDISCOVER работающего RouterOS и навязывает ему свой lease
    (ошибка первого прогона 28.12.2026). RouterBOOT в bootp шлёт чистый BOOTP без опций;
  * окно RouterBOOT: около 10 секунд сразу после старта, запросы каждые ~0,35 с.
  * после полной передачи больше не отвечает — роутер не уйдёт в цикл загрузок;
  * каждый пакет и каждое состояние пишется в журнал и в файл состояния (JSON), чтобы
    внешний сценарий следил за прогрессом, а не гадал;
  * --self-test: полный прогон по loopback (BOOTP → TFTP → сверка sha256) на нестандартных
    портах, в сеть ничего не отправляется;
  * --listen-test: встать на настоящие порты 67/69 и только СЛУШАТЬ указанное число минут
    (ничего не отвечая) — проверка, что сокет вообще получает широковещательные запросы.

Коды возврата: 0 — образ передан целиком; 2 — ошибка; 3 — истёк срок, передачи не было.

Запуск (python с -I):
  netboot_server.py --image <initramfs.bin> --client-mac <MAC-ether1> --client-mac <базовый-MAC-платы>
      [--client-ip 192.168.1.58] [--server-ip 192.168.1.2] [--filename openwrt.bin]
      [--max-minutes 20] [--status-file st.json]
  netboot_server.py --self-test --image <initramfs.bin>
  netboot_server.py --listen-test --image <initramfs.bin> --max-minutes 2
"""
import argparse
import hashlib
import json
import os
import select
import socket
import struct
import sys
import time

MAGIC = b"\x63\x82\x53\x63"
OP_RRQ, OP_DATA, OP_ACK, OP_ERR, OP_OACK = 1, 3, 4, 5, 6
MAX_BLKSIZE = 1468   # 1468 + 4 байта заголовка = предельный UDP в Ethernet MTU 1500
RETRY_S = 2.0
MAX_RETRIES = 12


def log(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def mac_bytes(s):
    b = bytes(int(x, 16) for x in s.split(":"))
    if len(b) != 6:
        raise ValueError(f"MAC должен быть 6 октетов: {s}")
    return b


# ---- BOOTP / DHCP ------------------------------------------------------------

def parse_bootp(data):
    """BOOTREQUEST/BOOTREPLY → dict или None (не BOOTP)."""
    if len(data) < 236 or data[0] not in (1, 2):
        return None
    op, htype, hlen, hops, xid, secs, flags, ciaddr, yiaddr, siaddr, giaddr = struct.unpack(
        ">BBBBIHH4s4s4s4s", data[:28])
    if hlen > 16:
        return None
    req = dict(op=op, htype=htype, hlen=hlen, xid=xid, secs=secs, flags=flags, ciaddr=ciaddr,
               yiaddr=yiaddr, siaddr=siaddr, giaddr=giaddr, chaddr=data[28:28 + hlen],
               file=data[108:236].split(b"\0")[0], opts={}, dhcp=None)
    if len(data) >= 240 and data[236:240] == MAGIC:
        i = 240
        while i + 1 < len(data):
            code = data[i]
            i += 1
            if code == 0:
                continue
            if code == 255:
                break
            n = data[i]
            i += 1
            req["opts"][code] = data[i:i + n]
            i += n
        if req["opts"].get(53):
            req["dhcp"] = req["opts"][53][0]
    return req


def build_reply(req, yiaddr, siaddr, bcast, filename, dhcp_type=None, router=None, lease=3600):
    """BOOTREPLY (dhcp_type=None) или DHCP OFFER(2)/ACK(5). Заголовок 236 байт + sname + file."""
    aton = socket.inet_aton
    head = struct.pack(">BBBBIHH4s4s4s4s", 2, req["htype"], req["hlen"], 0, req["xid"], 0,
                       req["flags"] | 0x8000, b"\0" * 4, aton(yiaddr), aton(siaddr), req["giaddr"])
    chaddr = req["chaddr"] + b"\0" * (16 - len(req["chaddr"]))
    f = filename.encode("ascii") + b"\0"
    if len(f) > 128:
        raise ValueError("имя файла длиннее 127 символов")
    body = head + chaddr + b"\0" * 64 + f + b"\0" * (128 - len(f))
    if dhcp_type is None:
        return body + b"\0" * 64

    def opt(code, val):
        return bytes([code, len(val)]) + val

    options = (MAGIC + opt(53, bytes([dhcp_type])) + opt(54, aton(siaddr))
               + opt(51, struct.pack(">I", lease)) + opt(1, aton("255.255.255.0"))
               + opt(28, aton(bcast)) + opt(3, aton(router)) + opt(66, siaddr.encode())
               + opt(67, filename.encode()) + opt(150, aton(siaddr)) + b"\xff")
    out = body + options
    return out + b"\0" * max(0, 300 - len(out))


# ---- TFTP ----------------------------------------------------------------------

def parse_rrq(data):
    """RRQ → (имя, режим, опции) или None."""
    if len(data) < 4 or struct.unpack(">H", data[:2])[0] != OP_RRQ:
        return None
    parts = data[2:].split(b"\0")
    if len(parts) < 2:
        return None
    fname = parts[0].decode("ascii", "replace")
    mode = parts[1].decode("ascii", "replace").lower()
    items = [p.decode("ascii", "replace") for p in b"\0".join(parts[2:]).split(b"\0")]
    opts = {}
    for i in range(0, len(items) - 1, 2):
        if items[i]:
            opts[items[i].lower()] = items[i + 1]
    return fname, mode, opts


def parse_ack(data):
    """ACK (opcode 4) → номер блока; иначе None."""
    if len(data) < 4 or struct.unpack(">H", data[:2])[0] != OP_ACK:
        return None
    return struct.unpack(">H", data[2:4])[0]


def parse_error(data):
    """TFTP ERROR (opcode 5) → (код, сообщение); иначе None."""
    if len(data) < 4 or struct.unpack(">H", data[:2])[0] != 5:
        return None
    return struct.unpack(">H", data[2:4])[0], data[4:].split(b"\0")[0].decode("ascii", "replace")


class Transfer:
    """Один TFTP-клиент: stop-and-wait, ретрансляции, свой таймер."""

    def __init__(self, image, opts):
        self.image = image
        self.blksize = 512
        self.block = 0            # последний отправленный блок
        self.state = "oack" if opts else "data"
        self.oack_opts = {}
        self.last_tx = 0.0
        self.retries = 0
        self.done = False
        self.started = time.time()
        if "blksize" in opts:
            # Подтверждаем РОВНО запрошенное, если оно безопасно: RouterBOOT просит 1452 и
            # отвергает чужое значение (урок второго прогона 28.12.2026: OACK с 1428 → ERROR).
            try:
                v = int(opts["blksize"])
            except ValueError:
                v = 512
            if 8 <= v <= MAX_BLKSIZE:
                self.blksize = v
                self.oack_opts["blksize"] = str(v)
        if "tsize" in opts:
            self.oack_opts["tsize"] = str(len(image))
        if opts and not self.oack_opts:
            self.state = "data"        # подтверждать нечего — сразу DATA по 512 (RFC 2349)

    def data_block(self, n):
        return self.image[(n - 1) * self.blksize: n * self.blksize]

    def current_packet(self):
        """Повторить последний отправленный пакет (правило TFTP о дублях)."""
        if self.state == "oack":
            return self.next_packet()
        return struct.pack(">HH", OP_DATA, self.block) + self.data_block(self.block)

    def next_packet(self):
        """Следующий пакет: OACK или DATA с номером block+1."""
        if self.state == "oack":
            body = b""
            for k, v in self.oack_opts.items():
                body += k.encode() + b"\0" + v.encode() + b"\0"
            return struct.pack(">H", OP_OACK) + body
        self.block += 1
        return struct.pack(">HH", OP_DATA, self.block) + self.data_block(self.block)

    def on_ack(self, n):
        """ACK от клиента → 'next' | 'retx' | 'done' | None."""
        if self.state == "oack":
            if n != 0:
                return None
            self.state = "data"         # клиент принял опции → дальше DATA с блока 1
            return "next"
        if n == self.block - 1 and self.block > 1:
            return "retx"          # дубликат ACK: клиент не получил block — послать снова
        if n != self.block:
            return None
        self.retries = 0
        if self.state == "last":
            return "done"
        if len(self.data_block(self.block)) < self.blksize:
            self.state = "last"
            return "done"
        return "next"


class Server:
    def __init__(self, a):
        self.a = a
        with open(a.image, "rb") as f:
            self.image = f.read()
        self.sha = hashlib.sha256(self.image).hexdigest()
        self.macs = {mac_bytes(m) for m in a.client_mac}
        self.allow_tftp = {a.client_ip}
        self.offered = set()
        self.foreign = {}
        if a.self_test:
            self.allow_tftp.add("127.0.0.1")
        self.deadline = time.time() + a.max_minutes * 60
        self.s67 = self._socket(a.bind, a.bootp_port)
        self.s69 = self._socket(a.bind, a.tftp_port)
        self.transfers = {}
        self.finished_at = None
        self.st = dict(state="listening", pid=os.getpid(), image_sha256=self.sha,
                       image_size=len(self.image), bootp_requests=0, replies=0, ignored=0,
                       tftp_started=None, tftp_bytes=0, tftp_done=None, events=[])

    def _socket(self, bind, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind((bind, port))
        s.setblocking(False)
        return s

    def status(self):
        if self.a.status_file:
            tmp = self.a.status_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.st, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.a.status_file)

    def event(self, state, msg):
        log(msg)
        self.st["state"] = state
        self.st["events"].append(f"{time.strftime('%H:%M:%S')} {msg}")
        self.st["events"] = self.st["events"][-300:]
        self.status()

    def handle_bootp(self, data, addr):
        req = parse_bootp(data)
        if not req or req["op"] != 1:
            self.st["ignored"] += 1
            log(f"порт 67: не BOOTP-запрос от {addr[0]} ({len(data)} байт) — молчу")
            return
        names = {None: "BOOTP", 1: "DHCPDISCOVER", 2: "DHCPOFFER", 3: "DHCPREQUEST", 4: "DHCPDECLINE",
                 5: "DHCPACK", 6: "DHCPNAK", 7: "DHCPRELEASE", 8: "DHCPINFORM"}
        what = names.get(req["dhcp"], f"DHCP type {req['dhcp']}")
        vendor = req["opts"].get(60, b"").decode("ascii", "replace")
        if req["chaddr"] not in self.macs:
            self.st["ignored"] += 1
            m = req["chaddr"].hex(":")
            n = self.foreign.get(m, 0) + 1
            self.foreign[m] = n
            if n == 1:
                log(f"{what} от ЧУЖОГО MAC {m} ({addr[0]}) — молчу. Пакет: htype={req['htype']} hlen={req['hlen']} "
                    f"xid=0x{req['xid']:08x} secs={req['secs']} flags=0x{req['flags']:04x} "
                    f"file='{req['file'].decode('ascii', 'replace')}' vendor='{vendor}' opts={sorted(req['opts'])} "
                    f"len={len(data)}. Если это роутер — добавьте его MAC в --client-mac")
            elif n % 25 == 0:
                log(f"{what} от ЧУЖОГО MAC {m}: уже {n} пакетов — молчу")
            self.status()
            return
        self.st["bootp_requests"] += 1
        desc = (f"{what} от РОУТЕРА {req['chaddr'].hex(':')} {addr[0]} xid=0x{req['xid']:08x} secs={req['secs']} "
                f"flags=0x{req['flags']:04x} file='{req['file'].decode('ascii', 'replace')}'"
                + (f" vendor='{vendor}' opts={sorted(req['opts'])}" if req["opts"] else " (чистый BOOTP)"))
        if self.a.listen_test:
            log(desc + " (listen-test: не отвечаю)")
            self.status()
            return
        if self.transfers or self.finished_at is not None:
            log(desc + " — молчу (образ уже отдаётся/отдан)")
            return
        typ = None
        if req["dhcp"] is not None:
            if not self.a.dhcp:
                log(desc + " — DHCP-ответы выключены (--dhcp), молчу")
                return
            if req["dhcp"] == 1 and 60 in req["opts"]:          # только загрузчик с vendor class
                typ = 2
                self.offered.add(req["xid"])
            elif req["dhcp"] == 3 and req["xid"] in self.offered:   # ACK только на свой OFFER
                typ = 5
            else:
                log(desc + " — не запрос загрузчика, молчу")
                return
        pkt = build_reply(req, self.a.client_ip, self.a.server_ip, self.a.broadcast,
                          self.a.filename, dhcp_type=typ, router=self.a.router)
        # В сеть — broadcast:68; в self-test — обратно источнику (сеть не трогаем).
        dst = addr if addr[0] == "127.0.0.1" else ("255.255.255.255", 68)
        self.s67.sendto(pkt, dst)
        self.st["replies"] += 1
        self.event("offered", desc + " → " + (f"DHCP{'OFFER' if typ == 2 else 'ACK'}" if typ else "BOOTREPLY")
                   + f": yiaddr={self.a.client_ip} siaddr={self.a.server_ip} file={self.a.filename}")

    def handle_tftp(self, data, addr, now):
        rrq = parse_rrq(data)
        if rrq:
            fname, mode, opts = rrq
            if addr[0] not in self.allow_tftp:
                log(f"TFTP RRQ от чужого {addr[0]} ({fname}) — молчу")
                self.st["ignored"] += 1
                return
            if self.a.listen_test:
                log(f"TFTP RRQ от {addr[0]} '{fname}' (listen-test: не отвечаю)")
                return
            if self.finished_at is not None:
                log(f"TFTP RRQ от {addr[0]} после передачи — молчу")
                return
            if addr in self.transfers and now - self.transfers[addr].last_tx < 1.0:
                t = self.transfers[addr]        # повтор RRQ: клиент не получил первый пакет
                self.s69.sendto(t.current_packet(), addr)
                return
            if self.transfers:
                stale = [k for k, v in self.transfers.items() if now - v.last_tx > 10]
                for k in stale:
                    log(f"TFTP: старая передача {k[0]}:{k[1]} отброшена")
                    del self.transfers[k]
                if self.transfers:
                    log(f"TFTP RRQ от {addr[0]}:{addr[1]} — идёт другая передача, молчу")
                    return
            t = Transfer(self.image, opts)
            t.last_tx = now
            self.transfers[addr] = t
            self.st["tftp_started"] = time.strftime("%H:%M:%S")
            self.event("tftp", f"TFTP RRQ от {addr[0]}:{addr[1]} file='{fname}' mode={mode} "
                               f"opts={opts} → blksize={t.blksize}")
            self.s69.sendto(t.next_packet(), addr)
            return
        t = self.transfers.get(addr)
        if t is None:
            if parse_ack(data) is not None:
                log(f"TFTP ACK от неизвестного {addr[0]}:{addr[1]} — молчу")
            return
        err = parse_error(data)
        if err:
            self.event("tftp-failed", f"TFTP ERROR от клиента {addr[0]}:{addr[1]}: код {err[0]} '{err[1]}' "
                                      f"(blksize={t.blksize}, state={t.state}, блок {t.block}) — сброс, жду новый RRQ")
            del self.transfers[addr]
            return
        n = parse_ack(data)
        if n is None:
            log(f"TFTP: не ACK и не ERROR от {addr}: {data[:32].hex(' ')} — игнорирую")
            return
        res = t.on_ack(n)
        if res is None:
            return
        t.last_tx = now
        if res == "done":
            t.done = True
            self.finished_at = now
            self.st["tftp_bytes"] = len(self.image)
            self.st["tftp_done"] = time.strftime("%H:%M:%S")
            self.event("tftp-done", f"TFTP передан целиком: {len(self.image)} байт, "
                                    f"{t.block} блоков по {t.blksize}, {now - t.started:.1f} с")
            return
        self.s69.sendto(t.current_packet() if res == "retx" else t.next_packet(), addr)
        if t.block % 2000 == 0:
            self.st["tftp_bytes"] = min(len(self.image), t.block * t.blksize)
            self.status()

    def tick(self, now):
        for addr, t in list(self.transfers.items()):
            if t.done or now - t.last_tx <= RETRY_S:
                continue
            t.retries += 1
            if t.retries > MAX_RETRIES or now - t.started > self.a.transfer_timeout * 60:
                self.event("tftp-failed", f"TFTP: клиент {addr[0]} молчит ({t.retries} ретрансляций, "
                                          f"{now - t.started:.0f} с) — сброс")
                del self.transfers[addr]
                continue
            log(f"TFTP: ретрансляция блок {t.block} (попытка {t.retries})")
            t.last_tx = now
            self.s69.sendto(t.current_packet(), addr)

    def turn(self, timeout):
        """Один оборот: принять всё готовое, обработать таймеры."""
        r, _, _ = select.select([self.s67, self.s69], [], [], timeout)
        for s in r:
            try:
                data, addr = s.recvfrom(65535)
            except OSError as e:
                log(f"recvfrom: {e}")
                continue
            now = time.time()
            if s is self.s67:
                self.handle_bootp(data, addr)
            else:
                self.handle_tftp(data, addr, now)
        self.tick(time.time())

    def run(self):
        self.event("listening", f"слушаю {self.a.bind}:{self.a.bootp_port} (BOOTP/DHCP) и "
                                f":{self.a.tftp_port} (TFTP); MAC клиента {', '.join(sorted(m.hex(':') for m in self.macs))} → "
                                f"{self.a.client_ip}; DHCP-ответы {'вкл' if self.a.dhcp else 'выкл'}; "
                                f"образ {os.path.basename(self.a.image)} "
                                f"{len(self.image)} байт sha256={self.sha[:16]}…; срок {self.a.max_minutes:g} мин"
                                + ("; РЕЖИМ ТОЛЬКО ПРОСЛУШКА" if self.a.listen_test else ""))
        while True:
            now = time.time()
            if now > self.deadline:
                if self.finished_at is not None:
                    self.event("exit", "передача завершена, срок истёк — выхожу")
                    return 0
                self.event("timeout", "истёк срок работы, передачи не было — выхожу")
                return 3
            if self.finished_at is not None and now - self.finished_at > 3:
                self.event("exit", "передача завершена, выхожу")
                return 0
            self.turn(0.25)


# ---- self-test -----------------------------------------------------------------

def self_test(a):
    """Loopback: BOOTP → ответ, TFTP RRQ → все блоки → sha256. Порты нестандартные."""
    with open(a.image, "rb") as f:
        img = f.read()
    a.client_ip, a.server_ip, a.router, a.broadcast = "192.168.1.58", "192.168.1.2", "192.168.1.1", "192.168.1.255"
    a.bind, a.bootp_port, a.tftp_port = "127.0.0.1", 1067, 1069
    a.filename, a.status_file = "openwrt.bin", None
    a.max_minutes, a.transfer_timeout, a.listen_test = 5, 5, False
    a.client_mac = ["02:11:22:33:44:55"]      # учебный MAC, только для loopback
    a.dhcp = False
    srv = Server(a)
    fails = []

    def check(cond, msg):
        log(("ok   " if cond else "FAIL ") + msg)
        if not cond:
            fails.append(msg)

    def udp(port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", port))
        s.settimeout(2.0)
        return s

    try:
        mac = mac_bytes(a.client_mac[0])
        req = (struct.pack(">BBBBIHH4s4s4s4s", 1, 1, 6, 0, 0x11223344, 0, 0x8000,
                           b"\0" * 4, b"\0" * 4, b"\0" * 4, b"\0" * 4)
               + mac + b"\0" * 10 + b"\0" * 64 + b"\0" * 128)
        p = parse_bootp(req)
        check(p is not None and p["chaddr"] == mac and p["dhcp"] is None, "BOOTP-запрос разбирается, это не DHCP")
        r = build_reply(p, a.client_ip, a.server_ip, a.broadcast, a.filename)
        op, _, _, _, xid, _, flags, _, yi, si, _ = struct.unpack(">BBBBIHH4s4s4s4s", r[:28])
        check(op == 2 and xid == 0x11223344 and socket.inet_ntoa(yi) == a.client_ip
              and socket.inet_ntoa(si) == a.server_ip and r[108:236].split(b"\0")[0] == b"openwrt.bin"
              and flags & 0x8000 and len(r) >= 300,
              "BOOTREPLY: op=2, xid сохранён, yiaddr/siaddr/file заполнены, broadcast-флаг, длина ≥ 300")
        opts = MAGIC + bytes([53, 1, 1, 60, 9]) + b"Mips_boot" + bytes([55, 2, 1, 3]) + b"\xff"
        pd = parse_bootp(req[:236] + opts)
        check(pd is not None and pd["dhcp"] == 1 and pd["opts"][60] == b"Mips_boot" and pd["opts"][55] == b"\x01\x03",
              "DHCPDISCOVER разбирается: type=1, vendor='Mips_boot', param list 1,3")
        po = parse_bootp(build_reply(pd, a.client_ip, a.server_ip, a.broadcast, a.filename, dhcp_type=2, router=a.router))
        check(po is not None and po["dhcp"] == 2 and po["opts"][54] == socket.inet_aton(a.server_ip)
              and po["opts"][67] == b"openwrt.bin" and po["opts"][66] == a.server_ip.encode()
              and po["opts"][1] == socket.inet_aton("255.255.255.0"),
              "DHCPOFFER: type=2, server-id(54), bootfile-name(67), TFTP-сервер(66), маска(1)")
        # Разделители — только \x00: в байтовом литерале '\01468' — это восьмеричное '\014' + '68'.
        check(parse_rrq(struct.pack(">H", 1) + b"openwrt.bin\x00octet\x00blksize\x001468\x00tsize\x000\x00\x00")
              == ("openwrt.bin", "octet", {"blksize": "1468", "tsize": "0"}), "TFTP RRQ с blksize/tsize разбирается")
        check(parse_rrq(struct.pack(">H", 1) + b"openwrt.bin\0octet\0") == ("openwrt.bin", "octet", {}),
              "TFTP RRQ без опций разбирается")

        c67 = udp(2068)
        other = bytearray(req)
        other[28:34] = b"\x00\x11\x22\x33\x44\x55"
        c67.sendto(bytes(other), ("127.0.0.1", 1067))
        srv.turn(0.1)
        try:
            c67.settimeout(0.3)
            c67.recv(2048)
            check(False, "чужой MAC не получает ответ")
        except socket.timeout:
            check(srv.st["ignored"] == 1, "чужой MAC не получает ответ (ignored=1)")
        c67.settimeout(2.0)
        c67.sendto(req, ("127.0.0.1", 1067))
        srv.turn(0.1)
        got = c67.recv(2048)
        rp = parse_bootp(got)
        check(rp is not None and socket.inet_ntoa(rp["yiaddr"]) == a.client_ip
              and socket.inet_ntoa(rp["siaddr"]) == a.server_ip and rp["xid"] == 0x11223344,
              "BOOTP по loopback: роутер получил BOOTREPLY с нужными yiaddr/siaddr")
        c67.settimeout(0.3)
        c67.sendto(req[:236] + opts, ("127.0.0.1", 1067))
        srv.turn(0.1)
        try:
            c67.recv(2048)
            check(False, "DHCPDISCOVER без --dhcp не получает ответ")
        except socket.timeout:
            check(True, "DHCPDISCOVER без --dhcp не получает ответ (нет навязанного lease)")
        c67.settimeout(2.0)

        servers = [srv]

        def tftp_get(server, c, sport, rrq, blksize):
            """Клиент: RRQ → (OACK → ACK0) → DATA… → ACK. Возвращает (данные, блоки, опции OACK)."""
            c.sendto(rrq, ("127.0.0.1", sport))
            server.turn(0.1)
            data, _ = c.recvfrom(65535)
            oack = {}
            if struct.unpack(">H", data[:2])[0] == OP_OACK:
                items = [p.decode("ascii", "replace") for p in data[2:].split(b"\0")]
                oack = {items[i]: items[i + 1] for i in range(0, len(items) - 1, 2) if items[i]}
                c.sendto(struct.pack(">HH", OP_ACK, 0), ("127.0.0.1", sport))
                server.turn(0.05)
                data, _ = c.recvfrom(65535)
            got, expect, blocks = b"", 1, 0
            while True:
                op, blk = struct.unpack(">HH", data[:4])
                if op == OP_DATA and blk == expect:
                    got += data[4:]
                    blocks += 1
                    c.sendto(struct.pack(">HH", OP_ACK, blk), ("127.0.0.1", sport))
                    server.turn(0.05)
                    expect += 1
                    if len(data) - 4 < blksize:
                        break
                elif op == OP_DATA and blk == expect - 1:      # дубль данных: подтвердить снова
                    c.sendto(struct.pack(">HH", OP_ACK, blk), ("127.0.0.1", sport))
                    server.turn(0.05)
                else:
                    server.turn(0.05)
                data, _ = c.recvfrom(65535)
            server.turn(0.05)
            return got, blocks, oack

        sha_img = hashlib.sha256(img).hexdigest()
        c69 = udp(2069)
        t0 = time.time()
        got, blocks, oack = tftp_get(srv, c69, 1069, struct.pack(">H", 1) + a.filename.encode() + b"\0octet\0", 512)
        check(oack == {} and hashlib.sha256(got).hexdigest() == sha_img,
              f"TFTP без опций по loopback: {len(got)} байт в {blocks} блоках по 512 за {time.time() - t0:.1f} с, sha256 совпал")
        check(srv.finished_at is not None and srv.st["state"] == "tftp-done", "сервер зафиксировал завершение передачи")
        c69.sendto(struct.pack(">H", 1) + a.filename.encode() + b"\0octet\0", ("127.0.0.1", 1069))
        srv.turn(0.1)
        try:
            c69.settimeout(0.3)
            c69.recv(2048)
            check(False, "после передачи RRQ больше не обслуживается")
        except socket.timeout:
            check(True, "после передачи RRQ больше не обслуживается")
        c67.sendto(req, ("127.0.0.1", 1067))
        before = srv.st["replies"]
        srv.turn(0.1)
        check(srv.st["replies"] == before, "после передачи BOOTP-запрос не отвечает")

        # Второй сервер: RouterBOOT просит blksize=1452 — подтвердить ровно это значение.
        a.bootp_port, a.tftp_port = 1071, 1073
        srv2 = Server(a)
        servers.append(srv2)
        c73 = udp(2073)
        t0 = time.time()
        got2, blocks2, oack2 = tftp_get(srv2, c73, 1073,
                                        struct.pack(">H", 1) + a.filename.encode() + b"\x00octet\x00blksize\x001452\x00", 1452)
        check(oack2 == {"blksize": "1452"}, f"TFTP blksize=1452: OACK подтверждает ровно 1452 (получено {oack2})")
        check(hashlib.sha256(got2).hexdigest() == sha_img,
              f"TFTP с blksize 1452 по loopback: {len(got2)} байт в {blocks2} блоках за {time.time() - t0:.1f} с, sha256 совпал")

        # Третий: blksize больше MTU не подтверждается (сразу DATA по 512); ERROR от клиента
        # сбрасывает передачу; новый RRQ обслуживается с первого блока.
        a.bootp_port, a.tftp_port = 1075, 1077
        srv3 = Server(a)
        servers.append(srv3)
        c77 = udp(2077)
        c77.sendto(struct.pack(">H", 1) + a.filename.encode() + b"\x00octet\x00blksize\x009999\x00", ("127.0.0.1", 1077))
        srv3.turn(0.1)
        d, _ = c77.recvfrom(65535)
        check(struct.unpack(">HH", d[:4]) == (OP_DATA, 1), "blksize=9999 (больше MTU): опция не подтверждается, сразу DATA(1) по 512")
        c77.sendto(struct.pack(">HH", OP_ERR, 8) + b"bad option\x00", ("127.0.0.1", 1077))
        srv3.turn(0.1)
        check(not srv3.transfers and srv3.st["state"] == "tftp-failed", "ERROR от клиента: передача сброшена, в журнале tftp-failed")
        c77.sendto(struct.pack(">H", 1) + a.filename.encode() + b"\x00octet\x00", ("127.0.0.1", 1077))
        srv3.turn(0.1)
        d, _ = c77.recvfrom(65535)
        check(struct.unpack(">HH", d[:4]) == (OP_DATA, 1), "после ERROR новый RRQ обслуживается с первого блока")
        check(parse_error(struct.pack(">HH", 5, 2) + b"Access violation\x00") == (2, "Access violation"), "TFTP ERROR разбирается")
    finally:
        for s_ in servers:
            s_.s67.close()
            s_.s69.close()
    log("SELF-TEST OK — все проверки пройдены" if not fails else f"SELF-TEST: провалов {len(fails)}: {fails}")
    return 0 if not fails else 2


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Netboot-сервер RouterBOOT: BOOTP/DHCP + TFTP для одного MAC")
    ap.add_argument("--image", required=True)
    ap.add_argument("--client-mac", action="append", default=[],
                    help="MAC роутера (повторять: базовый MAC платы — им представляется RouterBOOT — и MAC ether1)")
    ap.add_argument("--client-ip", default="192.168.1.58", help="yiaddr: адрес, который предложим роутеру")
    ap.add_argument("--server-ip", default="192.168.1.2", help="этот ПК (TFTP-сервер)")
    ap.add_argument("--router", default="192.168.1.1")
    ap.add_argument("--broadcast", default="192.168.1.255")
    ap.add_argument("--filename", default="openwrt.bin")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--bootp-port", type=int, default=67)
    ap.add_argument("--tftp-port", type=int, default=69)
    ap.add_argument("--max-minutes", type=float, default=20)
    ap.add_argument("--transfer-timeout", type=float, default=10, help="минут на одну TFTP-передачу")
    ap.add_argument("--status-file")
    ap.add_argument("--dhcp", action="store_true", help="отвечать и на DHCP-запросы загрузчика (boot-protocol=dhcp)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--listen-test", action="store_true", help="только слушать, ничего не отвечать")
    a = ap.parse_args(argv)
    try:
        if a.self_test:
            return self_test(a)
        if not a.client_mac:
            log("ОШИБКА: не задан --client-mac (нужны базовый MAC платы и MAC ether1 роутера)")
            return 2
        return Server(a).run()
    except (ValueError, OSError) as e:
        log(f"ОШИБКА: {e}")
        if a.self_test:
            import traceback
            traceback.print_exc()
        return 2


if __name__ == "__main__":
    sys.exit(main())
