#!/usr/bin/env python3
"""
Проверка пути до Reality-сервера с этого ПК: доходит ли TCP до адреса сервера или
перехватывается прозрачным прокси шлюза (Keenetic) раньше. Ничего не меняет.

Приём 1 (TTL=1): SYN с TTL=1 до сервера. Пакет, который шлюз ПЕРЕНАПРАВИЛ на себя
(REDIRECT в PREROUTING → локальный стек), доходит до прокси шлюза без уменьшения TTL —
соединение устанавливается. Пакет, который шлюз МАРШРУТИЗИРУЕТ, умирает на шлюзе
(TTL истёк) — соединения нет. Контроль: тот же сервер с обычным TTL; второй контроль —
ping с TTL=1 (должен ответить «TTL истёк» с первого прыжка).

Приём 2 (SNI-проба): два ClientHello на адрес сервера — с SNI из конфига (маскировка)
и с посторонним SNI. Reality-сервер без аутентификации в обоих случаях отдаёт
сертификат сайта-прикрытия. Прозрачный прокси шлюза со sniffing+destOverride —
сертификат того имени, что в SNI (второй случай отличим).

Печатаются только факты (да/нет, классы), адреса маскируются.

Запуск (python -I):
  path_probe.py --from-tar <backup.tar.gz> [--member ./etc/xray/config.json] [--outbound prox-main ...]
"""
import argparse
import os
import re
import socket
import ssl
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import xray_provision as xp  # noqa: E402

FOREIGN_SNI = "example.com"


def say(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def mask(t):
    return xp.IP_MASK.sub(r"\1.x.x", str(t))


def ttl_readback():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        return s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
    finally:
        s.close()


def tcp_connect(ip, port, ttl=0, timeout=6):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if ttl:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        s.connect((ip, port))
        return "соединение установлено"
    except socket.timeout:
        return "нет ответа (таймаут)"
    except OSError as e:
        return f"ошибка {e.__class__.__name__} errno={e.errno}"
    finally:
        s.close()


def tls_who(ip, port, sni, timeout=8):
    """Кому выдан сертификат, который отдаёт адрес: (CN субъекта, организация издателя)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as s:
                cert = s.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return f"сертификат не проходит проверку: {e.verify_message[:80]}", ""
    except (OSError, ssl.SSLError) as e:
        return f"TLS не завершён: {e.__class__.__name__}", ""
    # cert['subject'] = ((('commonName', '...'),), (('organizationName', '...'),), ...)
    def field(key, short):
        for rdn in cert.get(key, ()):
            for k, v in rdn if isinstance(rdn, tuple) else ():
                if k == short:
                    return v
        return ""
    return field("subject", "commonName"), field("issuer", "organizationName")


def ping_ttl1(ip):
    try:
        r = subprocess.run(["ping", "-n", "2", "-w", "1500", "-i", "1", ip], capture_output=True,
                           text=True, encoding="oem", errors="replace", timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return "ping не выполнен"
    out = (r.stdout or "").replace("\r", "")
    if "TTL expired" in out or "срок жизни" in out or "TTL истек" in out or "TTL=" in out and "превышен" in out.lower():
        hop = re.search(r"from\s+(\d+\.\d+\.\d+\.\d+)|от\s+(\d+\.\d+\.\d+\.\d+)", out, re.I)
        return "ответ «TTL истёк» от " + (mask(hop.group(1) or hop.group(2)) if hop else "первого прыжка")
    if "Reply from" in out or "Ответ от" in out:
        return "ОТВЕТ ОТ САМОГО АДРЕСА с TTL=1 — адрес на расстоянии одного прыжка"
    return "ответа нет (" + " ".join(out.strip().splitlines()[-3:])[:120] + ")"


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Проверка пути до Reality-сервера: перехват прозрачным прокси шлюза")
    ap.add_argument("--from-tar")
    ap.add_argument("--member", default="./etc/xray/config.json")
    ap.add_argument("--from-json")
    ap.add_argument("--outbound", nargs="+", default=["prox-main", "prox-reserve", "prox-f3"])
    a = ap.parse_args(argv)
    if not (a.from_tar or a.from_json):
        ap.error("нужен --from-tar или --from-json")
    src = xp.load_source(a)
    for tag in a.outbound:
        try:
            ob = xp.pick_outbound(src, tag)
        except SystemExit as e:
            say(str(e))
            continue
        v = ob["settings"]["vnext"][0]
        sni = ob["streamSettings"]["realitySettings"].get("serverName", "")
        try:
            ips = sorted({ai[4][0] for ai in socket.getaddrinfo(v["address"], v["port"], socket.AF_INET, socket.SOCK_STREAM)})
        except OSError as e:
            say(f"-- {tag}: имя не разрешается ({e.__class__.__name__})")
            continue
        for ip in ips[:2]:
            say(f"-- {tag}: адрес {mask(ip)} порт {v['port']}")
            say(f"   ping TTL=1:      {ping_ttl1(ip)}")
            say(f"   TCP TTL=обычный: {tcp_connect(ip, v['port'])}")
            say(f"   TCP TTL=1:       {tcp_connect(ip, v['port'], ttl=1)}"
                f" (сокет: TTL={ttl_readback()} — контроль, что опция применилась)")
            say(f"   TCP TTL=1 порт 22: {tcp_connect(ip, 22, ttl=1)}  (перехватываются и другие порты?)")
            cn, org = tls_who(ip, v["port"], sni)
            if not cn:
                say(f"   TLS SNI=маскировка: {org}")
                continue
            say(f"   TLS SNI=маскировка: CN={'совпадает с SNI' if cn == sni else cn[:60]}"
                f"{'; издатель: ' + org if org else ''}")
            cn2, org2 = tls_who(ip, v["port"], FOREIGN_SNI)
            if not cn2:
                say(f"   TLS SNI=посторонний: {org2}")
                continue
            verdict = ("SNI управляет адресом назначения = путь перехвачен прокси со sniffing" if cn2 == FOREIGN_SNI
                       else "тот же сайт-прикрытие (адрес назначения не зависит от SNI)")
            say(f"   TLS SNI=посторонний: CN={'постороннее имя' if cn2 == FOREIGN_SNI else cn2[:60]}"
                f"{'; издатель: ' + org2 if org2 else ''} → {verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
