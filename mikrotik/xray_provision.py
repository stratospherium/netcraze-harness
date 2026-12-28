#!/usr/bin/env python3
"""
xray (VLESS + Reality) на OpenWrt-роутере RB2011: клиент, перенесённый из РАБОЧЕГО конфига
проекта, без печати секретов и без записи их на этот ПК. Правило пользователя (28.12.2026):
«весь трафик РФ — напрямую».

Что делает:
  1. читает конфиг xray из источника (tar.gz бэкапа Entware или json-файл), берёт ОДИН
     vless/reality-исходящий (--outbound <тег>; без флага — первый такой): целиком, с сервером,
     портом, UUID, publicKey, shortId, serverName, fingerprint, flow;
  2. отвязывает от интерфейса старого роутера и привязывает к WAN этого (sockopt.interface):
     соединения xray к VPS всегда уходят в WAN и не попадают в прозрачное перенаправление;
  3. собирает конфиг: socks 127.0.0.1:1080 (для проверок), dokodemo-door :1501 (прозрачный
     режим LAN, с sniffing), исходящие proxy/direct/block и маршрутизацию:
       приватные адреса (явные CIDR + geoip:private) → direct
       игровые порты 3724,1119,6113-6119          → direct
       российские домены (geosite: списки *-ru, tld-ru) → direct
       российские адреса (geoip:ru)               → direct
       остальное → proxy
     domainStrategy=IPIfNonMatch: домен, не попавший в списки, разрешается через системный DNS
     и сверяется с geoip:ru — так напрямую уходит и то, чего нет в списках доменов;
  4. геобазы: на роутере должны лежать /usr/share/xray/geoip.dat и geosite.dat, обрезанные до
     нужных списков (owrt_geodata.py download/trim; здесь — автоматическая установка и сверка
     sha256, полные файлы в 17+13 МБ в 128 МБ ОЗУ не лезут);
  5. `xray run -test` НА РОУТЕРЕ до включения службы; затем служба; затем канареечный тест:
     exit-IP напрямую против socks, и ГЛАВНОЕ — маршрут каждого пробного запроса по журналу
     xray («[socks-local >> direct]»): российский домен, российский IP, домен вне списков
     с российским IP, нероссийский сайт. Печатаются только факты (да/нет, маскированные адреса).

Границы: ключи существуют только в памяти процесса и в /etc/xray/config.json на
роутере (0600). В журналы, харнес и репозиторий они не попадают.

Запуск (python -I):
  xray_provision.py --host 192.168.1.58 --wan-if eth0.2 --from-tar <backup.tar.gz> --member ./etc/xray/config.json
      [--outbound prox-main] [--test-only] [--domain-strategy IPIfNonMatch] [--no-geodata]
  xray_provision.py --host 192.168.1.58 --check-only      # только канареечный тест
"""
import argparse
import copy
import hashlib
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import netboot_run as nr  # noqa: E402
import owrt_geodata as gd  # noqa: E402

REMOTE_CFG = "/etc/xray/config.json"
GEO_DIR = os.path.join(nr.LOCAL, "geodata", "trimmed")
PRIVATE = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
           "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]
# пробы маршрута: (что, команда curl, ожидаемый исходящий). IP-проба — адрес из российского диапазона.
PROBE_RU_DOMAIN = ("российский домен ya.ru", "curl -s -m 12 -o /dev/null --socks5-hostname 127.0.0.1:1080 https://ya.ru/")
PROBE_RU_IP = ("российский адрес по IP", "curl -s -m 8 -o /dev/null --socks5 127.0.0.1:1080 http://77.88.8.8/")
PROBE_WORLD = ("нероссийский сайт", "curl -s -m 25 -o /dev/null --socks5-hostname 127.0.0.1:1080 https://api.ipify.org/")
# кандидаты для проверки IPIfNonMatch: домен вне российских списков, но с российским IP
# (28.12.2026: tass.com, lukoil.com, rosneft.com, alfabank.com, gazprom.com — вне списков, адрес в geoip:ru)
IPIF_CANDIDATES = ["tass.com", "lukoil.com", "rosneft.com", "alfabank.com", "gazprom.com", "vtb.ru", "sberbank.ru"]
# журнал xray пишет «входящий >> исходящий» для туннеля и «входящий -> исходящий» для direct
TAG_RE = r"'\[[a-z0-9-]+ +(>>|->) +[a-z0-9-]+\]'"
TAG_PARSE = re.compile(r"\[([a-z0-9-]+) +(?:>>|->) +([a-z0-9-]+)\]")
IPV4 = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
IP_FULL = re.compile(r"\b\d+\.\d+\.\d+\.\d+\b")
IP_MASK = re.compile(r"\b(\d+\.\d+)\.\d+\.\d+\b")


def say(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def load_source(args):
    if args.from_tar:
        import tarfile
        with tarfile.open(args.from_tar, "r:gz") as t:
            return json.loads(t.extractfile(args.member).read().decode("utf-8"))
    with open(args.from_json, encoding="utf-8") as f:
        return json.load(f)


def pick_outbound(cfg, tag):
    cands = [o for o in cfg.get("outbounds", []) if o.get("protocol") == "vless"
             and (o.get("streamSettings") or {}).get("security") == "reality"]
    for o in cands:
        if o.get("tag") == tag:
            return copy.deepcopy(o)
    raise SystemExit(f"нет vless/reality-исходящего с тегом {tag}; есть: {[o.get('tag') for o in cands]}")


def ru_rules(geo_dir):
    """«Весь трафик РФ — напрямую»: домены и адреса России, только списки, которые реально есть в обрезанных базах."""
    return [
        {"type": "field", "ip": PRIVATE + ["geoip:" + n for n in gd.kept_lists(geo_dir, "geoip") if n == "private"],
         "outboundTag": "direct"},
        {"type": "field", "port": "3724,1119,6113-6119", "outboundTag": "direct"},
        {"type": "field", "domain": ["geosite:" + n for n in gd.kept_lists(geo_dir, "geosite")], "outboundTag": "direct"},
        {"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"},
    ]


def build_config(ob, wan_if, geo_dir, domain_strategy="IPIfNonMatch"):
    ss = ob.setdefault("streamSettings", {})
    ss["sockopt"] = {"interface": wan_if}
    ob["tag"] = "proxy"
    return {
        "log": {"loglevel": "warning"},
        # системный DNS роутера: для российских доменов даёт российские же адреса (гео-DNS провайдера)
        "dns": {"servers": ["localhost"], "queryStrategy": "UseIPv4"},
        "inbounds": [
            {"tag": "socks-local", "listen": "127.0.0.1", "port": 1080, "protocol": "socks",
             "settings": {"auth": "noauth", "udp": False}},
            {"tag": "transparent", "listen": "0.0.0.0", "port": 1501, "protocol": "dokodemo-door",
             "settings": {"network": "tcp", "followRedirect": True},
             "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False}},
        ],
        "outbounds": [ob, {"tag": "direct", "protocol": "freedom", "settings": {}},
                      {"tag": "block", "protocol": "blackhole", "settings": {}}],
        "routing": {"domainStrategy": domain_strategy, "rules": ru_rules(geo_dir)},
    }


def ensure_geodata(host, geo_dir):
    """На роутере в /usr/share/xray должны лежать geoip.dat/geosite.dat с тем же sha256, что на ПК.
    Если нет или другие — ставит (через stdin) и проверяет пробным конфигом. False — баз нет."""
    want = {}
    for name in gd.KEEP:
        p = os.path.join(geo_dir, name)
        if not os.path.exists(p):
            say(f"нет {os.path.relpath(p, nr.LOCAL)} — сначала owrt_geodata.py download и trim")
            return False
        with open(p, "rb") as f:
            want[name] = hashlib.sha256(f.read()).hexdigest()
    out, rc = nr.owrt_ssh_run(host, f"sha256sum {gd.REMOTE_DIR}/geoip.dat {gd.REMOTE_DIR}/geosite.dat 2>&1 | awk '{{print $1}}'", timeout=120)
    have = out.split()
    if rc == 0 and have == [want["geoip.dat"], want["geosite.dat"]]:
        say("геобазы на роутере совпадают с локальными (sha256)")
        return True
    say("геобазы на роутере отсутствуют или отличаются — ставлю")
    return gd.cmd_install(argparse.Namespace(host=host, dir=geo_dir)) == 0


def owrt_ssh_stdin(target, remote, data):
    """cat > remote через stdin (данные не проходят ни через командную строку, ни через диск ПК)."""
    out, rc = nr.owrt_ssh_run(target, f"umask 077; cat > {remote}", timeout=60, stdin=data)
    return out, rc


def resolve_on_router(host_name, via):
    """IPv4 адрес имени — с самого роутера (его DNS), чтобы не зависеть от DNS ПК.
    Берётся строка Address ПОСЛЕ Name: до неё busybox nslookup печатает адрес самого сервера."""
    out, _ = nr.owrt_ssh_run(via, "nslookup " + host_name + " 2>/dev/null | awk '/^Name:/{f=1} f && /^Address/ && $2 ~ /^[0-9]+\\./ {print $2; exit}'",
                             timeout=20)
    m = re.match(r"\d+\.\d+\.\d+\.\d+", out.strip())
    return m.group(0) if m else ""


def route_of(sh, curl_cmd):
    """Пробный запрос через socks → маршрут из журнала xray: 'входящий -> исходящий' (или '')."""
    sh(curl_cmd, 40)
    out, _ = sh(f"sleep 1; logread | grep -i xray | grep accepted | tail -1 | grep -oE {TAG_RE}", 30)
    m = TAG_PARSE.search(out)
    return f"{m.group(1)} -> {m.group(2)}" if m else ""


def canary(a, v):
    sh = lambda cmd, t=90: nr.owrt_ssh_run(a.host, cmd, timeout=t)  # noqa: E731
    out, rc = sh("echo 'direct:'; curl -4 -m 20 -sS https://api.ipify.org 2>&1 | head -1; echo; echo 'via socks:'; "
                 "curl -4 -m 25 -sS --socks5-hostname 127.0.0.1:1080 https://api.ipify.org 2>&1 | head -1; echo", 120)
    say("канареечный тест exit-IP (адреса маскируются):\n" + IP_MASK.sub(r"\1.x.x", out.strip()))
    ips = IP_FULL.findall(out)
    direct = ips[0] if ips else ""
    via_ip = ips[1] if len(ips) > 1 else ""
    tunnel_ok = bool(via_ip) and via_ip != direct
    if v is not None:
        addr = v["address"]
        server_ip = addr if IPV4.match(addr) else resolve_on_router(addr, a.host)
        say(f"exit совпадает с адресом VPS из конфига: {'да' if via_ip and server_ip and via_ip == server_ip else 'нет'}")
    say(f"туннель (нероссийский трафик через socks): {'РАБОТАЕТ' if tunnel_ok else 'не работает — exit через socks не получен'}")
    if tunnel_ok:
        out, rc = sh("curl -4 -m 60 -sS -o /dev/null -w '%{speed_download} %{time_total}' "
                     "--socks5-hostname 127.0.0.1:1080 https://speed.cloudflare.com/__down?bytes=10000000 2>&1 | tail -1", 90)
        try:
            spd, tot = out.split()[:2]
            say(f"скорость через туннель: {float(spd) / 1_000_000:.2f} МБ/с (10 МБ за {float(tot):.1f} с)")
        except Exception:
            say(f"тест скорости: {out.strip()[:120]}")
        say("время на роутере (UTC): " + sh("date -u +%FT%TZ")[0].strip())

    say("«весь трафик РФ — напрямую», маршрут из журнала xray:")
    ok_ru = True
    for label, curl_cmd in (PROBE_RU_DOMAIN, PROBE_RU_IP):
        route = route_of(sh, curl_cmd)
        good = route.endswith("-> direct")
        ok_ru = ok_ru and good
        say(f"   {label}: {route or 'нет записи в журнале'} — {'напрямую ✓' if good else 'НЕ напрямую'}")
    # IPIfNonMatch: домен ВНЕ российских списков, чей адрес (по DNS роутера) входит в geoip:ru
    site_p = os.path.join(a.geodata, "geosite.dat")
    site = open(site_p, "rb").read() if os.path.exists(site_p) else b""
    chosen, ip = "", ""
    for c in IPIF_CANDIDATES:
        if c.encode() in site:
            continue
        ip = resolve_on_router(c, a.host)
        if ip and gd.ip_in_geoip(a.geodata, ip):
            chosen = c
            break
    if chosen:
        route = route_of(sh, f"curl -s -m 15 -o /dev/null --socks5-hostname 127.0.0.1:1080 https://{chosen}/")
        good = route.endswith("-> direct")
        ok_ru = ok_ru and good
        say(f"   домен вне списков с российским адресом ({chosen} → {IP_MASK.sub(r'\1.x.x', ip)}): {route or 'нет записи'} — "
            f"{'напрямую по адресу ✓' if good else 'НЕ напрямую: не сработал DNS внутри xray или IPIfNonMatch'}")
    else:
        say("   проверка «домен вне списков, адрес российский»: не нашлось кандидата")
    route = route_of(sh, PROBE_WORLD[1])
    say(f"   {PROBE_WORLD[0]}: {route or 'нет записи'} — {'через туннель ✓' if route.endswith('-> proxy') else 'НЕ через туннель'}")
    say(f"== ИТОГ по РФ: {'весь российский трафик уходит напрямую' if ok_ru else 'ЕСТЬ РОССИЙСКИЙ ТРАФИК НЕ НАПРЯМУЮ'}")
    say("память роутера после загрузки списков: " + sh("free | sed -n 2p")[0].strip())
    return 0 if (ok_ru and tunnel_ok) else 1


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="xray VLESS+Reality клиент на OpenWrt: весь трафик РФ — напрямую")
    ap.add_argument("--host", default="192.168.1.58")
    ap.add_argument("--wan-if", default="eth0.2")
    ap.add_argument("--from-tar")
    ap.add_argument("--member", default="./etc/xray/config.json")
    ap.add_argument("--from-json")
    ap.add_argument("--outbound", help="тег vless/reality-исходящего в источнике; без него — первый такой")
    ap.add_argument("--domain-strategy", default="IPIfNonMatch", help="AsIs | IPIfNonMatch | IPOnDemand")
    ap.add_argument("--geodata", default=GEO_DIR, help="каталог с обрезанными geoip.dat/geosite.dat")
    ap.add_argument("--no-geodata", action="store_true", help="не проверять/не ставить геобазы (правила РФ тогда не работают)")
    ap.add_argument("--new-uuid", action="store_true",
                    help="сгенерировать СОБСТВЕННЫЙ UUID для этого роутера вместо UUID из источника "
                         "(печатается один раз — его нужно добавить в список клиентов на VPS)")
    ap.add_argument("--test-only", action="store_true", help="только xray run -test, службу не трогать")
    ap.add_argument("--check-only", action="store_true", help="не менять конфиг: только канареечный тест и пробы маршрута")
    a = ap.parse_args(argv)
    if a.check_only:
        return canary(a, None)
    if not (a.from_tar or a.from_json):
        ap.error("нужен --from-tar или --from-json")

    if not a.no_geodata and not ensure_geodata(a.host, a.geodata):
        say("ОШИБКА: без геобаз правила «РФ напрямую» не заработают")
        return 2
    src = load_source(a)
    cands = [o for o in src.get("outbounds", []) if o.get("protocol") == "vless"
             and (o.get("streamSettings") or {}).get("security") == "reality"]
    tag = a.outbound or (cands[0].get("tag") if cands else None)
    if tag is None:
        raise SystemExit("в источнике нет vless/reality-исходящего")
    ob = pick_outbound(src, tag)
    v, u = ob["settings"]["vnext"][0], ob["settings"]["vnext"][0]["users"][0]
    rs = ob["streamSettings"]["realitySettings"]
    new_uuid = ""
    if a.new_uuid:
        import uuid as uuidlib
        new_uuid = str(uuidlib.uuid4())
        for user in v["users"]:
            user["id"] = new_uuid
    say(f"исходящий {tag}: network={ob['streamSettings'].get('network')} порт={v['port']} "
        f"flow={u.get('flow')} fingerprint={rs.get('fingerprint')} адрес=<len {len(v['address'])}> "
        f"uuid={'СВОЙ, сгенерирован' if new_uuid else 'из источника'} (<len {len(u['id'])}>) pbk=<len {len(rs['publicKey'])}> "
        f"sid=<len {len(rs['shortId'])}> sni=<len {len(rs['serverName'])}>")
    cfg = build_config(ob, a.wan_if, a.geodata, a.domain_strategy)
    data = json.dumps(cfg, ensure_ascii=False, indent=1).encode("utf-8")
    say(f"конфиг собран: {len(data)} байт; исходящих {len(cfg['outbounds'])}, входящих {len(cfg['inbounds'])}, "
        f"правил маршрутизации {len(cfg['routing']['rules'])}, domainStrategy={cfg['routing']['domainStrategy']}")

    out, rc = owrt_ssh_stdin(a.host, REMOTE_CFG, data)
    if rc != 0:
        say(f"ОШИБКА записи конфига: rc={rc} {out.strip()}")
        return 2
    sh = lambda cmd, t=90: nr.owrt_ssh_run(a.host, cmd, timeout=t)  # noqa: E731
    out, rc = sh(f"chmod 600 {REMOTE_CFG}; ls -la {REMOTE_CFG}; jsonfilter -i {REMOTE_CFG} -e '@.outbounds[*].tag' 2>&1 | tr '\\n' ' '; echo; "
                 "ls -la /usr/share/xray/ 2>&1 | awk 'NR>1{{print $5, $9}}' | tr '\\n' ' '; echo; "
                 "XRAY_LOCATION_ASSET=/usr/share/xray xray run -test -config " + REMOTE_CFG + " 2>&1 | tail -4", 180)
    say("на роутере (перечитано):\n" + out.strip())
    if "Configuration OK" not in out:
        say("ОШИБКА: xray не принял конфиг")
        return 2
    if new_uuid:
        # сверка перечитыванием: UUID на роутере совпадает с новым (на печать — только факт)
        out, rc = sh(f"jsonfilter -i {REMOTE_CFG} -e '@.outbounds[0].settings.vnext[0].users[0].id'", 30)
        say("UUID на роутере перечитан: " + ("совпадает с новым ✓" if out.strip() == new_uuid else "НЕ совпал!"))
        say(f"UUID для регистрации на VPS (в список клиентов VLESS): {new_uuid}")
    if a.test_only:
        return 0
    out, rc = sh("uci set xray.enabled.enabled='1'; uci commit xray; /etc/init.d/xray enable; /etc/init.d/xray restart; sleep 6; "
                 "pgrep -a xray | head -2; netstat -ltn 2>/dev/null | grep -E ':1080|:1501'; "
                 "pid=$(pgrep xray | head -1); grep -E 'VmRSS|VmHWM' /proc/$pid/status; "
                 "logread | grep -i xray | grep -iE 'error|failed|warn' | tail -4", 90)
    say("служба:\n" + out.strip())
    if ":1080" not in out:
        say("ОШИБКА: xray не слушает 1080")
        return 1
    return canary(a, v)


if __name__ == "__main__":
    sys.exit(main())
