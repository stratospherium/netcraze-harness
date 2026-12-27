#!/usr/bin/env python3
"""
xray (VLESS + Reality) на OpenWrt-роутере: клиент, перенесённый из РАБОЧЕГО конфига
другого роутера проекта, без печати секретов и без записи их на этот ПК.

Что делает:
  1. читает конфиг xray из указанного источника (tar.gz бэкапа Entware или json-файл),
     берёт ОДИН vless/reality-исходящий по тегу (--outbound prox-reserve) — целиком,
     с сервером, портом, UUID, publicKey, shortId, serverName, fingerprint, flow;
  2. отвязывает от интерфейса старого роутера (sockopt.interface=eth3 у Keenetic) и
     привязывает к WAN этого (sockopt.interface=<--wan-if>): соединения xray к VPS
     всегда уходят напрямую в WAN и не попадают в прозрачное перенаправление;
  3. собирает конфиг: socks 127.0.0.1:1080 (для проверок), dokodemo-door :1501
     (прозрачный режим LAN), исходящие proxy/direct/block, частные сети — напрямую;
  4. `xray run -test` НА РОУТЕРЕ до включения службы; затем служба, затем канареечный
     тест: exit-IP через socks против прямого, скорость. Печатаются только факты
     (да/нет, длины, версии), не значения.

Границы: ключи существуют только в памяти процесса и в /etc/xray/config.json на
роутере (0600). В журналы, харнес и репозиторий они не попадают.

Запуск (python -I):
  xray_provision.py --host 192.168.1.58 --wan-if eth0.2 --from-tar <backup.tar.gz> --member ./etc/xray/config.json
      --outbound prox-reserve [--test-only]
  xray_provision.py --host 192.168.1.58 --check-only      # только канареечный тест
"""
import argparse
import copy
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import netboot_run as nr  # noqa: E402

REMOTE_CFG = "/etc/xray/config.json"
PRIVATE = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
           "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]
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


def build_config(ob, wan_if):
    ss = ob.setdefault("streamSettings", {})
    ss["sockopt"] = {"interface": wan_if}
    ob["tag"] = "proxy"
    return {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["1.1.1.1"], "queryStrategy": "UseIPv4"},
        "inbounds": [
            {"tag": "socks-local", "listen": "127.0.0.1", "port": 1080, "protocol": "socks",
             "settings": {"auth": "noauth", "udp": False}},
            {"tag": "transparent", "listen": "0.0.0.0", "port": 1501, "protocol": "dokodemo-door",
             "settings": {"network": "tcp", "followRedirect": True},
             "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False}},
        ],
        "outbounds": [ob, {"tag": "direct", "protocol": "freedom", "settings": {}},
                      {"tag": "block", "protocol": "blackhole", "settings": {}}],
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "ip": PRIVATE, "outboundTag": "direct"},
            {"type": "field", "port": "3724,1119,6113-6119", "outboundTag": "direct"},
        ]},
    }


def owrt_ssh_stdin(target, remote, data):
    """cat > remote через stdin (данные не проходят ни через командную строку, ни через диск ПК)."""
    env = {k: v for k, v in os.environ.items() if k not in ("SSH_ASKPASS", "SSH_ASKPASS_REQUIRE")}
    opts = ["-o", "ConnectTimeout=8", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"UserKnownHostsFile={nr.KNOWN_HOSTS_OWRT}", "-o", "LogLevel=ERROR",
            "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no"]
    p = subprocess.Popen(["ssh", *opts, f"root@{target}", f"umask 077; cat > {remote}"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    try:
        out, _ = p.communicate(data, timeout=60)
        return out.decode("utf-8", "replace"), p.returncode
    except subprocess.TimeoutExpired:
        p.kill()
        return "[TIMEOUT]", -1


def resolve_on_router(host_name, via):
    """IPv4 адрес имени — с самого роутера (его DNS), чтобы не зависеть от DNS ПК."""
    out, _ = nr.owrt_ssh_run(via, f"nslookup {host_name} 2>/dev/null | awk '/^Address/ && $2 ~ /[0-9]+\\./ {{print $2; exit}}'",
                             timeout=20)
    m = IP_FULL.search(out)
    return m.group(0) if m else ""


def canary(a, v):
    sh = lambda cmd, t=90: nr.owrt_ssh_run(a.host, cmd, timeout=t)  # noqa: E731
    out, rc = sh("echo 'direct:'; curl -4 -m 20 -sS https://api.ipify.org 2>&1 | head -1; echo; echo 'via socks:'; "
                 "curl -4 -m 25 -sS --socks5-hostname 127.0.0.1:1080 https://api.ipify.org 2>&1 | head -1; echo", 90)
    say("канареечный тест exit-IP (адреса маскируются):\n" + IP_MASK.sub(r"\1.x.x", out.strip()))
    ips = IP_FULL.findall(out)
    direct = ips[0] if ips else ""
    via_ip = ips[1] if len(ips) > 1 else ""
    ok = bool(via_ip) and via_ip != direct
    if v is not None:
        addr = v["address"]
        server_ip = addr if IPV4.match(addr) else resolve_on_router(addr, a.host)
        say(f"exit совпадает с адресом VPS из конфига: {'да' if via_ip and server_ip and via_ip == server_ip else 'нет'}")
    say(f"итог: exit через туннель {'ОТЛИЧАЕТСЯ от прямого — туннель работает' if ok else 'НЕ отличается от прямого или нет ответа'}")
    if ok:
        out, rc = sh("curl -4 -m 60 -sS -o /dev/null -w '%{speed_download} %{time_total}' "
                     "--socks5-hostname 127.0.0.1:1080 https://speed.cloudflare.com/__down?bytes=10000000 2>&1 | tail -1", 90)
        try:
            spd, tot = out.split()[:2]
            say(f"скорость через туннель: {float(spd) / 1_000_000:.2f} МБ/с (10 МБ за {float(tot):.1f} с)")
        except Exception:
            say(f"тест скорости: {out.strip()[:120]}")
        say("время на роутере (UTC): " + sh("date -u +%FT%TZ")[0].strip())
    return 0 if ok else 1


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="xray VLESS+Reality клиент на OpenWrt из рабочего конфига проекта (без печати секретов)")
    ap.add_argument("--host", default="192.168.1.58")
    ap.add_argument("--wan-if", default="eth0.2")
    ap.add_argument("--from-tar")
    ap.add_argument("--member", default="./etc/xray/config.json")
    ap.add_argument("--from-json")
    ap.add_argument("--outbound", default="prox-reserve")
    ap.add_argument("--test-only", action="store_true", help="только xray run -test, службу не трогать")
    ap.add_argument("--check-only", action="store_true", help="не менять конфиг: только канареечный тест exit-IP")
    a = ap.parse_args(argv)
    if a.check_only:
        return canary(a, None)
    if not (a.from_tar or a.from_json):
        ap.error("нужен --from-tar или --from-json")

    src = load_source(a)
    ob = pick_outbound(src, a.outbound)
    v, u = ob["settings"]["vnext"][0], ob["settings"]["vnext"][0]["users"][0]
    rs = ob["streamSettings"]["realitySettings"]
    say(f"исходящий {a.outbound}: network={ob['streamSettings'].get('network')} порт={v['port']} "
        f"flow={u.get('flow')} fingerprint={rs.get('fingerprint')} адрес=<len {len(v['address'])}> "
        f"uuid=<len {len(u['id'])}> pbk=<len {len(rs['publicKey'])}> sid=<len {len(rs['shortId'])}> "
        f"sni=<len {len(rs['serverName'])}>")
    cfg = build_config(ob, a.wan_if)
    data = json.dumps(cfg, ensure_ascii=False, indent=1).encode("utf-8")
    say(f"конфиг собран: {len(data)} байт; исходящих {len(cfg['outbounds'])}, входящих {len(cfg['inbounds'])}")

    out, rc = owrt_ssh_stdin(a.host, REMOTE_CFG, data)
    if rc != 0:
        say(f"ОШИБКА записи конфига: rc={rc} {out.strip()}")
        return 2
    sh = lambda cmd, t=90: nr.owrt_ssh_run(a.host, cmd, timeout=t)  # noqa: E731
    out, rc = sh(f"chmod 600 {REMOTE_CFG}; ls -la {REMOTE_CFG}; jsonfilter -i {REMOTE_CFG} -e '@.outbounds[*].tag' 2>&1 | tr '\\n' ' '; echo; "
                 "xray run -test -config " + REMOTE_CFG + " 2>&1 | tail -3", 120)
    say("на роутере (перечитано):\n" + out.strip())
    if "Configuration OK" not in out:
        say("ОШИБКА: xray не принял конфиг")
        return 2
    if a.test_only:
        return 0
    out, rc = sh("uci set xray.enabled.enabled='1'; uci commit xray; /etc/init.d/xray enable; /etc/init.d/xray restart; sleep 4; "
                 "pgrep -a xray | head -2; netstat -ltn 2>/dev/null | grep -E ':1080|:1501'; logread | grep -i xray | tail -4", 60)
    say("служба:\n" + out.strip())
    if ":1080" not in out:
        say("ОШИБКА: xray не слушает 1080")
        return 1
    return canary(a, v)


if __name__ == "__main__":
    sys.exit(main())
