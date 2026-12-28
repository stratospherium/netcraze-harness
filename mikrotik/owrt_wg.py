#!/usr/bin/env python3
"""
WireGuard-клиент на RB2011 (OpenWrt): канал управления до WG-сервера домашнего Keenetic —
та же схема, что у роутера подруги: роутер сам звонит домой, входящие порты не нужны.

Что делает:
  install-packages — apk add kmod-wireguard wireguard-tools luci-proto-wireguard; modprobe, без ребута;
  keygen            — /etc/wireguard/rb2011.key (закрытый, 0600) и /etc/wireguard/<peer>.psk (preshared-key),
                      если их нет; закрытые ключи с роутера не уходят, наружу показывается только публичный;
  setup             — интерфейс wg0 (proto wireguard) с адресом, пир с публичным ключом сервера и
                      endpoint, зона фаервола «только управление» (input ACCEPT, forward REJECT),
                      затем ifup и доказательства из нового подключения: `wg show`, handshake,
                      ping WG-адреса сервера через туннель;
  endpoint --set    — сменить endpoint (дома: LAN-адрес Keenetic; в другом месте: его DNS-имя);
  status            — только чтение;
  remove            — снять интерфейс, зону и ключи.

Страховки: всё через uci (откатчивается uci revert/restore), скрипты на роутер — через stdin (`sh -s`),
preshared-key генерируется на роутере и читается с него только по явному запросу --print-psk
(для следующего шага — добавления пира на Keenetic).

Запуск (python -I):
  owrt_wg.py install-packages
  owrt_wg.py keygen
  owrt_wg.py setup --server-key <pubkey Keenetic> [--address 10.20.20.3/32] [--allowed 10.20.20.0/24]
      [--endpoint 192.168.1.1:51821] [--peer keenetic] [--no-psk] [--mtu 1420]
  owrt_wg.py status | endpoint --set <host:port> | remove
Возврат setup: 0 — туннель поднялся и подтверждён; 1 — интерфейс есть, но handshake/пинг не прошли; 2 — ошибка.
"""
import argparse
import os
import re
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import netboot_run as nr  # noqa: E402

IFACE, ZONE, PEER = "wg0", "wgmgmt", "keenetic"
KEY_DIR = "/etc/wireguard"


def say(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def sh_script(host, script, timeout=60):
    return nr.owrt_ssh_run(host, "sh -s", timeout=timeout, stdin=script.encode("utf-8"))


def state_script():
    return (
        "echo '--- пакеты:'; apk list -I 2>/dev/null | grep -E '^(kmod-wireguard|wireguard-tools|luci-proto-wireguard)' | cut -d' ' -f1 | tr '\\n' ' '; echo\n"
        "echo '--- модуль:'; lsmod | grep -E '^wireguard ' | awk '{print \"загружен, использований \"$1}' || echo 'НЕ загружен'\n"
        "echo '--- ключи:'; ls -la " + KEY_DIR + "/ 2>/dev/null | awk 'NR>1{print $1, $9}'\n"
        "echo '--- uci:'; uci -q show network.wg0 | sed 's/^network\\.//' | tr '\\n' ' '; echo\n"
        "for p in $(uci -q show network | grep -E '=wireguard_peer$' | cut -d. -f2 | cut -d= -f1); do uci -q show network.$p | sed 's/^network\\.//' | tr '\\n' ' '; echo; done\n"
        "uci -q show network | grep -E 'preshared_key|private_key' | sed -E \"s/=.*/=<скрыто>/\" | tr '\\n' ' '; echo\n"
        "echo '--- зона:'; uci -q show firewall | grep -E 'wgmgmt|wg0' | sed 's/^firewall\\.//' | tr '\\n' ' '; echo\n"
        "echo '--- wg show:'; wg show 2>&1 | sed -E 's/(private key|preshared key): .*/\\1: (скрыто)/'\n"
        "echo '--- маршрут:'; ip route | grep -E '^10\\.' | head -5\n"
        "echo '--- ping сервера через туннель:'; [ -f /tmp/zcode-wg-server-ip ] && ping -c2 -W2 \"$(cat /tmp/zcode-wg-server-ip)\" 2>&1 | tail -2 || echo '(адрес сервера в туннеле не задан: setup --server-ip)'\n"
    )


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="WireGuard-клиент на RB2011: канал управления до WG-сервера Keenetic")
    ap.add_argument("what", choices=["install-packages", "keygen", "setup", "status", "endpoint", "remove"])
    ap.add_argument("--host", default="192.168.1.58")
    ap.add_argument("--server-key", help="публичный ключ WG-сервера Keenetic (base64, 44 символа)")
    ap.add_argument("--server-ip", help="WG-адрес сервера в туннеле (для контрольного пинга), например 10.20.20.1")
    ap.add_argument("--address", default="10.20.20.3/32", help="адрес RB2011 в туннеле")
    ap.add_argument("--allowed", default="10.20.20.0/24", help="куда ведёт туннель (allowed-ips пира)")
    ap.add_argument("--endpoint", default="192.168.1.1:51821", help="WG-сервер Keenetic: дома — LAN-адрес, в мире — DNS-имя")
    ap.add_argument("--peer", default=PEER)
    ap.add_argument("--mtu", default="1420")
    ap.add_argument("--keepalive", default="25")
    ap.add_argument("--no-psk", action="store_true", help="без preshared-key")
    ap.add_argument("--print-psk", action="store_true", help="keygen: показать preshared-key (для добавления пира на Keenetic)")
    ap.add_argument("--set", dest="endpoint_set", help="endpoint: новое значение host:port")
    a = ap.parse_args(argv)
    H = a.host
    if a.what == "status":
        out, rc = sh_script(H, state_script())
        say(out.strip())
        return 0 if rc == 0 else 1

    if a.what == "install-packages":
        # busybox ash не знает PIPESTATUS: код apk ловим через файл, а не через конвейер
        out, rc = sh_script(H, "apk add kmod-wireguard wireguard-tools luci-proto-wireguard > /tmp/zcode-apk.log 2>&1; rc=$?; tail -12 /tmp/zcode-apk.log; rm -f /tmp/zcode-apk.log\n"
                               "echo \"apk rc=$rc\"\n"
                               "modprobe wireguard 2>&1; lsmod | grep -E '^wireguard ' | awk '{print \"модуль:\", $1}'\n"
                               "wg --version 2>&1\n"
                               "ls /lib/netifd/proto/wireguard.sh 2>&1\n"
                               "df -k /overlay | tail -1\n", timeout=240)
        say(out.strip())
        return 0 if "apk rc=0" in out and "модуль:" in out else 1

    if a.what == "keygen":
        if not re.fullmatch(r"[A-Za-z0-9_-]+", a.peer):
            say("ОШИБКА: --peer только буквы/цифры")
            return 2
        out, rc = sh_script(H, "umask 077\nmkdir -p " + KEY_DIR + "\n"
                               "[ -s " + KEY_DIR + "/rb2011.key ] || wg genkey > " + KEY_DIR + "/rb2011.key\n"
                               "chmod 600 " + KEY_DIR + "/rb2011.key\n"
                               "echo \"public-key: $(wg pubkey < " + KEY_DIR + "/rb2011.key)\"\n"
                               "[ -s " + KEY_DIR + "/" + a.peer + ".psk ] || wg genpsk > " + KEY_DIR + "/" + a.peer + ".psk\n"
                               "chmod 600 " + KEY_DIR + "/" + a.peer + ".psk\n"
                               "ls -la " + KEY_DIR + "/ | awk 'NR>1{print $1, $5, $9}'\n"
                               + ("echo \"preshared-key: $(cat " + KEY_DIR + "/" + a.peer + ".psk)\"\n" if a.print_psk else ""))
        say(out.strip())
        return 0 if rc == 0 and "public-key:" in out else 2

    if a.what == "endpoint":
        m = re.fullmatch(r"([0-9A-Za-z_.\-]+):(\d{1,5})", a.endpoint_set or "")
        if not m:
            say("ОШИБКА: --set должно быть host:port")
            return 2
        out, rc = sh_script(H, "uci set network." + a.peer + ".endpoint_host=" + m.group(1) + "; uci set network." + a.peer + ".endpoint_port=" + m.group(2) + "; "
                               "uci commit network; ifup " + IFACE + "; sleep 6; wg show " + IFACE + " endpoints; wg show " + IFACE + " latest-handshakes\n")
        say(out.strip())
        return 0 if rc == 0 else 1

    if a.what == "remove":
        out, rc = sh_script(H, "ifdown " + IFACE + " 2>/dev/null; "
                               "for p in $(uci -q show network | grep -E '=wireguard_peer$' | cut -d. -f2 | cut -d= -f1); do uci -q delete network.$p; done\n"
                               "uci -q delete network." + IFACE + "\n"
                               "for z in $(uci -q show firewall | grep -F \"name='" + ZONE + "'\" | cut -d. -f2 | cut -d= -f1); do uci -q delete firewall.$z; done\n"
                               "uci commit network; uci commit firewall; /etc/init.d/firewall reload >/dev/null 2>&1; echo 'firewall rc='$?\n"
                               "rm -f " + KEY_DIR + "/rb2011.key " + KEY_DIR + "/" + a.peer + ".psk /tmp/zcode-wg-server-ip\n"
                               "wg show 2>&1 | head -2; ls " + KEY_DIR + "/ 2>&1\n")
        say(out.strip())
        return 0 if rc == 0 else 1

    # ---- setup
    if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", a.server_key or ""):
        say("ОШИБКА: --server-key должен быть публичным ключом WireGuard (44 символа base64)")
        return 2
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}/\d{1,2}", a.address) or not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}/\d{1,2}", a.allowed):
        say("ОШИБКА: --address и --allowed должны быть IPv4-подсетями")
        return 2
    m = re.fullmatch(r"([0-9A-Za-z_.\-]+):(\d{1,5})", a.endpoint)
    if not m:
        say("ОШИБКА: --endpoint должен быть host:port")
        return 2
    host, port = m.group(1), int(m.group(2))
    if not 1 <= port <= 65535:
        say("ОШИБКА: порт вне диапазона")
        return 2

    out, rc = sh_script(H, "wg --version >/dev/null 2>&1 && echo wg-ok; ls /lib/netifd/proto/wireguard.sh >/dev/null 2>&1 && echo proto-ok; "
                               "[ -s " + KEY_DIR + "/rb2011.key ] && echo key-ok; " + ("true" if a.no_psk else "[ -s " + KEY_DIR + "/" + a.peer + ".psk ] && echo psk-ok"))
    say("preflight: " + " ".join(out.split()))
    need = ["wg-ok", "proto-ok", "key-ok"] + ([] if a.no_psk else ["psk-ok"])
    if rc != 0 or any(n not in out for n in need):
        say("ОШИБКА: не хватает пакетов или ключей — сначала install-packages, keygen")
        return 2

    # списки сбрасываем отдельными командами до batch (в batch нет «-list»), затем заполняем заново
    script = (
        "uci -q delete network." + IFACE + ".addresses; uci -q delete network." + a.peer + ".allowed_ips\n"
        "uci -q batch <<'EOF'\n"
        "set network." + IFACE + "=interface\n"
        "set network." + IFACE + ".proto='wireguard'\n"
        "set network." + IFACE + ".private_key='" + KEY_DIR + "/rb2011.key'\n"
        "set network." + IFACE + ".mtu='" + a.mtu + "'\n"
        "set network." + IFACE + ".route_allowed_ips='1'\n"
        "add_list network." + IFACE + ".addresses='" + a.address + "'\n"
        "set network." + a.peer + "=wireguard_peer\n"
        "set network." + a.peer + ".public_key='" + a.server_key + "'\n"
        "set network." + a.peer + ".endpoint_host='" + host + "'\n"
        "set network." + a.peer + ".endpoint_port='" + str(port) + "'\n"
        "set network." + a.peer + ".persistent_keepalive='" + a.keepalive + "'\n"
        + ("set network." + a.peer + ".preshared_key='" + KEY_DIR + "/" + a.peer + ".psk'\n" if not a.no_psk else "")
        + "add_list network." + a.peer + ".allowed_ips='" + a.allowed + "'\n"
        "commit network\n"
        "set firewall." + ZONE + "=zone\n"
        "set firewall." + ZONE + ".name='" + ZONE + "'\n"
        "set firewall." + ZONE + ".network='" + IFACE + "'\n"
        "set firewall." + ZONE + ".input='ACCEPT'\n"
        "set firewall." + ZONE + ".output='ACCEPT'\n"
        "set firewall." + ZONE + ".forward='REJECT'\n"
        "commit firewall\n"
        "EOF\n"
        "echo 'uci rc='$?\n"
        "/etc/init.d/firewall reload >/dev/null 2>&1; echo 'firewall rc='$?\n"
        "ifup " + IFACE + "\n"
        + ("echo '" + a.server_ip + "' > /tmp/zcode-wg-server-ip\n" if a.server_ip else "")
        + "sleep 8\n"
        "ip -4 addr show " + IFACE + " 2>&1 | grep inet\n"
        "echo '--- wg show:'; wg show " + IFACE + " 2>&1 | sed -E 's/(private key|preshared key): .*/\\1: (скрыто)/'\n"
    )
    out, rc = sh_script(H, script, timeout=120)
    say(out.strip())
    if rc != 0 or "uci rc=0" not in out:
        say("ОШИБКА: конфиг не применился")
        return 2
    # доказательства из нового подключения: handshake (до ~25 с) и пинг сервера в туннеле
    ok_hs, out = False, ""
    for _ in range(6):
        out, rc = sh_script(H, "wg show " + IFACE + " latest-handshakes | awk '{print ($2==0 ? \"нет\" : \"был, \" $2)}'; "
                               "wg show " + IFACE + " transfer | awk '{print \"rx=\" $2 \" tx=\" $3}'\n")
        if rc == 0 and "нет" not in out.split("\n")[0] and re.search(r"\b1[67]\d{8}\b", out):
            ok_hs = True
            break
        time.sleep(4)
    say("handshake (новое подключение): " + out.strip().replace("\n", " "))
    ping = ""
    if a.server_ip:
        out, rc = sh_script(H, f"ping -c3 -W2 {a.server_ip} 2>&1 | tail -2\n")
        ping = out.strip().replace("\n", " | ")
        say(f"ping {a.server_ip} через туннель: {ping}")
    good = ok_hs and (not a.server_ip or " 0% packet loss" in ping or "3 received" in ping or "3 packets received" in ping)
    say("== ИТОГ: " + ("туннель поднялся: handshake есть" + (", пинг сервера проходит" if a.server_ip and good else
                          (", но пинг сервера НЕ проходит" if a.server_ip else "")) if ok_hs else
                      "интерфейс поднят, но handshake нет — проверь пир на стороне Keenetic и endpoint"))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
