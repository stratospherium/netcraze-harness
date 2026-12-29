"""
Netcraze Harness Doctor v2 — диагностика шлюза подруги СВЕРХУ ВНИЗ:
контрольная плоскость (WG-пир на Keenetic пользователя) -> её роутер ->
Entware/xray -> прозрачный VPN. Все проверки с таймаутами, ничего не виснет.

Урок 21.12: «туннель мёртв» ≠ «роутер умер». Первым делом смотрим пир на
стороне сервера: rxbytes / last-handshake / возраст сессии сервера.
rx=0 с загрузки сервера = пакеты от неё не доходят (устаревший endpoint,
DPI провайдера, роутер выключен). Флешки и Entware тут просто не видны —
винить их до этой проверки нельзя.

Урок 29.12: «24/24» два с половиной дня не видел, что YouTube ходил по QUIC
(udp/443) мимо прокси: правило REJECT исчезло из FORWARD при пересборке
файрвола, а сторож за ним не следил. Теперь каждое правило сторожа
проверяется здесь, а плоскость данных тестируется ПО ПУТИ её клиентов
(источник из её LAN), а не только по пути управления.

Использование:
  python doctor2.py
Пароли (иначе спрашиваются при запуске):
  KEENETIC_PASS       — Keenetic пользователя (серверная сторона WG)
  NETCRAZE_ADMIN_PASS — её роутер, admin (NDMS SSH :22)
  ENTWARE_PASS        — её роутер, root (dropbear :2223; по умолчанию keenetic)
Хосты: KEENETIC_HOST (192.168.1.1), NETCRAZE_HOST (10.20.20.2), KEENETIC_LOGIN (AI).
Код возврата: 0 — всё чисто; 1 — есть FAIL или WARN.
"""
import getpass
import ipaddress
import os
import re
import socket
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from netcraze_toolkit import NetcrazeAPI, ssh_run, tcp_open
from wifi_setup import read_config, wifi_state, matches, fmt

HER = os.environ.get("NETCRAZE_HOST", "10.20.20.2")
HIS = os.environ.get("KEENETIC_HOST", "192.168.1.1")
HIS_LOGIN = os.environ.get("KEENETIC_LOGIN", "AI")
WG_IFACE = "Wireguard1"
WG_PORT = 51821
TROMKA = "77.221.140.43"
HER_LAN = "192.168.2.0/24"
# Сам роутер в её LAN: запросы с этого адреса попадают под то же правило xray
# («источник 192.168.2.0/24 → prox-reserve»), что и её устройства.
HER_LAN_IP = "192.168.2.1"
YT_WATCH = "https://www.youtube.com/watch?v=Bd8_vO5zrjo"
# Последний применённый конфиг её WG (без приватных ключей): источник endpoint,
# когда сам роутер недоступен.
HER_ENDPOINT_RECORD = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "planb-her-client.txt")
NEVER = 2147483647

results, warns = [], []
state = {}  # разобранный вывод сессии Entware: нужен и в плоскости данных


def note(name, ok, detail=""):
    results.append(bool(ok))
    print(("OK   " if ok else "FAIL ") + name + (f" — {detail}" if detail else ""),
          flush=True)


def warn(name, detail=""):
    warns.append(name)
    print("WARN " + name + (f" — {detail}" if detail else ""), flush=True)


def secret(env_name, prompt):
    return os.environ.get(env_name) or getpass.getpass(prompt)


def sections(out):
    """Вывод вида '@name' + строки -> {name: [строки]}."""
    sec, cur = {}, None
    for line in out.splitlines():
        if line.startswith("@") and len(line) > 1 and " " not in line:
            cur = line[1:]
            sec[cur] = []
        elif cur is not None:
            sec[cur].append(line)
    return sec


def uptime_days(ifs):
    """Нижняя граница аптайма: самый старый last-change порта свитча."""
    ages = []
    for v in ifs.values():
        if isinstance(v, dict):
            for p in (v.get("port") or {}).values():
                try:
                    ages.append(float(p.get("last-change", 0)))
                except (AttributeError, TypeError, ValueError):
                    pass
    return max(ages) / 86400 if ages else 0.0


def wan_ipv4(ifs):
    for v in ifs.values():
        if isinstance(v, dict) and v.get("global") and isinstance(v.get("address"), str) \
                and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v["address"]):
            return v["address"]
    return None


def recorded_endpoint():
    try:
        with open(HER_ENDPOINT_RECORD, encoding="utf-8", errors="replace") as f:
            m = re.search(r"endpoint (\S+)", f.read())
        return m.group(1) if m else None
    except OSError:
        return None


def endpoint_check(ep, is_live, wan_ip):
    """Голый IP в endpoint = бомба: сверяем с текущим WAN Keenetic (урок 11)."""
    src = "её running-config" if is_live else "запись planb-her-client.txt (роутер недоступен)"
    if not ep:
        warn("Endpoint её WG", f"не найден ({src})")
        return
    host = ep.rsplit(":", 1)[0]
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if not wan_ip:
        warn(f"Endpoint её WG = {ep}", f"WAN Keenetic не определён, сверить не с чем ({src})")
        return
    if is_ip:
        if host == wan_ip:
            warn(f"Endpoint её WG = {ep}",
                 "совпадает с WAN, но это голый IP: смена адреса провайдером рвёт "
                 f"туннель молча → перевести на KeenDNS/DDNS-имя ({src})")
        else:
            note(f"Endpoint её WG = {ep}", False,
                 f"УСТАРЕЛ: у Keenetic сейчас {wan_ip}, она стучится на чужой адрес. "
                 f"Заменить на её роутере (Интернет → Другие подключения → WireGuard → пир): "
                 f"Endpoint = <KeenDNS-имя или {wan_ip}>:{WG_PORT} ({src})")
        return
    try:
        resolved = socket.gethostbyname(host)
    except OSError as ex:
        note(f"Endpoint её WG = {ep}", False, f"имя не резолвится: {ex} ({src})")
        return
    note(f"Endpoint её WG = {ep}", resolved == wan_ip,
         f"резолвится в {resolved}, WAN Keenetic {wan_ip} ({src})")


def control_plane():
    """Возвращает api, если WG-пир онлайн; иначе None (причина уже напечатана)."""
    try:
        api = NetcrazeAPI(HIS, login=HIS_LOGIN,
                          password=secret("KEENETIC_PASS", f"Пароль Keenetic ({HIS_LOGIN}@{HIS}): "))
        note("Keenetic (твой): веб-API", True, HIS)
    except Exception as ex:
        note("Keenetic (твой): веб-API", False, str(ex)[:70])
        return None
    try:
        ifs = api.interfaces()
        peer = api.wg_peer(WG_IFACE)
        cfg = api.running_config()
    except Exception as ex:
        note("Keenetic: show/interface", False, str(ex)[:70])
        return None

    online = bool(peer.get("online")) or peer.get("rxbytes", 0) > 0
    hs = peer.get("last-handshake")
    note("WG-пир её роутера на Keenetic", online,
         f"online={peer.get('online')} rx={peer.get('rxbytes')} tx={peer.get('txbytes')} "
         f"last-handshake={'никогда' if hs == NEVER else hs} "
         f"remote={peer.get('remote-endpoint-address') or '—'}")
    if not online and peer.get("rxbytes", 0) == 0:
        print(f"     ↳ рукопожатий нет с загрузки Keenetic (аптайм ≥ "
              f"{uptime_days(ifs):.1f} сут): пакеты от неё не доходят. "
              f"Это НЕ флешка и НЕ Entware — их отсюда просто не видно.", flush=True)

    wan_ip = wan_ipv4(ifs)
    listen = re.search(rf"wireguard listen-port {WG_PORT}\b", cfg) is not None
    permit = re.search(rf"permit udp .*port eq {WG_PORT}\b", cfg) is not None
    note(f"Keenetic: WG слушает udp/{WG_PORT}, порт разрешён", listen and permit,
         f"listen-port={'есть' if listen else 'НЕТ'}, "
         f"permit={'есть' if permit else 'НЕТ'}, WAN={wan_ip or '?'}")

    live_ep, live = None, False
    if online and tcp_open(HER, 22):
        out = read_config(secret("NETCRAZE_ADMIN_PASS", f"Пароль admin её роутера ({HER}): "),
                          "running-config")
        m = re.search(r"endpoint (\S+)", out)
        live_ep, live = (m.group(1) if m else None), True
    endpoint_check(live_ep or recorded_endpoint(), live, wan_ip)
    return api if online else None


def router_plane():
    note(f"Туннель: {HER}:22", tcp_open(HER, 22))
    if not results[-1]:
        return
    admin = secret("NETCRAZE_ADMIN_PASS", f"Пароль admin её роутера ({HER}): ")
    out, rc = ssh_run(f"admin@{HER}", "show version", admin, timeout=30)
    model = next((l.strip() for l in out.splitlines()
                  if l.strip().lower().startswith("model")), "")
    note("NDMS SSH её роутера (admin)", rc == 0, model or f"rc={rc}")
    note(f"Веб-морда её роутера http://{HER}", tcp_open(HER, 80))
    run = wifi_state(read_config(admin, "running-config"))
    start = wifi_state(read_config(admin, "startup-config"))
    for label in run:
        note(f"Wi-Fi {label}: целевой и сохранённый (running == startup)",
             matches(run[label], label) and matches(start[label], label),
             f"running: {fmt(run[label])}" +
             ("" if fmt(run[label]) == fmt(start[label]) else f" | startup: {fmt(start[label])}"))


def entware_plane():
    ent = os.environ.get("ENTWARE_PASS", "keenetic")
    note(f"Entware dropbear {HER}:2223", tcp_open(HER, 2223))
    if not results[-1]:
        return
    # Одна SSH-сессия на весь блок. Порядок внутри важен: @conn снимается после
    # запроса к telegram (нужны живые соединения с VPS). Запросы @lanexit/@yt
    # идут с адреса самого роутера в её LAN — так срабатывает то же правило
    # xray, что и для её устройств (урок 29.12).
    cmd = r"""
echo '@mount'; mount; echo '@ps'; ps | grep -v grep | grep -E 'xray|dropbear'
echo '@route'; ip route; echo '@nat'; iptables -t nat -S PREROUTING; iptables -t nat -S vless_all 2>&1
echo '@mtu'; cat /sys/class/net/nwg1/mtu; echo '@xray'; xray version 2>&1 | head -1
echo '@xcfg'; grep -c '"interface": "eth3"' /opt/etc/xray/config.json
curl -m 10 -sS --socks5 127.0.0.1:222 -o /dev/null https://api.telegram.org 2>/dev/null
sleep 1; echo '@conn'; netstat -tn 2>/dev/null | grep 77.221.140.43 | grep ESTABLISHED | head -4
echo '@fwd'; iptables -S FORWARD
echo '@lanexit'; curl --interface @LANIP@ -m 15 -sS --socks5 @LANIP@:222 https://api.ipify.org 2>&1; echo
echo '@yt'; curl --interface @LANIP@ -m 20 -sS --socks5 @LANIP@:222 -H 'Cookie: SOCS=CAI' "@YT@" 2>&1 | grep -o -E '"playabilityStatus":\{"status":"[A-Z_]+"|"reason":"[^"]{0,120}"|"GL":"[A-Za-z]+"' | sort -u
"""
    cmd = cmd.strip().replace("@LANIP@", HER_LAN_IP).replace("@YT@", YT_WATCH)
    out, rc = ssh_run(f"root@{HER}", cmd, ent, port=2223, timeout=80)  # одна сессия = нет lockout
    note("Entware SSH (dropbear :2223, root)", rc == 0, f"rc={rc}")
    if rc != 0:
        print("     " + out.strip().replace("\n", "\n     ")[:300], flush=True)
        return
    sec = sections(out)
    mount, ps = sec.get("mount", []), "\n".join(sec.get("ps", []))
    note("/opt смонтирован (том Entware)", any(" /opt " in l for l in mount))
    vols = [" → ".join([l.split()[0], l.split()[2] if len(l.split()) > 2 else "?"])
            for l in mount if "/tmp/mnt/" in l]
    note("USB-том(а) смонтированы", bool(vols), "; ".join(vols) or "нет /tmp/mnt/*")
    # запасная флешка: без неё flash_failover.py переключаться не на что
    if len(vols) >= 2:
        note("Запасная флешка вставлена", True, f"томов: {len(vols)}")
    else:
        warn("Запасная флешка", "вставлен один том — при отвале основной переключаться "
                                "не на что (flash_failover.py)")
    ver = (sec.get("xray") or [""])[0].strip()
    note("xray запущен", "xray" in ps, ver[:60])
    note("dropbear запущен", "dropbear" in ps)
    routes = [l.strip() for l in sec.get("route", []) if TROMKA in l]
    note(f"Маршрут до trom-ka ({TROMKA})", bool(routes), "; ".join(routes) or "нет")
    nat = [l.strip() for l in sec.get("nat", []) if "vless_all" in l]
    note(f"Прозрачный VPN: {HER_LAN} → vless_all → 1501",
         any(f"-s {HER_LAN} -j vless_all" in l for l in nat)
         and any("REDIRECT --to-ports 1501" in l for l in nat),
         "; ".join(nat)[:150] or "цепочки нет")
    mtu = (sec.get("mtu") or [""])[0].strip()
    note("MTU nwg1 ≤ 1280", mtu.isdigit() and int(mtu) <= 1280, f"MTU={mtu or '?'}")
    # Прямой VPN (27.12): VPS должен быть достижим без дома пользователя.
    xcfg = (sec.get("xcfg") or ["0"])[0].strip()
    note("Прямой VPN: исходящие xray привязаны к WAN-интерфейсу",
         xcfg.isdigit() and int(xcfg) >= 3,
         f"sockopt.interface=eth3 в {xcfg or '?'} исходящих (нужно 3)")
    conn = [l for l in sec.get("conn", []) if "ESTABLISHED" in l]
    via_wg = [l for l in conn if l.split()[3].startswith("10.20.20.2:")]
    note("Прямой VPN: соединения с VPS идут с WAN-адреса, не через туннель",
         bool(conn) and not via_wg,
         "; ".join(" ".join(l.split()[3:5]) for l in conn[:2]) or "нет установленных соединений")
    # Урок 29.12: это правило исчезало при пересборке файрвола NDMS, сторож v7
    # за ним не следил — YouTube уходил по QUIC напрямую через её провайдера.
    quic = [l.strip() for l in sec.get("fwd", [])
            if l.strip().startswith(f"-A FORWARD -s {HER_LAN} -p udp")
            and "--dport 443 -j REJECT" in l]
    note("QUIC (udp/443) из её LAN заблокирован — YouTube не уходит мимо прокси", bool(quic),
         "правило REJECT на месте" if quic else "правила НЕТ: сторож S99fw v8 возвращает его "
         "за 30 с; если не вернул — sh /opt/etc/init.d/S99fw start")
    state["sec"] = sec


def curl(url):
    try:
        r = subprocess.run(
            ["curl", "-m", "20", "--ssl-no-revoke", "--socks5", f"{HER}:222",
             "-sS", "-o", os.devnull, "-w", "%{http_code}", url],
            capture_output=True, text=True, timeout=30)
        return r.stdout.strip()[:40]
    except Exception:
        return ""


def data_plane():
    # Сначала плоскость данных ПО ПУТИ её клиентов (запросы с её LAN-адреса
    # роутера, см. entware_plane) — урок 29.12.
    sec = state.get("sec", {})
    lan = [l.strip() for l in sec.get("lanexit", []) if l.strip()]
    note("Exit-IP по пути её клиентов (источник из её LAN)", TROMKA in lan,
         "; ".join(lan)[:120] or "нет ответа")
    # Репутация выхода в глазах Google: проба ролика без логина.
    yt = sec.get("yt", [])

    def pick(pattern):
        return next((m.group(1) for l in yt for m in [re.search(pattern, l)] if m), "")

    status, reason, gl = (pick(r'"status":"([A-Z_]+)"'), pick(r'"reason":"(.*)"'),
                          pick(r'"GL":"([A-Za-z]+)"'))
    if status == "OK":
        note("YouTube отпускает ролик без «вы не робот»", True, f"страна выхода по Google: {gl or '?'}")
    elif status:
        warn("YouTube", f"Google отвечает «{reason}» (status {status}, страна выхода {gl or '?'}): "
                        "выход VPS у Google под подозрением — на роутере не лечится "
                        "(другой IP или WARP на стороне VPS)")
    else:
        warn("YouTube", "ответ на пробу ролика не получен через её прокси")
    # Затем прежние пробы с этого ПК: они идут по пути управления (→ prox-main).
    for name, url, good in (("api.telegram.org через её socks :222",
                             "https://api.telegram.org", ("200", "302")),
                            ("www.youtube.com через её socks :222",
                             "https://www.youtube.com", ("200", "301", "302"))):
        code = curl(url)
        note(name, code in good, f"HTTP {code or '—'}")
    try:
        r = subprocess.run(
            ["curl", "-m", "20", "--ssl-no-revoke", "--socks5", f"{HER}:222", "-sS",
             "https://api.ipify.org"], capture_output=True, text=True, timeout=30)
        ip_ = r.stdout.strip()
    except Exception:
        ip_ = ""
    note("Exit-IP через её socks = trom-ka", ip_ == TROMKA, ip_ or "—")


def finish():
    ok, total = sum(results), len(results)
    print("\n" + "=" * 70)
    print(f"ИТОГО: {ok}/{total} OK, предупреждений: {len(warns)}", flush=True)
    if ok == total and not warns:
        print("ВСЁ РАБОТАЕТ: управление, Entware, xray и прозрачный VPN.", flush=True)
    else:
        print("Есть сбой или предупреждение — смотри строки FAIL/WARN выше.", flush=True)
    return 0 if ok == total and not warns else 1


def main():
    print("=" * 70)
    print("NETCRAZE DOCTOR v2 — сверху вниз: WG-пир → её роутер → Entware/xray → VPN")
    print("=" * 70, flush=True)
    print("\n[1] Контрольная плоскость")
    api = control_plane()
    if api is not None:
        print("\n[2] Её роутер (NDMS)")
        router_plane()
        print("\n[3] Entware / xray")
        entware_plane()
        print("\n[4] Прозрачный VPN (плоскость данных)")
        data_plane()
    return finish()


if __name__ == "__main__":
    sys.exit(main())
