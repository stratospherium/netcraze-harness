#!/usr/bin/env python3
"""
Доктор OpenWrt на MikroTik RB2011 после установки: состояние системы, доступность
SSH с wan, время (Reality требует ±90 с), служба xray и — главное — работает ли
туннель (exit-IP напрямую против exit-IP через socks роутера).

Только чтение. Единственное исключение — опция --ttl-probe (по умолчанию выкл):
на 10 секунд ставит sysctl net.ipv4.ip_default_ttl=1 и проверяет, устанавливает ли
роутер TCP-соединение с VPS с таким TTL. Если да — соединение завершает сам шлюз
(прозрачный прокси перехватывает путь), и Reality-клиенту на роутере не дано.
После пробы значение возвращается (проверяется перечиткой).

Адреса маскируются, секреты не читаются (из /etc/xray/config.json берётся только
адрес и порт первого исходящего — через jsonfilter, для ttl-пробы).

Возврат: 0 — FAIL нет; 1 — есть FAIL; 2 — роутер не отвечает.

Запуск (python -I):
  owrt_doctor.py [--host 192.168.1.58] [--ttl-probe]
"""
import argparse
import calendar
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import netboot_run as nr  # noqa: E402
import owrt_access as acc  # noqa: E402
import xray_provision as xp  # noqa: E402


class Report:
    def __init__(self):
        self.rows = []

    def add(self, level, name, value):
        self.rows.append((level, name, value))
        print(f"{level:<4} {name}: {value}", flush=True)

    def ok(self, name, value=""):
        self.add("OK", name, value)

    def warn(self, name, value=""):
        self.add("WARN", name, value)

    def fail(self, name, value=""):
        self.add("FAIL", name, value)


def mask(t):
    return xp.IP_MASK.sub(r"\1.x.x", str(t).replace("\r", ""))


def sh(host, cmd, timeout=40):
    out, rc = nr.owrt_ssh_run(host, cmd, timeout=timeout)
    return out.replace("\r", ""), rc


RC_FRESH_MIN = 10  # свежее «received real certificate» — это ошибка; старее — история в кольце logread
MON = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
LOG_TS = re.compile(r"^(?:\w{3} )?(\w{3}) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2})")


def log_age(line, now_epoch):
    """Минуты с момента записи строки logread (часы роутера — UTC); None, если даты в строке нет."""
    m = LOG_TS.match(line.strip())
    try:
        mon, day, hh, mm, ss = (MON[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
        now = int(now_epoch)
    except (AttributeError, KeyError, ValueError, TypeError):
        return None
    year = time.gmtime(now).tm_year
    ts = calendar.timegm((year, mon, day, hh, mm, ss, 0, 0, 0))
    if ts > now + 86400:  # запись из прошлого года (декабрь → январь)
        ts = calendar.timegm((year - 1, mon, day, hh, mm, ss, 0, 0, 0))
    return (now - ts) / 60


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Доктор OpenWrt на RB2011 (только чтение; --ttl-probe — с временной правкой TTL)")
    ap.add_argument("--host", default="192.168.1.58")
    ap.add_argument("--ttl-probe", action="store_true", help="проверить, перехватывает ли шлюз TCP роутера (10 с, sysctl возвращается)")
    a = ap.parse_args(argv)
    H, R = a.host, Report()
    t0 = time.time()

    out, rc = sh(H, "ubus call system board; echo; cat /etc/openwrt_release | grep -E 'DISTRIB_(RELEASE|TARGET)'; "
                    "echo; uptime; echo; free | sed -n 2p; echo; df -k /overlay | tail -1")
    if rc != 0 or "rootfs_type" not in out:
        R.fail("связь", f"SSH {H}: rc={rc} {out.strip()[:100]}")
        return 2
    board = dict(re.findall(r'"(\w+)":\s*"([^"]*)"', out))
    R.ok("система", f"{board.get('model')} / OpenWrt {board.get('version')} {board.get('target', '')} "
                    f"rootfs={board.get('rootfs_type')}")
    if board.get("rootfs_type") != "squashfs":
        R.warn("rootfs", "не squashfs — система не с NAND?")
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    R.ok("аптайм/память/overlay", " | ".join(l for l in lines if "load average" in l or "Mem:" in l or "/overlay" in l))

    out, rc = sh(H, "ubus call network.interface.wan status | grep -E '\"up\":|\"address\":' | head -3; echo @@; "
                    "uci -q get network.lan.ipaddr; echo @@; uci show firewall | grep -c zcode-ssh-from-home-lan; echo @@; "
                    "ls /etc/dropbear/ | tr '\\n' ' '; echo @@; date -u +%s")
    parts = (out.split("@@") + [""] * 5)[:5]
    wan, lan, rule, keys, rnow = [p.strip() for p in parts]
    wan_up = '"up": true' in wan
    wan_ip = (xp.IP_FULL.search(wan) or [None])[0]
    R.ok("WAN (eth0.2, DHCP от шлюза)", f"{'up' if wan_up else 'DOWN'} адрес={mask(wan_ip) or '—'}") if wan_up and wan_ip \
        else R.fail("WAN", wan[:120] or "нет данных")
    (R.ok if lan == "192.168.88.1" else R.fail)("LAN", f"br-lan {lan or '—'}")
    (R.ok if rule.isdigit() and int(rule) >= 1 else R.fail)("SSH с wan", f"правило zcode-ssh-from-home-lan: {rule or 'нет'}")
    (R.ok if len(keys.split()) >= 2 else R.warn)("ключи dropbear", f"{len(keys.split())} файлов")

    # управление через WAN-порт (owrt_access.py): пароль root, наш ключ, правило LuCI, https
    out, rc = sh(H, "awk -F: '$1==\"root\"{print (length($2)>0 ? \"set\" : \"EMPTY\")}' /etc/shadow; echo @@; "
                    "grep -c ' zcode-harness$' /etc/dropbear/authorized_keys 2>/dev/null; echo @@; "
                    "uci show firewall | grep -c \"name='zcode-luci-from-home-lan'\"; echo @@; uci -q get uhttpd.main.redirect_https")
    pw, ownkey, luci_rule, redir = [p.strip() for p in (out.split("@@") + [""] * 4)[:4]]
    (R.ok if pw == "set" else R.fail)("пароль root", "задан" if pw == "set" else f"{pw or 'не прочитано'} — с открытым управлением это дыра")
    (R.ok if ownkey.isdigit() and int(ownkey) >= 1 else R.fail)("ключ автоматизации на роутере", f"{ownkey or 'нет'} ключ(а)")
    (R.ok if luci_rule == "1" else R.warn)("правило LuCI на wan", "есть" if luci_rule == "1" else f"{luci_rule or 'нет'}")
    try:
        _, method, _ = acc.key_login(H)
        (R.ok if method == "publickey" else R.fail)("вход SSH с ПК", f"метод {method or '—'} (нужен publickey)")
    except Exception as e:  # noqa: BLE001
        R.warn("вход SSH с ПК", f"проверка не удалась: {e.__class__.__name__}")
    hp = acc.http_probes(H)
    (R.ok if hp["https"].startswith("200") else R.warn)("LuCI https с ПК", hp["https"].split()[0] if hp["https"] else "нет ответа")

    # время: Reality отвергает клиента при расхождении часов с сервером > ~90 с
    try:
        delta = abs(int(rnow) - int(time.time()))
    except ValueError:
        delta = -1
    (R.ok if 0 <= delta <= 10 else R.fail)("часы (UTC) против ПК", f"расхождение {delta} с" if delta >= 0 else "не прочитано")

    out, rc = sh(H, "xray version 2>/dev/null | head -1; echo @@; ls -la /etc/xray/config.json 2>&1; echo @@; "
                    "uci -q get xray.enabled.enabled; echo @@; /etc/init.d/xray enabled && echo enabled || echo disabled; echo @@; "
                    "pgrep xray | head -1; echo @@; netstat -ltn 2>/dev/null | grep -E ':1080|:1501' | awk '{print $4}' | tr '\\n' ' '; echo @@; "
                    "logread | grep -i xray | grep -i 'real certificate' | tail -1; echo @@; "
                    "logread | grep -i xray | grep -iE 'error|failed|REALITY' | grep -vi 'real certificate' | tail -3")
    parts = (out.split("@@") + [""] * 8)[:8]
    ver, perm, enabled, svc, pid, listen, rc_line, errs = [p.strip() for p in parts]
    if not ver:
        R.warn("xray", "не установлен (туннель не настраивался)")
    else:
        R.ok("xray", ver[:90])
        (R.ok if perm.startswith("-rw-------") else R.fail)("конфиг xray", f"права {perm.split()[0] if perm else 'нет файла'} (нужно 600)")
        (R.ok if enabled == "1" else R.fail)("xray uci", f"enabled={enabled or '?'}")
        (R.ok if svc == "enabled" else R.fail)("xray служба", f"autostart {svc}")
        (R.ok if pid else R.fail)("xray процесс", f"pid {pid or 'НЕТ'}")
        (R.ok if ":1080" in listen else R.warn)("xray слушает", listen or "ничего")

        out, rc = sh(H, "curl -4 -m 20 -sS https://api.ipify.org 2>&1 | head -1; echo @@; "
                        "curl -4 -m 25 -sS --socks5-hostname 127.0.0.1:1080 https://api.ipify.org 2>&1 | head -1", timeout=70)
        d, v = [p.strip() for p in (out.split("@@") + [""])[:2]]
        d_ip, v_ip = (xp.IP_FULL.search(d) or [None])[0], (xp.IP_FULL.search(v) or [None])[0]
        (R.ok if d_ip else R.fail)("выход в интернет напрямую", mask(d_ip) if d_ip else mask(d)[:80])
        tunnel = bool(v_ip and d_ip and v_ip != d_ip)
        if tunnel:
            R.ok("ТУННЕЛЬ", f"exit через socks {mask(v_ip)} ≠ прямой {mask(d_ip)} — работает")
        else:
            R.fail("ТУННЕЛЬ", "exit через socks не получен" if not v_ip else "exit совпадает с прямым")

        # журнал: «received real certificate» важна только СВЕЖАЯ (кольцо logread хранит и старые записи
        # ещё долго после того, как шлюз перестал перехватывать путь)
        rc_age = log_age(rc_line, rnow)
        if rc_age is not None and rc_age <= RC_FRESH_MIN:
            R.fail("Reality", f"received real certificate {rc_age:.0f} мин назад — сначала path_probe.py с ПК: "
                              "путь перехватывает шлюз?")
        elif rc_age is not None:
            (R.ok if tunnel else R.warn)("Reality", f"«received real certificate» последний раз {rc_age / 60:.1f} ч назад — "
                                                      "старая запись, с тех пор не повторялась")
        elif errs:
            R.warn("журнал xray", mask(errs.splitlines()[-1])[:110])
        else:
            R.ok("журнал xray", "ошибок нет")

        # «весь трафик РФ — напрямую»: геобазы на месте и маршрут проб из журнала xray
        out, rc = sh(H, "ls /usr/share/xray/ 2>&1 | tr '\\n' ' '; echo; jsonfilter -i /etc/xray/config.json -e '@.routing.domainStrategy' 2>/dev/null; echo", 30)
        files, strat = [p.strip() for p in out.split("\n")[:2]]
        (R.ok if "geoip.dat" in files and "geosite.dat" in files else R.fail)(
            "геобазы для «РФ напрямую»", f"{files or 'нет файлов'}; domainStrategy={strat or '?'}")
        xsh = lambda cmd, t=40: sh(H, cmd, t)  # noqa: E731  — сигнатура, которую ждёт xp.route_of
        for label, curl_cmd in (xp.PROBE_RU_DOMAIN, xp.PROBE_RU_IP):
            route = xp.route_of(xsh, curl_cmd)
            (R.ok if route.endswith("-> direct") else R.fail)(f"РФ напрямую: {label}", route or "нет записи в журнале")

    if a.ttl_probe:
        out, rc = sh(H, "jsonfilter -i /etc/xray/config.json -e '@.outbounds[0].settings.vnext[0].address' 2>/dev/null; echo @@; "
                        "jsonfilter -i /etc/xray/config.json -e '@.outbounds[0].settings.vnext[0].port' 2>/dev/null")
        addr, port = [p.strip() for p in (out.split("@@") + [""])[:2]]
        if not addr or not port.isdigit():
            R.warn("ttl-проба", "нет исходящего в конфиге")
        else:
            old, rc = sh(H, "cat /proc/sys/net/ipv4/ip_default_ttl")
            old = old.strip()
            if not old.isdigit() or old == "1":
                R.warn("ttl-проба", f"нечего подменять/вернуть: ip_default_ttl={old!r}")
            else:
                # сторож в том же сеансе: вернёт TTL через 25 с, даже если сеанс оборвётся посреди пробы
                out, rc = sh(H, f"ip route get {addr} 2>/dev/null | head -1 | sed 's/.* dev \\([^ ]*\\).*/через \\1/'; echo @@; "
                                f"( sleep 25; sysctl -w net.ipv4.ip_default_ttl={old} >/dev/null ) >/dev/null 2>&1 & "
                                f"sysctl -w net.ipv4.ip_default_ttl=1 >/dev/null; "
                                f"res=$(curl -4 --connect-timeout 5 -m 12 -sS -o /dev/null -w 'tc=%{{time_connect}}' http://{addr}:{port}/ 2>&1); "
                                f"echo \"rc=$? $res\"; sysctl -w net.ipv4.ip_default_ttl={old} >/dev/null; echo @@; "
                                f"cat /proc/sys/net/ipv4/ip_default_ttl; echo @@; "
                                f"ping -c1 -W2 -t1 {addr} 2>&1 | grep -iE 'ttl|time to live|exceeded' | head -1", timeout=40)
                route, res, now, icmp = [p.strip() for p in (out.split("@@") + [""] * 4)[:4]]
                m_rc, m_tc = re.search(r"rc=(\d+)", res), re.search(r"tc=([0-9.]+)", res)
                rcode, tconn = (int(m_rc.group(1)) if m_rc else -1), (float(m_tc.group(1)) if m_tc else 0.0)
                (R.ok if now == old else R.fail)("sysctl ip_default_ttl возвращён", f"{old} → {now}")
                if rcode < 0:
                    R.warn("ttl-проба", f"непонятный ответ curl: {mask(res)[:100]}")
                elif tconn > 0:
                    R.fail("ttl-проба", f"TTL=1 к {mask(addr)}:{port} ({route}): TCP-соединение УСТАНАВЛИВАЕТСЯ "
                                        f"(curl rc={rcode}) — его завершает шлюз: прозрачный прокси перехватывает путь, "
                                        "Reality не дойдёт до VPS")
                else:
                    R.ok("ttl-проба", f"TTL=1 к {mask(addr)}:{port} ({route}): соединения нет (curl rc={rcode}) — "
                                      "пакет честно умираёт на шлюзе, путь НЕ перехвачен")
                R.ok("ping TTL=1 с роутера", mask(icmp) if icmp else "нет ответа (ожидаемо: ICMP шлюз маршрутизирует)")

    n_fail = sum(1 for r in R.rows if r[0] == "FAIL")
    n_warn = sum(1 for r in R.rows if r[0] == "WARN")
    print(f"== {time.strftime('%H:%M:%S')} итог: {len(R.rows)} проверок, FAIL {n_fail}, WARN {n_warn}, {time.time() - t0:.0f} с")
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
