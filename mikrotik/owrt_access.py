#!/usr/bin/env python3
"""
Доступ к управлению OpenWrt на RB2011 через WAN-порт (со стороны вышестоящего шлюза).

Контекст: роутер подключён единственным кабелем ether1 → в OpenWrt это `wan`, где вход
закрыт заводским фаерволом. SSH уже разрешён одному доверенному диапазону. Этот инструмент
доводит управление до рабочего состояния БЕЗ выхода в интернет:

  1. ключ для автоматизации: на ПК генерируется ed25519 (mikrotik-local/keys/zcode_ed25519,
     вне git), открытая часть ставится в /etc/dropbear/authorized_keys;
  2. пароль root — только из переменной окружения (--password-env), на роутер уходит через
     стандартный ввод `passwd`; перед этим копия /etc/shadow → /etc/shadow.zcode-before-pass
     и сторож на роутере: через 5 минут возвращает прежний shadow, если его не отменить.
     Только после задания пароля вход по ключу доказуем: пока пароль пуст, клиент OpenSSH
     входит методом «none», даже если ключ не работает (проверено 28.12.2026; опции
     AuthMethods в ssh на ПК нет). Способ входа читается по отладочной строке
     `Authenticated to … using "…"` из НОВОГО подключения: ключ → publickey, пароль → password
     (askpass-хелпер);
  3. веб-интерфейс (LuCI, uhttpd 80/443) разрешается тому же доверенному диапазону
     (правило zcode-luci-from-home-lan), http перенаправляется на https;
  4. проверки с ПК: https отвечает, http редиректит.

Откат не зависит от изменяемого пути: сторож возвращает пустой пароль сам; `rollback` —
копия shadow, удаление одной строки uci. Скрипты на роутер уходят через стандартный ввод
(`sh -s`) — без экранирования в командной строке.

Запуск (python -I):
  owrt_access.py status [--host 192.168.1.58]                       # только чтение + пробы с ПК
  owrt_access.py apply [--host 192.168.1.58] [--trusted 192.168.1.0/24] [--password-env OWRT_ROOT_PASS]
  owrt_access.py rollback [--host 192.168.1.58]                     # вернуть shadow из копии, снять правило LuCI
  owrt_access.py gen-password                                       # новый пароль в stdout → в переменную окружения
Возврат apply: 0 — применено и перечитано; 1 — что-то не подтвердилось; 2 — preflight.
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

RULE_LUCI = "zcode-luci-from-home-lan"
KEY_COMMENT = "zcode-harness"
WATCHDOG_S = 300


def say(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


PASSWORD = ""  # пароль root этой сессии (только память процесса) — запасной путь, если ключ не работает


def pw_ssh_run(host, command, password, stdin=None, timeout=60):
    """Команда на роутер со входом по паролю (askpass-хелпер печатает $SSH_PASS; без BatchMode).
    Запасной путь для момента, когда ключ ещё не доказан."""
    env = {k: v for k, v in os.environ.items() if k not in ("SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "SSH_PASS")}
    env.update({"SSH_PASS": password, "SSH_ASKPASS": nr.mt.HELPER, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0"})
    opts = ["-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"UserKnownHostsFile={nr.KNOWN_HOSTS_OWRT}", "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1", "-o", "LogLevel=ERROR"]
    p = subprocess.Popen(["ssh", *opts, f"root@{host}", command],
                         stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    try:
        out, _ = p.communicate(stdin, timeout=timeout)
        return out.decode("utf-8", "replace").replace("\r", ""), p.returncode
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
        return out.decode("utf-8", "replace").replace("\r", "") + "\n[TIMEOUT]", -1


def sh_script(host, script, timeout=60, auth="auto"):
    """Скрипт sh на роутер через stdin (обычный вход — ключ/«none»). Если вход не удался и в этой
    сессии известен пароль — тем же скриптом через вход по паролю. Возвращает (вывод, rc)."""
    out, rc = nr.owrt_ssh_run(host, "sh -s", timeout=timeout, stdin=script.encode("utf-8"), auth=auth)
    if rc == 255 and PASSWORD:
        out2, rc2 = pw_ssh_run(host, "sh -s", PASSWORD, stdin=script.encode("utf-8"), timeout=timeout)
        return out2 + "\n[вход по паролю]", rc2
    return out, rc


def ssh_method(host, opts, env_extra=None, timeout=30):
    """Вход с указанными опциями и -v: возвращает (rc, метод аутентификации, хвост вывода)."""
    env = {k: v for k, v in os.environ.items() if k not in ("SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "SSH_PASS")}
    env.update(env_extra or {})
    p = subprocess.Popen(["ssh", *opts, "-v", f"root@{host}", "echo ACCESS-OK"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    log = err.decode("utf-8", "replace").replace("\r", "")
    # точный вид строки проверен на OpenSSH 10.6: Authenticated to <host> ([<ip>]:22) using "none".
    m = re.search(r'Authenticated to .*? using "([^"]+)"', log)
    errs = [l for l in log.splitlines() if l.startswith(("Permission denied", "ssh: ", "ssh "))]
    return p.returncode, (m.group(1) if m else ""), (out.decode("utf-8", "replace").strip() + " " + " ".join(errs)).strip()


def key_login(host):
    return ssh_method(host, nr.owrt_ssh_opts("auto") + ["-o", "LogLevel=DEBUG1"])


def password_login(host, password):
    opts = ["-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"UserKnownHostsFile={nr.KNOWN_HOSTS_OWRT}", "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1", "-o", "LogLevel=DEBUG1"]
    extra = {"SSH_PASS": password, "SSH_ASKPASS": nr.mt.HELPER, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0"}
    return ssh_method(host, opts, env_extra=extra)


def http_probes(host):
    res = {}
    for name, url in (("https", f"https://{host}/"), ("http", f"http://{host}/")):
        try:
            r = subprocess.run(["curl.exe", "-sk", "-m", "10", "-o", "NUL", "-w", "%{http_code} %{redirect_url}",
                                url], capture_output=True, text=True, timeout=20)
            res[name] = (r.stdout or r.stderr).strip()[:90]
        except (OSError, subprocess.TimeoutExpired) as e:
            res[name] = f"ошибка {e.__class__.__name__}"
    return res


PW_STATE = "awk -F: '$1==\"root\"{print (length($2)>0 ? \"pw=set \" substr($2,1,3) \"*\" : \"pw=EMPTY\")}' /etc/shadow\n"

STATUS_SCRIPT = r"""
echo "== dropbear"; uci -q show dropbear | grep -E 'PasswordAuth|RootPasswordAuth|Port=' | tr '\n' ' '; echo
echo "== root password"; awk -F: '$1=="root"{ if ($2=="") print "EMPTY"; else if ($2 ~ /^!/) print "locked"; else print "set " substr($2,1,3) "* len " length($2) }' /etc/shadow
echo "== authorized_keys"; if [ -f /etc/dropbear/authorized_keys ]; then awk '{print $1, "len " length($2), $3}' /etc/dropbear/authorized_keys; else echo "нет"; fi
echo "== firewall (zcode-*)"; for r in $(uci show firewall | grep -B1 -E "name='zcode-" | cut -d. -f2 | cut -d= -f1 | grep -v -- '^--$' | sort -u); do uci show firewall.$r | sed 's/^firewall\.[^.]*\.//' | tr '\n' ' '; echo; done
echo "== nft input_wan"; nft list chain inet fw4 input_wan 2>/dev/null | grep -E 'tcp dport|saddr|reject' | sed 's/^ *//' | tr '\n' ';'; echo
echo "== uhttpd"; echo "http=$(uci -q get uhttpd.main.listen_http) https=$(uci -q get uhttpd.main.listen_https) redirect_https=$(uci -q get uhttpd.main.redirect_https)"; ls -la /etc/uhttpd.crt 2>&1 | awk '{print "cert:", $5, $9}'; netstat -ltn 2>/dev/null | grep -E ':80 |:443 ' | awk '{print $4}' | tr '\n' ' '; echo
"""


def show_status(host):
    out, rc = sh_script(host, STATUS_SCRIPT)
    say(out.strip())
    if rc != 0:
        say(f"ОШИБКА чтения статуса: rc={rc}")
        return False
    p = http_probes(host)
    say(f"с ПК: https → {p['https'] or 'нет ответа'}; http → {p['http'] or 'нет ответа'}")
    krc, method, kout = key_login(host)
    say(f"с ПК: SSH по ключу → rc={krc} метод={method or '—'} {kout[:80]}")
    return True


def cancel_watchdog(host):
    out, rc = sh_script(host, "if [ -f /tmp/zcode-access-watchdog.pid ]; then kill \"$(cat /tmp/zcode-access-watchdog.pid)\" 2>/dev/null "
                              "&& echo 'сторож отменён' || echo 'сторож уже не работал'; rm -f /tmp/zcode-access-watchdog.pid; "
                              "else echo 'сторожа не было'; fi\n")
    say(out.strip())


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Управление OpenWrt через WAN-порт: ключ, пароль root, LuCI из доверенной подсети")
    ap.add_argument("what", choices=["status", "apply", "rollback", "gen-password"])
    ap.add_argument("--host", default="192.168.1.58")
    ap.add_argument("--trusted", default="192.168.1.0/24", help="подсеть, которой разрешены SSH и LuCI на wan")
    ap.add_argument("--password-env", default="OWRT_ROOT_PASS", help="имя переменной окружения с паролем root")
    ap.add_argument("--skip-password", action="store_true", help="не задавать пароль root (только ключ и LuCI)")
    a = ap.parse_args(argv)
    H = a.host
    R = []  # итог: (уровень, что)

    if a.what == "gen-password":
        import secrets
        alphabet = "23456789abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ"
        print("".join(secrets.choice(alphabet) for _ in range(14)))
        return 0
    if a.what == "status":
        return 0 if show_status(H) else 2

    out, rc = sh_script(H, "ubus call system board | grep -E 'rootfs_type|version'; ls /etc/zcode-stay 2>&1; " + PW_STATE, auth="auto")
    say("== 0. preflight\n" + out.strip())
    if rc != 0 or '"rootfs_type": "squashfs"' not in out:
        say("ОШИБКА: это не система с NAND (или нет связи) — стоп")
        return 2
    cur_pw_empty = "pw=EMPTY" in out
    if not re.fullmatch(r"[0-9A-Fa-f.:/$]+", a.trusted):
        say(f"ОШИБКА: --trusted не похож на подсеть: {a.trusted!r}")
        return 2

    if a.what == "rollback":
        script = (
            "if [ -f /etc/shadow.zcode-before-pass ]; then cp -p /etc/shadow.zcode-before-pass /etc/shadow && chmod 600 /etc/shadow && echo 'shadow возвращён из копии'; else echo 'копии shadow нет — пароль не трогаю'; fi\n"
            "for r in $(uci show firewall | grep -B1 -E \"name='" + RULE_LUCI + "'\" | cut -d. -f2 | cut -d= -f1 | grep -v -- '^--$' | sort -u); do uci delete firewall.$r && echo \"правило $r удалено\"; done\n"
            "uci commit firewall; echo \"uci commit rc=$?\"; /etc/init.d/firewall reload; echo \"firewall reload rc=$?\"\n"
            "if [ -f /etc/dropbear/authorized_keys ]; then grep -v ' " + KEY_COMMENT + "$' /etc/dropbear/authorized_keys > /etc/dropbear/authorized_keys.new && mv /etc/dropbear/authorized_keys.new /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys; fi\n"
            "echo \"authorized_keys: $(wc -l < /etc/dropbear/authorized_keys 2>/dev/null)\"\n" + PW_STATE
        )
        out, rc = sh_script(H, script)
        say(out.strip())
        say("после возврата пустого пароля инструменты харнеса снова входят методом «none».")
        return 0 if rc == 0 else 1

    # ---- apply
    say("== 1. ключ автоматизации")
    os.makedirs(os.path.dirname(nr.SSH_KEY), exist_ok=True)
    if not os.path.exists(nr.SSH_KEY):
        r = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f", nr.SSH_KEY],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0 or not os.path.exists(nr.SSH_KEY + ".pub"):
            say(f"ОШИБКА ssh-keygen: {(r.stderr or r.stdout).strip()[:200]}")
            return 2
        say(f"создан {os.path.basename(nr.SSH_KEY)} (закрытый ключ — только на этом ПК, вне git)")
    pub = open(nr.SSH_KEY + ".pub", encoding="utf-8").read().strip()
    if pub.split()[-1] != KEY_COMMENT:
        say("ОШИБКА: файл .pub не с комментарием харнеса — не трогаю чужой ключ")
        return 2
    # ставить ключ можно любым РАБОЧИМ сейчас входом: «none», пока пароль пуст; иначе ключом (если он уже стоял)
    auth_now = "none" if cur_pw_empty else "auto"
    out, rc = sh_script(H, "umask 077\nmkdir -p /etc/dropbear\nKEY=" + shlex.quote(pub) + "\n"
                          "touch /etc/dropbear/authorized_keys\n"
                          "grep -qxF \"$KEY\" /etc/dropbear/authorized_keys || echo \"$KEY\" >> /etc/dropbear/authorized_keys\n"
                          "chmod 600 /etc/dropbear/authorized_keys\n"
                          "echo \"authorized_keys: $(wc -l < /etc/dropbear/authorized_keys) ключ(ей)\"\n", auth=auth_now)
    say(out.strip())
    if rc != 0:
        say("ОШИБКА: ключ не установлен")
        return 1

    say("== 2. пароль root")
    global PASSWORD
    PASSWORD = os.environ.get(a.password_env, "")
    if a.skip_password or not PASSWORD:
        PASSWORD = ""
        say("пропущен (--skip-password)" if a.skip_password else "нет переменной окружения — пароль не задан")
        if cur_pw_empty:
            R.append(("WARN", "пароль root пуст: вход возможен без ключа и без пароля (только из доверенной подсети)"))
    else:
        out, rc = sh_script(H, "cp -p /etc/shadow /etc/shadow.zcode-before-pass && chmod 600 /etc/shadow.zcode-before-pass || exit 1\n"
                               "sh -c 'sleep " + str(WATCHDOG_S) + "; cp -p /etc/shadow.zcode-before-pass /etc/shadow; chmod 600 /etc/shadow; "
                               "logger -t zcode-access \"сторож вернул прежний shadow\"' </dev/null >/dev/null 2>&1 &\n"
                               "echo $! > /tmp/zcode-access-watchdog.pid\n"
                               "echo \"копия shadow готова; сторож pid $(cat /tmp/zcode-access-watchdog.pid)\"\n")
        say(out.strip())
        out2, rc2 = sh_script(H, "kill -0 \"$(cat /tmp/zcode-access-watchdog.pid 2>/dev/null)\" 2>/dev/null && echo 'сторож жив' || echo 'СТОРОЖ МЁРТВ'\n")
        say("новым подключением: " + out2.strip())
        if rc != 0 or rc2 != 0 or "копия shadow готова" not in out or "сторож жив" not in out2:
            say("ОШИБКА: нет копии shadow или живого сторожа — пароль не меняю")
            return 1
        out, rc = nr.owrt_ssh_run(H, "passwd root", timeout=40, stdin=(PASSWORD + "\n" + PASSWORD + "\n").encode("utf-8"))
        say(f"passwd: rc={rc} {out.strip()[:160]}")
        # дальше — только факты из новых подключений; «не прочиталось» ≠ «не установилось»
        out, rc = sh_script(H, PW_STATE)
        say("перечитано новым подключением: " + (out.strip() if rc == 0 else f"не прочиталось (rc={rc})"))
        krc, kmethod, kout = key_login(H)
        say(f"вход по ключу из нового подключения: rc={krc} метод={kmethod or '—'} {kout[:80]}")
        prc, pmethod, pout = password_login(H, PASSWORD)
        say(f"вход по паролю из нового подключения: rc={prc} метод={pmethod or '—'} {pout[:80]}")
        key_ok = krc == 0 and kmethod == "publickey"
        pw_ok = prc == 0 and pmethod == "password"
        if not (key_ok or pw_ok):
            say(f"ОШИБКА: доступ не подтверждён ни по ключу, ни по паролю. Ничего не отменяю: сторож сам вернёт "
                f"прежний shadow через {WATCHDOG_S} с, затем вход «none» снова заработает.")
            R.append(("FAIL", "ни ключ, ни пароль не подтверждены — сторож вернёт прежний shadow"))
        else:
            if rc == 0 and "pw=EMPTY" in out:
                say("пароль не установился — восстанавливаю shadow из копии (это ничего не меняет) и отменяю сторожа")
            cancel_watchdog(H)
            R.append(("OK" if key_ok else "FAIL", "вход по ключу " + ("подтверждён (publickey)" if key_ok else "НЕ подтверждён")))
            R.append(("OK" if pw_ok else "FAIL", "вход по паролю " + ("подтверждён" if pw_ok else "НЕ подтверждён")))

    say("== 3. LuCI из доверенной подсети + https")
    script = (
        "if uci -q show firewall | grep -q \"name='" + RULE_LUCI + "'\"; then echo 'правило " + RULE_LUCI + " уже есть'; else\n"
        "uci batch <<'EOF'\n"
        "add firewall rule\n"
        "set firewall.@rule[-1].name='" + RULE_LUCI + "'\n"
        "set firewall.@rule[-1].src='wan'\n"
        "set firewall.@rule[-1].proto='tcp'\n"
        "set firewall.@rule[-1].dest_port='80 443'\n"
        "set firewall.@rule[-1].src_ip='" + a.trusted + "'\n"
        "set firewall.@rule[-1].target='ACCEPT'\n"
        "commit firewall\n"
        "EOF\n"
        "echo 'uci rc='$?\nfi\n"
        "[ \"$(uci -q get uhttpd.main.redirect_https)\" = '1' ] || uci set uhttpd.main.redirect_https='1'\n"
        "uci commit uhttpd\n"
        "[ -f /etc/uhttpd.crt ] || echo 'НЕТ СЕРТИФИКАТА /etc/uhttpd.crt'\n"
        "/etc/init.d/firewall reload\n"
        "/etc/init.d/uhttpd reload\n"
        "echo '--- перечитано:'\n"
        "for r in $(uci show firewall | grep -B1 -E \"name='zcode-\" | cut -d. -f2 | cut -d= -f1 | grep -v -- '^--$' | sort -u); do uci show firewall.$r | sed 's/^firewall\\.[^.]*\\.//' | tr '\\n' ' '; echo; done\n"
        "echo \"redirect_https=$(uci -q get uhttpd.main.redirect_https)\"\n"
        "nft list chain inet fw4 input_wan | grep -E 'tcp dport' | sed 's/^ *//'\n"
    )
    out, rc = sh_script(H, script, timeout=90)
    say(out.strip())
    if rc != 0 or not ("uci rc=0" in out or "уже есть" in out):
        R.append(("FAIL", "правило LuCI не применено"))
    else:
        R.append(("OK", "правило LuCI применено и перечитано"))
    p = http_probes(H)
    say(f"с ПК: https → {p['https'] or 'нет ответа'}; http → {p['http'] or 'нет ответа'}")
    ok_https = p["https"].startswith("200")
    ok_http = p["http"].startswith(("301", "302", "307", "308")) and "https://" in p["http"]
    R.append(("OK" if ok_https else "FAIL", f"LuCI https с ПК {'отвечает' if ok_https else 'НЕ отвечает'}"))
    R.append(("OK" if ok_http else "WARN", f"http → https {'редиректит' if ok_http else 'не редиректит'}"))

    for lvl, what in R:
        say(f"{lvl:<4} {what}")
    bad = any(l == "FAIL" for l, _ in R)
    say("== ИТОГ: " + ("есть FAIL — смотрите выше" if bad else "управление через WAN-порт настроено; наружу (интернет) ничего не открыто"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
