#!/usr/bin/env python3
"""
MikroTik Harness — неинтерактивный клиент RouterOS по SSH: таймауты на всё,
пароль из окружения, только чтение по умолчанию.

Правила (перенесены из проекта Netcraze, см. README харнеса):
  1. ТАЙМАУТ НА ВСЁ: tcp_open, ssh_banner, ssh_run. При таймауте процесс ssh
     убивается, возвращается rc=-1 (частичный вывод сохраняется). Ничего не виснет.
  2. ПАРОЛЬ — ТОЛЬКО ЧЕРЕЗ ОКРУЖЕНИЕ MT_PASS: askpass_env.sh печатает $MT_PASS,
     в файлах пароля нет. Одна попытка пароля на сессию (NumberOfPasswordPrompts=1).
  3. ОДНА КОМАНДА = ОДНА SSH-СЕССИЯ (ssh_run). Список команд — ssh_each.
     Длинные скрипты — через /import файла, не через командную строку.
     Форма команды — с пробелами: '/system resource print' (проверено на 6.49.6;
     '/system/resource/print' через ssh-exec не принимается).
     ИЗ GIT BASH — С MSYS_NO_PATHCONV=1: аргумент, начинающийся с '/', MSYS превращает
     в Windows-путь, и роутер получает «expected command name (line 1 column 1)» —
     та же ловушка, что findstr /C: в проекте Netcraze. ssh_run такую команду отклоняет (rc=3).
  4. «ГОТОВО» = КОНФИГ ПЕРЕЧИТАН ИЗ НОВОГО ПОДКЛЮЧЕНИЯ, а не «команда прошла».
  5. /export ПИШЕТ НА ФЛЕШ (v7.23–7.24, замеры форума: первый вызов после загрузки
     ~1.8 тыс. секторов, дальше 2–40 за вызов). Вызывать как снимок перед правкой,
     а проверки делать чтением конкретных меню; вокруг вызова смотреть write-sect-*.
  6. НИЧЕГО НЕ МЕНЯТЬ БЕЗ ЯВНОГО «ОК» ПОЛЬЗОВАТЕЛЯ. Правки — отдельным инструментом
     safe_apply (экспорт → откатчик в /system scheduler → правка → перечитка →
     отмена откатчика). Этот модуль умеет только читать.
  7. ХОСТ-КЛЮЧ: accept-new в отдельный known_hosts (mikrotik-local/, вне git).
     Ключ сменился (перепрошивка) — явная ошибка, а не молчаливое доверие:
     удалить старый ключ --forget-host-key.

Снимки и всё, что похоже на секрет (экспорт, serial, лицензия), — в каталог
mikrotik-local/ рядом с репозиторием: в публичный харнес их не класть.
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time

DEFAULT_TIMEOUT = 30
HERE = os.path.dirname(os.path.abspath(__file__))
HELPER = os.path.join(HERE, "askpass_env.sh")
# <рабочая папка>/mikrotik-local — рядом с репозиторием, вне git
LOCAL_DIR = os.environ.get("MT_LOCAL_DIR") or os.path.join(
    os.path.dirname(os.path.dirname(HERE)), "mikrotik-local")

# Только чтение. Используется inventory; ничего из этого не меняет конфигурацию.
INVENTORY_COMMANDS = [
    ("resource", "/system resource print"),
    ("routerboard", "/system routerboard print"),
    ("packages", "/system package print"),
    ("update", "/system package update print"),
    ("license", "/system license print"),
    ("interfaces", "/interface print"),
    ("addresses", "/ip address print"),
    ("routes", "/ip route print"),
    ("dhcp_client", "/ip dhcp-client print"),
    ("dhcp_server", "/ip dhcp-server print"),
    ("firewall_filter", "/ip firewall filter print"),
    ("services", "/ip service print"),
    ("scheduler", "/system scheduler print"),
    ("users", "/user print"),
    ("logging", "/system logging print"),
]

_KV = re.compile(r"^\s*([A-Za-z0-9_.\-]+):\s?(.*)$")


def _clean(s):
    return (s or "").replace("\r", "")


def tcp_open(host, port=22, timeout=5):
    """SYN-проба порта: попыткой входа не считается."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False


def ssh_banner(host, port=22, timeout=10):
    """Приветствие SSH-сервера без входа (RouterOS: 'SSH-2.0-ROSSSH'). None = нет ответа."""
    try:
        s = socket.create_connection((host, port), timeout=min(timeout, 6))
    except OSError:
        return None
    s.settimeout(timeout)
    try:
        line = s.recv(256)
        # dropbear шлёт строку версии и сразу KEX-пакет в том же сегменте: режем по концу строки.
        text = line.split(b"\n", 1)[0].decode("ascii", "replace").strip()
        return text or None
    except OSError:
        return None
    finally:
        s.close()


def known_hosts_path():
    return os.path.join(LOCAL_DIR, "known_hosts")


def askpass_env():
    """Окружение для ssh: askpass-хелпер печатает $MT_PASS. Пароль в файлах не бывает."""
    if os.environ.get("MT_PASS") is None:
        raise ValueError("нет пароля: задайте MT_PASS в окружении")
    if not os.path.exists(HELPER):
        raise FileNotFoundError(f"askpass-хелпер не найден: {HELPER}")
    return dict(os.environ, SSH_ASKPASS=HELPER, SSH_ASKPASS_REQUIRE="force", DISPLAY=":0")


def ssh_options(known_hosts=None, connect_timeout=8):
    kh = known_hosts or known_hosts_path()
    return ["-o", f"ConnectTimeout={connect_timeout}",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3",
            "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={kh}",
            "-o", "LogLevel=ERROR",
            "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
            "-o", "NumberOfPasswordPrompts=1"]


def ssh_run(target, command, port=22, user="admin", timeout=DEFAULT_TIMEOUT, known_hosts=None):
    """Одна команда на RouterOS = одна SSH-сессия. Возвращает (stdout, rc).
    rc=-1 = таймаут (процесс убит, частичный вывод возвращён); rc=255 = ошибка ssh
    (в том числе неверный пароль или сменившийся хост-ключ — причина в stdout);
    rc=3 = команда искажена MSYS (см. защита ниже)."""
    if "Program Files" in command or re.match(r"^[A-Za-z]:[/\\]", command):
        return ("КОМАНДА ИСКАЖЕНА: Git Bash (MSYS) превратил аргумент, начинающийся с '/', "
                "в Windows-путь. Запускайте с MSYS_NO_PATHCONV=1 или передавайте команды "
                "через python API.\nПолучено: " + command, 3)
    env = askpass_env()
    kh = known_hosts or known_hosts_path()
    os.makedirs(os.path.dirname(kh), exist_ok=True)
    cmd = ["ssh", *ssh_options(kh), "-p", str(port), f"{user}@{target}", command]
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env=env)
    except OSError as e:
        return f"не удалось запустить ssh: {e}", 127
    try:
        out, _ = p.communicate(timeout=timeout)
        return _clean(out.decode("utf-8", "replace")), p.returncode
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
        text = _clean((out or b"").decode("utf-8", "replace"))
        return text + f"\n[TIMEOUT after {timeout}s: {command}]", -1


def ssh_each(target, commands, pause=0.5, **kw):
    """Список команд, каждая своей сессией. Возвращает [(команда, вывод, rc), ...].
    Пауза между сессиями — не долбить роутер (урок Netcraze о lockout)."""
    res = []
    for c in commands:
        out, rc = ssh_run(target, c, **kw)
        res.append((c, out, rc))
        time.sleep(pause)
    return res


def parse_kv(text):
    """Вывод RouterOS 'print' (ключ: значение) → словарь. Табличные строки пропускаются."""
    d = {}
    for line in _clean(text).splitlines():
        m = _KV.match(line)
        if m and m.group(1) not in d:
            d[m.group(1)] = m.group(2).strip()
    return d


def flash_counters(target, **kw):
    """(write-sect-since-reboot, write-sect-total, bad-blocks) — износ NAND."""
    out, rc = ssh_run(target, "/system resource print", **kw)
    if rc != 0:
        raise RuntimeError(f"не прочитался /system resource print: rc={rc}\n{out}")
    d = parse_kv(out)
    return d.get("write-sect-since-reboot"), d.get("write-sect-total"), d.get("bad-blocks")


def forget_host(target, port=22, known_hosts=None):
    """Удалить сохранённый хост-ключ (после перепрошивки ключ меняется)."""
    kh = known_hosts or known_hosts_path()
    if not os.path.exists(kh):
        return False
    r = subprocess.run(["ssh-keygen", "-R", f"[{target}]:{port}", "-f", kh],
                       capture_output=True, timeout=20)
    return r.returncode == 0


def inventory(target, save_dir=None, **kw):
    """Только чтение: версия, плата, пакеты, лицензия, интерфейсы, адреса, маршруты,
    DHCP, firewall, сервисы, планировщик, пользователи, логирование."""
    result = {"target": target, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "sections": {}}
    for name, cmd in INVENTORY_COMMANDS:
        out, rc = ssh_run(target, cmd, **kw)
        result["sections"][name] = {"command": cmd, "rc": rc, "output": out}
        time.sleep(0.5)
    res = parse_kv(result["sections"]["resource"]["output"])
    result["summary"] = {k: res.get(k) for k in (
        "version", "architecture-name", "board-name", "uptime", "cpu-load",
        "free-memory", "free-hdd-space", "write-sect-since-reboot", "write-sect-total",
        "bad-blocks") if res.get(k) is not None}
    if save_dir:
        os.makedirs(save_dir, exist_ok=True)
        with open(os.path.join(save_dir, "inventory.json"), "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=1)
        for name, sec in result["sections"].items():
            with open(os.path.join(save_dir, f"{name}.txt"), "w", encoding="utf-8") as f:
                f.write(f"# {sec['command']}  (rc={sec['rc']})\n{sec['output']}")
    return result


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="MikroTik Harness: клиент RouterOS по SSH, только чтение")
    sub = ap.add_subparsers(dest="what", required=True)
    for name in ("tcp-open", "banner", "flash", "inventory", "run", "forget-host-key"):
        s = sub.add_parser(name)
        s.add_argument("--host", required=True)
        s.add_argument("--port", type=int, default=22)
        s.add_argument("--user", default="admin")
        s.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
        if name == "run":
            s.add_argument("--cmd", required=True, help="одна команда RouterOS, например '/system resource print'")
        if name == "inventory":
            s.add_argument("--save-dir", help="каталог для снимка (вне git, например mikrotik-local/inv-YYYYMMDD)")
    a = ap.parse_args(argv)
    if a.what == "tcp-open":
        print("open" if tcp_open(a.host, a.port) else "closed"); return 0
    if a.what == "banner":
        print(ssh_banner(a.host, a.port) or "no banner"); return 0
    if a.what == "forget-host-key":
        print("removed" if forget_host(a.host, a.port) else "nothing to remove"); return 0
    try:
        if a.what == "run":
            out, rc = ssh_run(a.host, a.cmd, port=a.port, user=a.user, timeout=a.timeout)
            print(out); return 0 if rc == 0 else 1
        if a.what == "flash":
            print("write-sect-since-reboot / write-sect-total / bad-blocks:", flash_counters(
                a.host, port=a.port, user=a.user, timeout=a.timeout)); return 0
        if a.what == "inventory":
            r = inventory(a.host, save_dir=a.save_dir, port=a.port, user=a.user, timeout=a.timeout)
            bad = [n for n, s in r["sections"].items() if s["rc"] != 0]
            print(json.dumps(r["summary"], ensure_ascii=False, indent=1))
            print(f"sections: {len(r['sections'])}, failed: {bad or 'none'}")
            return 0 if not bad else 1
    except (ValueError, FileNotFoundError, RuntimeError) as e:
        print(f"ОШИБКА: {e}"); return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
