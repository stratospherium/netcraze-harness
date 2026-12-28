#!/usr/bin/env python3
"""
Пробная загрузка OpenWrt в ОЗУ на MikroTik RB2011 — одним прогоном, со страховками.

Порядок (каждый шаг проверяется; при сбое — остановка и отчёт):
  0. preflight: образ проходит verify; адрес сервера есть на этом ПК; порт 69 никем не занят;
     роутер доступен по SSH, это RouterOS, boot-device=nand-if-fail-then-ethernet.
     MAC роутера задаётся явно, оба: RouterBOOT представляется БАЗОВЫМ MAC платы
     (на RB2011 — MAC порта sfp1), а не MAC ether1 (урок первого прогона 28.12.2026).
  1. netboot_server.py отдельным процессом (журнал + файл состояния).
  2. RouterOS: boot-device=try-ethernet-once-then-nand; значение перечитывается НОВЫМ
     подключением. Если не подтвердилось — вернуть прежнее и остановиться.
  3. RouterOS: /system reboot (сессия обрывается — ожидаемо).
  4. Слежение: события сервера + баннер SSH на адресе роутера. Сначала роутер должен
     пропасть (went_down), иначе «RouterOS» на экране — ещё старая сессия.
       'SSH-2.0-dropbear' → OpenWrt встал;
       'SSH-2.0-ROSSSH' после пропадания → RouterBOOT вернулся в NAND (сетевая загрузка
       не состоялась) — штатный откат, на флеш ничего не записано.
  5. Первым же подключением к OpenWrt — создать /etc/zcode-stay (снять 20-минутную
     автоперезагрузку), снять базовые сведения.

Откат не зависит от изменяемого пути: если образ не загрузится, RouterBOOT сам перейдёт
к NAND; на флеш ничего не пишется. Если загрузчик или ядро зависнут — нужен цикл питания
вручную (единственный сценарий с участием человека).

Возврат: 0 — OpenWrt в ОЗУ, страховка снята; 1 — откат в RouterOS / не дождались; 2 — preflight.
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mikrotik_toolkit as mt  # noqa: E402

SERVER = os.path.join(HERE, "netboot_server.py")
VERIFY = os.path.join(HERE, "owrt_image_tool.py")
LOCAL = mt.LOCAL_DIR
KNOWN_HOSTS_OWRT = os.path.join(LOCAL, "known_hosts_owrt")
# Ключ автоматизации для входа на OpenWrt (закрытый — только здесь, вне git; ставит owrt_access.py).
SSH_KEY = os.path.join(LOCAL, "keys", "zcode_ed25519")


def say(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def owrt_ssh_opts(auth="auto"):
    """Опции ssh для OpenWrt-роутера.
    auth="auto": есть ключ автоматизации mikrotik-local/keys/zcode_ed25519 — вход по нему
      (IdentitiesOnly: другие ключи ПК не предлагаются); пока пароль root пуст, клиент может
      войти и методом «none» — отличить можно только по строке `using "…"` в отладочном выводе
      (это делает owrt_access.py). Ключа нет — прежний режим свежей системы: root без пароля,
      «none», BatchMode.
    auth="none": принудительно «none» — для систем в ОЗУ / сразу после установки, где нашего
      ключа ещё нет.
    Проверено на клиенте ПК (OpenSSH 10.6, сборка MSYS): опции AuthMethods в нём НЕТ
    («Bad configuration option: authmethods»)."""
    opts = ["-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3",
            "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"UserKnownHostsFile={KNOWN_HOSTS_OWRT}", "-o", "LogLevel=ERROR",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no"]
    if auth == "auto" and os.path.exists(SSH_KEY):
        return opts + ["-i", SSH_KEY, "-o", "IdentitiesOnly=yes", "-o", "PubkeyAuthentication=yes"]
    return opts + ["-o", "PubkeyAuthentication=no"]


def owrt_ssh_run(target, command, timeout=30, user="root", port=22, stdin=None, auth="auto", ssh_bin="ssh"):
    """Одна команда на OpenWrt через SSH (режим входа — см. owrt_ssh_opts).
    stdin — байты, которые уходят на стандартный ввод (скрипт для `sh -s`, пароль для `passwd`):
    значения не проходят ни через командную строку, ни через диск.
    Хост-ключ — в отдельный known_hosts_owrt: у dropbear он другой, ключ RouterOS не трогаем.
    Возвращает (stdout, rc): rc=-1 таймаут, 255 отказ/ошибка ssh."""
    env = {k: v for k, v in os.environ.items() if k not in ("SSH_ASKPASS", "SSH_ASKPASS_REQUIRE")}
    opts = owrt_ssh_opts(auth)
    os.makedirs(os.path.dirname(KNOWN_HOSTS_OWRT), exist_ok=True)
    try:
        p = subprocess.Popen([ssh_bin, *opts, "-p", str(port), f"{user}@{target}", command],
                             stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    except OSError as e:
        return f"не удалось запустить ssh: {e}", 127
    try:
        out, _ = p.communicate(stdin, timeout=timeout)
        return out.decode("utf-8", "replace").replace("\r", ""), p.returncode
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
        return out.decode("utf-8", "replace").replace("\r", "") + f"\n[TIMEOUT after {timeout}s]", -1


def ip_is_local(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((ip, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


def port_free(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def read_status(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Пробная загрузка OpenWrt в ОЗУ на RB2011 (netboot) со страховками")
    ap.add_argument("--image", required=True)
    ap.add_argument("--official", required=True, help="официальный initramfs для verify")
    ap.add_argument("--client-mac", action="append", required=True,
                    help="MAC роутера, повторять: базовый MAC платы (sfp1) и MAC ether1")
    ap.add_argument("--host", default="192.168.1.58")
    ap.add_argument("--server-ip", default="192.168.1.2")
    ap.add_argument("--max-minutes", type=float, default=7, help="сколько ждать OpenWrt после reboot")
    ap.add_argument("--tag", default=time.strftime("%Y%m%d-%H%M%S"))
    ap.add_argument("--dry-run", action="store_true", help="preflight + запуск сервера, роутер не трогать")
    a = ap.parse_args(argv)
    log_path = os.path.join(LOCAL, f"netboot-{a.tag}.log")
    st_path = os.path.join(LOCAL, f"netboot-{a.tag}.json")
    server = None
    armed = False

    def stop_server():
        nonlocal server
        if server is not None:
            try:
                server.terminate()
                server.wait(timeout=5)
            except Exception:
                try:
                    server.kill()
                except Exception:
                    pass
            server = None

    say("== 0. preflight")
    if not os.environ.get("MT_PASS"):
        say("ОШИБКА: нет MT_PASS (пароль RouterOS) в окружении")
        return 2
    v = subprocess.run([sys.executable, "-I", VERIFY, "verify", a.image, a.official],
                       capture_output=True, text=True, encoding="utf-8", timeout=600)
    say("verify образа: " + " | ".join(l for l in (v.stdout or "").strip().splitlines()[-3:]))
    if v.returncode != 0:
        say(v.stdout[-1500:] + v.stderr[-500:])
        return 2
    if not ip_is_local(a.server_ip):
        say(f"ОШИБКА: адрес {a.server_ip} нет на этом ПК")
        return 2
    if not port_free(69):
        say("ОШИБКА: порт 69 занят другим процессом (остался старый netboot-сервер?)")
        return 2
    b = mt.ssh_banner(a.host, 22, timeout=6) or ""
    say(f"баннер {a.host}:22 → {b or 'нет ответа'}")
    if "ROSSSH" not in b:
        say("ОШИБКА: на адресе не RouterOS или недоступен — стоп, ничего не меняю")
        return 2
    out, rc = mt.ssh_run(a.host, "/system routerboard settings print", timeout=30)
    if rc != 0 or "boot-device: nand-if-fail-then-ethernet" not in out:
        say(f"ОШИБКА: не подтверждено boot-device=nand-if-fail-then-ethernet (rc={rc}):\n{out}")
        return 2
    say("boot-device сейчас: nand-if-fail-then-ethernet — ожидаемо")

    try:
        say("== 1. запускаю netboot-сервер")
        log_f = open(log_path, "w", encoding="utf-8")
        cmd = [sys.executable, "-I", SERVER, "--image", a.image, "--client-ip", a.host,
               "--server-ip", a.server_ip, "--max-minutes", str(a.max_minutes + 4), "--status-file", st_path]
        for m in a.client_mac:
            cmd += ["--client-mac", m]
        server = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        t0 = time.time()
        while time.time() - t0 < 15 and read_status(st_path).get("state") != "listening":
            if server.poll() is not None:
                break
            time.sleep(0.25)
        if read_status(st_path).get("state") != "listening":
            log_f.flush()
            with open(log_path, encoding="utf-8") as f:
                say("сервер не встал:\n" + f.read()[-1500:])
            return 2
        say(f"сервер pid {server.pid} слушает 67/69; журнал {os.path.basename(log_path)}")
        if a.dry_run:
            say("== dry-run: preflight и запуск сервера прошли, роутер не тронут")
            return 0

        say("== 2. boot-device=try-ethernet-once-then-nand")
        out, rc = mt.ssh_run(a.host, "/system routerboard settings set boot-device=try-ethernet-once-then-nand",
                             timeout=30)
        out2, rc2 = mt.ssh_run(a.host, "/system routerboard settings print", timeout=30)  # новое подключение
        if rc != 0 or out.strip() or rc2 != 0 or "boot-device: try-ethernet-once-then-nand" not in out2:
            say(f"значение не подтвердилось (set rc={rc} '{out.strip()}', print rc={rc2}):\n{out2}")
            mt.ssh_run(a.host, "/system routerboard settings set boot-device=nand-if-fail-then-ethernet", timeout=30)
            out3, _ = mt.ssh_run(a.host, "/system routerboard settings print", timeout=30)
            say("попытка вернуть прежнее значение:\n" + out3)
            return 2
        say("перечитано новым подключением: boot-device: try-ethernet-once-then-nand ✓")

        say("== 3. /system reboot")
        out, rc = mt.ssh_run(a.host, "/system reboot", timeout=20)
        say(f"reboot: rc={rc} {out.strip()[:120]}")

        say("== 4. слежу за загрузкой")
        t_reboot, seen, went_down, last_banner, outcome = time.time(), 0, False, "", None
        while time.time() - t_reboot < a.max_minutes * 60:
            st = read_status(st_path)
            ev = st.get("events", [])
            while seen < len(ev):
                say("  [сервер] " + ev[seen])
                seen += 1
            b = mt.ssh_banner(a.host, 22, timeout=2) or ""
            if not b:
                went_down = True
            if b != last_banner:
                say(f"  баннер: {b or '— (роутер недоступен) —'}")
                last_banner = b
            if "dropbear" in b:
                outcome = "openwrt"
                break
            if "ROSSSH" in b and went_down:
                outcome = "routeros-back"
                break
            time.sleep(1.5)
        st = read_status(st_path)
        for e in st.get("events", [])[seen:]:
            say("  [сервер] " + e)
        if outcome != "openwrt":
            try:
                log_f.flush()
                with open(log_path, encoding="utf-8") as f:
                    tail = [l for l in f.read().splitlines() if l.strip()][-14:]
                say("-- журнал сервера (хвост) --")
                for l in tail:
                    say("  " + l)
            except OSError:
                pass
            if outcome == "routeros-back":
                say(f"== ИТОГ: RouterBOOT вернулся в NAND, снова RouterOS. Стадии: "
                    f"bootp={st.get('bootp_requests')} tftp={st.get('state')}. Флеш не тронута.")
            else:
                say("== ИТОГ: не дождался ни OpenWrt, ни RouterOS — если баннер так и не появится, "
                    "нужен цикл питания вручную.")
            return 1

        say("== 5. OpenWrt отвечает: первым подключением снимаю автоперезагрузку")
        t1 = time.time()
        while time.time() - t1 < 90:
            out, rc = owrt_ssh_run(a.host, "touch /etc/zcode-stay; ls -la /etc/zcode-stay; "
                                           "cat /etc/openwrt_release; uptime", timeout=20, auth="none")
            if rc == 0 and "zcode-stay" in out:
                armed = True
                break
            say(f"  ssh-попытка: rc={rc} {out.strip()[:200]}")
            time.sleep(3)
        if not armed:
            say("ОШИБКА: войти не удалось — роутер сам перезагрузится через ≤20 мин (страховка в образе)")
            return 1
        say(out)
        say(f"== ИТОГ: OpenWrt в ОЗУ, страховка снята (/etc/zcode-stay). Журнал: {os.path.basename(log_path)}")
        return 0
    finally:
        stop_server()
        log_f.close() if "log_f" in locals() else None


if __name__ == "__main__":
    sys.exit(main())
