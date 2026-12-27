#!/usr/bin/env python3
"""
Установка OpenWrt в NAND MikroTik RB2011 из системы, работающей в ОЗУ (initramfs).

Почему именно так (проверено по sbin/sysupgrade и lib/upgrade/{platform,nand}.sh
официального образа 25.12.7):
  * из initramfs sysupgrade ОТКАЗЫВАЕТСЯ сохранять конфиг сам («Cannot save config
    while running from ramdisk») — поэтому конфиг собираем вручную и передаём через
    -f <архив>: тогда restore идёт другим путём, и на первом старте preinit распакует
    архив в overlay ДО запуска uci-defaults;
  * запись: yafut кладёт ELF загрузчика в YAFFS-раздел kernel (то, чего ждёт
    RouterBOOT ≤ 6), затем ubiformat на раздел ubi (там жил RouterOS — он стирается),
    тома rootfs + rootfs_data, конфиг — в rootfs_data, reboot.

Что в архиве конфига: /etc/config/firewall и /etc/config/network ровно те, что сейчас
работают в ОЗУ (правило SSH на wan из 192.168.1.0/24, LAN 192.168.88.1/24), хост-ключи
dropbear (чтобы не генерировать RSA две минуты и не менялся known_hosts) и скрипт
zz-zcode-wan-ssh — второй слой: если правило не восстановилось, добавит.

Страховки и порядок:
  0. preflight: система в ОЗУ (rootfs_type=initramfs), правило на месте, образ на ПК —
     официальный (sha256 из sha256sums).
  1. Файлы на роутер (/tmp), сверка sha256 НА РОУТЕ, сборка архива конфига, проверка
     членов архива, sysupgrade -T (проверка образа без записи).
  2. sysupgrade -f <архив> <образ> — сессия обрывается, это ожидаемо.
  3. Ожидание: до --max-minutes; баннер dropbear → проверка, что это система с NAND
     (rootfs_type=squashfs), правило на месте, uci-defaults отработаны.
  Откат, если NAND-система не поднимется: RouterBOOT (nand-if-fail-then-ethernet) сам
  уйдёт в etherboot — снова netboot_server.py. Если поднимется без SSH — только Netinstall.

Возврат: 0 — OpenWrt на NAND, SSH с wan работает; 1 — не дождались/не подтвердилось; 2 — preflight.
"""
import argparse
import hashlib
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import netboot_run as nr  # noqa: E402

LOCAL = nr.LOCAL
ZZ = os.path.join(HERE, "openwrt-rb2011", "files", "etc", "uci-defaults", "zz-zcode-wan-ssh")
REMOTE_IMG = "/tmp/zcode-sysupgrade.img"
REMOTE_CFG = "/tmp/zcode-cfg.tar.gz"
REMOTE_ZZ = "/tmp/zz-zcode-wan-ssh"


def say(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def owrt_scp_put(target, local, remote):
    """scp (старый протокол -O: в initramfs нет sftp-server) с теми же опциями, что owrt_ssh_run."""
    env = {k: v for k, v in os.environ.items() if k not in ("SSH_ASKPASS", "SSH_ASKPASS_REQUIRE")}
    opts = ["-o", "ConnectTimeout=8", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"UserKnownHostsFile={nr.KNOWN_HOSTS_OWRT}", "-o", "LogLevel=ERROR",
            "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no"]
    import subprocess
    try:
        p = subprocess.Popen(["scp", "-O", *opts, local, f"root@{target}:{remote}"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    except OSError as e:
        return f"не удалось запустить scp: {e}", 127
    try:
        out, _ = p.communicate(timeout=180)
        return out.decode("utf-8", "replace").replace("\r", ""), p.returncode
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
        return out.decode("utf-8", "replace") + "\n[TIMEOUT scp]", -1


def official_sum(image, sums_path):
    rx = re.compile(r"^([0-9a-f]{64})\s+\*?" + re.escape(os.path.basename(image)) + r"$", re.M)
    with open(sums_path, encoding="utf-8") as f:
        m = rx.search(f.read())
    return m.group(1) if m else None


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Установка OpenWrt в NAND RB2011 из initramfs (sysupgrade -f)")
    ap.add_argument("--image", required=True, help="официальный squashfs-sysupgrade.bin")
    ap.add_argument("--sums", required=True, help="официальный sha256sums")
    ap.add_argument("--host", default="192.168.1.58")
    ap.add_argument("--max-minutes", type=float, default=12, help="сколько ждать систему с NAND")
    ap.add_argument("--yes", action="store_true", help="реальная запись (без этого — только preflight и -T)")
    a = ap.parse_args(argv)
    H = a.host

    def sh(cmd, timeout=40):
        return nr.owrt_ssh_run(H, cmd, timeout=timeout)

    say("== 0. preflight")
    with open(a.image, "rb") as f:
        local_sha = hashlib.sha256(f.read()).hexdigest()
    off_sha = official_sum(a.image, a.sums)
    if not off_sha or off_sha != local_sha:
        say(f"ОШИБКА: образ не совпадает с официальным sha256sums ({local_sha[:16]}… vs {off_sha and off_sha[:16]}…)")
        return 2
    say(f"образ на ПК: {os.path.basename(a.image)} sha256={local_sha[:16]}… — официальный ✓")
    if not os.path.exists(ZZ) or b"\r" in open(ZZ, "rb").read():
        say("ОШИБКА: нет zz-zcode-wan-ssh или в нём CR")
        return 2
    out, rc = sh("ubus call system board | grep -E 'rootfs_type|model'; df -k /tmp | tail -1; free | sed -n 2p")
    say(out.strip())
    if rc != 0 or '"rootfs_type": "initramfs"' not in out:
        say("ОШИБКА: на адресе не initramfs-система OpenWrt — стоп")
        return 2
    n_rule, _ = sh("grep -c 'zcode-ssh-from-home-lan' /etc/config/firewall")
    lan_ip, _ = sh("uci -q get network.lan.ipaddr")
    stay, _ = sh("ls /etc/zcode-stay")
    say(f"правило SSH в /etc/config/firewall: {n_rule.strip()}; LAN ipaddr: {lan_ip.strip()}; страховка: {stay.strip()}")
    if not n_rule.strip().isdigit() or int(n_rule.strip()) < 1 or lan_ip.strip() != "192.168.88.1" or "zcode-stay" not in stay:
        say("ОШИБКА: правило SSH / LAN 192.168.88.1 / страховка не подтверждены — стоп")
        return 2

    say("== 1. файлы на роутер и подготовка архива конфига")
    for local, remote in ((a.image, REMOTE_IMG), (ZZ, REMOTE_ZZ)):
        out, rc = owrt_scp_put(H, local, remote)
        if rc != 0:
            say(f"ОШИБКА: scp {os.path.basename(local)} rc={rc}: {out.strip()}")
            return 2
    out, rc = sh(f"sha256sum {REMOTE_IMG}")
    say(out.strip())
    if rc != 0 or local_sha not in out:
        say("ОШИБКА: sha256 образа на роутере не совпал")
        return 2
    out, rc = sh(
        "rm -rf /tmp/zcode-cfg && mkdir -p /tmp/zcode-cfg/etc/uci-defaults /tmp/zcode-cfg/etc/dropbear /tmp/zcode-cfg/etc/config && "
        "cp /etc/config/firewall /etc/config/network /tmp/zcode-cfg/etc/config/ && "
        "cp /etc/dropbear/* /tmp/zcode-cfg/etc/dropbear/ && "
        f"cp {REMOTE_ZZ} /tmp/zcode-cfg/etc/uci-defaults/zz-zcode-wan-ssh && chmod 755 /tmp/zcode-cfg/etc/uci-defaults/zz-zcode-wan-ssh && "
        f"tar -C /tmp/zcode-cfg -czf {REMOTE_CFG} etc && echo '--- архив:' && tar tzvf {REMOTE_CFG} && "
        "echo '--- правило в архиве:' && tar xzOf " + REMOTE_CFG + " etc/config/firewall | grep -A6 zcode-ssh && "
        "echo '--- xz? gzip? ; размер:' && ls -la " + REMOTE_CFG)
    say(out.strip())
    if rc != 0 or "zz-zcode-wan-ssh" not in out or "etc/config/firewall" not in out or "etc/dropbear/" not in out:
        say("ОШИБКА: архив конфига собрался не полностью")
        return 2
    out, rc = sh(f"sysupgrade -T -f {REMOTE_CFG} {REMOTE_IMG}; echo rc=$?", timeout=120)
    say(f"sysupgrade -T (проверка без записи):\n{out.strip()}")
    if "rc=0" not in out:
        say("ОШИБКА: sysupgrade -T не прошёл — стоп, флеш не тронута")
        return 2
    if not a.yes:
        say("== dry-run: всё готово к записи (запустите с --yes для реальной установки)")
        return 0

    say("== 2. sysupgrade -f (запись в NAND; сессия оборвётся — ожидаемо)")
    out, rc = sh(f"sysupgrade -f {REMOTE_CFG} {REMOTE_IMG}", timeout=90)
    say(f"rc={rc} {out.strip()[:300]}")
    t0 = time.time()
    say("== 3. жду систему с NAND")
    last, down = "", False
    while time.time() - t0 < a.max_minutes * 60:
        b = nr.mt.ssh_banner(H, 22, timeout=3) or ""
        b = b.split("\n")[0].strip()
        if not b:
            down = True
        if b != last:
            say(f"  [{time.time() - t0:4.0f} c] баннер: {b or '— (роутер недоступен) —'}")
            last = b
        if "dropbear" in b and down:
            break
        time.sleep(4)
    else:
        say("== ИТОГ: не дождался. Если баннер не появится — RouterBOOT уйдёт в etherboot: запускайте netboot_run.py.")
        return 1
    time.sleep(5)
    checks = [
        ("board", "ubus call system board | grep -E 'rootfs_type|version|model'"),
        ("fw", "uci show firewall | grep -c zcode-ssh-from-home-lan; uci get network.lan.ipaddr"),
        ("uci-def", "ls -la /etc/uci-defaults/"),
        ("mounts", "mount | grep -E 'overlay|ubi|squashfs'; df -h /overlay /tmp | tail -2"),
        ("ubi", "ls /sys/class/ubi/; for v in /sys/class/ubi/ubi0_*; do echo \"$v $(cat $v/name 2>/dev/null)\"; done 2>&1 | head"),
        ("wan", "ubus call network.interface.wan status | grep -E '\"up\"|address' | head -4"),
        ("mem", "free | sed -n 2p; uptime"),
    ]
    ok = True
    for name, cmd in checks:
        out, rc = sh(cmd, timeout=40)
        say(f"-- {name} (rc={rc}) --\n{out.strip()}")
        if name == "board" and '"rootfs_type": "squashfs"' not in out:
            ok = False
        if name == "fw" and not (out.strip().startswith(("1", "2", "3")) and "192.168.88.1" in out):
            ok = False
    say("== ИТОГ: OpenWrt установлен в NAND, SSH с wan работает" if ok else "== ИТОГ: система поднялась, но проверки не все прошли — смотрите выше")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
