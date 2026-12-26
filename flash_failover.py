"""
flash_failover.py — «правило запасной флешки» для её Netcraze.

NDMS держит ровно одну привязку Entware (`opkg disk <uuid>:/`). Если привязанный
том отвалится, роутер сам на запасной не переключится. Этот скрипт смотрит через
туннель (NDMS SSH :22 — он от флешки не зависит) и переключает привязку.

  python flash_failover.py status            что привязано, что вставлено
  python flash_failover.py apply [--dry-run] привязанный том пропал, запасной на месте
                                            → переключить, сохранить, перезагрузить
  python flash_failover.py back [--dry-run]  вернуть привязку на основную, когда она вернулась

Карта томов: FLASH_PRIMARY / FLASH_SPARE или файл FLASH_MAP (по умолчанию
wg-setup/flash-map.txt рядом с харнесом; в публичный репозиторий не кладётся).
Пароль admin: NETCRAZE_ADMIN_PASS или ввод. Хост: NETCRAZE_HOST (10.20.20.2).
"""
import getpass
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from netcraze_toolkit import ssh_run, tcp_open

HER = os.environ.get("NETCRAZE_HOST", "10.20.20.2")
MAP = os.environ.get("FLASH_MAP", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "wg-setup", "flash-map.txt"))
UUID_RE = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def load_map():
    prim, spare = os.environ.get("FLASH_PRIMARY"), os.environ.get("FLASH_SPARE")
    if not (prim and spare) and os.path.exists(MAP):
        with open(MAP, encoding="utf-8") as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                if k == "primary":
                    prim = v
                elif k == "spare":
                    spare = v
    return (prim or "").lower() or None, (spare or "").lower() or None


def read_state(admin):
    """Привязка — из сохранённого конфига, тома — из `ls` (uuid: у USB-томов)."""
    out, rc = ssh_run(f"admin@{HER}", "more startup-config", admin, timeout=60)
    m = re.search(r"opkg disk (%s):/" % UUID_RE, out)
    bound = m.group(1).lower() if m else None
    out, rc = ssh_run(f"admin@{HER}", "ls", admin, timeout=60)
    present = {u.lower() for u in re.findall(r"uuid:\s*(%s)" % UUID_RE, out)}
    return bound, present


def entware_from(admin_ent, timeout=240):
    """После перезагрузки: ждём NDMS, затем Entware и смотрим, что смонтировано на /opt."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        if tcp_open(HER, 22) and tcp_open(HER, 2223):
            out, rc = ssh_run(f"root@{HER}", "grep ' /opt ' /proc/mounts", admin_ent,
                              port=2223, timeout=20)
            if "/opt" in out:
                return out.strip()
        time.sleep(10)
    return ""


def switch(admin, target, dry_run):
    ent = os.environ.get("ENTWARE_PASS", "keenetic")
    print(f"Переключаю привязку Entware на {target} ...", flush=True)
    if dry_run:
        print("  (dry-run: без изменений) opkg disk %s:/ → save → reboot" % target)
        return 0
    out, rc = ssh_run(f"admin@{HER}", f"opkg disk {target}:/", admin, timeout=40)
    if rc != 0 or "error" in out.lower():
        print("  FAIL: opkg disk не применён:", out.strip()[:160])
        return 1
    out, rc = ssh_run(f"admin@{HER}", "system configuration save", admin, timeout=40)
    if "Saving (cli)" not in out:
        print("  FAIL: save не подтверждён строкой 'Saving (cli)':", out.strip()[:160])
        return 1
    bound, _ = read_state(admin)
    if bound != target:
        print(f"  FAIL: в стартапе привязка {bound}, ожидалась {target}")
        return 1
    print("  Привязка сохранена. Перезагрузка роутера ...", flush=True)
    ssh_run(f"admin@{HER}", "system reboot", admin, timeout=20)  # обрыв связи — норма
    mnt = entware_from(ent)
    if not mnt:
        print("  FAIL: Entware не поднялся за 4 минуты после перезагрузки")
        return 1
    print("  OK: роутер вернулся, /opt =", mnt)
    return 0 if target in mnt.lower() else 1


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "status"
    dry = "--dry-run" in argv
    if cmd not in ("status", "apply", "back"):
        print(__doc__)
        return 2
    admin = os.environ.get("NETCRAZE_ADMIN_PASS") or getpass.getpass(f"Пароль admin её роутера ({HER}): ")
    prim, spare = load_map()
    if not (prim and spare):
        print(f"FAIL: нет карты томов (FLASH_PRIMARY/FLASH_SPARE или {MAP})")
        return 2
    if not tcp_open(HER, 22):
        print(f"FAIL: {HER}:22 недоступен — туннеля нет, смотреть doctor2.py")
        return 1
    bound, present = read_state(admin)

    def name(u):
        return {prim: "основная", spare: "запасная"}.get(u, "неизвестный том")

    print("Привязано (startup):", bound or "—", name(bound) if bound else "")
    print("Вставлены:", ", ".join(f"{u} ({name(u)})" for u in sorted(present)) or "ничего")
    if cmd == "status":
        ok = bound in present
        print("ИТОГ:", "привязанный том на месте" if ok else "ПРИВЯЗАННЫЙ ТОМ ОТСУТСТВУЕТ")
        if spare not in present:
            print("ВНИМАНИЕ: запасная флешка не вставлена — переключаться не на что")
        return 0 if ok else 1
    if cmd == "apply":
        if bound in present:
            print("Привязанный том на месте — переключение не нужно.")
            return 0
        target = next((u for u in (spare, prim) if u and u != bound and u in present), None)
        if not target:
            print("Переключать не на что: из известных томов в роутере нет ни одного.")
            return 2
        return switch(admin, target, dry)
    # back: вернуть на основную
    if prim not in present:
        print("Основная флешка не вставлена — возвращать не на что.")
        return 2
    if bound == prim:
        print("Основная уже привязана.")
        return 0
    return switch(admin, prim, dry)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
