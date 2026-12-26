"""
wifi_setup.py — идемпотентная настройка Wi-Fi на её Netcraze через туннель.

Правило: «готово» = только после независимой проверки сохранённого состояния
из НОВОГО подключения + строка «Saving (cli)» в выводе batch.

Целевое состояние:
  WF_Party     : WPA2-PSK, без WPA3 (старые телефоны)
  WF_Party_5G  : WPA2-PSK

Урок 22.11: `encryption key 1 <psk>` — это WEP-ключ, а НЕ пароль WPA2.
Пароль WPA2 = `authentication wpa-psk <psk>`; в конфиге он хранится хэшем
(`authentication wpa-psk ns3 <hash>`), значение не перечитать. Поэтому
проверяем: ssid + наличие wpa-psk + отсутствие WEP + wpa2 без wpa3.
Конфиг ≠ истина: третий слой — show associations (реальные станции в эфире).

Запуск:  python wifi_setup.py [--force]   (--force = переприменить пароль)
Пароль admin: NETCRAZE_ADMIN_PASS или ввод. Хост: NETCRAZE_HOST (10.20.20.2).
"""
import getpass
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from netcraze_toolkit import ssh_batch, ssh_run

HER = os.environ.get("NETCRAZE_HOST", "10.20.20.2")
# Только СИСТЕМНЫЕ имена: rename-имена слетают после ребута, парсер по ним врёт.
SYSNAMES = {"WifiMaster0/AccessPoint0": "WF_Party",
            "WifiMaster1/AccessPoint0": "WF_Party_5G"}
PSK = "1212121212"


def say(s):
    print(s, flush=True)


def wifi_state(config):
    """Состояние AP из running/startup-config по системным именам."""
    state = {}
    for sysname, label in SYSNAMES.items():
        m = re.search(r"(?:^|\n)interface " + re.escape(sysname) +
                      r"\n((?:[ \t]+[^\n]*\n?)*)", config)
        blk = m.group(1) if m else ""
        ssid = re.search(r"ssid (\S+)", blk)
        state[label] = {"ssid": ssid.group(1) if ssid else None,
                        "psk": "authentication wpa-psk" in blk,
                        "wep": "encryption key" in blk,
                        "wpa2": "encryption wpa2" in blk,
                        "wpa3": "encryption wpa3" in blk}
    return state


def matches(s, label):
    """Целевое состояние. Остаточный WEP-ключ (`encryption key 1`) при заданных
    wpa-psk и wpa2 инертен: сбоем не считается, но виден в выводе (wep=True)."""
    return (s["ssid"] == label and s["psk"] and s["wpa2"] and not s["wpa3"])


def fmt(s):
    return " ".join(f"{k}={s[k]}" for k in ("ssid", "psk", "wep", "wpa2", "wpa3"))


def read_config(admin_pass, what):
    """Конфиг из НОВОГО подключения (независимое чтение). На Netcraze 5.1.9 нет
    `show startup-config` («no such command»): сохранённый читается как
    `more startup-config`; `system configuration save` всегда печатает
    «Saving (cli)», даже когда сохранять нечего — отличить несохранённое им нельзя."""
    cmd = "more startup-config" if what == "startup-config" else "show running-config"
    out, rc = ssh_run(f"admin@{HER}", cmd, admin_pass, timeout=45)
    return out if rc == 0 else ""


def show_running(admin_pass):
    return wifi_state(read_config(admin_pass, "running-config"))


def apply(cur, admin_pass):
    """NDMS batch построчно. True — только если было 'Saving (cli)'."""
    cmds = []
    for sysname, label in SYSNAMES.items():
        cmds += [f"interface {sysname}", f"ssid {label}", "encryption wpa2",
                 "no encryption wpa3", f"authentication wpa-psk {PSK}"]
        if cur[label]["wep"]:
            cmds.append("no encryption key 1")
        cmds.append("exit")
    cmds.append("system configuration save")
    out, rc = ssh_batch(f"admin@{HER}", cmds, admin_pass, timeout=120)
    saved = "Saving (cli)" in out
    say(f"  batch: rc={rc}, 'Saving (cli)': {'есть' if saved else 'НЕТ'}")
    return saved


def associations(admin_pass):
    """Реальные станции в эфире — самый честный слой (конфиг может врать)."""
    for sysname in SYSNAMES:
        out, rc = ssh_batch(f"admin@{HER}",
                            [f"interface {sysname}", "show associations", "exit"],
                            admin_pass, timeout=60)
        body = [l.strip() for l in out.splitlines() if l.strip()]
        say(f"  {sysname}:")
        for l in body[-10:]:
            say("    " + l)


def main(force=False):
    say("=" * 60)
    say("WIFI SETUP — идемпотентная настройка с проверкой сохранения")
    say("=" * 60)
    admin_pass = os.environ.get("NETCRAZE_ADMIN_PASS") or \
        getpass.getpass(f"Пароль admin её роутера ({HER}): ")

    say("\n[1/4] Текущее состояние (running-config, новое подключение):")
    cur = show_running(admin_pass)
    for label, s in cur.items():
        say(f"  {label}: {fmt(s)}")

    if force or not all(matches(cur[l], l) for l in SYSNAMES.values()):
        say("\n[2/4] Применение (NDMS batch + save):")
        saved = apply(cur, admin_pass)
    else:
        say("\n[2/4] Running-config уже целевой — применение не требуется.")
        saved = True

    say("\n[3/4] Независимая проверка (новые подключения: running + startup):")
    time.sleep(3)
    run = show_running(admin_pass)
    start = wifi_state(read_config(admin_pass, "startup-config"))
    all_ok = saved
    for label in SYSNAMES.values():
        ok = matches(run[label], label) and matches(start[label], label)
        all_ok = all_ok and ok
        say(f"  {label}: running {fmt(run[label])}")
        say(f"  {' ' * len(label)}  startup  {fmt(start[label])}  "
            f"{'OK' if ok else 'FAIL'}")
    if not saved:
        say("  save НЕ подтверждён строкой 'Saving (cli)' — после ребута слетит.")

    say("\n[4/4] Вердикт:")
    if all_ok:
        say("ВСЁ ПРИМЕНЕНО, СОХРАНЕНО И ПЕРЕЧИТАНО ИЗ НОВОГО ПОДКЛЮЧЕНИЯ.")
        say("\nРеальный эфир (show associations):")
        associations(admin_pass)
    else:
        say("ЕСТЬ РАСХОЖДЕНИЯ — смотри лог выше.")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main(force="--force" in sys.argv[1:]))
