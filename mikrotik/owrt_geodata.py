#!/usr/bin/env python3
"""
Геобазы для xray на RB2011 (128 МБ ОЗУ): «весь трафик РФ — напрямую» требует geosite:category-ru
и geoip:ru. Полные файлы (geoip 17 МБ, geosite 13 МБ) xray держит в памяти целиком — для этой
платы много. Поэтому файлы обрезаются до нужных списков и только потом ставятся на роутер.

  download  — официальные geoip.dat/geosite.dat (Loyalsoldier/v2ray-rules-dat, свежий релиз)
              в каталог на ПК (вне git) со сверкой sha256sum;
  trim      — оставить только нужные списки: geoip ru+private, geosite category-ru.
              Формат protobuf читается напрямую (поля «длина-значение»), записи нужных списков
              переносятся побайтно, без перекодирования;
  install   — на роутер в /usr/share/xray (там их ищет служба: XRAY_LOCATION_ASSET из uci),
              через stdin, сверка sha256 на ПК и на роутере, затем `xray run -test` с пробным
              конфигом, который ссылается на оба списка, и замер памяти после загрузки службы;
  status    — только чтение.

Запуск (python -I), каталог по умолчанию — mikrotik-local/geodata:
  owrt_geodata.py download [--dest DIR]
  owrt_geodata.py trim [--src DIR] [--dst DIR/full-trimmed]
  owrt_geodata.py install [--host 192.168.1.58] [--dir DIR/trimmed]
  owrt_geodata.py status [--host 192.168.1.58]
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import netboot_run as nr  # noqa: E402

REPO = "Loyalsoldier/v2ray-rules-dat"
# geoip: точные имена; geosite: всё российское — сам category-ru, все category-*-ru[-blocked],
# tld-ru (весь домен .ru) и сервисные списки *-ru. Всё это пойдёт напрямую.
KEEP = {"geoip.dat": ["ru", "private"], "geosite.dat": "russian"}
MANIFEST = "lists.json"


def wanted(name, rule):
    n = name.lower()
    if rule == "russian":
        return n in ("category-ru", "tld-ru") or n.endswith("-ru") or n.endswith("-ru-blocked")
    return n in rule


def trim(data, rule):
    """Имена списков в файлах — ЗАГЛАВНЫМИ (RU, PRIVATE, CATEGORY-RU); xray сопоставляет без учёта регистра."""
    out, names, kept = bytearray(), [], []
    for field, payload, raw in records(data):
        if field != 1:
            out += raw  # служебные поля верхнего уровня переносим как есть
            continue
        name = record_name(payload)
        names.append(name.lower())
        if wanted(name.lower(), rule):
            out += raw
            kept.append(name.lower())
    return bytes(out), names, kept


def kept_lists(src_dir, kind):
    """Списки, реально лежащие в обрезанном файле (из манифеста trim) — чтобы правила ссылались только на них."""
    import json
    p = os.path.join(src_dir, MANIFEST)
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            names = json.load(f).get(kind, [])
        if names:
            return names
    return ["ru", "private"] if kind == "geoip" else ["category-ru"]
REMOTE_DIR = "/usr/share/xray"


def say(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def read_varint(b, i):
    shift = result = 0
    while True:
        c = b[i]
        i += 1
        result |= (c & 0x7F) << shift
        if not c & 0x80:
            return result, i
        shift += 7


def records(data):
    """Верхний уровень protobuf: (номер поля, содержимое, запись целиком) для полей-строк."""
    i = 0
    while i < len(data):
        tag, j = read_varint(data, i)
        if tag & 7 != 2:
            raise ValueError(f"неожиданный тип поля {tag & 7} на смещении {i}")
        ln, k = read_varint(data, j)
        yield tag >> 3, data[k:k + ln], data[i:k + ln]
        i = k + ln


def record_name(payload):
    for field, sub, _ in records(payload):
        if field == 1:
            return sub.decode("utf-8", "replace")
    return ""


def parse_fields(buf):
    """Поля одного сообщения protobuf: (номер, тип, значение); тип 0 — varint, 2 — вложенные байты."""
    i = 0
    while i < len(buf):
        tag, j = read_varint(buf, i)
        field, wt = tag >> 3, tag & 7
        if wt == 0:
            val, i = read_varint(buf, j)
        elif wt == 2:
            ln, k = read_varint(buf, j)
            val, i = buf[k:k + ln], k + ln
        elif wt == 5:
            val, i = buf[j:j + 4], j + 4
        elif wt == 1:
            val, i = buf[j:j + 8], j + 8
        else:
            raise ValueError(f"неподдерживаемый тип поля {wt}")
        yield field, wt, val


def ip_in_geoip(geo_dir, ip, code="ru"):
    """Есть ли IPv4-адрес в списке обрезанного geoip.dat (выбор проб и проверки на ПК).
    Линейный проход по ~30 тыс. сетей — для единичных проверок достаточно."""
    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
        return False
    with open(os.path.join(geo_dir, "geoip.dat"), "rb") as f:
        data = f.read()
    x = int.from_bytes(bytes(int(p) for p in ip.split(".")), "big")
    for _, payload, _ in records(data):
        if record_name(payload).lower() != code.lower():
            continue
        for field, wt, val in parse_fields(payload):
            if field != 2:
                continue
            addr, prefix = b"", 0
            for f2, w2, v2 in parse_fields(val):
                if f2 == 1:
                    addr = v2
                elif f2 == 2:
                    prefix = v2
            if len(addr) == 4 and 0 < prefix <= 32:
                shift = 32 - prefix
                if (x >> shift) == (int.from_bytes(addr, "big") >> shift):
                    return True
        return False
    return False


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def cmd_download(a):
    os.makedirs(a.dest, exist_ok=True)
    r = subprocess.run(["gh", "release", "download", "-R", REPO, "-p", "geoip.dat", "-p", "geoip.dat.sha256sum",
                        "-p", "geosite.dat", "-p", "geosite.dat.sha256sum", "-D", a.dest, "--clobber"],
                       capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        say(f"ОШИБКА загрузки: {(r.stderr or r.stdout).strip()[:200]}")
        return 2
    for name in KEEP:
        p = os.path.join(a.dest, name)
        with open(p + ".sha256sum", encoding="utf-8") as f:
            expected = re.search(r"[0-9a-f]{64}", f.read()).group(0)
        got = sha256(p)
        say(f"{name}: {os.path.getsize(p) / 1e6:.1f} МБ, sha256 {'совпал' if got == expected else 'НЕ СОВПАЛ'} ({got[:16]}…)")
        if got != expected:
            return 2
    return 0


def cmd_trim(a):
    import json
    os.makedirs(a.dst, exist_ok=True)
    manifest, ok = {}, True
    for name, rule in KEEP.items():
        with open(os.path.join(a.src, name), "rb") as f:
            data = f.read()
        out, names, kept = trim(data, rule)
        with open(os.path.join(a.dst, name), "wb") as f:
            f.write(out)
        manifest["geoip" if name == "geoip.dat" else "geosite"] = kept
        say(f"{name}: списков было {len(names)}, оставлено {len(kept)} ({', '.join(kept)}); "
            f"{len(data) / 1e6:.2f} → {len(out) / 1e6:.2f} МБ" + ("; НИЧЕГО не оставлено" if not kept else ""))
        ok = ok and bool(kept)
    with open(os.path.join(a.dst, MANIFEST), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=1)
    return 0 if ok else 2


TEST_CFG = ('{"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"protocol":"blackhole","tag":"block"}],'
            '"routing":{"domainStrategy":"IPIfNonMatch","rules":['
            '{"type":"field","domain":["geosite:category-ru"],"outboundTag":"block"},'
            '{"type":"field","ip":["geoip:ru","geoip:private"],"outboundTag":"block"}]}}')


def cmd_install(a):
    files = {}
    for name in KEEP:
        p = os.path.join(a.dir, name)
        if not os.path.exists(p):
            say(f"ОШИБКА: нет {p} (сначала download, потом trim)")
            return 2
        files[name] = (open(p, "rb").read(), sha256(p))
    out, rc = nr.owrt_ssh_run(a.host, f"mkdir -p {REMOTE_DIR}; df -k /overlay | tail -1", timeout=30)
    say("на роутере: " + out.strip())
    for name, (data, digest) in files.items():
        out, rc = nr.owrt_ssh_run(a.host, f"cat > {REMOTE_DIR}/{name}.new", stdin=data, timeout=300)
        if rc != 0:
            say(f"ОШИБКА записи {name}: rc={rc} {out.strip()[:120]}")
            return 2
        out, rc = nr.owrt_ssh_run(a.host, f"sha256sum {REMOTE_DIR}/{name}.new | cut -d' ' -f1", timeout=120)
        if rc != 0 or out.strip() != digest:
            nr.owrt_ssh_run(a.host, f"rm -f {REMOTE_DIR}/{name}.new")
            say(f"ОШИБКА: sha256 {name} на роутере не совпал ({out.strip()[:16]}… vs {digest[:16]}…)")
            return 2
        out, rc = nr.owrt_ssh_run(a.host, f"mv {REMOTE_DIR}/{name}.new {REMOTE_DIR}/{name}; chmod 644 {REMOTE_DIR}/{name}; "
                                            f"ls -la {REMOTE_DIR}/{name} | awk '{{print $5, $9}}'", timeout=60)
        say(f"{name}: {len(data) / 1e6:.2f} МБ записан, sha256 на роутере совпал ({digest[:16]}…)")
    out, rc = nr.owrt_ssh_run(a.host, "echo '" + TEST_CFG + "' > /tmp/zcode-geo-test.json; XRAY_LOCATION_ASSET=" + REMOTE_DIR +
                                    " xray run -test -config /tmp/zcode-geo-test.json 2>&1 | tail -2; rm -f /tmp/zcode-geo-test.json",
                              timeout=180)
    say("пробный конфиг с обоими списками (xray run -test):\n" + out.strip())
    if "Configuration OK" not in out:
        say("ОШИБКА: xray не загрузил списки")
        return 1
    return 0


def cmd_status(a):
    script = (f"ls -la {REMOTE_DIR}/ 2>&1 | awk 'NR>1{{print $5, $9}}'; echo @@; "
              "uci -q get xray.config.datadir; echo @@; pid=$(pgrep xray | head -1); [ -n \"$pid\" ] && grep -E 'VmRSS|VmHWM' /proc/$pid/status; echo @@; free | sed -n 2p\n")
    out, rc = nr.owrt_ssh_run(a.host, "sh -s", stdin=script.encode(), timeout=60)
    files, datadir, rss, mem = [p.strip() for p in (out.split("@@") + [""] * 4)[:4]]
    say(f"каталог геобаз (uci datadir): {datadir or 'не задан'}\nфайлы:\n{files}\nпамять xray: {rss.replace(chr(10), ' ')}\n{mem}")
    return 0 if rc == 0 else 1


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Геобазы xray (geoip/geosite) для RB2011: скачать, обрезать до нужных списков, поставить")
    ap.add_argument("what", choices=["download", "trim", "install", "status"])
    ap.add_argument("--host", default="192.168.1.58")
    ap.add_argument("--dest", default=os.path.join(nr.LOCAL, "geodata", "full"))
    ap.add_argument("--src", default=os.path.join(nr.LOCAL, "geodata", "full"))
    ap.add_argument("--dst", default=os.path.join(nr.LOCAL, "geodata", "trimmed"))
    ap.add_argument("--dir", default=os.path.join(nr.LOCAL, "geodata", "trimmed"))
    a = ap.parse_args(argv)
    return {"download": cmd_download, "trim": cmd_trim, "install": cmd_install, "status": cmd_status}[a.what](a)


if __name__ == "__main__":
    sys.exit(main())
