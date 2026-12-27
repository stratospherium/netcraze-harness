#!/usr/bin/env python3
"""
OpenWrt image tool для MikroTik RB2011 (ath79/mikrotik): разбор и доработка
официального образа initramfs-kernel.bin на Windows без Linux.

Зачем: в образ нужно добавить один скрипт первого запуска (см.
openwrt-rb2011/files/etc/uci-defaults/99-zcode-install-access), а ImageBuilder в
25.12 initramfs не собирает, на ПК нет Linux, а push workflow-файла требует scope.

Как устроен образ (структура — разбором официального образа 25.12.7; поведение декодеров —
по исходникам v25.12.7 target/linux/ath79/image/lzma-loader/src/{loader.c,LzmaDecode.c}
и Linux 6.12 init/initramfs.c, lib/decompress_unlzma.c):
  ELF32 BE, один сегмент на 0x80060000: код загрузчика, затем ВНЕШНИЙ LZMA-поток до самого
  конца сегмента (обычный заголовок lzma_alone: props, dict, размер — little-endian,
  размер известен). Внутри — ядро; в ядре на некотором смещении лежит ВНУТРЕННИЙ LZMA-поток
  встроенного initramfs (props 0x6d, dict 1 МиБ, размер «неизвестен» → кончается маркером),
  а внутри него — cpio newc. В самом конце — DTB.

Почему правка безопасна:
  * загрузчик декодирует ровно «размер из заголовка» байт (LzmaDecode: while (nowPos < outSize))
    и не глядит на хвост; длина потока для него — константа линковки;
  * ядро получает размер области initramfs тоже константой линковки (__initramfs_size),
    нули после потока пропускает, декодер останавливается на маркере;
  ⇒ распакованный образ остаётся ТОЙ ЖЕ ДЛИНЫ, каждый новый поток — НЕ ДЛИННЕЕ старого,
    остаток добивается нулями. Заголовки ELF, код и константы не меняются вовсе.

Особенность liblzma (проверено синтетикой): наш внешний поток получается от liblzma с
маркером конца после объявленного размера; liblzma читает такую комбинацию только как RAW
(загрузчику маркер безразличен — он до него не доходит). Поэтому у инструмента два пути
чтения: lzma_alone и RAW с параметрами из заголовка.

Правила:
  * исходник — только официальный образ, sha256 сверяется с sha256sums;
  * ничего не пишется поверх исходника; результат — отдельный файл;
  * каждая стадия самопроверяется: cpio пересобирается байт в байт ДО правки,
    после записи файл читается заново и разбирается заново; всё, кроме вставки,
    должно совпасть с исходником.

Запуск (пути — аргументами, python с -I):
  owrt_image_tool.py inspect   <image.bin>
  owrt_image_tool.py cpio-list <image.bin> [--top N] [--grep РЕГВЫР]
  owrt_image_tool.py patch     <official.bin> <script> <out.bin> --sums sha256sums
  owrt_image_tool.py verify    <out.bin> <official.bin>
"""
import argparse
import hashlib
import lzma
import os
import re
import struct
import sys
import time

CPIO_MAGIC = b"070701"
SCRIPT_NAME = "etc/uci-defaults/99-zcode-install-access"
FIELDS = ("ino", "mode", "uid", "gid", "nlink", "mtime", "filesize", "devmajor", "devminor",
          "rdevmajor", "rdevminor", "namesize", "check")
# Подбиралось замером на официальном initramfs 25.12.7 (первая комбинация — самая tight).
PARAMS = [(64, 512), (96, 512), (64, 0), (128, 512), (96, 128), (273, 512), (48, 512)]


def die(msg):
    print(f"ОШИБКА: {msg}")
    sys.exit(2)


def load(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        raise ValueError(f"не читается {path}: {e}")


def props_of(header):
    p = header[0]
    return dict(lc=p % 9, lp=(p // 9) % 5, pb=p // 45, dict_size=struct.unpack("<I", header[1:5])[0])


def lzma_alone_decode(buf, off, max_out):
    """Декодировать lzma_alone из buf[off:]; вернуть (данные, длина потока) или None."""
    try:
        d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        out = d.decompress(buf[off:], max_length=max_out)
        if d.eof and out:
            return out, len(buf) - off - len(d.unused_data)
    except lzma.LZMAError:
        pass
    return None


def outer_decode(data, off, end, usize):
    """Внешний поток загрузчика: заголовок с известным размером, данные data[off:end].
    Официальный поток кончается без маркера; наш (liblzma) — с маркером после размера,
    и liblzma такую комбинацию отвергает (проверено синтетикой) — тогда читаем как RAW."""
    try:
        d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        out = d.decompress(data[off:end], max_length=usize)
        if d.eof and len(out) == usize:
            return out, (end - off) - len(d.unused_data)
    except lzma.LZMAError:
        pass
    p = props_of(data[off:off + 13])
    filt = [{"id": lzma.FILTER_LZMA1, "dict_size": p["dict_size"], "lc": p["lc"], "lp": p["lp"],
             "pb": p["pb"]}]
    try:
        d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filt)
        out = d.decompress(data[off + 13:end], max_length=usize)
    except lzma.LZMAError:
        return None
    if len(out) != usize:
        return None
    d2 = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filt)
    try:
        if len(d2.decompress(data[off + 13:], max_length=usize)) != usize or not d2.eof:
            return None
        return out, (len(data) - off) - len(d2.unused_data)
    except lzma.LZMAError:
        return None


def scan_lzma_headers(buf, lo, hi, size_ok):
    """Смещения правдоподобных заголовков lzma_alone в buf[lo:hi]."""
    out = []
    for off in range(lo, min(hi, len(buf)) - 13):
        props = buf[off]
        if props >= 9 * 5 * 5:
            continue
        dic = struct.unpack("<I", buf[off + 1:off + 5])[0]
        if dic < 0x1000 or dic > (1 << 28) or dic & (dic - 1):
            continue
        size = struct.unpack("<Q", buf[off + 5:off + 13])[0]
        if size_ok(size):
            out.append(off)
    return out


class Image:
    """Образ целиком: ELF → внешний поток → ядро (raw) → внутренний поток → cpio."""

    def __init__(self, data):
        self.data = data
        if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 2:
            raise ValueError("не ELF32 big-endian")
        (self.e_type, self.e_machine, _v, self.e_entry, self.e_phoff, _shoff, _fl, _eh, self.e_phentsize,
         self.e_phnum) = struct.unpack(">HHIIIIIHHH", data[16:46])
        if self.e_machine != 8 or self.e_phnum != 1:
            raise ValueError(f"не MIPS-загрузчик: e_machine={self.e_machine} phnum={self.e_phnum}")
        self.phdr = struct.unpack(">8I", data[self.e_phoff:self.e_phoff + 32])
        seg_lo, seg_filesz = self.phdr[1], self.phdr[4]
        seg_end = seg_lo + seg_filesz
        # Внешний поток: известный размер, ищем недалеко от начала сегмента (код загрузчика —
        # первые килобайты). У официального образа поток кончается ровно в конце сегмента.
        self.out_off = self.out_len = self.raw = None
        for off in scan_lzma_headers(data, seg_lo, seg_lo + 0x20000, lambda s: (1 << 20) <= s <= 0xFFFFFFFF):
            usize = struct.unpack("<Q", data[off + 5:off + 13])[0]
            r = outer_decode(data, off, seg_end, usize)
            if r:
                self.out_off, self.out_len, self.raw = off, r[1], r[0]
                break
        if self.raw is None:
            raise ValueError("внешний LZMA-поток не найден")
        self.seg_end = seg_end
        self.out_header = data[self.out_off:self.out_off + 13]
        # DTB в конце — признак, что распаковалось целиком.
        idx = self.raw.rfind(bytes.fromhex("d00dfeed"))
        if idx < 0 or idx + struct.unpack(">I", self.raw[idx + 4:idx + 8])[0] != len(self.raw):
            raise ValueError("DTB в конце распакованного образа не найден — образ не тот")
        # Внутренний поток initramfs: размер «неизвестен», выход начинается с cpio.
        self.in_off = self.in_len = self.cpio = None
        for off in scan_lzma_headers(self.raw, 0, len(self.raw),
                                     lambda s: s == 0xFFFFFFFFFFFFFFFF):
            r = lzma_alone_decode(self.raw, off, 256 << 20)
            if r and r[0][:6] == CPIO_MAGIC:
                self.in_off, self.in_len, self.cpio = off, r[1], r[0]
                break
        if self.cpio is None:
            raise ValueError("встроенный initramfs (внутренний LZMA-поток с cpio) не найден")
        self.in_header = self.raw[self.in_off:self.in_off + 13]

    def info(self):
        o, i = props_of(self.out_header), props_of(self.in_header)
        dtb = self.raw.rfind(bytes.fromhex("d00dfeed"))
        return "\n".join([
            f"ELF: size={len(self.data)} type={self.e_type} entry=0x{self.e_entry:08x} "
            f"seg off=0x{self.phdr[1]:x} vaddr=0x{self.phdr[2]:08x} filesz=0x{self.phdr[4]:x}",
            f"внешний LZMA: off=0x{self.out_off:x} len={self.out_len} lc={o['lc']} lp={o['lp']} "
            f"pb={o['pb']} dict={o['dict_size']} usize={len(self.raw)}",
            f"initramfs LZMA: off=0x{self.in_off:x} len={self.in_len} lc={i['lc']} lp={i['lp']} "
            f"pb={i['pb']} dict={i['dict_size']} размер=неизвестен (маркер) → cpio {len(self.cpio)}",
            f"DTB: off=0x{dtb:x} size={len(self.raw) - dtb}",
        ])


# ---- cpio newc --------------------------------------------------------------

def cpio_parse(buf):
    """newc → (entries, end). Запись хранит исходные 13 полей (hex-строки) и данные."""
    pos, entries = 0, []
    while True:
        if buf[pos:pos + 6] != CPIO_MAGIC:
            raise ValueError(f"не cpio-запись на 0x{pos:x}: {buf[pos:pos + 16]!r}")
        try:
            flds = [buf[pos + 6 + k * 8:pos + 14 + k * 8].decode("ascii") for k in range(13)]
            v = {k: int(x, 16) for k, x in zip(FIELDS, flds)}
        except (UnicodeDecodeError, ValueError):
            raise ValueError(f"испорчены поля cpio на 0x{pos:x}")
        name = buf[pos + 110:pos + 110 + v["namesize"] - 1].decode("ascii")
        dstart = (pos + 110 + v["namesize"] + 3) & ~3
        data = buf[dstart:dstart + v["filesize"]]
        if len(data) != v["filesize"]:
            raise ValueError(f"файл {name} обрезан")
        entries.append(dict(name=name, fields=flds, mode=v["mode"], size=v["filesize"], data=data))
        pos = (dstart + v["filesize"] + 3) & ~3
        if name == "TRAILER!!!":
            return entries, pos


def cpio_build(entries):
    out = bytearray()
    for e in entries:
        flds = list(e["fields"])
        name = e["name"].encode() + b"\0"
        flds[6], flds[11] = "%08X" % len(e["data"]), "%08X" % len(name)
        out += CPIO_MAGIC + "".join(flds).encode() + name
        while len(out) % 4:
            out += b"\0"
        out += e["data"]
        while len(out) % 4:
            out += b"\0"
    return bytes(out)


def kind(mode):
    return {0o100000: "f", 0o040000: "d", 0o120000: "l", 0o020000: "c", 0o060000: "b"}.get(mode & 0o170000, "?")


def entry_cost(e):
    return (110 + ((len(e["name"]) + 1 + 3) & ~3) + ((e["size"] + 3) & ~3))


def compress_best(data, header, params, limit, known_size):
    """Сжать data LZMA1 с параметрами из header; перебрать params; вернуть самый короткий
    поток ≤ limit (иначе None). known_size: писать реальный размер или «неизвестен»."""
    p = props_of(header)
    best = None
    for nice, depth in params:
        filt = [{"id": lzma.FILTER_LZMA1, "dict_size": p["dict_size"], "lc": p["lc"], "lp": p["lp"],
                 "pb": p["pb"], "mode": lzma.MODE_NORMAL, "nice_len": nice, "mf": lzma.MF_BT4,
                 "depth": depth}]
        body = lzma.compress(data, format=lzma.FORMAT_RAW, filters=filt)
        size = struct.pack("<Q", len(data)) if known_size else b"\xff" * 8
        stream = header[:5] + size + body
        print(f"    nice={nice:3d} depth={depth:3d}: {len(stream)} ({len(stream) - limit:+d} к пределу)")
        if len(stream) <= limit and (best is None or len(stream) < len(best)):
            best = stream
    return best


def official_sum(image, sums_path):
    if not sums_path or not os.path.exists(sums_path):
        raise ValueError("нет файла sha256sums (--sums)")
    rx = re.compile(r"^([0-9a-f]{64})\s+\*?" + re.escape(os.path.basename(image)) + r"$", re.M)
    m = rx.search(open(sums_path, encoding="utf-8").read())
    return m.group(1) if m else None


def cmd_inspect(a):
    img = Image(load(a.image))
    print(img.info())
    entries, end = cpio_parse(img.cpio)
    zeros = len(img.cpio) - end
    print(f"cpio: entries={len(entries)} archive_end={end} нулей-в-конце={zeros}")
    return 0


def cmd_cpio_list(a):
    img = Image(load(a.image))
    entries, end = cpio_parse(img.cpio)
    rows = [e for e in entries if not a.grep or re.search(a.grep, e["name"])]
    rows.sort(key=lambda e: -entry_cost(e))
    for e in rows[: a.top]:
        link = f" -> {e['data'].decode('ascii', 'replace')}" if kind(e["mode"]) == "l" else ""
        print(f"{entry_cost(e):>9} {kind(e['mode'])} {e['mode'] & 0o7777:04o} {e['name']}{link}")
    print(f"всего под шаблон: {len(rows)}")
    return 0


def cmd_patch(a):
    t0 = time.time()
    src = load(a.image)
    want = official_sum(a.image, a.sums)
    got = hashlib.sha256(src).hexdigest()
    if got != want:
        die(f"исходник не совпадает с sha256sums: {got} != {want}")
    img = Image(src)
    print(img.info())
    entries, end = cpio_parse(img.cpio)
    if cpio_build(entries) != img.cpio[:end]:
        die("cpio пересобрался не байт в байт — править нельзя")
    print(f"cpio: entries={len(entries)} archive_end={end} — пересборка байт в байт ОК")
    if any(e["name"] == SCRIPT_NAME for e in entries):
        die(f"{SCRIPT_NAME} уже есть в образе")
    script = load(a.script)
    if b"\r" in script or not script.startswith(b"#!/bin/sh"):
        die("скрипт должен начинаться с #!/bin/sh и не содержать CR")
    ino = max(int(e["fields"][0], 16) for e in entries) + 1
    new = dict(name=SCRIPT_NAME, data=script,
               fields=["%08X" % x for x in (ino, 0o100755, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)])
    new_cpio = cpio_build(entries[:-1] + [new, entries[-1]])
    print(f"новый cpio: {len(new_cpio)} (был {end}); сжимаю initramfs…")
    inner = compress_best(new_cpio, img.in_header, PARAMS, img.in_len, known_size=False)
    if inner is None:
        die(f"initramfs не влез: предел {img.in_len}. Уменьшите скрипт (--strip-comments) или образ")
    raw = img.raw[:img.in_off] + inner + b"\0" * (img.in_len - len(inner)) + img.raw[img.in_off + img.in_len:]
    if len(raw) != len(img.raw):
        die("внутренняя ошибка: длина образа изменилась")
    print("сжимаю ядро…")
    outer = compress_best(raw, img.out_header, PARAMS, img.out_len, known_size=True)
    if outer is None:
        die(f"внешний поток не влез: предел {img.out_len}")
    out = src[:img.out_off] + outer + b"\0" * (img.out_len - len(outer)) + src[img.out_off + img.out_len:]
    if len(out) != len(src):
        die("внутренняя ошибка: длина файла изменилась")
    with open(a.out, "wb") as f:
        f.write(out)
    print(f"записан {a.out}; проверяю из файла…")
    chk = Image(load(a.out))
    if chk.raw != raw or chk.out_off != img.out_off:
        die("самопроверка: файл распаковался не в то, что клали")
    e2, _ = cpio_parse(chk.cpio)
    if cpio_build(e2) != chk.cpio[:len(cpio_build(e2))] or len(e2) != len(entries) + 1:
        die("самопроверка: cpio в файле не такой, как ожидался")
    for a1, b1 in zip(entries[:-1], e2[:-2]):
        if a1 != b1:
            die(f"самопроверка: запись {a1['name']} изменилась")
    got = e2[-2]
    if cpio_build([got]) != cpio_build([new]) or e2[-1] != entries[-1]:
        die("самопроверка: вставленный скрипт или TRAILER не совпали")
    print(f"OK: {a.out}\n  size={len(out)} sha256={hashlib.sha256(out).hexdigest()}\n  всего {time.time() - t0:.0f} с")
    return 0


def cmd_verify(a):
    img, ref = Image(load(a.image)), Image(load(a.official))
    print(img.info())
    problems = []
    if img.out_off != ref.out_off or img.seg_end != ref.seg_end or img.data[:img.out_off] != ref.data[:ref.out_off]:
        problems.append("заголовок ELF и код загрузчика отличаются от официального")
    o_end = ref.out_off + ref.out_len  # область внешнего потока = как в официальном образе
    # Поток в области должен целиком поместиться: последний ненулевой байт области — не позже
    # её конца (декодер выше уже доказал, что данных области хватает на весь размер).
    k = o_end
    while k > img.out_off and img.data[k - 1] == 0:
        k -= 1
    stream_span = k - img.out_off
    if stream_span > ref.out_len:
        problems.append(f"внешний поток не влезает в область загрузчика: {stream_span} > {ref.out_len}")
    if any(img.data[k:o_end]):
        problems.append("добивка после внешнего потока не из нулей")
    if img.data[o_end:] != ref.data[o_end:]:
        problems.append("байты после области внешнего потока (symtab, заголовки секций) отличаются")
    if len(img.raw) != len(ref.raw) or img.in_off != ref.in_off:
        problems.append("длина распакованного образа или смещение initramfs изменились")
    i_end = ref.in_off + ref.in_len
    if img.raw[:ref.in_off] != ref.raw[:ref.in_off] or img.raw[i_end:] != ref.raw[i_end:]:
        problems.append("ядро вне области initramfs (включая DTB) изменилось")
    if img.in_len > ref.in_len:
        problems.append(f"initramfs длиннее своей области: {img.in_len} > {ref.in_len}")
    if any(img.raw[img.in_off + img.in_len:i_end]):
        problems.append("добивка после initramfs не из нулей")
    ei, er = cpio_parse(img.cpio)[0], cpio_parse(ref.cpio)[0]
    if len(ei) != len(er) + 1 or ei[:-2] != er[:-1] or ei[-1] != er[-1]:
        problems.append("содержимое initramfs кроме вставки изменилось")
    got = ei[-2] if len(ei) >= 2 else {}
    ok_script = (got.get("name") == SCRIPT_NAME and got.get("mode") == 0o100755
                 and got.get("data", b"").startswith(b"#!/bin/sh"))
    print("скрипт: " + (f"на месте, {got['size']} байт, mode={got['mode'] & 0o7777:04o}" if ok_script
                        else f"НЕ найден или испорчен ({got.get('name')})"))
    print(f"запас: внешний поток {ref.out_len - stream_span} байт, initramfs {ref.in_len - img.in_len} байт")
    print("sha256:", hashlib.sha256(img.data).hexdigest())
    for p in problems:
        print("РАСХОЖДЕНИЕ:", p)
    print("verify:", "OK" if not problems and ok_script else f"{len(problems)} расхождений")
    return 0 if not problems and ok_script else 1


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="OpenWrt initramfs image tool (ath79/mikrotik lzma-loader)")
    sub = ap.add_subparsers(dest="what", required=True)
    s = sub.add_parser("inspect", help="разобрать образ")
    s.add_argument("image")
    s = sub.add_parser("cpio-list", help="список файлов initramfs по занимаемому месту")
    s.add_argument("image")
    s.add_argument("--top", type=int, default=60)
    s.add_argument("--grep", help="регулярное выражение по имени")
    p = sub.add_parser("patch", help="вставить скрипт первого запуска в официальный initramfs")
    p.add_argument("image"); p.add_argument("script"); p.add_argument("out")
    p.add_argument("--sums", required=True, help="официальный sha256sums")
    v = sub.add_parser("verify", help="сравнить доработанный образ с официальным")
    v.add_argument("image"); v.add_argument("official")
    a = ap.parse_args(argv)
    try:
        return {"inspect": cmd_inspect, "cpio-list": cmd_cpio_list,
                "patch": cmd_patch, "verify": cmd_verify}[a.what](a)
    except (ValueError, OSError, lzma.LZMAError) as e:
        die(str(e))


if __name__ == "__main__":
    sys.exit(main())
