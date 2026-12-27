#!/usr/bin/env python3
"""
Дифференциальный тест канала Reality: тот же исходящий vless/reality, но клиент —
НА ЭТОМ ПК (Windows, официальный Xray), а не на роутере. Разделяет «дело в пути
(Keenetic/провайдер) или в версии клиента» и «дело в устройстве (двойной NAT,
сборка под MIPS)».

Конфиг подаётся xray через stdin (`run -c stdin:`): секреты не записываются на диск.
Печатаются только факты: версия, маскированные IP, класс ошибки (адреса маскируются).
После каждого случая процесс xray убивается; на всё — таймауты.

Запуск (python -I, из любого каталога):
  xray_diff_test.py --xray <путь>/xray.exe --from-tar <backup.tar.gz>
      [--member ./etc/xray/config.json] [--outbound prox-main prox-f3 ...] [--port 1081]
Возврат: 0 — все случаи прогнаны (результат — в строках); 2 — xray не запустился.
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import xray_provision as xp  # noqa: E402

PORT = 1081


def say(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def mask(text):
    return xp.IP_MASK.sub(r"\1.x.x", text)


def wait_port(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def run_case(xray, cfg, port):
    """Один исходящий: xray со stdin-конфигом → socks → curl exit-IP. Возвращает (слушает, ответ, журнал)."""
    # Проверено пробой (26.11.9, Windows): журнал xray идёт в СТАНДАРТНЫЙ ВЫВОД, stderr пуст.
    p = subprocess.Popen([xray, "run", "-c", "stdin:"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    chunks = []
    threading.Thread(target=lambda: chunks.append(p.stdout.read()), daemon=True).start()
    p.stdin.write(json.dumps(cfg).encode("utf-8"))
    p.stdin.close()
    listening = wait_port(port)
    res = ""
    if listening:
        try:
            c = subprocess.run(["curl.exe", "-4", "-m", "25", "-sS", "--socks5-hostname", f"127.0.0.1:{port}",
                                "https://api.ipify.org"], capture_output=True, text=True, timeout=45)
            res = (c.stdout or c.stderr).strip()[:160]
        except subprocess.TimeoutExpired:
            res = "timeout"
    time.sleep(1)
    if p.poll() is None:
        p.kill()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    time.sleep(0.5)
    log = (chunks[0] if chunks else b"").decode("utf-8", "replace")
    return listening, res, log


def classify(err):
    if "received real certificate" in err:
        return "REALITY: received real certificate (сервер отдал настоящий сертификат — аутентификация клиента отвергнута)"
    if "failed to process outbound traffic" in err or "[Error]" in err:
        return "ошибка исходящего (строки ниже)"
    return "ошибок в журнале нет"


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Дифференциальный тест Reality: клиент на ПК вместо роутера")
    ap.add_argument("--xray", required=True, help="путь к xray (например xray.exe официальной сборки)")
    ap.add_argument("--from-tar")
    ap.add_argument("--member", default="./etc/xray/config.json")
    ap.add_argument("--from-json")
    ap.add_argument("--outbound", nargs="+", default=["prox-main", "prox-reserve", "prox-f3"])
    ap.add_argument("--port", type=int, default=PORT)
    a = ap.parse_args(argv)
    if not (a.from_tar or a.from_json):
        ap.error("нужен --from-tar или --from-json")

    try:
        v = subprocess.run([a.xray, "version"], capture_output=True, text=True, timeout=20).stdout.strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired) as e:
        say(f"ОШИБКА: xray не запускается: {e}")
        return 2
    say(f"клиент на ПК: {v}")
    try:
        d = subprocess.run(["curl.exe", "-4", "-m", "20", "-sS", "https://api.ipify.org"],
                           capture_output=True, text=True, timeout=30)
        say(f"прямой exit с ПК: {mask(d.stdout.strip()) or mask(d.stderr.strip())[:120]}")
    except (OSError, subprocess.TimeoutExpired) as e:
        say(f"ОШИБКА: прямой запрос не прошёл: {e}")
        return 2

    src = xp.load_source(a)
    for tag in a.outbound:
        try:
            ob = xp.pick_outbound(src, tag)
        except SystemExit as e:
            say(str(e))
            return 2
        ob.pop("tag", None)
        ob["streamSettings"].pop("sockopt", None)
        cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": a.port, "protocol": "socks",
                          "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [ob],
        }
        say(f"-- {tag}: network={ob['streamSettings'].get('network')} порт={ob['settings']['vnext'][0]['port']} "
            f"flow={ob['settings']['vnext'][0]['users'][0].get('flow')}")
        listening, res, log = run_case(a.xray, cfg, a.port)
        if not listening:
            say(f"   xray не начал слушать 127.0.0.1:{a.port}; журнал:\n{mask(log.strip())[:600]}")
            continue
        say(f"   через socks: {mask(res) if res else 'пусто'}; {classify(log)}")
        lines = [mask(l) for l in log.strip().splitlines() if l.strip()]
        for l in lines[-4:]:
            say("   | " + l[:260])
    return 0


if __name__ == "__main__":
    sys.exit(main())
