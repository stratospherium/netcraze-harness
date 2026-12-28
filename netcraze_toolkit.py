"""
Netcraze/Keenetic Harness — обвязка для управления роутерами Netcraze (KeeneticOS 5.x).

Выученные уроки (2026-11/12, proj sess_afa526f5):
  1. АВТОРИЗАЦИЯ (web API): GET /auth → 401 + X-NDM-Challenge/X-NDM-Realm.
     Клиент: md5hex = md5("{login}:{realm}:{password}"), ответ = sha256(chal + md5hex),
     POST /auth JSON {login, password}. Нужны cookies (сессия привязана к куке).
  2. ПАРОЛЬ ЧЕРЕЗ CLI: `password plain X` — ПРАВИЛЬНО (обновляет и nt, и realm-md5).
     `password md5 <hash>` — ОПАСНО: поле md5 хранит md5("{login}:{realm}:{pwd}"),
     сырой md5 пароля ломает ВСЮ авторизацию (web 401 + SSH denied) без возможности
     отката без сброса. НЕ ИСПОЛЬЗОВАТЬ без крайней необходимости.
  3. SSH: каждая команда = отдельная сессия, контекст (config-if и т.п.) не сохраняется
     между ssh-вызовами. Одиночная команда — ssh_run, пакет команд — ssh_batch (TTY).
     Точка с запятой в CLI не работает.
  4. ПИРЫ WIREGUARD: вложенные команды пира: allow-ips / endpoint / keepalive-interval
     (НЕ wireguard allowed-ips и т.д.). Ключ пира = публичный ключ УДАЛЁННОЙ стороны.
     Firewall-правило: access-list _WEBADMIN_<iface> permit udp 0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0 port eq <port>.
  5. ПРОШИВКА ОФЛАЙН: полный образ с components — osvault.netcraze.ru/<модель>/<версия>/
     (доступен часто только через VPN; cdn.netcraze.ru бывает сломан серверно).
     Загрузка в роутер: POST /fui multipart (port=<токен>, Filedata=<файл>),
     где токен = RCI {"put":{"filename":"firmware/<имя>","size":N}} → put.port.port,
     и во время загрузки нужно ОПРАШИВАТЬ put (executeContinued) каждые ~2с.
  6. RCI API: POST /rci/ {"show":{"version":{}}} — вложенная структура = путь команды.
  7. КОМПОНЕНТЫ: `components list` → `components install <name>` → `components commit`
     (каждая команда отдельным вызовом; мультилайн через ';' — parse error).
  8. ЗАГРУЗКА ФАЙЛОВ: POST /fui БЕЗ слэша (со слэшем 405); каталог на приёме должен
     существовать (mkdir uuid:/path), иначе 500; >5 МБ — keepalive put каждые 2с.
  9. SSH-ПАРОЛЬ: через askpass-скрипт, читающий $NETCRAZE_PASS (askpass_env) —
     пароль не пишется на диск. Хелпер-файл с паролем исчез после чистки Temp:
     две попытки входа без пароля = lockout SSH по IP (у Keenetic SYN на :22
     молча дропается, ICMP и HTTP :80 при этом живы). Чтения — через RCI.
     Перед первым ssh проверять, что хелпер на месте; SYN-проба порта не считается
     попыткой входа. Работает с ssh из Git Bash (/usr/bin/ssh).
 10. WG-ПИР ЧЕРЕЗ RCI: show/interface -> [iface]["wireguard"]["peer"][0]:
     online, rxbytes, txbytes, last-handshake (2147483647 = никогда),
     remote-endpoint-address. Адреса интерфейсов — строки address/mask,
     глобальный = "global": true. Путь show/interface/<name> через RCI = not found.
 11. ENDPOINT ПО ГОЛОМУ IP = БОМБА: у провайдера динамический адрес; смена IP рвёт
     туннель молча (21.12: туннель был мёртв ≥17 дней). Endpoint = KeenDNS/DDNS-имя;
     доктор сверяет endpoint с текущим WAN-адресом серверной стороны.
"""
import json, hashlib, time, threading, uuid
import urllib.request, urllib.error, http.cookiejar


class NetcrazeAPI:
    """Управление роутером по HTTP (auth + RCI + fui upload)."""

    def __init__(self, host, login="admin", password=None, https=False, verify=False):
        if password is None:
            import os
            password = os.environ.get("NETCRAZE_PASS")
            if password is None:
                raise ValueError("нет пароля: задайте password= или NETCRAZE_PASS")
        self.base = ("https://" if https else "http://") + host
        self.login, self.password = login, password
        self.cj = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        if not verify:
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.op.add_handler(urllib.request.HTTPSHandler(context=ctx))
        self._auth()

    def _auth(self):
        req = urllib.request.Request(self.base + "/auth")
        try:
            self.op.open(req, timeout=10)
            raise RuntimeError("ожидался 401 с challenge")
        except urllib.error.HTTPError as e:
            chal = e.headers.get("X-NDM-Challenge") or ""
            realm = e.headers.get("X-NDM-Realm") or ""
        md5hex = hashlib.md5(f"{self.login}:{realm}:{self.password}".encode()).hexdigest()
        resp = hashlib.sha256((chal + md5hex).encode()).hexdigest()
        body = json.dumps({"login": self.login, "password": resp}).encode()
        req = urllib.request.Request(self.base + "/auth", data=body,
                                     headers={"Content-Type": "application/json"})
        r = self.op.open(req, timeout=15)
        return r.status

    def rci(self, obj, timeout=30):
        """POST /rci/ — вложенный JSON = путь команды: {"show":{"version":{}}}."""
        req = urllib.request.Request(self.base + "/rci/", data=json.dumps(obj).encode(),
                                     headers={"Content-Type": "application/json"})
        r = self.op.open(req, timeout=timeout)
        return json.loads(r.read().decode("utf-8", errors="replace"))

    def rci_read(self, cli_path, timeout=30):
        """Прочитать вывод show-команды: rci_read('show/version') или rci_read('show/running-config')."""
        obj = {}
        node = obj
        parts = cli_path.split("/")
        for p in parts[:-1]:
            node[p] = {}
            node = node[p]
        node[parts[-1]] = {}
        return self.rci(obj, timeout=timeout)

    def running_config(self):
        m = self.rci_read("show/running-config")["show"]["running-config"]["message"]
        return "\n".join(m)

    def startup_config(self):
        m = self.rci_read("show/startup-config")["show"]["startup-config"]["message"]
        return "\n".join(m)

    def version(self):
        return self.rci_read("show/version")["show"]["version"]

    def interfaces(self):
        """show/interface: словарь по системным именам интерфейсов."""
        return self.rci_read("show/interface")["show"]["interface"]

    def wg_peer(self, iface="Wireguard1"):
        """Первый пир WG-интерфейса: online, rxbytes, txbytes, last-handshake ... (урок 10)."""
        wg = self.interfaces().get(iface, {}).get("wireguard") or {}
        peers = wg.get("peer") or []
        return peers[0] if peers else {}

    def fui_upload(self, slot, filename, local_path, progress=None):
        """Загрузка файла в слот роутера (slot='firmware' для прошивки).
        Требует keepalive-опрос put во время передачи."""
        size = __import__("os").path.getsize(local_path)
        put = self.rci({"put": {"filename": f"{slot}/{filename}", "size": size}})
        port = put["put"]["port"]["port"]
        stop = threading.Event()
        def keepalive():
            while not stop.is_set():
                try:
                    self.rci({"put": {"filename": f"{slot}/{filename}", "size": size}}, timeout=15)
                except Exception:
                    pass
                time.sleep(2)
        t = threading.Thread(target=keepalive, daemon=True); t.start()
        data = open(local_path, "rb").read()
        b = uuid.uuid4().hex
        body = (f"--{b}\r\nContent-Disposition: form-data; name=\"port\"\r\n\r\n{port}\r\n"
                f"--{b}\r\nContent-Disposition: form-data; name=\"Filedata\"; filename=\"{filename}\"\r\n"
                f"Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{b}--\r\n".encode()
        try:
            req = urllib.request.Request(self.base + "/fui", data=body,
                headers={"Content-Type": f"multipart/form-data; boundary={b}"})
            r = self.op.open(req, timeout=1800)
            out = r.read().decode(errors="replace")
            stop.set()
            return out
        except Exception as e:
            stop.set()
            raise

    def save(self):
        return self.rci({"system": {"configuration": {"save": {}}}})

    def reboot(self):
        return self.rci({"system": {"reboot": {}}})


# --- SSH: пароль через askpass, без файлов с паролем на диске ----------------
SSH_OPTS = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8",
            "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
            # 28.12.2026: без этого лимита неверный пароль ssh повторял трижды за одно
            # подключение — три попытки из пяти до lockout (5/15 мин) ушли за один вызов.
            "-o", "NumberOfPasswordPrompts=1"]


def askpass_env(password):
    """Окружение для ssh: askpass-скрипт печатает $NETCRAZE_PASS (урок 9).
    Возвращает (env, путь_хелпера); хелпер удаляет вызвавший код."""
    import os, tempfile
    fd, path = tempfile.mkstemp(prefix="askpass-", suffix=".sh")
    with os.fdopen(fd, "w", newline="\n") as f:
        f.write('#!/bin/sh\nprintf "%s\\n" "$NETCRAZE_PASS"\n')
    os.chmod(path, 0o700)
    env = dict(os.environ, SSH_ASKPASS=path, SSH_ASKPASS_REQUIRE="force",
               DISPLAY=":0", MSYS_NO_PATHCONV="1", NETCRAZE_PASS=password)
    return env, path


def _clean(s):
    return (s or "").replace("\x1b[K", "").replace("\r", "")


def _ssh(ssh_args, env, helper, stdin_text, timeout):
    """ssh + timeout. Возвращает (stdout, rc); rc=-1 = таймаут."""
    import os, subprocess
    try:
        p = subprocess.Popen(["ssh", *SSH_OPTS, *ssh_args], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=env, text=True, encoding="utf-8", errors="replace")
        try:
            out, _ = p.communicate(stdin_text, timeout=timeout)
            return _clean(out), p.returncode
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            return _clean(out), -1
    finally:
        try:
            os.remove(helper)
        except OSError:
            pass


def ssh_run(target, command, password, port=22, timeout=30):
    """Одиночная команда на NDMS/Entware через ssh. Возвращает (stdout, rc).
    rc=-1 = таймаут (частичный вывод всё равно возвращается)."""
    env, helper = askpass_env(password)
    return _ssh(["-p", str(port), target, command], env, helper, "", timeout)


def ssh_batch(target, commands, password, port=22, lead=10, pause=2, grace=8,
              timeout=240):
    """Пакет config-команд NDMS одним TTY-сеансом. Команды подаются по одной
    через `lead` секунд после старта: CLI не читает ввод, присланный раньше
    приглашения (проверено 21.12: весь stdin сразу = команды молча теряются).
    Контекст между отдельными ssh_run-вызовами не живёт.
    Возвращает (stdout, rc); rc=-1 = сессия снята по таймауту (для NDMS после
    exit это норма). Сохранение подтверждается ТОЛЬКО строкой 'Saving (cli)'."""
    import os, subprocess, threading
    env, helper = askpass_env(password)
    lines = []
    try:
        p = subprocess.Popen(["ssh", *SSH_OPTS, "-tt", "-p", str(port), target],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env=env, text=True,
                             encoding="utf-8", errors="replace", bufsize=1)

        def feed():
            try:
                time.sleep(lead)
                for c in commands:
                    p.stdin.write(c + "\n")
                    p.stdin.flush()
                    time.sleep(pause)
                p.stdin.write("exit\n")
                p.stdin.flush()
            except (OSError, ValueError):
                pass

        def drain():
            try:
                for line in iter(p.stdout.readline, ""):
                    lines.append(line)
            except (OSError, ValueError):
                pass

        threading.Thread(target=feed, daemon=True).start()
        threading.Thread(target=drain, daemon=True).start()
        try:
            rc = p.wait(timeout=min(timeout, lead + pause * len(commands) + grace))
        except subprocess.TimeoutExpired:
            p.kill()
            rc = -1
        p.wait(timeout=10)
        time.sleep(0.5)
        return _clean("".join(lines)), rc
    finally:
        try:
            os.remove(helper)
        except OSError:
            pass


def tcp_open(host, port, timeout=5):
    """SYN-проба порта: не является попыткой входа (lockout не растёт)."""
    import socket
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False


class NetcrazeSSH:
    """УСТАРЕЛО: readline-цикл зависает (сага 22.11, «Working 45m»). Используйте ssh_run/ssh_batch."""

    def __init__(self, target, askpass_path, timeout_total=600):
        raise NotImplementedError("используйте ssh_run / ssh_batch")


def cli_batch(target, askpass_path, commands, wait=3):
    """УСТАРЕЛО: используйте ssh_batch(target, commands, password)."""
    raise NotImplementedError("используйте ssh_batch(target, commands, password)")
