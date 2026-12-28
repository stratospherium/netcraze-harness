# OpenWrt на MikroTik RB2011UiAS-2HnD + xray (VLESS + Reality)

## Состояние (28.12.2026)
- OpenWrt 25.12.7 (ath79/mikrotik) стоит в NAND, загружается сам; SSH на `wan` с
  домашней сети работает (`192.168.1.58` от Keenetic, LAN роутера `192.168.88.1/24`).
  Вход автоматизации — по ключу, у root задан пароль, веб-интерфейс доступен из
  `192.168.1.0/24` (см. «Управление через WAN-порт»).
- `xray-core` 26.11.9 (пакет apk) установлен, служба включена, конфиг принят
  (`xray run -test`), слушает `127.0.0.1:1080` (socks) и `:1501` (dokodemo-door).
- **Туннель не проверен:** из домашней сети Reality-рукопожатие перехватывает
  прозрачный прокси самого Keenetic (см. «Почему «received real certificate»»).
  Это не роутер, не сборка под MIPS, не версия клиента и не NAT: с этого же ПК
  официальные 26.9.9 и 26.11.9 с теми же исходящими падают так же.
- RouterOS сохранён: экспорт и два `.backup` в `mikrotik-local/backups/` (вне git).
  Возврат на RouterOS — Netinstall (лицензия на плате).

## Порядок (как делалось; каждый шаг с самопроверкой)
Все команды — из каталога харнеса, `python -I`, пароль RouterOS только через `MT_PASS`.
Образы официальные (`…-initramfs-kernel.bin`, `…-squashfs-sysupgrade.bin`,
`sha256sums`) — в `mikrotik-local/images/`.

1. **Снять и застраховаться (RouterOS).** `mikrotik_toolkit.py inventory --save-dir …`,
   экспорт и `.backup`; вход по SSH с ether1 должен быть открыт (правило
   `drop-not-from-LAN` снимает пользователь — это его решение).
2. **Собрать initramfs с доступом для установки** — без Linux и без Actions:
   `owrt_image_tool.py patch <official-initramfs.bin> files/etc/uci-defaults/99-zcode-install-access <out.bin> --sums sha256sums`
   затем `owrt_image_tool.py verify <out.bin> <official-initramfs.bin>`.
   Скрипт первого запуска открывает на `wan` SSH с `192.168.1.0/24`, переносит LAN на
   `192.168.88.1` и ставит 20-минутную страховку (ребут, пока нет `/etc/zcode-stay`).
3. **Загрузить образ в ОЗУ** по BOOTP/TFTP: `netboot_run.py --image <out.bin> --official <official-initramfs.bin>
   --client-mac <MAC-ether1> --client-mac <базовый-MAC-с-наклейки> --max-minutes 6`.
   Он сам проверяет образ, ставит `boot-device=try-ethernet-once-then-nand`
   (перечитывает из нового подключения), перезагружает роутер, отдаёт образ и ждёт
   dropbear. Дальше с руки: `touch /etc/zcode-stay`, осмотр (`ubus call system board`).
4. **Записать в NAND:** `owrt_install.py --image <squashfs-sysupgrade.bin> --sums sha256sums`
   (preflight и `sysupgrade -T` без записи), затем то же с `--yes`. Конфиг, ключи
   dropbear и страховочное правило едут архивом через `sysupgrade -f`.
5. **xray:** на роутере `apk add xray-core curl`; затем
   `xray_provision.py --host 192.168.1.58 --from-tar <бэкап Entware> --outbound <тег>`
   (исходящий vless/reality берётся целиком из рабочего конфига, привязывается к WAN
   через `sockopt.interface`, `xray run -test` на роутере, служба, канареечный тест
   exit-IP). Секреты на диск ПК не пишутся и не печатаются.
6. **Если `REALITY: received real certificate`** — сначала `path_probe.py --from-tar …`:

## Почему «received real certificate» (доказано 28.12 с ПК)
Keenetic пользователя перехватывает **весь TCP из LAN** (REDIRECT → его xray), а xray
со `sniffing.destOverride` выбирает адрес назначения **по SNI из ClientHello**. Для
Reality это значит: ClientHello уходит не на VPS, а на сайт-прикрытия — клиент и
получает «настоящий» сертификат. Две пробы (`path_probe.py`, 30 секунд):
- **TTL=1:** SYN с TTL=1 к VPS устанавливает соединение (и на 443, и на 22) — его
  завершает сам шлюз; ping с TTL=1 при этом честно умирает на нём же.
- **SNI:** ClientHello с посторонним SNI получает сертификат постороннего имени.

Вывороты: за таким шлюзом «прямой» Reality-клиент на любом устройстве LAN не заработает,
пока шлюз не выпустит его адрес из редиректа. Ноябрьское «двойной NAT ломал Reality»
— неверная атрибуция того же перехвата (исправлено в README харнеса).

## Управление через WAN-порт (28.12.2026)
Роутер подключён к домашней сети только портом `wan` (ether1), поэтому «доступ к роутеру» —
это вход через `wan` из доверенной подсети `192.168.1.0/24`. Наружу (интернет) ничего не открыто.

- Веб-интерфейс: `https://192.168.1.58/` (LuCI, самоподписанный сертификат; `http://` перенаправляет
  на `https://`). Логин `root`, пароль задан (в харнесе и памяти не хранится).
- SSH: для автоматизации — ключ `mikrotik-local/keys/zcode_ed25519` (закрытая часть только на
  ПК, вне git; открытая — в `/etc/dropbear/authorized_keys`); для человека — тот же пароль root.
- Фаервол `wan`: только `22` и `80,443` с `192.168.1.0/24` (правила `zcode-ssh-from-home-lan`,
  `zcode-luci-from-home-lan`), остальное — заводской `reject`.

Ставится и проверяется одним инструментом: `owrt_access.py status` (только чтение), `apply`
(ключ → сторож на роутере → пароль → доказательства из новых подключений → правило LuCI),
`rollback`. Доступ извне (когда роутер стоит в другой сети) — отдельная схема: под `mips_24kc`
в репозитории есть `wireguard-tools`, `luci-proto-wireguard`, `tailscale`, `zerotier`.

Ловушки:
- **ssh на ПК (OpenSSH 10.6, сборка MSYS) не знает опции `AuthMethods`** («Bad configuration
  option»). Пока пароль root пуст, клиент входит методом `none`, даже если ключ не работает.
  Способ входа виден только в отладочной строке `Authenticated to … using "…"`; ключ
  доказуем лишь после задания пароля — поэтому пароль меняют под сторожем, который сам
  вернёт прежний `/etc/shadow`, если ни ключ, ни пароль не подтвердятся.
- «Не прочиталось» ≠ «не установилось»: по ошибке чтения нельзя откатывать и отменять сторожа.
- `grep -B1` между соседними группами контекста печатает `--` — в циклы подставлялся
  «раздел» `firewall.--`; фильтровать `grep -v -- '^--$'`.
- Проверка веб-входа — POST формы `/cgi-bin/luci`: верный пароль → 200 и кука `sysauth*`,
  пустой/неверный → 403. (`/ubus` из скрипта с ходу не заработал — не тратить время.)

## Что важно знать о RouterBOOT 3.24 (проверено в логах)
- `try-ethernet-once-then-nand` — **одноразовый**: после загрузки значение само
  возвращается в `nand-if-fail-then-ethernet`.
- `boot-protocol=bootp` подходит для OpenWrt (DHCP не обязателен): загрузчик шлёт
  обычный BOOTP с опцией 60 `Mips_boot` **с базового MAC платы** (с наклейки), а не
  с MAC ether1 — в списке разрешённых нужны оба.
- Окно ≈ 10 с, начиная с ~8-й секунды после ребута; запросы каждые ~0,35 с.
  Сервер должен отвечать на `255.255.255.255:68`.
- TFTP RRQ просит `blksize=1452` — отвечать **ровно** этим размером (≤1468), иначе
  клиент шлёт ERROR и сдаётся.
- Сервер НЕ отвечает на DHCPDISCOVER (иначе роутер возьмёт «чужую» аренду без DNS):
  только BOOTP и только с MAC из списка. Порт 67 на этом Windows уже занят антивирусом:
  сервер слушает его через SO_REUSEADDR (входящая широковещательная рассылка
  доставляется всем слушателям), чужие MAC молча пропускаются.

## Ловушки установки
- Из initramfs `sysupgrade` отказывается сохранять конфиг («Cannot save config while
  running from ramdisk») — только `-f <архив>`; preinit распакует его до uci-defaults.
- Первый старт OpenWrt без ключей dropbear — ~2,5 минуты до SSH (генерация RSA):
  ключи кладём в архив конфига.
- `Command failed: ubus call system sysupgrade …` при установке — нормально,
  обновление идёт асинхронно.
- В официальном релизе Xray есть сборка `Xray-linux-mips32` (big-endian, softfloat —
  то, что нужно ath79). Если понадобится версия, которой нет в репозитории OpenWrt,
  бинарник кладётся вручную со сверкой sha256 по `.dgst`; на роутере ещё не
  проверялся — на нём пока пакет `xray-core` из репозитория.

## Инструменты (`mikrotik/`)
| Файл | Что делает |
|---|---|
| `mikrotik_toolkit.py` | RouterOS по SSH: только чтение, таймауты, пароль из `MT_PASS` |
| `owrt_image_tool.py` | разбор/правка/сверка initramfs (ELF → LZMA → cpio) |
| `netboot_server.py` | BOOTP + TFTP только для MAC из списка; `--self-test` |
| `netboot_run.py` | оркестратор: preflight → boot-device → reboot → образ → SSH |
| `owrt_install.py` | установка в NAND из ОЗУ с архивом конфига (`-f`) |
| `xray_provision.py` | клиент Reality на OpenWrt из рабочего конфига, канареечный тест |
| `path_probe.py` | перехватывает ли шлюз путь до VPS (TTL=1 + SNI-пробы) — с ПК |
| `owrt_access.py` | управление через WAN-порт: ключ автоматизации, пароль root (из окружения, под сторожем), LuCI из доверенной подсети; `status` — только чтение |
| `owrt_doctor.py` | доктор роутера (21 проверка): система, WAN, SSH, доступ, часы, xray, канареечный exit-IP; `--ttl-probe` — проба перехвата с самого роутера |
| `xray_diff_test.py` | тот же исходящий на ПК (Windows-сборка xray, конфиг через stdin) |
| `files/etc/uci-defaults/99-zcode-install-access` | первый запуск в ОЗУ |
| `files/etc/uci-defaults/zz-zcode-wan-ssh` | страховка правила SSH после установки в NAND |

Границы: адреса VPS, ключи, UUID и MAC устройства — вне репозитория (`mikrotik-local/`).
