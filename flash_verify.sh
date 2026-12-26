#!/bin/sh
# flash_verify.sh — проверка запасной флешки ТОЛЬКО ЧТЕНИЕМ против рабочей.
# Запуск НА роутере (Entware): /opt/bin/sh flash_verify.sh [раздел_кандидата]
# Если NDMS уже смонтировал кандидат (/tmp/mnt/<uuid>) — сравниваем прямо там
# (второе монтирование того же устройства с другими флагами = EBUSY); иначе
# монтируем ro в /tmp/chk и в конце отмонтируем. На кандидате ничего не меняется.
# Только утилиты обрезанного busybox Netcraze: без stat -c, od -A, awk.
export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
CAND=${1:-/dev/sdb1}
# рабочая = устройство, смонтированное на /opt; ищем его точку в /tmp/mnt
LIVEDEV=$(grep ' /opt ' /proc/mounts | head -1 | cut -d' ' -f1)
LIVE=$(grep "^$LIVEDEV /tmp/mnt/" /proc/mounts | head -1 | cut -d' ' -f2)
[ -n "$LIVE" ] || { echo "FAIL: рабочая не смонтирована в /tmp/mnt/*"; exit 2; }
CM=$(grep "^$CAND /tmp/mnt/" /proc/mounts | head -1 | cut -d' ' -f2)
UMOUNT=0
if [ -z "$CM" ]; then
  mkdir -p /tmp/chk
  mount -o ro "$CAND" /tmp/chk || { echo "FAIL: кандидат не смонтировался ro"; dmesg | tail -8; exit 3; }
  CM=/tmp/chk; UMOUNT=1
fi
T=/tmp/fv
mkdir -p $T
# diff здесь всегда в едином формате: изменённые строки начинаются с - или + (не < и >)
cnt() { grep -E '^[-+]' | grep -vE '^(---|\+\+\+)' | wc -l; }
lst() { grep -E '^[-+]' | grep -vE '^(---|\+\+\+)'; }

# UUID файловой системы: 16 байт в суперблоке по смещению 1024+0x68; выводим base64
uuid_of() { dd if="$1" bs=1 skip=1128 count=16 2>/dev/null | base64 | tr -d '\n'; }

echo "== SIZES"; grep -E ' sd[a-z]' /proc/partitions
echo "== LIVE $LIVEDEV $LIVE"
echo "== CAND $CAND $CM $( [ $UMOUNT = 1 ] && echo '(ro)' || echo '(смонтирован NDMS)' )"
echo "== UUID_LIVE $(uuid_of "$LIVEDEV")"
echo "== UUID_CAND $(uuid_of "$CAND")"
df -k "$LIVEDEV" "$CAND" 2>/dev/null | tail -2

( cd "$LIVE" && find . | sort ) > $T/a.tree; ( cd "$CM" && find . | sort ) > $T/b.tree
echo "== TREE live=$(wc -l < $T/a.tree) cand=$(wc -l < $T/b.tree) diff=$(diff $T/a.tree $T/b.tree | cnt)"
diff $T/a.tree $T/b.tree | head -20

# права/владелец/размер/даты/имена: полное рекурсивное перечисление
( cd "$LIVE" && ls -lRn ) > $T/a.ls; ( cd "$CM" && ls -lRn ) > $T/b.ls
echo "== LS live=$(wc -l < $T/a.ls) cand=$(wc -l < $T/b.ls) diff=$(diff $T/a.ls $T/b.ls | cnt)"
diff $T/a.ls $T/b.ls | head -24

( cd "$LIVE" && find . -type f -exec md5sum {} + | sort -k2 ) > $T/a.md5
( cd "$CM" && find . -type f -exec md5sum {} + | sort -k2 ) > $T/b.md5
echo "== MD5 live=$(wc -l < $T/a.md5) cand=$(wc -l < $T/b.md5) diff=$(diff $T/a.md5 $T/b.md5 | cnt)"
diff $T/a.md5 $T/b.md5 | lst | cut -c1-80

[ $UMOUNT = 1 ] && umount /tmp/chk && rmdir /tmp/chk
echo "== DISK_ERR $(dmesg | grep -ciE 'I/O error|blk_update|usb.*reset')"
rm -rf $T
