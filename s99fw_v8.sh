#!/bin/sh
# S99fw v8 — прозрачный VPN на ВЕСЬ TCP её LAN (192.168.2.0/24) через xray:1501
# + сторож правил.
# Урок 26.12: NDMS при любом изменении сети/конфига (например, правка endpoint в
# морде) пересобирает nat-таблицу и молча выкидывает чужие цепочки. Watchdog
# каждые 30 с возвращает: прыжок PREROUTING, маршрут до VPS через WG, MTU 1280.
# Урок 29.12: NDMS пересобирает и filter-таблицу — правило «REJECT udp/443 из
# LAN» (QUIC) пропало 26.12 вместе с NAT-цепочкой, но сторож v7 за ним не
# следил: YouTube ходил по QUIC мимо прокси напрямую через её провайдера 2,5
# суток (ролик стартует и обрывается, «перезайдите в аккаунт»). Сторож
# проверяет КАЖДОЕ своё правило; doctor2.py проверяет их тоже.
# Установка: echo '<base64 файла>' | base64 -d > /opt/etc/init.d/S99fw && chmod +x
export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
CHAIN=vless_all
LAN=192.168.2.0/24
VPS=77.221.140.43
WGDEV=nwg1
WGADDR=10.20.20.2
TAG=/var/run/s99fw.pid

quic_ok() {
  iptables -C FORWARD -s $LAN -p udp --dport 443 -j REJECT 2>/dev/null
}

ensure() {
  GW=$(ip route | grep default | awk '{print $3}' | head -1)
  ip link set $WGDEV mtu 1280 2>/dev/null
  # trom-ka: основной путь через WG (metric 10), запасной через её WAN (metric 100)
  ip route show $VPS/32 | grep -q "dev $WGDEV" || \
    ip route add $VPS/32 dev $WGDEV src $WGADDR metric 10 2>/dev/null
  [ -n "$GW" ] && { ip route show $VPS/32 | grep -q "via $GW" || \
    ip route add $VPS/32 via $GW metric 100 2>/dev/null; }
  iptables -t nat -N $CHAIN 2>/dev/null
  # цепочку заполняем только если она пустая/вычищена (флаг = последний REDIRECT)
  if ! iptables -t nat -C $CHAIN -p tcp -j REDIRECT --to-ports 1501 2>/dev/null; then
    iptables -t nat -F $CHAIN
    for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
               192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
      iptables -t nat -A $CHAIN -d $net -j RETURN
    done
    iptables -t nat -A $CHAIN -p tcp -j REDIRECT --to-ports 1501
  fi
  iptables -t nat -C PREROUTING -s $LAN -j $CHAIN 2>/dev/null || \
    iptables -t nat -A PREROUTING -s $LAN -j $CHAIN
  # QUIC (udp/443) мимо туннеля не выпадает
  quic_ok || iptables -I FORWARD -s $LAN -p udp --dport 443 -j REJECT
}

watchdog() {
  while :; do
    if ! iptables -t nat -C PREROUTING -s $LAN -j $CHAIN 2>/dev/null || \
       ! quic_ok || \
       ! ip route show $VPS/32 | grep -q "dev $WGDEV" || \
       [ "$(cat /sys/class/net/$WGDEV/mtu 2>/dev/null)" != "1280" ]; then
      ensure
    fi
    sleep 30
  done
}

case "$1" in
  stop)
    [ -f $TAG ] && kill $(cat $TAG) 2>/dev/null
    rm -f $TAG
    iptables -t nat -D PREROUTING -s $LAN -j $CHAIN 2>/dev/null
    iptables -D FORWARD -s $LAN -p udp --dport 443 -j REJECT 2>/dev/null
    iptables -t nat -F $CHAIN 2>/dev/null; iptables -t nat -X $CHAIN 2>/dev/null
    ip route del $VPS/32 dev $WGDEV src $WGADDR metric 10 2>/dev/null
    ;;
  *)
    [ -f $TAG ] && kill $(cat $TAG) 2>/dev/null
    ensure
    watchdog &
    echo $! > $TAG
    ;;
esac
