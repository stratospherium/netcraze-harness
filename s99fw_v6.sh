#!/bin/sh
# S99fw v6 — прозрачный VPN на ВЕСЬ TCP её LAN (192.168.2.0/24) через xray:1501.
# Установка на роутер: echo '<base64 файла>' | base64 -d > /opt/etc/init.d/S99fw
# (heredoc-в-heredoc через ssh портит файл — только base64, урок 22.11).
export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
CHAIN=vless_all
GW=$(ip route | grep default | awk '{print $3}' | head -1)
case "$1" in
  stop)
    ip route del 77.221.140.43/32 dev nwg1 src 10.20.20.2 metric 10
    iptables -t nat -D PREROUTING -s 192.168.2.0/24 -j $CHAIN
    iptables -D FORWARD -s 192.168.2.0/24 -p udp --dport 443 -j REJECT
    iptables -t nat -F $CHAIN; iptables -t nat -X $CHAIN
    ;;
  *)
    # trom-ka: основной путь через WG (metric 10), запасной через её WAN (metric 100)
    ip route add 77.221.140.43/32 dev nwg1 src 10.20.20.2 metric 10
    [ -n "$GW" ] && ip route add 77.221.140.43/32 via $GW metric 100
    iptables -t nat -N $CHAIN; iptables -t nat -F $CHAIN
    for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
               192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
        iptables -t nat -A $CHAIN -d $net -j RETURN
    done
    iptables -t nat -A $CHAIN -p tcp -j REDIRECT --to-ports 1501
    iptables -t nat -A PREROUTING -s 192.168.2.0/24 -j $CHAIN
    # QUIC (udp/443) мимо туннеля не выпадает
    iptables -I FORWARD -s 192.168.2.0/24 -p udp --dport 443 -j REJECT
    ;;
esac
