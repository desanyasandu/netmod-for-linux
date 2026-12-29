#!/bin/bash
# Tests VPN mode on real Linux. Runs in two network namespaces, so the
# computer's own network is not touched. Needs root, the installed package,
# curl, dnsutils, openssh-server, openvpn and openssl.
#
#   sudo tests/vpn_test.sh [user]
set -u
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
RUNAS=${1:-nobody}
T=$(mktemp -d); chmod 755 "$T"
DIRECT=192.0.2.2 PROXY=203.0.113.77
FAILS=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1 ${2:+-- $2}"; FAILS=$((FAILS + 1)); }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
c() { ip netns exec nmclient "$@"; }
s() { ip netns exec nmsrv "$@"; }
cu() { c curl -sS --max-time "${W:-6}" "$@" 2>&1; }
user() { c setpriv --reuid "$RUNAS" --regid "$(id -g "$RUNAS")" --clear-groups env HOME="$T" NETMOD_SETTINGS="${SET:-}" "$@"; }

cleanup() {
    pkill -TERM -f "netmod-core connect" 2>/dev/null; sleep 1
    [ -f "$T/sshd.pid" ] && kill "$(cat "$T/sshd.pid")" 2>/dev/null
    for n in nmclient nmsrv; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del $n 2>/dev/null; done
    rm -rf /etc/netns/nmclient "$T"
}
trap cleanup EXIT

ip netns add nmclient; ip netns add nmsrv
mkdir -p /etc/netns/nmclient; echo "nameserver 203.0.113.53" > /etc/netns/nmclient/resolv.conf
ip link add nmv0 netns nmclient type veth peer name nmv1 netns nmsrv
c ip link set lo up; s ip link set lo up
c ip addr add $DIRECT/24 dev nmv0; c ip -6 addr add 2001:db8:1::2/64 dev nmv0 nodad; c ip link set nmv0 up
s ip addr add 192.0.2.1/24 dev nmv1; s ip -6 addr add 2001:db8:1::1/64 dev nmv1 nodad; s ip link set nmv1 up
for a in 198.51.100.10 203.0.113.53 203.0.113.77 1.1.1.1 9.9.9.9; do s ip addr add $a/32 dev lo; done
for a in 2001:db8:9::10 2001:db8:f::53 2001:db8:f::77; do s ip -6 addr add $a/128 dev lo nodad; done
c ip route add default via 192.0.2.1; c ip -6 route add default via 2001:db8:1::1
s python3 internet.py "$T/dns.log" > "$T/srv.out" 2>&1 &
mkdir -p /run/sshd "$T/ssh"; ssh-keygen -q -t ed25519 -N '' -f "$T/ssh/host"; ssh-keygen -q -t ed25519 -N '' -f "$T/ssh/key"
cp "$T/ssh/key.pub" "$T/ssh/auth"; chmod 755 "$T/ssh"; chmod 644 "$T/ssh/auth"
sshd_up() { s /usr/sbin/sshd -p 22 -h "$T/ssh/host" -o PidFile="$T/sshd.pid" -o AuthorizedKeysFile="$T/ssh/auth" -o StrictModes=no -o PermitRootLogin=yes -o UsePAM=no -o ListenAddress=203.0.113.53; }
sshd_up
for _ in $(seq 50); do grep -q ready "$T/srv.out" && break; sleep .1; done

state() { c ip rule; c ip -6 rule; c ip route show table all; c ip -6 route show table all | grep -v "^multicast\|cache"; c nft list ruleset; c ip -br link | awk '{print $1}'; c sysctl -n net.ipv4.conf.all.src_valid_mark; }
up() { # config
    : > "$T/log"; SET=${SET:-} user netmod-core connect "$1" 2> "$T/log" & CORE=$!
    for _ in $(seq 250); do grep -q "^Connected" "$T/log" && return 0; kill -0 $CORE 2>/dev/null || break; sleep .1; done
    bad "connect" "$(tail -4 "$T/log")"; return 1
}
down() { pkill -TERM -x netmod-core; wait $CORE 2>/dev/null; }
SOCKS="socks://203.0.113.53:1080#test"

echo "== before"
sleep 2 # link-local addresses take a moment
is "direct web" "$(cu http://198.51.100.10/)" $DIRECT
is "direct web IPv6" "$(cu 'http://[2001:db8:9::10]/')" 2001:db8:1::2
state > "$T/before"

echo "== VPN over SOCKS, IPv6 off, leak protection on"
if up "$SOCKS"; then
    : > "$T/dns.log"
    is "web goes through the tunnel" "$(cu http://198.51.100.10/)" $PROXY
    is "names work" "$(cu http://web.test/)" $PROXY
    is "UDP goes through the tunnel" "$(c timeout 5 bash -c 'exec 3<>/dev/udp/198.51.100.10/7; echo -n hi >&3; head -c 15 <&3')" "$PROXY hi"
    is "32 MiB arrive whole" "$(W=40 cu http://198.51.100.10/big | md5sum | cut -c1-32)" "$(python3 -c 'import hashlib; print(hashlib.md5(bytes(range(256))*4096*32).hexdigest())')"
    is "dig to a chosen server" "$(c dig +short +time=3 +tries=1 @9.9.9.9 a.test)" 198.51.100.10
    is "dig over TCP" "$(c dig +tcp +short +time=3 +tries=1 @9.9.9.9 b.test)" 198.51.100.10
    is "dig to a server in the LAN" "$(c dig +short +time=3 +tries=1 @192.0.2.1 lan.test)" 198.51.100.10
    is "dig over IPv6" "$(c dig +short +time=3 +tries=1 @2001:db8:f::53 v6.test)" 198.51.100.10
    is "dig over IPv6 TCP" "$(c dig +tcp +short +time=3 +tries=1 @2001:db8:f::53 v6.test)" 198.51.100.10
    is "no IPv6 addresses while IPv6 is off" "$(c dig +short +time=3 +tries=1 AAAA c.test)" ""
    is "no DNS query left the tunnel" "$(grep -c "^$DIRECT\|^2001:db8:1:" "$T/dns.log")" 0
    is "queries arrived through the tunnel" "$(grep -q "^$PROXY" "$T/dns.log" && echo yes)" yes
    cu https://192.0.2.1:853/ | grep -qi "refused\|failed to connect\|couldn't connect" && ok "DNS over TLS past the tunnel is refused" || bad "DNS over TLS past the tunnel is refused"
    a=$(date +%s%N); r=$(cu 'http://[2001:db8:9::10]/'); b=$(( ($(date +%s%N) - a) / 1000000 ))
    [[ $r != 2001:* ]] && ok "IPv6 is blocked" || bad "IPv6 is blocked" "$r"
    [ $b -lt 2000 ] && ok "IPv6 fails at once ($b ms)" || bad "IPv6 fails at once" "$b ms"
    is "the LAN stays reachable" "$(cu http://192.0.2.1/)" $DIRECT
    is "the local proxy works" "$(cu -x socks5h://127.0.0.1:10808 http://web.test/)" $PROXY
    down
fi
state > "$T/after"; diff "$T/before" "$T/after" > "$T/diff" && ok "the network is restored" || bad "the network is restored" "$(cat "$T/diff")"
is "direct web again" "$(cu http://198.51.100.10/)" $DIRECT

echo "== systemd-resolved"
# A private copy with its own bus, set up per link the way NetworkManager does.
resolved() { nsenter -t "$RP" -m -n "$@"; }
c unshare -m bash -c 'echo $$ > "$0"; mount -t tmpfs tmpfs /run; mkdir -p /run/dbus /run/systemd/resolve; chown systemd-resolve:systemd-resolve /run/systemd/resolve
    dbus-daemon --system --fork --nopidfile; exec /usr/lib/systemd/systemd-resolved' "$T/resolved.pid" > "$T/resolved.log" 2>&1 &
until [ -s "$T/resolved.pid" ]; do sleep .1; done; RP=$(cat "$T/resolved.pid")
for _ in $(seq 50); do resolved resolvectl dns nmv0 203.0.113.53 2>/dev/null && break; sleep .1; done
resolved resolvectl domain nmv0 '~.'; resolved resolvectl default-route nmv0 yes
q() { resolved dig +short +time=4 +tries=1 "$@"; }
is "resolves before" "$(q @127.0.0.53 r1.test)" 198.51.100.10
if up "$SOCKS"; then
    : > "$T/dns.log"
    is "resolves through the tunnel" "$(q @127.0.0.53 r2.test)" 198.51.100.10
    is "resolves over TCP" "$(q +tcp @127.0.0.53 r3.test)" 198.51.100.10
    is "no DNS leak" "$(grep -c "^$DIRECT\|^2001:db8:1:" "$T/dns.log")" 0
    is "asked through the tunnel" "$(grep -q "^$PROXY.*r2.test" "$T/dns.log" && echo yes)" yes
    down
fi
is "resolves afterwards" "$(q @127.0.0.53 r4.test)" 198.51.100.10
kill $RP

echo "== IPv6 on"
if SET='{"ipv6":true}' up "$SOCKS"; then
    is "IPv6 goes through the tunnel" "$(cu 'http://[2001:db8:9::10]/')" 2001:db8:f::77
    is "IPv4 goes through the tunnel" "$(cu http://198.51.100.10/)" $PROXY
    is "dig over IPv6" "$(c dig +short +time=3 +tries=1 @2001:db8:f::53 v6.test)" 198.51.100.10
    is "dig over IPv6 TCP" "$(c dig +tcp +short +time=3 +tries=1 @2001:db8:f::53 v6.test)" 198.51.100.10
    is "IPv6 addresses resolve" "$(c dig +short +time=3 +tries=1 AAAA c.test)" 2001:db8:9::10
    down
fi
echo "== FakeDNS"
if SET='{"fakedns":true}' up "$SOCKS"; then
    is "names work" "$(cu http://web.test/)" $PROXY
    [[ $(c dig +short +time=3 +tries=1 f.test) == 198.18.* ]] && ok "answers are private" || bad "answers are private"
    down
fi

echo "== killed core"
if up "$SOCKS"; then
    pkill -KILL -x netmod-core; wait $CORE 2>/dev/null
    user netmod-core cleanup
    c sysctl -qw net.ipv4.conf.all.src_valid_mark=0 # a killed core cannot remember the old value; 1 is harmless
    state > "$T/after"; diff "$T/before" "$T/after" > "$T/diff" && ok "cleanup restores the network" || bad "cleanup restores the network" "$(cat "$T/diff")"
    is "direct web again" "$(cu http://198.51.100.10/)" $DIRECT
fi

echo "== SSH (real OpenSSH), loss and network change"
python3 - "$T" <<'P'
import json, sys
t = sys.argv[1]
p = {"name": "ssh", "type": "ssh", "server": "203.0.113.53", "port": 22, "username": "root", "ssh": {"private_key": open(t + "/ssh/key").read()}}
json.dump({"format": "netmod-linux", "version": 1, "profiles": [p]}, open(t + "/ssh.nmx", "w"))
P
if SET='{"reconnect_delay":3}' up "$T/ssh.nmx"; then
    VIA=$(cu http://198.51.100.10/); [ "$VIA" != $DIRECT ] && [[ $VIA =~ ^[0-9.]+$ ]] && ok "web goes through SSH ($VIA)" || bad "web goes through SSH" "$VIA"
    is "names work without UDP" "$(cu http://web.test/)" "$VIA"
    kill "$(cat "$T/sshd.pid")"; s pkill sshd; sleep 1.5
    r=$(W=2 cu http://198.51.100.10/); [ "$r" != $DIRECT ] && ok "nothing leaks while reconnecting" || bad "nothing leaks while reconnecting"
    sshd_up; for _ in $(seq 200); do [ "$(grep -c "^Connected" "$T/log")" -ge 2 ] && break; sleep .1; done
    is "works after the reconnect" "$(cu http://web.test/)" "$VIA"
    c ip addr add 192.0.2.3/24 dev nmv0; c ip addr del $DIRECT/24 dev nmv0; c ip addr replace 192.0.2.3/24 dev nmv0; c ip route replace default via 192.0.2.1
    for _ in $(seq 250); do [ "$(grep -c "^Connected" "$T/log")" -ge 3 ] && break; sleep .1; done
    is "works after a network change" "$(cu http://web.test/)" "$VIA"
    down
    c ip addr flush dev nmv0 scope global; c ip addr add $DIRECT/24 dev nmv0; c ip -6 addr add 2001:db8:1::2/64 dev nmv0 nodad; c ip route replace default via 192.0.2.1; c ip -6 route replace default via 2001:db8:1::1
fi

echo "== OpenVPN"
(
    cd "$T"; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=ca -keyout ca.key -out ca.crt
    for n in server client; do
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=$n -keyout $n.key -out $n.csr
        openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -out $n.crt -extfile <(echo "extendedKeyUsage=${n}Auth"; echo "keyUsage=digitalSignature")
    done
) > /dev/null 2>&1
printf '#!/bin/sh\n[ "$(cat "$1")" = "u1\np w" ]\n' > "$T/login"; chmod 755 "$T/login"
for proto in udp tcp proxy; do
    sp=tcp-server cp=tcp-client; [ $proto = udp ] && sp=udp cp=udp
    login=(); [ $proto = proxy ] && login=(--script-security 2 --auth-user-pass-verify "$T/login" via-file)
    s openvpn --dev tun9 --dev-type tun --proto $sp --local 203.0.113.53 --port 1194 --server 10.8.0.0 255.255.255.0 --topology subnet --dh none --ca "$T/ca.crt" --cert "$T/server.crt" --key "$T/server.key" \
        --push "redirect-gateway def1" --push "dhcp-option DNS 10.8.0.1" --verb 3 "${login[@]}" > "$T/ovpn-server.log" 2>&1 & OV=$!
    sleep 1.5
    { echo "client"; echo "dev tun"; echo "proto $cp"; echo "remote 203.0.113.53 1194"; echo "remote-cert-tls server"; echo "nobind"; echo "up /bin/false"
      for x in ca:ca cert:client key:client; do k=${x%%:*} f=${x##*:}; e=crt; [ $k = key ] && e=key; echo "<$k>"; cat "$T/$f.$e"; echo "</$k>"; done; } > "$T/$proto.ovpn"; chmod 644 "$T/$proto.ovpn"
    file=$T/$proto.ovpn
    if [ $proto = proxy ]; then # login, through an HTTP proxy that wants a payload
        file=$T/proxy.nmx
        for pw in wrong "p w"; do
            python3 - "$T" "$pw" <<'P'
import json, sys
t, pw = sys.argv[1:]
p = {"name": "o", "type": "openvpn", "server": "203.0.113.53", "port": 1194, "username": "u1", "password": pw,
     "openvpn": {"config": open(t + "/proxy.ovpn").read() + "auth-user-pass\n", "use_tunnel": True},
     "ssh": {"proxy_type": "http", "proxy_host": "203.0.113.53", "proxy_port": 8080, "payload": "CONNECT [host_port] HTTP/1.1[crlf]X-Test: 1[crlf][crlf]"}}
json.dump({"format": "netmod-linux", "version": 1, "profiles": [p]}, open(t + "/proxy.nmx", "w"))
P
            [ "$pw" = wrong ] || break
            user timeout 25 netmod-core connect "$file" > "$T/log" 2>&1
            grep -q "wrong username or password" "$T/log" && ok "proxy: a wrong password is reported" || bad "proxy: a wrong password is reported" "$(tail -3 "$T/log")"
        done
    fi
    if up "$file"; then
        : > "$T/dns.log"
        is "$proto: web" "$(cu http://198.51.100.10/)" 10.8.0.2
        is "$proto: names" "$(cu http://web.test/)" 10.8.0.2
        is "$proto: UDP" "$(c timeout 5 bash -c 'exec 3<>/dev/udp/198.51.100.10/7; echo -n hi >&3; head -c 11 <&3')" "10.8.0.2 hi"
        is "$proto: 32 MiB" "$(W=40 cu http://198.51.100.10/big | wc -c)" 33554432
        is "$proto: no DNS leak" "$(grep -c "^$DIRECT" "$T/dns.log")" 0
        down
    fi
    pgrep -f "client.ovpn" > /dev/null && bad "$proto: openvpn ended" || ok "$proto: openvpn ended"
    pkill -f "dev tun9"; wait $OV 2>/dev/null
done
if command -v xvfb-run > /dev/null; then
    echo "== the app"
    install -d -m 700 -o "$RUNAS" "$T/app"; cp app_vpn.py "$T/"
    user env NETMOD_CONFIG_DIR="$T/app" XDG_RUNTIME_DIR="$T/app" QT_QPA_PLATFORM=xcb PYTHONPATH=/usr/lib/netmod PYTHONDONTWRITEBYTECODE=1 SHOT="${SHOT:+$T/app/shot.png}" \
        timeout 60 xvfb-run -a dbus-run-session -- python3 "$T/app_vpn.py" "$SOCKS" http://web.test/ $DIRECT $PROXY 2>&1 | grep -v "qt.text" | tee "$T/app.log"
    grep -q "^done" "$T/app.log" && ! grep -q ^FAIL "$T/app.log" || bad "the app"
    [ -n "${SHOT:-}" ] && cp "$T/app/shot.png" "$SHOT"
fi
state > "$T/after"; diff <(sort "$T/before") <(sort "$T/after") > "$T/diff" && ok "the network is restored" || bad "the network is restored" "$(cat "$T/diff")"
echo; [ $FAILS = 0 ] && echo "All passed" || { echo "$FAILS failed"; exit 1; }
