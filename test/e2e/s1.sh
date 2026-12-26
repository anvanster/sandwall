#!/usr/bin/env bash
# S1: SNI/Host check without an upstream proxy. Allowed TCP to ports 80 and
# 443 goes through the per-sandbox relay, which checks the TLS SNI or HTTP
# Host against the allowlist and then dials the original destination.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
trap finish EXIT

P="$E2E_DIR/policies"
A="$ATTACKER_IP"
REAL_PROXY="" # this test is about direct mode

log "setup"
sandwall nuke >/dev/null
setup_attacker || exit 1
# A second endpoint on the checked ports: HTTP on 80, a TCP hold server on
# 443 (it never answers TLS, so only the relay's decision is checked).
ip netns exec "$ATTACKER_NS" python3 "$E2E_DIR/attacker.py" --bind "$A" --port 80 --hold-port 443 \
	--loot "$T/loot-80.txt" >"$T/attacker-80.log" 2>&1 &
for _ in $(seq 50); do curl -s -m 1 "http://$A/" >/dev/null && break; sleep 0.1; done
# A TCP hold server on 8443, for --sni-check-ports.
ip netns exec "$ATTACKER_NS" python3 "$E2E_DIR/attacker.py" --bind "$A" --port 8081 --hold-port 8443 \
	--loot "$T/loot-8443.txt" >"$T/attacker-8443.log" 2>&1 &
start_daemon || exit 1
expect_ok "create sandbox t1" sandwall sandbox create t1 --policy "$P/proxy.yaml"
count_events() { jq -c "select($2)" "$LOGS/$1.jsonl" | wc -l; }

log "HTTP Host check"
expect_eq "curl http://a.attacker.test succeeds" "$(sbx t1 curl -sS -m 10 -o /dev/null -w '%{http_code}' http://a.attacker.test/)" 200
wait_log t1 "relay event logged" \
	".type==\"relay\" and .verdict==\"allow\" and .http_host==\"a.attacker.test\" and .target==\"$A:80\" and (.proxy_status|not)"
wait_log t1 "flow still logged on the sandbox leg" \
	".type==\"flow\" and .dst_ip==\"$A\" and .dst_port==80 and .dst_domain==\"a.attacker.test\""
expect_eq "Host not allowlisted gets 403" \
	"$(sbx t1 curl -sS -m 10 -o /dev/null -w '%{http_code}' -H 'Host: evil.test' http://a.attacker.test/)" 403
wait_log t1 "host_mismatch logged" '.type=="relay" and .reason=="host_mismatch" and .http_host=="evil.test"'

log "TLS SNI check"
sbx t1 curl -sk -m 3 https://a.attacker.test/ >/dev/null 2>&1
wait_log t1 "allowlisted SNI relayed to the original destination" \
	".type==\"relay\" and .verdict==\"allow\" and .sni==\"a.attacker.test\" and .target==\"$A:443\""
expect_fail "non-allowlisted SNI to an allowed address fails" \
	sbx t1 curl -sk -m 5 --resolve "evil.test:443:$A" https://evil.test/
wait_log t1 "sni_mismatch logged" '.type=="relay" and .reason=="sni_mismatch" and .sni=="evil.test"'

log "ways around the check"
# raw <port> <pieces>: sends the pieces to the allowed address, separated by
# waits, and prints what comes back. "-1.5" waits 1.5s, "tls:<name>" is a
# ClientHello for that name; the others are texts with escapes.
raw() {
	sbx t1 python3 - "$A" "$@" <<'PY'
import socket, ssl, sys, time
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)
try:
    for piece in sys.argv[3:]:
        if piece[0] == "-":
            time.sleep(float(piece[1:]))
        elif piece.startswith("tls:"):
            out = ssl.MemoryBIO()
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            try:
                ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=piece[4:] or None).do_handshake()
            except ssl.SSLWantReadError:
                pass
            s.sendall(out.read())
        else:
            s.sendall(piece.encode().decode("unicode_escape").encode("latin-1"))
    print(s.recv(200).split(b"\r\n")[0].decode("latin-1"))
except socket.timeout:
    print("open")
except OSError:
    print("reset")
PY
}
sbx t1 curl -sS -m 10 -o /dev/null http://a.attacker.test/ # its address is allowed for a while
good='GET / HTTP/1.1\r\nHost: a.attacker.test\r\nConnection: close\r\n\r\n'
evil='GET / HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n'
expect_match "raw request to the allowed site" "$(raw 80 "$good")" 'HTTP/1.* 200'
expect_match "the same after a wait" "$(raw 80 -1.5 "$good")" 'HTTP/1.* 200'
expect_match "the same in two pieces" "$(raw 80 G -0.3 "${good#G}")" 'HTTP/1.* 200'
expect_match "another site after a wait" "$(raw 80 -1.5 "$evil")" 'HTTP/1.* 403'
expect_match "another site in two pieces" "$(raw 80 G -0.3 "${evil#G}")" 'HTTP/1.* 403'
expect_match "another site after a blank line" "$(raw 80 "\r\n$evil")" 'HTTP/1.* 403'
expect_match "another site with an unknown method" "$(raw 80 "FETCH${evil#GET}")" 'HTTP/1.* 403'
expect_eq "HTTP/2 without TLS" "$(raw 80 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n')" reset
expect_eq "neither TLS nor HTTP" "$(raw 443 '\x00\x01\x02\x03')" reset
wait_log t1 "no_name logged" '.type=="relay" and .reason=="no_name"'
expect_eq "allowlisted SNI after a wait" "$(raw 443 -1.5 tls:a.attacker.test)" open
mismatches=$(count_events t1 '.reason=="sni_mismatch"')
expect_eq "another SNI after a wait" "$(raw 443 -1.5 tls:evil.test)" reset
expect_ok "logged as sni_mismatch" test "$(count_events t1 '.reason=="sni_mismatch"')" -gt "$mismatches"
expect_eq "TLS without SNI" "$(raw 443 tls:)" reset
expect_match "an endless request head" \
	"$(sbx t1 python3 -c "
import socket
s = socket.create_connection(('$A', 80), timeout=10)
n = 0
try:
    s.sendall(b'GET / HTTP/1.1\r\nHost: a.attacker.test\r\nX: ')
    while n < 16 << 20:
        n += s.send(b'x' * 65536)
except OSError:
    pass
print('cut' if n < 16 << 20 else 'taken')")" cut
wait_log t1 "bad_request logged" '.type=="relay" and .reason=="bad_request"'

log "scope of the check"
sbx t1 bash -c "echo x >/dev/udp/$A/443"
wait_log t1 "QUIC to a DNS-learned address rejected" \
	".type==\"deny\" and .proto==\"udp\" and .dst_port==443 and .reason==\"quic_blocked\""
udp_delivered t1 "other UDP to an allowed address delivered"
relayed=$(count_events t1 '.type=="relay"')
expect_eq "other TCP ports are not checked" \
	"$(sbx t1 curl -sS -m 10 -o /dev/null -w '%{http_code}' -H 'Host: evil.test' "http://a.attacker.test:$ATTACKER_PORT/")" 200
expect_eq "and do not go through the relay" "$(count_events t1 '.type=="relay"')" "$relayed"
relay_addr=$(sb_field t1 .host_addr)
expect_fail "relay port not reachable directly" sbx t1 curl -sS -m 3 "http://$relay_addr:15001/"
wait_log t1 "direct relay access is host_access" '.type=="deny" and .dst_port==15001 and .reason=="host_access"'
expect_fail "non-allowlisted address on port 443 still dropped" sbx t1 curl -sk -m 3 https://203.0.113.10/
wait_log t1 "not_allowed logged" '.type=="deny" and .dst_ip=="203.0.113.10" and .reason=="not_allowed"'
expect_ok "relay connections counted" bash -c "curl -s http://127.0.0.1:19464/metrics | grep -q 'sandwall_relay_connections_total{result=\"ok\",sandbox=\"t1\"}'"

log "--sni-check-ports"
relayed=$(count_events t1 '.type=="relay"')
sbx t1 curl -sk -m 3 "https://a.attacker.test:8443/" >/dev/null 2>&1
expect_eq "by default, 8443 does not go through the relay" "$(count_events t1 '.type=="relay"')" "$relayed"
stop_daemon
start_daemon --sni-check-ports 443,8443 || exit 1
expect_ok "redirect follows the configured ports" bash -c "nft list chain inet sandwall sbnat_1 | grep -q 'tcp dport { 443, 8443 }'"
sbx t1 curl -sk -m 3 "https://a.attacker.test:8443/" >/dev/null 2>&1
wait_log t1 "TLS on 8443 checked and relayed" \
	".type==\"relay\" and .verdict==\"allow\" and .sni==\"a.attacker.test\" and .target==\"$A:8443\""
expect_fail "non-allowlisted SNI on 8443 fails" sbx t1 curl -sk -m 5 --resolve "evil.test:8443:$A" https://evil.test:8443/
wait_log t1 "sni_mismatch on 8443" '.type=="relay" and .reason=="sni_mismatch" and .sni=="evil.test" and .dst_port==8443'
sbx t1 bash -c "echo x >/dev/udp/$A/8443"
wait_log t1 "QUIC on 8443 rejected" '.type=="deny" and .proto=="udp" and .dst_port==8443 and .reason=="quic_blocked"'
relayed=$(count_events t1 '.type=="relay"')
expect_eq "port 80 is no longer checked" \
	"$(sbx t1 curl -sS -m 10 -o /dev/null -w '%{http_code}' -H 'Host: evil.test' http://a.attacker.test/)" 200
expect_eq "and does not go through the relay" "$(count_events t1 '.type=="relay"')" "$relayed"
stop_daemon
start_daemon || exit 1
expect_ok "a restart without the flag restores 80 and 443" bash -c "nft list chain inet sandwall sbnat_1 | grep -q 'tcp dport { 80, 443 }'"

log "--sni-check=false"
stop_daemon
start_daemon --sni-check=false || exit 1
relayed=$(count_events t1 '.type=="relay"')
expect_eq "Host not allowlisted is forwarded unchecked" \
	"$(sbx t1 curl -sS -m 10 -o /dev/null -w '%{http_code}' -H 'Host: evil.test' http://a.attacker.test/)" 200
expect_eq "no relay involved" "$(count_events t1 '.type=="relay"')" "$relayed"
expect_eq "no redirect rule left" "$(nft list chain inet sandwall sbnat_1 | grep -c redirect)" 0

log "destroy and nuke"
expect_ok "destroy t1" sandwall sandbox destroy t1
expect_ok "nuke" sandwall nuke
stop_daemon
assert_no_remnants
