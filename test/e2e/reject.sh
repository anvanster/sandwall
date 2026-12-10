#!/usr/bin/env bash
# deny_action: a denied connection is answered (reject) or times out (drop).
# And the listeners on a sandbox's host-side address serve that sandbox only.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
trap finish EXIT

P="$E2E_DIR/policies"

# took <seconds> <command...>: succeeds when the command ends within the time,
# whatever its exit status.
took() {
	local limit=$1 start end
	shift
	start=$(date +%s%N)
	"$@" >/dev/null 2>&1
	end=$(date +%s%N)
	(((end - start) / 1000000 < limit * 1000))
}
# refused_fast <desc> <command...>: the command fails, and within a second.
refused_fast() {
	local desc=$1
	shift
	expect_fail "$desc: fails" "$@"
	expect_ok "$desc: at once, not after a timeout" took 1 "$@"
}
# times_out <desc> <command...>: the command fails only after its own timeout
# (3 s in every caller).
times_out() {
	local desc=$1
	shift
	expect_fail "$desc: fails" "$@"
	expect_fail "$desc: only after the timeout" took 2 "$@"
}

log "setup"
sandwall nuke >/dev/null
setup_attacker || exit 1
start_daemon || exit 1
expect_ok "create rj with deny_action reject" sandwall sandbox create rj --policy "$P/reject.yaml"
expect_ok "create dr without deny_action" sandwall sandbox create dr --policy "$P/m1.yaml"
expect_eq "the policy shows its deny action" "$(sb_field rj '.policy.egress.deny_action')" reject
expect_eq "allowlisted site still answers" "$(sbx rj curl -sS -m 20 -o /dev/null -w '%{http_code}' https://pypi.org/)" 200

log "reject: denied connections fail at once"
refused_fast "unlisted address" sbx rj curl -sS -m 3 "http://$ATTACKER_IP:$ATTACKER_PORT/"
wait_log rj "unlisted address logged" ".type==\"deny\" and .dst_ip==\"$ATTACKER_IP\" and .reason==\"not_allowed\""
refused_fast "blocked range" sbx rj curl -sS -m 3 http://169.254.169.254/
wait_log rj "blocked range logged" '.type=="deny" and .dst_ip=="169.254.169.254" and .reason=="blocked_range"'
refused_fast "the host's own address" sbx rj curl -sS -m 3 "http://$HOST_IP/"
wait_log rj "host access logged" ".type==\"deny\" and .dst_ip==\"$HOST_IP\" and .reason==\"host_access\""
refused_fast "another sandbox" sbx rj curl -sS -m 3 http://10.200.2.2/
refused_fast "another DNS server over TCP" sbx rj dig +tcp +tries=1 +time=3 @1.1.1.1 example.com
wait_log rj "TCP bypass logged" '.type=="deny" and .dst_ip=="1.1.1.1" and .proto=="tcp" and .reason=="dns_bypass"'
refused_fast "another DNS server over UDP" sbx rj dig +tries=1 +time=3 @8.8.8.8 example.com
wait_log rj "UDP bypass logged" '.type=="deny" and .dst_ip=="8.8.8.8" and .dst_port==53 and .reason=="dns_bypass"'
expect_eq "a name that is not allowlisted is still REFUSED" "$(dns_status rj example.com)" REFUSED
expect_eq "nothing got out" "$(wc -c <"$ATTACKER_LOOT")" 0

log "a port that another table forwards from the host's addresses"
# What Docker does for a published port, and Kubernetes for a NodePort: a DNAT
# from every address of the host to something behind it. The sandbox's packet
# is addressed to the host, so sb_<k> leaves it to input, and the DNAT then
# takes it away from input. It must be refused all the same.
PUBLISHED=18080
nft -f - <<EOF
table ip e2e_publish {
	chain pre {
		type nat hook prerouting priority dstnat; policy accept;
		fib daddr type local tcp dport $PUBLISHED dnat to $ATTACKER_IP:$ATTACKER_PORT
	}
}
EOF
own_host="10.200.$(sb_field rj '.index').1"
refused_fast "a published port on the host's address" sbx rj curl -sS -m 3 "http://$HOST_IP:$PUBLISHED/"
refused_fast "a published port on the sandbox's own gateway" sbx rj curl -sS -m 3 "http://$own_host:$PUBLISHED/"
wait_log rj "logged as host access" ".type==\"deny\" and .reason==\"host_access\" and .dst_port==$ATTACKER_PORT"
expect_fail "and without deny_action reject" sbx dr curl -sS -m 3 "http://$HOST_IP:$PUBLISHED/"
expect_eq "nothing got out through it" "$(wc -c <"$ATTACKER_LOOT")" 0
nft delete table ip e2e_publish

log "drop stays the default"
times_out "unlisted address" sbx dr curl -sS -m 3 "http://$ATTACKER_IP:$ATTACKER_PORT/"
times_out "blocked range" sbx dr curl -sS -m 3 http://169.254.169.254/

log "a reload changes the deny action"
expect_ok "apply deny_action drop to rj" sandwall policy apply rj "$P/reject-drop.yaml"
times_out "unlisted address after the reload" sbx rj curl -sS -m 3 "http://$ATTACKER_IP:$ATTACKER_PORT/"
expect_ok "apply deny_action reject to dr" sandwall policy apply dr "$P/reject.yaml"
refused_fast "unlisted address after the reload" sbx dr curl -sS -m 3 "http://$ATTACKER_IP:$ATTACKER_PORT/"

log "quarantine drops, whatever the deny action"
expect_ok "quarantine dr" sandwall sandbox quarantine dr
times_out "a quarantined sandbox gets no answer" sbx dr curl -sS -m 3 "http://$ATTACKER_IP:$ATTACKER_PORT/"
expect_ok "release dr" sandwall sandbox release dr
refused_fast "rejects again after the release" sbx dr curl -sS -m 3 "http://$ATTACKER_IP:$ATTACKER_PORT/"

log "--deny-action reject: the daemon's default"
stop_daemon
start_daemon --deny-action reject || exit 1
refused_fast "a policy without deny_action now rejects" sbx dr curl -sS -m 3 "http://$ATTACKER_IP:$ATTACKER_PORT/"
times_out "a policy that says drop still drops" sbx rj curl -sS -m 3 "http://$ATTACKER_IP:$ATTACKER_PORT/"
expect_fail "an unknown deny action is refused" "$SANDWALL" "${G[@]}" daemon --deny-action refuse --metrics-addr ""

log "a sandbox's listeners serve that sandbox only"
# The attacker's netns stands for anything else on the host's networks: a
# container, a pod, a machine on the LAN. Its route to 10.200.1.1 is the host.
outside() { ip netns exec "$ATTACKER_NS" "$@"; }
rj_k=$(sb_field rj '.index')
rj_host="10.200.$rj_k.1"
expect_eq "the sandbox's own proxy answers it" "$(dns_status rj pypi.org)" NOERROR
expect_eq "the host reaches the proxy" "$(dig +tries=1 +time=3 "@$rj_host" pypi.org | awk '/status:/ {gsub(",", "", $6); print $6}')" NOERROR
before=$(jq -c 'select(.type=="dns")' "$LOGS/rj.jsonl" | wc -l)
expect_eq "no DNS answer from outside (UDP)" "$(outside dig +tries=1 +time=2 "@$rj_host" pypi.org | awk '/status:/ {print $6}')" ""
expect_fail "no DNS answer from outside (TCP)" outside dig +tcp +tries=1 +time=2 "@$rj_host" pypi.org
expect_fail "no relay from outside" outside curl -sS -m 2 "http://$rj_host:15001/"
sleep 1
expect_eq "outside queries are not in the sandbox's log" "$(jq -c 'select(.type=="dns")' "$LOGS/rj.jsonl" | wc -l)" "$before"
expect_fail "the sandbox itself is not reachable from outside" outside curl -sS -m 2 "http://10.200.$rj_k.2/"
