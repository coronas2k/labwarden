#!/bin/sh
# Checks the input validation of agent/install.sh and the escaping helpers of
# agent/labwarden-agent.sh. scripts/test.sh runs it in busybox and debian
# containers with the repository mounted at /mnt and jq at /opt/jq.
set -eu
cd /mnt
fails=0
check() { # check <description> <expected exit: 0|1> <command...>
	_d=$1 _want=$2
	shift 2
	if ("$@") >/dev/null 2>&1; then _got=0; else _got=1; fi
	if [ "$_got" = "$_want" ]; then echo "ok   $_d"; else echo "FAIL $_d" && fails=$((fails + 1)); fi
}

LABWARDEN_INSTALL_SELFTEST=1
. agent/install.sh
set +e

nl='
'
good() {
	LABWARDEN_URL=http://labwarden.lan:8080 LABWARDEN_TOKEN=vxe_0123456789abcdef0123
	LABWARDEN_HOST='' LABWARDEN_GROUP='' LABWARDEN_CRON='' LABWARDEN_SCHEDULE='' LABWARDEN_SCAN_PATHS='' LABWARDEN_INTERVAL=''
	LABWARDEN_SCAN_DOCKER='' LABWARDEN_DOCKER_URL='' LABWARDEN_CA_FILE='' LABWARDEN_RESCAN_DAYS=''
}
with() { good && eval "$1" && validate; } # with <assignments>: validate a good config changed by them
check "good settings pass" 0 with ':'
check "https URL and IPv6 host pass" 0 with 'LABWARDEN_URL=https://[fd00::1]:8443/labwarden'
check "a group with a quote passes (it is quoted)" 0 with "LABWARDEN_GROUP=\"bob's lab\""
check "cron with five fields passes" 0 with 'LABWARDEN_CRON="5 */6 * * 1-5"'
check "systemd calendar passes" 0 with 'LABWARDEN_SCHEDULE="*-*-* 00/6:00:00"'
check "ftp URL fails" 1 with 'LABWARDEN_URL=ftp://x'
check "URL with a quote fails" 1 with "LABWARDEN_URL=\"http://x/'\""
check "URL with a space fails" 1 with 'LABWARDEN_URL="http://x y"'
check "token with a quote fails" 1 with "LABWARDEN_TOKEN=\"vxe_0123456789abcdef'x\""
check "short token fails" 1 with 'LABWARDEN_TOKEN=vxe_1'
check "host name with a slash fails" 1 with 'LABWARDEN_HOST=a/b'
check "group with a newline fails" 1 with 'LABWARDEN_GROUP="a${nl}b"'
check "cron with a newline fails" 1 with 'LABWARDEN_CRON="5 * * * *${nl}* * * * * root sh"'
check "cron with a command fails" 1 with 'LABWARDEN_CRON="5 * * * * root"'
check "systemd calendar with a newline fails" 1 with 'LABWARDEN_SCHEDULE="daily${nl}ExecStart=/bin/sh"'
check "interval with letters fails" 1 with 'LABWARDEN_INTERVAL=6h'
check "rescan days pass" 0 with 'LABWARDEN_RESCAN_DAYS=14'
check "rescan days of 0 pass" 0 with 'LABWARDEN_RESCAN_DAYS=0'
check "rescan days with a leading zero fail" 1 with 'LABWARDEN_RESCAN_DAYS=08'
check "rescan days with letters fail" 1 with 'LABWARDEN_RESCAN_DAYS=7d'
check "scan docker yes fails" 1 with 'LABWARDEN_SCAN_DOCKER=yes'
check "socket proxy URL passes" 0 with 'LABWARDEN_DOCKER_URL=tcp://socket-proxy:2375'
check "http socket proxy URL fails" 1 with 'LABWARDEN_DOCKER_URL=http://socket-proxy:2375'
check "socket proxy URL with a path fails" 1 with 'LABWARDEN_DOCKER_URL=tcp://x:2375/../v1'
check "readable CA file passes" 0 with 'LABWARDEN_CA_FILE=/etc/hostname'
check "missing CA file fails" 1 with 'LABWARDEN_CA_FILE=/nonexistent.pem'
check "plain http to a LAN host warns" 0 plain_http_remote http://labwarden.lan:8080
check "plain http to loopback does not warn" 1 plain_http_remote http://127.0.0.1:8080/x
check "plain http to [::1] does not warn" 1 plain_http_remote 'http://[::1]:8080'
check "https does not warn" 1 plain_http_remote https://labwarden.lan
check "shq survives quotes" 0 sh -c ". /dev/stdin; [ \"\$v\" = \"a'b \\\$(id)\" ]" <<EOT
v=$(shq "a'b \$(id)")
EOT

# Re-running install.sh over an earlier install: agent.env gives the defaults,
# this run's environment (even an empty value) wins, validate checks the result.
T=$(mktemp -d)
A=$T/agent.env
cat >"$A" <<'EOT'
LABWARDEN_URL='https://labwarden.lan:8443'
LABWARDEN_TOKEN='vxe_0123456789abcdef0123'
LABWARDEN_HOST='web1'
LABWARDEN_GROUP='bob'\''s lab'
LABWARDEN_SCAN_PATHS='/opt /srv'
LABWARDEN_CA_FILE='/etc/hostname'
LABWARDEN_DOCKER_URL='tcp://socket-proxy:2375'
LABWARDEN_EXCLUDES=''
LABWARDEN_DOCKER_LABEL='labwarden.scan=true'
LABWARDEN_RESCAN_DAYS='14'
PATH='/nonexistent'
EOT
chmod 600 "$A"
printf '[Timer]\nOnCalendar=*-*-* 02:00:00\n' >"$T/timer"
printf 'SHELL=/bin/sh\n17 */6 * * * root /usr/local/bin/labwarden-agent >>/var/log/labwarden-agent.log 2>&1\n' >"$T/cron"
after() { # after <agent.env> <assignments> <command...>: merge the file under them, validate, run the command
	_f=$1 _a=$2
	shift 2
	# shellcheck disable=SC2086
	unset $SETTINGS
	KEPT=""
	eval "$_a"
	load_stored "$_f" && stored_schedule "$T/timer" "$T/cron" && validate && "$@"
}
check "update: stored URL, token, host, group kept" 0 after "$A" : eval '[ "$LABWARDEN_URL" = https://labwarden.lan:8443 ] &&
	[ "$LABWARDEN_TOKEN" = vxe_0123456789abcdef0123 ] && [ "$LABWARDEN_HOST" = web1 ] && [ "$LABWARDEN_GROUP" = "bob'"'"'s lab" ]'
check "update: stored CA file, socket proxy, scan paths kept" 0 after "$A" : eval '[ "$LABWARDEN_CA_FILE" = /etc/hostname ] &&
	[ "$LABWARDEN_DOCKER_URL" = tcp://socket-proxy:2375 ] && [ "$LABWARDEN_SCAN_PATHS" = "/opt /srv" ]'
check "update: hand-added agent settings kept, empty excludes too" 0 after "$A" : eval '[ "$LABWARDEN_DOCKER_LABEL" = labwarden.scan=true ] &&
	[ "$LABWARDEN_RESCAN_DAYS" = 14 ] &&
	[ -n "${LABWARDEN_EXCLUDES+x}" ] && [ -z "$LABWARDEN_EXCLUDES" ]'
check "update: the file's PATH is not taken" 0 after "$A" : eval '[ "$PATH" != /nonexistent ]'
check "update: kept settings are named, values are not" 0 after "$A" : eval '
	case "$KEPT" in *vxe_* | *web1*) exit 1 ;; *" LABWARDEN_TOKEN"*" LABWARDEN_HOST"*) ;; *) exit 1 ;; esac'
check "update: a setting in the environment wins" 0 after "$A" 'LABWARDEN_HOST=web2 LABWARDEN_TOKEN=vxe_abcdefabcdefabcdef' eval '
	[ "$LABWARDEN_HOST" = web2 ] && [ "$LABWARDEN_TOKEN" = vxe_abcdefabcdefabcdef ] && case "$KEPT" in *HOST* | *TOKEN*) exit 1 ;; esac'
check "update: an empty setting in the environment wins" 0 after "$A" 'LABWARDEN_SCAN_PATHS=""' eval '
	[ -n "${LABWARDEN_SCAN_PATHS+x}" ] && [ -z "$LABWARDEN_SCAN_PATHS" ]'
check "update: old timer schedule kept" 0 after "$A" : eval '[ "$LABWARDEN_SCHEDULE" = "*-*-* 02:00:00" ]'
check "update: old cron schedule kept" 0 after "$A" : eval '[ "$LABWARDEN_CRON" = "17 */6 * * *" ]'
check "update: an empty schedule in the environment wins" 0 after "$A" 'LABWARDEN_CRON="" LABWARDEN_SCHEDULE=""' eval '
	[ -z "$LABWARDEN_CRON$LABWARDEN_SCHEDULE" ]'
printf 'LABWARDEN_URL=http://x:8080\nLABWARDEN_SCHEDULE=daily\n' >"$T/sched.env"
printf "LABWARDEN_URL=http://x:8080\nLABWARDEN_GROUP='a\nb'\n" >"$T/ctrl.env"
printf "LABWARDEN_URL=http://x:8080\nLABWARDEN_CRON='5 * * * *\n* * * * * root sh'\n" >"$T/cron.env"
printf "LABWARDEN_URL=http://x:8080\nLABWARDEN_DOCKER_SOCK='/run/d\033[31m.sock'\n" >"$T/esc.env"
chmod 600 "$T"/*.env
check "update: a stored schedule beats the old timer" 0 after "$T/sched.env" : eval '[ "$LABWARDEN_SCHEDULE" = daily ]'
check "update: a stored newline is refused" 1 after "$T/ctrl.env" : true
check "update: a stored cron line with a newline is refused" 1 after "$T/cron.env" : true
check "update: a stored hand-added setting with a control character is refused" 1 after "$T/esc.env" : true
printf '[Timer]\nOnCalendar=daily;id\n' >"$T/timer"
check "update: an odd old timer schedule is ignored" 0 after "$A" : eval '[ -z "${LABWARDEN_SCHEDULE:-}" ]'
chmod 620 "$A"
check "update: a group-writable agent.env is refused" 1 after "$A" : true
chmod 602 "$A"
check "update: a world-writable agent.env is refused" 1 after "$A" : true
chmod 600 "$A" && chown 1000 "$A"
check "update: an agent.env not owned by root is refused" 1 after "$A" : true
mkdir "$T/state"
check "token needed before enrollment" 0 need_token "$T/state"
printf vxa_x >"$T/state/credential" && printf web1 >"$T/state/credential.host"
check "no token needed once enrolled" 1 eval 'LABWARDEN_HOST=web1 && need_token "$T/state"'
check "token needed under a new host name" 0 eval 'LABWARDEN_HOST=web2 && need_token "$T/state"'
rm -rf "$T"
check "a fresh install without a token stops before any download" 0 sh -c '
	[ ! -e /etc/labwarden/agent.env ] && [ ! -e /var/lib/labwarden/credential ] || exit 1
	! env -u LABWARDEN_TOKEN LABWARDEN_URL=http://labwarden.lan:8080 sh agent/install.sh >/tmp/lwi.out 2>&1 &&
	grep -q "set LABWARDEN_TOKEN" /tmp/lwi.out'

eval "$(sed -n '/^json_str()/,/^}/p; /^printable()/,/^}/p; /^auth_header()/,/^}/p; /^docker_url_ok()/,/^}/p' agent/labwarden-agent.sh)"
check "agent: socket proxy URL passes" 0 docker_url_ok tcp://socket-proxy:2375
check "agent: socket proxy IPv6 URL passes" 0 docker_url_ok 'tcp://[fd00::2]:2375'
check "agent: socket proxy URL with a path fails" 1 docker_url_ok tcp://x:2375/v1
check "agent: socket proxy URL with a space fails" 1 docker_url_ok 'tcp://x 2375'
check "agent: empty socket proxy host fails" 1 docker_url_ok tcp://
check "agent: unix URL fails" 1 docker_url_ok unix:///var/run/docker.sock
esc=$(printf '\033')
check "json_str drops control characters" 0 test "$(json_str "a${esc}[31m\"b\\")" = '"a[31m\"b\\"'
check "json_str quotes an empty value" 0 test "$(json_str "")" = '""'
check "json_str turns newlines into spaces" 0 test "$(json_str "a${nl}b")" = '"a b"'
tmp=$(mktemp -d)
check "auth_header writes a header" 0 sh -c "$(sed -n '/^auth_header()/,/^}/p' agent/labwarden-agent.sh)
auth_header vxa_ok $tmp/h && [ \"\$(cat $tmp/h)\" = 'Authorization: Bearer vxa_ok' ]"
check "auth_header refuses a newline" 1 auth_header "vxa_ok${nl}X-Evil: 1" "$tmp/h2"
check "auth_header refuses an empty secret" 1 auth_header "" "$tmp/h3"
rm -rf "$tmp"

# host_os reads /etc/os-release of this throwaway container.
export LABWARDEN_IN_CONTAINER='' LABWARDEN_IP=''
eval "$(sed -n '/^os_release()/,/^}/p; /^host_os()/,/^}/p; /^host_ip()/,/^}/p' agent/labwarden-agent.sh)"
cp /etc/os-release /tmp/os-release.orig
printf 'NAME="Plain OS"\nPRETTY_NAME="Plain OS 1 (x)"\n' >/etc/os-release
check "host_os reads PRETTY_NAME" 0 test "$(host_os)" = "Plain OS 1 (x)"
printf "NAME='Plain OS'\nID=plain\n" >/etc/os-release
check "host_os falls back to NAME" 0 test "$(host_os)" = "Plain OS"
printf 'PRETTY_NAME="$(id)"\n' >/etc/os-release
check "host_os never runs os-release" 0 test "$(host_os)" = '$(id)'
cp /tmp/os-release.orig /etc/os-release
check "LABWARDEN_IP wins" 0 sh -c "LABWARDEN_IP=192.0.2.10 LABWARDEN_IN_CONTAINER=1; $(sed -n '/^host_ip()/,/^}/p' agent/labwarden-agent.sh)
[ \"\$(host_ip)\" = 192.0.2.10 ]"

# In the agent image the container is not the host: Docker names the system,
# and what it does not tell stays empty. The stub jq passes its input on.
LABWARDEN_IN_CONTAINER=1
JQ=$(mktemp -d)
printf '#!/bin/sh\nexec cat\n' >"$JQ/jq" && chmod +x "$JQ/jq"
docker_api() { [ "$1" = /info ] && echo "Docker Host OS 1"; }
check "host_os asks Docker in the agent image" 0 test "$(PATH="$JQ:$PATH" host_os)" = "Docker Host OS 1"
docker_api() { case "$1" in /info) echo fedora ;; */libpod/info) echo 43 ;; esac; }
check "host_os asks Podman for the version" 0 test "$(PATH="$JQ:$PATH" host_os)" = "fedora 43"
docker_api() { return 22; } # the socket proxy refuses /info
check "host_os is empty when Docker does not tell" 0 test -z "$(PATH="$JQ:$PATH" host_os)"
check "host_ip never reports the container's address" 0 test -z "$(host_ip)"
rm -rf "$JQ"

# docker_inventory over the docker CLI (no jq): every container, even two on
# one image, and an image that cannot be inspected still lists its container.
eval "$(sed -n '/^docker_inventory()/,/^}/p' agent/labwarden-agent.sh)"
WORK=$(mktemp -d)
export LABWARDEN_DOCKER_LABEL='' ENGINE_LABEL='' ENGINE_TRUST=root
mkdir "$WORK/bin"
ln -s "$(command -v mkdir)" "$(command -v cat)" "$WORK/bin/"
cat >"$WORK/bin/docker" <<'EOT'
#!/bin/sh
case "$1 $2" in
"ps -q") printf 'c1\nc2\nc0\n' ;;
"inspect --format")
	case "$3" in
	*image_id*) [ "$4" = c0 ] && _i='' || _i=$4 # c0: a pod's infra container has no image
		printf '"/%s","ref":"nginx:1.27","image_id":"sha256:%s"' "$4" "$_i" ;;
	esac ;;
"image inspect")
	[ "$5" = sha256:c1 ] || exit 1
	printf '"repo_digests":["nginx@sha256:d"],"created":"2026-03-01T10:00:00Z"' ;;
*) exit 1 ;;
esac
EOT
chmod +x "$WORK/bin/docker"
want='[{"container":"c1","ref":"nginx:1.27","image_id":"sha256:c1","repo_digests":["nginx@sha256:d"],"created":"2026-03-01T10:00:00Z"},{"container":"c2","ref":"nginx:1.27","image_id":"sha256:c2","repo_digests":[],"created":""}]'
check "docker_inventory lists every container" 0 test "$(PATH="$WORK/bin" docker_inventory)" = "$want"
want_raw="$(printf 'sha256:c1 c1 nginx:1.27\nsha256:c2 c2 nginx:1.27\n')"
check "docker_inventory records image rows for scanning" 0 test "$(cat "$WORK/images.raw")" = "$want_raw"
check "docker_inventory puts the engine's label before the name" 0 sh -c "printf '%s' '$(ENGINE_LABEL=podman PATH="$WORK/bin" docker_inventory)' | grep -q '{\"container\":\"podman/c1\"'"
check "docker_inventory never uses the docker CLI on a user's engine" 1 eval 'ENGINE_TRUST=user PATH="$WORK/bin" docker_inventory'
# A container that cannot be inspected (Docker restarting) fails the whole
# list, so the dashboard keeps the last one instead of dropping containers.
mkdir "$WORK/bad"
cat >"$WORK/bad/docker" <<EOT
#!/bin/sh
[ "\$1" = inspect ] && [ "\$4" = c2 ] && exit 1
exec "$WORK/bin/docker" "\$@"
EOT
chmod +x "$WORK/bad/docker"
check "docker_inventory fails when a container cannot be inspected" 1 eval 'PATH="$WORK/bad" docker_inventory'
check "the other containers are still recorded for scanning" 0 test "$(cat "$WORK/images.raw")" = "sha256:c1 c1 nginx:1.27"
check "docker_inventory fails without docker or jq" 1 eval 'PATH=/nonexistent docker_inventory'
rm -rf "$WORK"

# docker_inventory over the jq/API branch: records images.raw, caches
# /images/<id>/json across containers sharing an image, and lists a container
# without digests when its image was removed while it still runs.
WORK=$(mktemp -d)
JQPATH=/opt/jq:$PATH
check "the real jq is here" 0 /opt/jq/jq -n 1
eval "$(sed -n '/^valid_id()/,/^}/p' agent/labwarden-agent.sh)"
ctr() { printf '{"Id":"%s","Name":"/%s","Image":"%s","Config":{"Image":"%s"}}' "$1" "$1" "$2" "$3"; } # ctr <id> <image-id> <ref>
ids() { printf '%s\n' "$@" | awk 'BEGIN { printf "[" } { printf "%s{\"Id\":\"%s\"}", (NR > 1 ? "," : ""), $0 } END { print "]" }'; }
docker_api() {
	echo "$1" >>"$WORK/calls"
	case "$1" in
	/containers/json*) cat "$WORK/list" ;;
	/containers/c1/json) ctr c1 sha256:aa nginx:1.27 >"$3" ;;
	/containers/c2/json) ctr c2 sha256:aa nginx:1.27 >"$3" ;;
	/containers/c3/json) ctr c3 sha256:bb old:1 >"$3" ;;
	/containers/c4/json) echo "curl: (22) The requested URL returned error: 404" >&2 && return 22 ;; # stopped since it was listed
	/containers/c5/json) echo "curl: (22) The requested URL returned error: 500" >&2 && return 22 ;;
	/containers/c6/json) ctr c6 sha256: '' >"$3" ;; # a pod's infra container
	/containers/odd/json) cat "$WORK/odd" >"$3" ;;
	/images/sha256:aa/json) printf '{"RepoDigests":["nginx@sha256:d"],"Created":"2026-03-01T10:00:00Z"}' ;;
	/images/sha256:cc/json) cat "$WORK/oddimg" ;;
	*) return 1 ;;
	esac
}
inventory() { PATH=$JQPATH docker_inventory; }
ids c1 c2 c3 c4 c6 >"$WORK/list"
jq_got=$(inventory)
check "docker_inventory (jq): a stopped and an infra container are no failure" 0 inventory
jq_want='[{"container":"c1","ref":"nginx:1.27","image_id":"sha256:aa","repo_digests":["nginx@sha256:d"],"created":"2026-03-01T10:00:00Z"},{"container":"c2","ref":"nginx:1.27","image_id":"sha256:aa","repo_digests":["nginx@sha256:d"],"created":"2026-03-01T10:00:00Z"},{"container":"c3","ref":"old:1","image_id":"sha256:bb","repo_digests":[],"created":""}]'
check "docker_inventory (jq) lists containers, one of a removed image too" 0 test "$jq_got" = "$jq_want"
want_jq_raw="$(printf 'sha256:aa c1 nginx:1.27\nsha256:aa c2 nginx:1.27\nsha256:bb c3 old:1\n')"
check "docker_inventory (jq) records image rows for scanning" 0 test "$(cat "$WORK/images.raw")" = "$want_jq_raw"
check "docker_inventory (jq) fetches shared image metadata once per listing" 0 test "$(grep -c '^/images/sha256:aa/json$' "$WORK/calls")" -eq 2
ids c1 >"$WORK/list"
check "docker_inventory (jq) names a user's containers after the user" 0 test "$(ENGINE_LABEL=alice inventory | grep -c '{"container":"alice/c1"')" = 1
ids c5 c1 >"$WORK/list"
check "docker_inventory (jq) fails when a container cannot be inspected" 1 inventory
check "docker_inventory (jq) still records the others" 0 test "$(cat "$WORK/images.raw")" = "sha256:aa c1 nginx:1.27"
# shellcheck disable=SC2046 # one ID per word
ids $(awk 'BEGIN { for (i = 0; i < 201; i++) print "c1" }') >"$WORK/list"
check "docker_inventory (jq) takes 201 containers from root" 0 inventory
check "docker_inventory (jq) refuses an endless list from a user" 1 eval 'ENGINE_TRUST=user inventory'

# Whatever a user's engine answers, the dashboard must be able to read the list:
# one wrong type in it would make it refuse the whole host's.
ids odd >"$WORK/list"
printf '{"Id":"odd","Name":"/a/b","Image":"sha256:cc","Config":{"Image":"web 1"}}{"Image":"second document"}' >"$WORK/odd"
printf '{"RepoDigests":[1,"x@sha256:d",null],"Created":7}' >"$WORK/oddimg"
check "docker_inventory (jq) keeps only values of the right type" 0 test "$(inventory)" = '[{"container":"a_b","ref":"web1","image_id":"sha256:cc","repo_digests":["x@sha256:d"],"created":""}]'
check "docker_inventory (jq) records one row per container" 0 test "$(cat "$WORK/images.raw")" = "sha256:cc odd web1"
printf '{"Name":5,"Image":"sha256:cc","Config":{"Image":"web"}}' >"$WORK/odd"
printf '["no object"]' >"$WORK/oddimg"
check "docker_inventory (jq) blanks a name and metadata of the wrong type" 0 test "$(inventory)" = '[{"container":"","ref":"web","image_id":"sha256:cc","repo_digests":[],"created":""}]'
big=$(awk 'BEGIN { for (i = 0; i < 5000; i++) printf "a" }')
printf '{"Name":"%s","Image":"sha256:cc","Config":{"Image":"%s"}}' "$big" "$big" >"$WORK/odd"
awk -v b="$big" 'BEGIN { printf "{\"Created\":\"%s\",\"RepoDigests\":[\"%s\"", b, b; for (i = 0; i < 500; i++) printf ",\"d%d\"", i; print "]}" }' >"$WORK/oddimg"
check "docker_inventory (jq) cuts long values" 0 test "$(inventory | wc -c)" -lt 2500
names() { ENGINE_LABEL=$1 inventory | sed 's/.*"container":"\([^"]*\)".*/\1/' | tr -d '\n' | wc -c; }
check "docker_inventory (jq) keeps a name as long as the dashboard does" 0 test "$(names '')" -eq 256
check "docker_inventory (jq) counts the engine's label towards that" 0 test "$(names alice)" -eq 256
printf '{"Name":"n","Image":7,"Config":{"Image":"web"}}' >"$WORK/odd"
check "docker_inventory (jq) refuses an image ID of the wrong type" 1 inventory
: >"$WORK/calls"
for _i in 'x[1-40]' 'x{1,2}' '../x' 'x?a=1'; do
	ids "$_i" >"$WORK/list"
	check "docker_inventory (jq) refuses the container ID $_i" 1 inventory
	printf '{"Name":"n","Image":"sha256:%s","Config":{"Image":"web"}}' "$_i" >"$WORK/odd"
	ids odd >"$WORK/list"
	check "docker_inventory (jq) refuses the image ID $_i" 1 inventory
done
check "docker_inventory (jq) asks nothing about a refused ID" 1 grep -q '[][?{]\|\.\.' "$WORK/calls"
rm -rf "$WORK"

# docker_api asks again when an idle Podman service drops the request.
eval "$(sed -n '/^docker_api()/,/^}/p; /^docker_curl()/,/^}/p; /^engine_time()/,/^}/p; /^user_image_kb()/,/^}/p; /^user_scan_kb()/,/^}/p; /^USER_[A-Z]*_\(KB\|SEC\)=/p; /^can_be_user()/,/^}/p; /^as_user()/,/^}/p; /^user_name()/,/^}/p' agent/labwarden-agent.sh)"
export LABWARDEN_IN_CONTAINER=1 ENGINE_UID=1000 # as in a container: as_user has its own tests below
export LABWARDEN_DOCKER_URL='' ENGINE_SOCK=/run/x.sock ENGINE_TRUST=root ENGINE_DEADLINE=0
CALLS=$(mktemp)
WORK=$(mktemp -d)
sleep() { :; }
curl() {
	echo "$*" >>"$CALLS"
	[ "$(wc -l <"$CALLS")" -gt "$DROPS" ] || { printf '%s' "${PARTIAL:-}"; return "$DROP_RC"; }
	echo answer
}
api_try() { : >"$CALLS" && docker_api /info; } # DROPS=<n> DROP_RC=<curl exit code> api_try
check "docker_api asks again after a dropped request" 0 test "$(DROPS=1 DROP_RC=56 api_try)" = answer
check "docker_api drops what a broken answer had sent" 0 test "$(PARTIAL='[{"Id"' DROPS=1 DROP_RC=56 api_try)" = answer
check "docker_api asks again after an empty reply" 0 test "$(DROPS=1 DROP_RC=52 api_try)" = answer
check "docker_api gives up after the second drop" 1 eval 'DROPS=2 DROP_RC=52 api_try'
check "docker_api does not repeat a refused request" 1 eval 'DROPS=1 DROP_RC=22 api_try'
check "docker_api does not read a socket without an owner" 1 eval 'DROPS=0 ENGINE_TRUST=unknown api_try'
check "docker_api leaves brackets in a path alone" 0 eval 'DROPS=0 api_try && grep -q -- --globoff "$CALLS"'
now=$(date +%s)
user_try() { : >"$CALLS" && ENGINE_TRUST=user docker_api "$@"; }
DROPS=0
ENGINE_DEADLINE=$((now + 3600))
user_try /info >/dev/null
check "docker_api gives a user's answer a minute" 0 grep -q -- '--max-time 60 ' "$CALLS"
user_try /images/a/get >/dev/null
check "docker_api gives a user's image 15 minutes" 0 grep -q -- '--max-time 900 ' "$CALLS"
ENGINE_DEADLINE=$((now + 30))
user_try /images/a/get >/dev/null
check "docker_api never waits past the user's time" 0 grep -q -- '--max-time [123][0-9]\{0,1\} ' "$CALLS"
check "docker_api asks a dropped user engine again" 0 test "$(DROPS=1 DROP_RC=52 user_try /info)" = answer
engine_time() { [ -s "$CALLS" ] && echo 0 || echo 30; } # the first request used up the time
check "docker_api does not ask again after the user's time" 1 eval 'DROPS=1 DROP_RC=52 user_try /info'
check "docker_api: there was one request" 0 test "$(wc -l <"$CALLS")" -eq 1
# A user can stop curl, so what ends it from outside has to follow the time left.
engine_time() { [ -s "$CALLS" ] && echo 5 || echo 900; }
as_user() { echo "$2" >>"$WORK/limits" && shift 2 && "$@"; }
DROPS=1 DROP_RC=52 user_try /images/a/get >/dev/null
check "docker_api ends a second request with the user's time" 0 test "$(tr '\n' ' ' <"$WORK/limits")" = "910 15 "
eval "$(sed -n '/^as_user()/,/^}/p' agent/labwarden-agent.sh)"
eval "$(sed -n '/^engine_time()/,/^}/p' agent/labwarden-agent.sh)"
ENGINE_DEADLINE=$((now - 1))
check "docker_api asks nothing once the user's time is up" 1 user_try /info
check "docker_api: no request was made" 0 test ! -s "$CALLS"
ENGINE_DEADLINE=$((now + 3600))
# An answer without a length: curl before 8.4 does not hold it to --max-filesize.
curl() {
	head -c 6000000 /dev/zero 2>/dev/null
}
check "docker_api cuts off a user's endless answer" 1 user_try /info
check "docker_api: what is left of it is small" 0 test "$(user_try /info | wc -c)" -le 4194304
check "docker_api cuts off an endless answer to a file" 1 user_try /info -o "$WORK/out"
check "docker_api: the file is small" 0 test "$(wc -c <"$WORK/out")" -le 4194304
check "docker_api lets a user's image be larger" 0 user_try /images/a/get -o "$WORK/out"
df() { printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/x 9 9 %s 9%% /\n' "$FREE"; }
check "a user's image may be 20 GiB" 0 test "$(FREE=99999999999 user_image_kb)" -eq 20971520
check "but leaves a tenth of the free space" 0 test "$(FREE=1000 user_image_kb)" -eq 900
check "a scan may take 4 GiB of memory, or less where that is not free" 0 sh -c "[ $(user_scan_kb) -gt 0 ] && [ $(user_scan_kb) -le 4194304 ] && [ $(USER_SCAN_KB=1 user_scan_kb) -eq 1 ]"
check "docker_api cuts off an image that would fill the disk" 1 eval 'FREE=5000 user_try /images/a/get -o "$WORK/out"'
unset -f df
check "docker_api does not limit root's" 0 docker_api /info
rm -rf "$CALLS" "$WORK"
unset -f curl sleep

# as_user: the rights of the user and nothing of root's within their reach.
WORK=$(mktemp -d) && chmod 755 "$WORK"
echo secret >"$WORK/root-only" && chmod 600 "$WORK/root-only"
if setpriv --euid=1000 --egid=1000 --clear-groups true 2>/dev/null; then
	LABWARDEN_IN_CONTAINER=''
	groupadd -g 1500 shared && useradd -u 1600 -g 100 -G shared bob
	check "as_user is possible with the setpriv of util-linux" 0 can_be_user
	check "as_user reads what root can read as root only" 0 test "$(cat "$WORK/root-only")" = secret
	check "as_user cannot read root's file" 1 as_user 1000 5 cat "$WORK/root-only"
	check "as_user has the user's groups, not root's" 0 test "$(as_user 1600 5 grep -E '^(Uid|Gid|Groups|CapEff)' /proc/self/status | tr -s ' \t\n' ' ')" = "Uid: 0 1600 1600 1600 Gid: 0 100 100 100 Groups: 100 1500 CapEff: 0000000000000000 "
	check "as_user knows a user without a name" 0 test "$(as_user 1700 5 grep Groups /proc/self/status | tr -d ' \t')" = Groups:1700
	check "as_user never stands for root" 1 as_user 0 5 true
	check "as_user never stands for nobody known" 1 as_user '' 5 true
	as_user 1000 60 sleep 47 &
	_n=0
	while _p=$(pgrep -x sleep 2>/dev/null || grep -ls '^Name:.sleep$' /proc/[0-9]*/status | cut -d/ -f3) && [ -z "$_p" ] && [ $_n -lt 50 ]; do sleep 0.1 && _n=$((_n + 1)); done
	check "a user cannot read the environment of what runs for them" 1 setpriv --reuid=1000 --regid=1000 --clear-groups cat "/proc/$_p/environ"
	kill $! "$_p" 2>/dev/null
	wait $! 2>/dev/null
	# The user stops the process: it has to end all the same.
	_t=$(date +%s)
	check "a process the user has stopped does not hold up the run" 1 as_user 1000 2 sh -c 'kill -STOP $$'
	check "it ended in time" 0 test $(($(date +%s) - _t)) -lt 15
	userdel bob && groupdel shared
	LABWARDEN_IN_CONTAINER=1
else
	check "as_user is not possible with BusyBox's setpriv" 1 eval 'LABWARDEN_IN_CONTAINER="" can_be_user'
	check "docker_api does not read a user's socket as root instead" 1 eval 'LABWARDEN_IN_CONTAINER="" ENGINE_TRUST=user docker_api /info 2>"$WORK/err"'
	check "it says what is missing" 0 grep -q setpriv "$WORK/err"
fi
# setpriv fails without them; no test here runs under systemd.
check "install.sh: the unit lets the agent take on a user's rights" 0 eval 'grep -q "^CapabilityBoundingSet=.*CAP_SETUID CAP_SETGID" agent/install.sh && grep -q "^SystemCallFilter=@setuid capset" agent/install.sh'
check "in a container the command runs as it is" 0 test "$(as_user 1000 5 echo hi)" = hi
rm -rf "$WORK"
unset -f docker_api

# Which engines are read. Plain files stand in for sockets, in the /run of this
# throwaway container.
eval "$(sed -n '/^docker_socks()/,/^}/p; /^sock_uid()/,/^}/p; /^path_owner()/,/^}/p; /^docker_enabled()/,/^}/p; /^docker_engines()/,/^}/p; /^use_engine()/,/^}/p' agent/labwarden-agent.sh | sed 's/\[ -S /[ -f /')"
WORK=$(mktemp -d)
enabled() { docker_engines >"$WORK/engines" && docker_enabled; } # as main does
export LABWARDEN_DOCKER_SOCK='' LABWARDEN_DOCKER_URL='' LABWARDEN_SCAN_DOCKER=auto
echo 'alice:x:1000:1000::/home/alice:/bin/sh' >>/etc/passwd
curl() { case "$4$3" in *"${REFUSED:-none}"*) return 7 ;; esac; }
engines() { docker_engines | tr '\n' ';'; }
mkdir -p /tmp/nojq && for _c in ls awk readlink sed tr head cut id grep; do ln -s "$(command -v $_c)" /tmp/nojq/; done
printf '#!/bin/sh\n' >/tmp/jq && chmod +x /tmp/jq && PATH=$PATH:/tmp # present unless a test says otherwise
sock() { # sock <path> <owner>: what is below /run/user/<uid> is that user's
	mkdir -p "${1%/*}" && : >"$1"
	case "$1" in /run/user/*) _d=${1#/run/user/} && _d=${_d%%/*} && chown -R "$_d" "/run/user/$_d" ;; esac
	chown "$2" "$1"
}
check "engines: none without a socket" 1 enabled
check "engines: Docker's socket is the one to report when forced" 0 test "$(engines)" = "- unknown /var/run/docker.sock;"
sock /run/podman/podman.sock 0
check "engines: Podman alone gets no label" 0 test "$(engines)" = "- root /run/podman/podman.sock;"
check "engines: Podman's socket is enough" 0 enabled
eval "$(sed -n '/^needs_jq()/,/^}/p' agent/install.sh | sed 's/! -S /! -f /')"
check "install.sh: Podman without jq is worth a warning" 0 eval 'PATH=/nonexistent needs_jq'
check "install.sh: no Podman, no warning" 1 eval 'PATH=/nonexistent needs_jq /none'
eval "$(sed -n '/^needs_setpriv()/,/^}/p' agent/install.sh | sed 's/! -S /! -f /')"
check "install.sh: only root's Podman needs no setpriv" 1 eval 'PATH=/nonexistent needs_setpriv'
sock /run/user/1000/podman/podman.sock 1000
check "install.sh: a user's Podman without setpriv is worth a warning" 0 eval 'PATH=/nonexistent needs_setpriv'
rm -r /run/user
ln -s /run/podman/podman.sock /run/docker.sock
check "engines: docker.sock linking to Podman counts once" 0 test "$(engines)" = "- root /var/run/docker.sock;"
rm /run/docker.sock
sock /run/docker.sock 0
sock /run/user/1000/podman/podman.sock 1000
sock /run/user/1001/podman/podman.sock 1001
sock /run/user/1002/podman/podman.sock 0
mkdir -p /run/user/1003 /run/user/1004/podman
ln -s /run/user/1000/podman /run/user/1003/podman
ln -s /run/docker.sock /run/user/1004/podman/podman.sock
chown -hR 1003 /run/user/1003 && chown -hR 1004 /run/user/1004
all="- root /var/run/docker.sock;podman root /run/podman/podman.sock;alice user /run/user/1000/podman/podman.sock;uid1001 user /run/user/1001/podman/podman.sock;"
check "engines: each gets its own label, foreign sockets and links do not count" 0 test "$(engines)" = "$all"
check "engines: a Podman socket that is switched off does not count" 0 test "$(REFUSED=/1000/ engines)" = "- root /var/run/docker.sock;podman root /run/podman/podman.sock;uid1001 user /run/user/1001/podman/podman.sock;"
check "engines: Docker's always counts" 0 test "$(REFUSED=/run/ engines)" = "- root /var/run/docker.sock;"
PINGS=$(mktemp)
curl() { echo "$*" >>"$PINGS"; }
check "engines: nothing is asked when container scans are off" 0 test "$(LABWARDEN_SCAN_DOCKER=false engines)$(cat "$PINGS")" = "- root /var/run/docker.sock;"
rm -f "$PINGS"
# A user swaps the socket once the discovery has accepted it.
curl() { case "$4$3" in */1000/*) rm -f /run/user/1000/podman/podman.sock ;; esac; }
check "engines: a user's socket that vanishes is still the user's" 0 test "$(engines)" = "$all"
curl() { case "$4$3" in */1000/*) ln -sf /run/docker.sock /run/user/1000/podman/podman.sock ;; esac; }
sock /run/user/1000/podman/podman.sock 1000
check "engines: a user's socket that becomes a link is still the user's" 0 test "$(engines)" = "$all"
rm -f /run/user/1000/podman/podman.sock
sock /run/user/1000/podman/podman.sock 1000
curl() { :; }
LABWARDEN_IN_CONTAINER=''
can_be_user() { false; }
check "engines: without setpriv only root's are read" 0 test "$(engines)" = "- root /var/run/docker.sock;podman root /run/podman/podman.sock;"
check "engines: users left out for it are remembered for the warning" 0 test -f "$WORK/no-setpriv"
can_be_user() { true; }
LABWARDEN_IN_CONTAINER=1
check "engines: without jq only Docker's is read" 0 test "$(PATH=/tmp/nojq engines)" = "- root /var/run/docker.sock;"
check "engines: the sockets left out are remembered for the warning" 0 test -f "$WORK/no-jq"
rm -f /run/docker.sock
check "engines: without jq Podman alone turns nothing on" 1 eval 'PATH=/tmp/nojq enabled'
sock /run/docker.sock 1000
check "engines: a rootless Docker at Docker's path keeps its names" 0 test "$(engines)" = "- user /var/run/docker.sock;podman root /run/podman/podman.sock;alice user /run/user/1000/podman/podman.sock;uid1001 user /run/user/1001/podman/podman.sock;"
# The name of a directory must not pass for the paths already seen.
own="alice user /run/user/1000/podman/podman.sock;"
trap_dir="/tmp/a /run/user/1001/podman/podman.sock /run/podman/podman.sock "
mkdir -p "$trap_dir" && : >"$trap_dir/podman.sock" && chown 1000 "$trap_dir/podman.sock"
rm -r /run/user/1000/podman && ln -s "$trap_dir" /run/user/1000/podman && chown -h 1000 /run/user/1000/podman
sock /run/docker.sock 0
check "engines: a user cannot hide another one's socket" 0 test "$(engines)" = "$(echo "$all" | sed "s|$own||")"
# Docker's path links into a user's directory, who puts something else there.
rm /run/docker.sock && ln -s /run/user/1000/docker.sock /run/docker.sock
rm /run/user/1000/podman && sock /run/user/1000/podman/podman.sock 1000 && sock /run/user/1000/docker.sock 1000
linked="- user /var/run/docker.sock;podman root /run/podman/podman.sock;${own}uid1001 user /run/user/1001/podman/podman.sock;"
check "engines: Docker's path that links to a user's socket is the user's" 0 test "$(engines)" = "$linked"
sock /run/root.sock 0
for _to in /run/root.sock /run/podman/podman.sock /run/user/1001/podman/podman.sock; do
	ln -sf "$_to" /run/user/1000/docker.sock
	check "engines: it stays the user's as a link to $_to, and hides nothing" 0 test "$(engines)" = "$linked"
done
ln -sf /run/user/1000/podman/podman.sock /run/user/1000/docker.sock
check "engines: a user's socket under two paths counts once" 0 test "$(engines)" = "- user /var/run/docker.sock;podman root /run/podman/podman.sock;uid1001 user /run/user/1001/podman/podman.sock;"
rm -r /run/docker.sock /run/root.sock /run/user/1000/docker.sock "/tmp/a "
mkdir -p /srv/home/alice /srv/open && : >/srv/open/d.sock && chown 1000 /srv/home/alice && chmod 777 /srv/open
ln -s /run/podman/podman.sock /srv/home/alice/d.sock
ln -s ../home/alice/../../../run/podman/podman.sock /srv/open/up.sock
ln -s loop.sock /srv/loop.sock
check "path_owner: a root-owned socket through a user's directory is the user's" 0 test "$(path_owner /srv/home/alice/d.sock)" = 1000
check "path_owner: a directory everyone can write to is nobody's" 0 test "$(path_owner /srv/open/d.sock)" = 65534
check "path_owner: so is it behind a link" 0 test "$(ln -s /srv/open/d.sock /srv/l.sock && path_owner /srv/l.sock)" = 65534
chmod 755 /srv/open
check "path_owner: relative links are followed" 0 test "$(path_owner /srv/open/up.sock)" = 1000
check "path_owner: root's own" 0 test "$(path_owner /srv/open/d.sock)" = 0
# A file system the user mounts there can claim that everything is root's.
mkdir -p /run/user/1005/podman && : >/run/user/1005/podman/podman.sock
check "path_owner: below /run/user the path says whose it is" 0 test "$(path_owner /var/run/user/1005/podman/podman.sock)" = 1005
rm -r /run/user/1005
mkdir -p /run/user/0/podman && : >/run/user/0/podman/podman.sock
check "path_owner: root has a directory there too" 0 test "$(path_owner /run/user/0/podman/podman.sock)" = 0
rm -r /run/user/0
check "path_owner: nothing there" 0 test "$(path_owner /srv/none/d.sock)" = ""
check "path_owner: a link to itself" 0 test "$(path_owner /srv/loop.sock)" = ""
rm -r /srv/home /srv/open /srv/*.sock
sock /run/docker.sock 0
LABWARDEN_DOCKER_SOCK=/run/user/1000/podman/podman.sock
check "engines: one configured socket turns the scans on" 0 enabled
check "engines: one configured socket needs no label, and no trust comes with that" 0 test "$(engines)" = "- user /run/user/1000/podman/podman.sock;"
LABWARDEN_DOCKER_SOCK="/run/none.sock /run/podman/podman.sock"
check "engines: the last configured socket counts too" 0 enabled
LABWARDEN_DOCKER_SOCK="/run/user/1000/podman/podman.sock  /run/podman/podman.sock /run/user/1000/podman/podman.sock"
check "engines: configured sockets only, unique labels" 0 test "$(engines)" = "alice user /run/user/1000/podman/podman.sock;- root /run/podman/podman.sock;alice-2 user /run/user/1000/podman/podman.sock;"
LABWARDEN_DOCKER_SOCK=/run/none.sock
check "engines: a configured socket that does not exist is not enough" 1 enabled
check "engines: without an owner there is no trust" 0 test "$(engines)" = "- unknown /run/none.sock;"
LABWARDEN_DOCKER_URL=tcp://proxy:2375
check "engines: a proxy turns the scans on" 0 enabled
check "engines: a proxy replaces all sockets" 0 test "$(engines)" = "- root -;"
check "engines: Syft reaches the proxy" 0 test "$(use_engine - root - && echo "$DOCKER_HOST")" = tcp://proxy:2375
LABWARDEN_DOCKER_URL='' LABWARDEN_DOCKER_SOCK=''
check "engines: Syft reaches the current socket" 0 test "$(use_engine - root /run/podman/podman.sock && echo "$DOCKER_HOST")" = unix:///run/podman/podman.sock

# Names the dashboard can link: the whole reference, and always the label.
eval "$(sed -n '/^image_target()/,/^}/p; /^short_id()/p; /^image_targets()/,/^}/p' agent/labwarden-agent.sh)"
long=$(awk 'BEGIN { for (i = 0; i < 456; i++) printf "a" }')
check "image_target keeps a long reference whole" 0 test "$(ENGINE_LABEL=alice image_target sha256:1 "$long")" = "$long (alice)"
check "image_target keeps the label within 512 bytes" 0 test "$(ENGINE_LABEL=alice image_target sha256:1 "$long$long" | tail -c 10)" = "aa (alice)"
check "image_target cuts at 512 bytes" 0 test "$(ENGINE_LABEL=alice image_target sha256:1 "$long$long" | wc -c)" -eq 512
check "image_target never names a user's image like a scan path" 0 test "$(ENGINE_LABEL='' image_target sha256:0123456789abcdef /)" = 0123456789ab
check "image_target names an untagged image by its ID" 0 test "$(ENGINE_LABEL='' image_target sha256:0123456789abcdef sha256:0123456789abcdef)" = 0123456789ab
check "image_target keeps the image ID and the label within 512 bytes" 0 test "$(ENGINE_LABEL=alice image_target sha256:1 "$long$long" @0123456789ab | tail -c 23)" = "aa@0123456789ab (alice)"
check "image_target cuts at 512 bytes with an image ID too" 0 test "$(ENGINE_LABEL=alice image_target sha256:1 "$long$long" @0123456789ab | wc -c)" -eq 512

# Images that share a reference: only the one the tag points to keeps the name.
WORK=$(mktemp -d)
image_id_of() { [ "$TAG" != fails ] && { [ -z "$TAG" ] || echo "$TAG"; }; }
running() { printf '%s\n' "$@" >"$WORK/images.raw" && sort -u -k1,1 "$WORK/images.raw" >"$WORK/images.txt"; }
running 'sha256:aaaaaaaaaaaa1 c1 app:1' 'sha256:bbbbbbbbbbbb1 c2 app:1' 'sha256:cccccccccccc1 c3 my db:2'
names() { image_targets && tr '\n' ';' <"$WORK/names.txt"; }
check "image_targets: the older image gets its ID" 0 test "$(ENGINE_LABEL='' TAG=sha256:bbbbbbbbbbbb1 names)" = "app:1@aaaaaaaaaaaa;app:1;my db:2;"
check "image_targets: so it does on a user's engine" 0 test "$(ENGINE_LABEL=alice TAG=sha256:bbbbbbbbbbbb1 names)" = "app:1@aaaaaaaaaaaa (alice);app:1 (alice);my db:2 (alice);"
check "image_targets: both do when the tag points to neither" 0 test "$(ENGINE_LABEL='' TAG=sha256:dddddddddddd1 names)" = "app:1@aaaaaaaaaaaa;app:1@bbbbbbbbbbbb;my db:2;"
check "image_targets: and when the tag is gone" 0 test "$(ENGINE_LABEL='' TAG='' names)" = "app:1@aaaaaaaaaaaa;app:1@bbbbbbbbbbbb;my db:2;"
check "image_targets: neither has a name when the engine does not say where the tag points" 0 test "$(ENGINE_LABEL='' TAG=fails names)" = ";;my db:2;"
# The older image also runs under a tag of its own, listed first or last.
for order in 'c0 app:stable' 'c9 app:stable'; do
	running "sha256:aaaaaaaaaaaa1 $order" 'sha256:aaaaaaaaaaaa1 c1 app:1' 'sha256:bbbbbbbbbbbb1 c2 app:1'
	check "image_targets: the older image gets its ID with another tag too ($order)" 0 test "$(ENGINE_LABEL='' TAG=sha256:bbbbbbbbbbbb1 names)" = "app:1@aaaaaaaaaaaa;app:1;"
done
running 'sha256:aaaaaaaaaaaa1 c1 app:1' 'sha256:aaaaaaaaaaaa1 c2 app:1'
check "image_targets: two containers of one image share no name" 0 test "$(ENGINE_LABEL='' TAG=fails names)" = "app:1;"
running 'sha256:bbbbbbbbbbbb1 c2 app:1' 'sha256:cccccccccccc1 c3 my db:2'
check "image_targets: an image alone under its name keeps it, wherever the tag points" 0 test "$(ENGINE_LABEL='' TAG=sha256:dddddddddddd1 names)" = "app:1;my db:2;"
rm -rf "$WORK"

# A user's engine must not get Syft to talk to it: only an export is scanned.
eval "$(sed -n '/^scan_image()/,/^}/p' agent/labwarden-agent.sh)"
WORK=$(mktemp -d)
scan() { echo "$1 > $2"; }
image_id_of() { echo sha256:a; }
save_image() { [ "$1" = sha256:a ]; }
event() { echo "$1 $2"; }
check "scan_image reads root's image by tag" 0 test "$(ENGINE_TRUST=root scan_image sha256:a c1 web:1 web:1)" = "docker:web:1 > web:1"
check "scan_image reads a user's image from an export" 0 test "$(ENGINE_TRUST=user scan_image sha256:a c1 web:1 'web:1 (alice)')" = "docker-archive:$WORK/image.tar > web:1 (alice)"
check "scan_image never unpacks a user's container" 1 eval 'ENGINE_TRUST=user scan_image sha256:b c1 web:1 "web:1 (alice)"'
rm -rf "$WORK" /run/docker.sock /run/podman /run/user /tmp/jq /tmp/nojq
unset -f curl

# run_status against a dashboard older than the agent: it answers 400 to a field
# it does not know, so the run is sent once more without it.
eval "$(sed -n '/^run_status()/,/^}/p; /^printable()/,/^}/p' agent/labwarden-agent.sh)"
WORK=$(mktemp -d)
export LABWARDEN_HOST=h KIND=docker LABWARDEN_GROUP=g AGENT_VERSION=x LABWARDEN_INTERVAL=1 RUN_ID=r HOST_OS=os HOST_IP=ip
log() { echo "$1 $2" >>"$WORK/log"; }
event() { log "$@"; }
api() { # REFUSES=<field> REASON=<answer>; copies each body aside (api runs in $(...), so the count lives in files)
	_n=$(find "$WORK" -name 'sent*' | wc -l)
	cp "$3" "$WORK/sent$_n.json"
	while [ $# -gt 0 ] && [ "$1" != -o ]; do shift; done
	if grep -q "\"$REFUSES\"" "$WORK/sent$_n.json"; then printf '%s' "$REASON" >"$2" && printf 400 && return; fi
	printf 202
}
unknown() { REFUSES=$1 REASON="{\"error\":\"invalid run payload: json: unknown field \\\"$1\\\"\"}"; }
unknown images
check "run_status falls back to a run without images" 0 run_status ok finished '[]' '[{"container":"c"}]'
check "the first run carried the images" 0 grep -q '"images":\[{"container":"c"}\]}$' "$WORK/sent0.json"
check "the second run left them out" 1 grep -q images "$WORK/sent1.json"
check "the fallback was logged" 0 grep -q "^warn .*without it" "$WORK/log"
rm -f "$WORK"/sent* "$WORK/log"
unknown repos # a dashboard that knows images but not repos
check "run_status falls back to a run without repos" 0 run_status ok finished '[]' '[{"container":"c"}]' '{"age":1,"packages":[]}'
check "the first run carried the repos" 0 grep -q '"repos":{"age":1,"packages":\[\]}}$' "$WORK/sent0.json"
check "the second run kept the images" 0 grep -q '"images":\[{"container":"c"}\]}$' "$WORK/sent1.json"
rm -f "$WORK"/sent* "$WORK/log"
# A dashboard that knows the container list but refuses what is in it.
REFUSES=images REASON='{"error":"at most 1000 images per run"}'
check "run_status fails when the container list is refused" 1 run_status ok finished '["a"]' '[{"container":"c"}]'
check "the run then ends as an error" 0 grep -q '"status":"error".*at most 1000 images' "$WORK/sent1.json"
check "the refusal is an error in the log" 0 grep -q "^error .*at most 1000 images" "$WORK/log"
rm -f "$WORK"/sent* "$WORK/log"
REFUSES=none
HOST_OS='' HOST_IP=''
run_status ok finished
check "an unknown system and address are sent as empty strings" 0 grep -q '"os":"","arch":"[^"]*","ip":"",' "$WORK/run.json"
rm -rf "$WORK"

# host_repos: what apt, dnf and apk answer (stubs), as the JSON the dashboard gets.
hr=$(sed -n '/^host_repos() {/,/^}/p;/^newest_age() {/,/^}/p;/^apt_packages() {/,/^}/p;/^apt_sources() {/,/^}/p;/^repos_json() {/,/^}/p' agent/labwarden-agent.sh)
WORK=$(mktemp -d)
eval "$hr"
apt_json() { apt_packages | repos_json 60; }
apt_got=$(apt_json <<'EOT'
hold tar
== sources
Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://deb.example.org/debian bookworm/main amd64 Packages
     release v=12.5,o=Debian,a=stable,n=bookworm,l=Debian,c=main,b=amd64
     origin deb.example.org
 500 http://pkg.example.org/vendor bookworm/main amd64 Packages
     release o=Prox"mox,a=stable
     origin pkg.example.org
 500 http://bare.example.org ./ Packages
     release c=
     origin bare.example.org
Pinned packages:
== packages
base-files:
  Installed: 12.4
  Candidate: 12.4
  Version table:
 *** 12.4 500
        500 http://deb.example.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
bash:
  Installed: 5.2-1
  Candidate: 5.2-2
  Version table:
     5.2-2 500
        500 http://deb.example.org/debian bookworm/main amd64 Packages
 *** 5.2-1 100
        100 /var/lib/dpkg/status
corosync:
  Installed: 3.1-pve1
  Candidate: 3.1-pve1
  Version table:
 *** 3.1-pve1 500
        500 http://pkg.example.org/vendor bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
     3.1-1 500
        500 http://deb.example.org/debian bookworm/main amd64 Packages
gone:
  Installed: (none)
  Candidate: 1
  Version table:
     1 500
        500 http://deb.example.org/debian bookworm/main amd64 Packages
local:
  Installed: 1.0
  Candidate: 1.0
  Version table:
 *** 1.0 100
        100 /var/lib/dpkg/status
tar:
  Installed: 1.34
  Candidate: 1.35
  Version table:
     1.35 500
        500 http://bare.example.org ./ Packages
 *** 1.34 100
        100 /var/lib/dpkg/status
EOT
)
apt_want='{"age":60,"packages":[{"name":"base-files","version":"12.4"},{"name":"bash","version":"5.2-1","candidate":"5.2-2"},{"name":"corosync","version":"3.1-pve1","origin":"Prox\"mox"},{"name":"local","version":"1.0"},{"name":"tar","version":"1.34","candidate":"1.35","origin":"bare.example.org","held":true}]}'
check "apt: candidates, publishers and holds" 0 test "$apt_got" = "$apt_want"
[ "$apt_got" = "$apt_want" ] || printf 'got  %s\nwant %s\n' "$apt_got" "$apt_want"
printf '%s\n' 'Package: libldb2' 'Source: samba (2:4.22-u3)' 'Version: 2:2.11-u3' 'Description: Source: (no)' '' \
	'Package: login' 'Version: 1:4.13' 'Source: shadow' '' 'Package: old' 'Version: 2' >"$WORK/show"
printf '%s\t%s\t%s\t%s\t%s\n' libldb2 2:2.11-u1 2:2.11-u3 '' '' login 1:4.12 1:4.13 '' held old 1 3 '' '' same 1 '' '' '' >"$WORK/tsv"
src_got=$(apt_sources "$WORK/show" "$WORK/tsv" | repos_json 60)
src_want='{"age":60,"packages":[{"name":"libldb2","version":"2:2.11-u1","candidate":"2:2.11-u3","source":"2:4.22-u3"},{"name":"login","version":"1:4.12","candidate":"1:4.13","held":true,"source":"1:4.13"},{"name":"old","version":"1","candidate":"3"},{"name":"same","version":"1"}]}'
check "apt: source versions of the candidates" 0 test "$src_got" = "$src_want"
[ "$src_got" = "$src_want" ] || printf 'got  %s\nwant %s\n' "$src_got" "$src_want"
: >"$WORK/show"
check "apt: no source versions is no error" 0 sh -c "$hr
[ \"\$(apt_sources '$WORK/show' '$WORK/tsv' | wc -l)\" -eq 4 ]"
check "newest_age needs a file" 1 newest_age "$WORK/none"*
check "newest_age reads the newest file" 0 sh -c "$hr
touch '$WORK/f'; [ \"\$(newest_age /etc/passwd '$WORK/f')\" -lt 60 ]"
rm -rf "$WORK"

# dashboard_stub <file>: a script "<file> <url> <body> <out>" that keeps what the
# dashboard does, "<SHA-256> <target>" lines in <file>.held: an upload replaces
# its target's line, a good run drops the targets it does not name.
dashboard_stub() {
	cat >"$1" <<'EOT'
#!/bin/sh
held=$0.held
touch "$held"
case "$1" in
*/ingest/sbom\?*)
	name=$(printf '%s\n' "${1##*&target=}" | sed 's/&.*//' | awk '{
		for (i = 2; i < length($0); i += 3)
			printf "%c", (index("0123456789abcdef", substr($0, i, 1)) - 1) * 16 + index("0123456789abcdef", substr($0, i + 1, 1)) - 1
	}')
	{
		NAME=$name awk 'substr($0, 66) != ENVIRON["NAME"]' "$held"
		echo "$(gunzip -c <"$2" | sha256sum | cut -d' ' -f1) $name"
	} >"$held.new" && mv "$held.new" "$held"
	;;
*/ingest/run)
	grep -q '"status":"ok"' "$2" || exit 0
	targets=$(sed 's/.*"targets":\(\[[^]]*\]\).*/\1/' "$2")
	while read -r sha name; do
		case "$targets" in *"\"$name\""*) echo "$sha $name" ;; esac
	done <"$held" >"$held.new" && mv "$held.new" "$held"
	;;
*/ingest/sboms) cat "$held" >"$3" ;;
esac
EOT
	chmod +x "$1"
}

# What reaches Syft in a whole agent run (stub syft, unreachable dashboard):
# no file hashes and GOGC=50 unless configured, at low priority.
SY=$(mktemp -d)
cat >"$SY/syft" <<EOT
#!/bin/sh
[ "\$1" = version ] && exit 0
echo "\${SYFT_FILE_METADATA_SELECTION:-unset} \${GOGC:-unset} \$(nice)" >"$SY/env"
echo "\$TMPDIR" >>"$SY/tmpdirs"
case "\$*" in *docker-archive:*) 
	[ ! -f "$SY/bomb" ] || { head -c 3000000 /dev/zero >"\$TMPDIR/layer" && exec sleep 40; }
	[ ! -f "$SY/flood" ] || { head -c 3000000 /dev/zero && exec sleep 40; }
	[ ! -f "$SY/hog" ] || exec awk 'BEGIN { for (i = 0; i < 300000; i++) a[i] = i "x"; while (1) i++ }' ;;
esac
[ ! -f "$SY/late" ] || { : >/run/podman.new && mkdir -p /run/podman && mv /run/podman.new /run/podman/podman.sock; }
: >"\$TMPDIR/stereoscope-left"
ls "\$TMPDIR" | grep -vc "^sbom.json" >>"$SY/left"
echo '{}'
EOT
chmod +x "$SY/syft"
syft_run() { # syft_run [VAR=value...]: one agent run, prints what syft saw
	rm -f "$SY/env"
	env -u GOGC -u SYFT_FILE_METADATA_SELECTION "$@" SYFT="$SY/syft" LABWARDEN_STATE="$SY/state" ENV_FILE=/nonexistent \
		LABWARDEN_URL=http://127.0.0.1:9 LABWARDEN_TOKEN=vxe_0123456789abcdef0123 LABWARDEN_SCAN_PATHS="$SY" \
		LABWARDEN_SCAN_DOCKER=false sh agent/labwarden-agent.sh >/dev/null 2>&1
	cat "$SY/env"
}
check "syft runs without file hashes, with GOGC=50, at nice 10" 0 test "$(syft_run)" = "none 50 10"
check "configured file selection and GOGC win" 0 test "$(syft_run SYFT_FILE_METADATA_SELECTION=all GOGC=100)" = "all 100 10"
check "GOGC reaches syft only" 0 sh -c "! grep -q '^export GOGC\|^GOGC=' agent/labwarden-agent.sh"
# An engine that does not answer ends the run as an error, which retires nothing.
cat >"$SY/curl" <<EOT
#!/bin/sh
for a; do case "\$a" in @$SY/tmp/*/run.json) cat "\${a#@}" >>"$SY/runs" ;; esac; done
exit 7
EOT
printf '#!/bin/sh\nexec cat\n' >"$SY/jq"
chmod +x "$SY/curl" "$SY/jq" && mkdir "$SY/tmp"
PATH="$SY:$PATH" TMPDIR="$SY/tmp" SYFT="$SY/syft" LABWARDEN_STATE="$SY/state" LABWARDEN_URL=http://127.0.0.1:9 \
	LABWARDEN_SCAN_PATHS='' LABWARDEN_SCAN_DOCKER=true LABWARDEN_DOCKER_LABEL='' sh agent/labwarden-agent.sh >/dev/null 2>&1
check "an unreachable engine makes the run an error" 0 grep -q '"status":"error"' "$SY/runs"
check "an unreachable engine sends no container list" 1 grep -q '"images"' "$SY/runs"
# Whole runs with two engines, root's and a user's: files stand in for sockets.
sed 's/\[ -S /[ -f /' agent/labwarden-agent.sh >"$SY/agent"
mkdir -p /run/user/1000/podman && : >/run/docker.sock && : >/run/user/1000/podman/podman.sock
chown -R 1000 /run/user/1000
cat >"$SY/curl" <<EOT
#!/bin/sh
out=/dev/stdout sock='' url='' body=''
while [ \$# -gt 0 ]; do
	case "\$1" in
	--unix-socket) sock=\$2 && shift ;;
	-o) out=\$2 && shift ;;
	@$SY/tmp/*/run.json | @$SY/tmp/*/sbom.json.gz) body=\${1#@} ;;
	http://*) url=\$1 ;;
	esac
	shift
done
case "\$body" in */run.json) cp "\$body" "$SY/last-run" ;; esac
case "\$url" in http://127.0.0.1:9/*) "$SY/dashboard" "\$url" "\$body" "\$out" ;; esac
n=1 id=aa
case "\$sock" in */1000/*) n=\$(cat "$SY/n") id=bb ;; */1001/*) id=cc ;; esac
case "\$url" in
*/_ping | */info) ;;
*/containers/json*) awk -v n=\$n 'BEGIN { printf "["; for (i = 1; i <= n; i++) printf "%s{\"Id\":\"c%d\"}", (i > 1 ? "," : ""), i; print "]" }' >"\$out" ;;
*/containers/*) printf '{"Id":"c1","Name":"/c1","Image":"sha256:%s","Config":{"Image":"web:%s"}}' \$id \$id >"\$out" ;;
*/images/*/get) echo tar >"\$out" ;;
*/images/*) printf '{"Id":"sha256:%s"}' \$id >"\$out" ;;
*) printf 202 ;;
esac
EOT
dashboard_stub "$SY/dashboard"
printf '#!/bin/sh\nshift 3\nexec "$@"\n' >"$SY/timeout" && chmod +x "$SY/timeout"
# The rights of a user are tested above; here the stubs have to write to $SY.
printf '#!/bin/sh\necho "$*" >>"%s/setpriv.calls"\nshift 3\nexec "$@"\n' "$SY" >"$SY/setpriv" && chmod +x "$SY/setpriv"
rm -f "$SY/jq"
run_agent() { # run_agent [PATH]
	rm -f "$SY/last-run"
	PATH="$SY:${1:-/opt/jq:$PATH}" TMPDIR="$SY/tmp" SYFT="$SY/syft" LABWARDEN_STATE="$SY/state" LABWARDEN_URL=http://127.0.0.1:9 \
		LABWARDEN_HOST=h LABWARDEN_IN_CONTAINER='' LABWARDEN_SCAN_PATHS="${PATHS:-}" \
		LABWARDEN_RESCAN_DAYS="${DAYS:-0}" sh "${AGENT:-$SY/agent}" >"$SY/log" 2>&1
	run_rc=$?
}
echo 1 >"$SY/n"
run_agent
check "a run reports the containers of both engines" 0 grep -q '"status":"ok".*"targets":\["web:aa","web:bb (alice)"\],"images":\[{"container":"c1",.*{"container":"alice/c1"' "$SY/last-run"
check "a user's engine is read as that user" 0 grep -q -- '--euid=1000 --egid=1000 --groups=1000 curl .*/images/sha256:bb/get' "$SY/setpriv.calls"
check "root's is not" 1 grep -q 'sha256:aa\|/run/docker.sock' "$SY/setpriv.calls"
check "a run is of the kind docker with root's engine" 0 grep -q '"kind":"docker"' "$SY/last-run"
DAYS=7 run_agent
check "cache: a user's image is skipped too, and stays in the report" 0 eval 'grep -q "2 unchanged" "$SY/log" && grep -q "\"targets\":\[\"web:aa\",\"web:bb (alice)\"\]" "$SY/last-run"'
echo 201 >"$SY/n"
DAYS=7 run_agent
check "cache: a user's list that fails keeps root's image unchanged" 0 grep -q '1 unchanged, 1 failed' "$SY/log"
echo 1 >"$SY/n"
DAYS=7 run_agent
check "cache: the user's image is then cataloged again" 0 eval 'grep -q "uploaded web:bb (alice)" "$SY/log" && grep -q "1 unchanged" "$SY/log"'
sed -i '/web:bb/s|/user |/root |' "$SY/state/scanned" # listed when root's engine had it
check "cache: the list tells whose engine had an image" 0 grep -q '/root .* web:bb (alice)$' "$SY/state/scanned"
DAYS=7 run_agent
check "cache: an image listed from root's engine is not taken for a user's" 0 eval 'grep -q "uploaded web:bb (alice)" "$SY/log" && grep -q "1 unchanged" "$SY/log"'
sed 's/"$(engine_time)" -le 0 \]/0 -le 0 ]/' "$SY/agent" >"$SY/agent.small" # the time is up once the list is read
DAYS=7 AGENT="$SY/agent.small" run_agent
check "cache: an unchanged image needs none of a user's time" 0 grep -q '2 unchanged' "$SY/log"
check "syft unpacks in the agent's own directory" 1 grep -qv "/labwarden\.[^/]*/syft$" "$SY/tmpdirs"
check "what a scan leaves there does not pile up" 0 test "$(sort -u "$SY/left")" -eq 1
rm /run/docker.sock
run_agent
check "a user's engine does not change the kind of the host" 0 grep -q '"kind":"vm".*"status":"ok".*"alice/c1"' "$SY/last-run"
sed -i 's/^alice:/podman:/' /etc/passwd
run_agent
check "nor does that of a user called podman" 0 grep -q '"kind":"vm".*"podman/c1"' "$SY/last-run"
sed -i 's/^podman:/alice:/' /etc/passwd
: >/run/docker.sock && chown 1000 /run/docker.sock
run_agent
check "a rootless Docker at Docker's path does" 0 grep -q '"kind":"docker"' "$SY/last-run"
chown 0 /run/docker.sock
echo 201 >"$SY/n"
run_agent
check "a user with too many containers fails the run" 0 grep -q '"status":"error"' "$SY/last-run"
check "a user with too many containers does not stop root's scan" 0 grep -q 'uploaded web:aa' "$SY/log"
echo 150 >"$SY/n"
small() { sed "s/^REPORT_BYTES=.*/REPORT_BYTES=$1/" "$SY/agent" >"$SY/agent.small"; } # the lists alone take about 14000 bytes
small 15500 && AGENT="$SY/agent.small" run_agent
check "the names of a user's images count towards the size of the report" 0 grep -q 'too many or too long' "$SY/log"
# A second user, read after the first.
mkdir -p /run/user/1001/podman && : >/run/user/1001/podman/podman.sock && chown -R 1001 /run/user/1001
AGENT="$SY/agent.small" run_agent
check "a user whose list is refused takes no room from the next one" 0 grep -q 'uploaded web:cc (uid1001)' "$SY/log"
small 20000 && AGENT="$SY/agent.small" run_agent
check "a user gets no more than an equal share of the report" 0 grep -q '/1000/.*too many or too long' "$SY/log"
check "which leaves the next one theirs" 0 grep -q 'uploaded web:cc (uid1001)' "$SY/log"
small 36000 && AGENT="$SY/agent.small" run_agent
check "both fit when each keeps to it" 0 grep -q '"status":"ok".*"uid1001/c1"' "$SY/last-run"
rm -r /run/user/1001
echo '*/1000/*c150/json) echo "[" >"$out" ;;' >"$SY/bad" # one that cannot be read
sed "/^\*\/containers\/json/r $SY/bad" "$SY/curl" | sed 's/^case "$url" in/case "$sock$url" in/' >"$SY/curl.bad"
cp "$SY/curl" "$SY/curl.good" && cat "$SY/curl.bad" >"$SY/curl"
small 3000 && AGENT="$SY/agent.small" run_agent
check "a list that failed was one that could not be read" 0 grep -q 'could not be inspected' "$SY/log"
check "the names of its images count all the same" 1 grep -q 'web:bb' "$SY/last-run"
cat "$SY/curl.good" >"$SY/curl"
small 30000 && AGENT="$SY/agent.small" run_agent
check "a report with room for them holds them" 0 grep -q '"status":"ok"' "$SY/last-run"
sed -i '$d' "$SY/agent.small" # main "$@": first replace a function
cat >>"$SY/agent.small" <<'EOT'
host_repos() { awk 'BEGIN { printf "{\"age\":1,\"packages\":["; for (i = 0; i < 500; i++) printf "%s{\"name\":\"p%d\",\"version\":\"1.000000\"}", (i ? "," : ""), i; print "]}" }'; }
main "$@"
EOT
PATHS=/ AGENT="$SY/agent.small" run_agent
check "the host's packages take up room before a user's containers do" 0 grep -q 'too many or too long' "$SY/log"
check "the host's packages are reported all the same" 0 grep -q '"repos":{"age":1' "$SY/last-run"
echo 1 >"$SY/n"
# A small archive can unpack to any size.
: >"$SY/bomb" && sed 's/^USER_IMAGE_KB=.*/USER_IMAGE_KB=1000/' "$SY/agent" >"$SY/agent.small"
_t=$(date +%s)
AGENT="$SY/agent.small" run_agent
check "a user's image that unpacks to too much is stopped" 0 test $(($(date +%s) - _t)) -lt 25
check "the log says why" 0 grep -q 'syft failed on web:bb (alice).*needs more than 0 MiB of disk space' "$SY/log"
check "the run is an error" 0 grep -q '"status":"error"' "$SY/last-run"
check "root's image was scanned" 0 grep -q 'uploaded web:aa' "$SY/log"
check "nothing of it is left" 0 test -z "$(ls "$SY/tmp")"
rm "$SY/bomb"
: >"$SY/flood"
AGENT="$SY/agent.small" run_agent
check "a user's image with an endless package list is stopped too" 0 grep -q 'syft failed on web:bb (alice).*of disk space' "$SY/log"
rm "$SY/flood" && : >"$SY/hog" && sed 's/^USER_SCAN_KB=.*/USER_SCAN_KB=10240/' "$SY/agent" >"$SY/agent.small"
AGENT="$SY/agent.small" run_agent
check "so is one that takes too much memory" 0 grep -q 'syft failed on web:bb (alice).*needs more than 10 MiB of memory' "$SY/log"
rm "$SY/hog"
# A dashboard that refuses the final report.
sed 's/^\*) printf 202 ;;/*) printf 500 ;;/' "$SY/curl.good" >"$SY/curl"
run_agent
check "a report the dashboard does not take makes the agent fail" 0 test "$run_rc" -eq 1
cat "$SY/curl.good" >"$SY/curl"
# An engine that appears while the paths are scanned waits for the next run.
rm -r /run/docker.sock /run/user && : >"$SY/late"
PATHS=/etc run_agent
check "an engine that turns up during the run does not fail it" 0 grep -q '"status":"ok"' "$SY/last-run"
check "and was there" 0 test -f /run/podman/podman.sock
rm -r "$SY/late" /run/podman && mkdir -p /run/user/1000/podman && : >/run/docker.sock && : >/run/user/1000/podman/podman.sock
chown -R 1000 /run/user/1000
sed -i 's/USER_ENGINES_SEC=.*/USER_ENGINES_SEC=0/' "$SY/agent"
run_agent
check "a user's engine out of time fails the run" 0 grep -q '"status":"error"' "$SY/last-run"
check "a user's engine out of time does not stop root's scan" 0 grep -q 'uploaded web:aa' "$SY/log"
if ! command -v jq >/dev/null 2>&1; then
	rm -f /run/docker.sock
	run_agent "$PATH"
	check "without jq a host with only Podman still reports ok" 0 grep -q '"kind":"vm".*"status":"ok"' "$SY/last-run"
	check "without jq the run says what it left out" 0 grep -q 'warn.*jq' "$SY/log"
fi
rm -rf /run/docker.sock /run/user
rm -rf "$SY"

# The scan runs at a lower priority, unless the scheduler already lowered the
# agent (the systemd unit sets Nice=10).
lc=$(sed -n '/^lower_cmd()/,/^}/p' agent/labwarden-agent.sh)
check "lower_cmd lowers a normal-priority agent" 0 sh -c "$lc
case \"\$(lower_cmd)\" in 'nice -n 10' | 'nice -n 10 ionice -c 3') ;; *) exit 1 ;; esac"
check "lower_cmd leaves an already lowered agent alone" 0 nice -n 10 sh -c "$lc
[ -z \"\$(lower_cmd)\" ]"
check "a lowered command still runs" 0 sh -c "$lc
\$(lower_cmd) true"

# A restarted container often hands the new run the pid of the run that was
# killed holding the lock; exec keeps $$, so the lock names the agent itself.
check "a lock holding the agent's own pid is stale" 0 sh -c '
	mkdir -p /tmp/lws/agent.lock && rm -f /tmp/lws/out
	sh -c "echo \$\$ >/tmp/lws/agent.lock/pid && LABWARDEN_STATE=/tmp/lws LABWARDEN_URL=http://127.0.0.1:9 \
		LABWARDEN_TOKEN=vxe_0123456789abcdef0123 ENV_FILE=/nonexistent exec sh agent/labwarden-agent.sh" >/tmp/lws/out 2>&1
	grep -q "removing stale lock" /tmp/lws/out'

# export_container fails when the export or tar fails (#66: tar under
# RestrictSUIDSGID unpacked only empty directories, and the scan found nothing).
eval "$(sed -n '/^export_container()/,/^}/p' agent/labwarden-agent.sh)"
WORK=$(mktemp -d)
mkdir -p "$WORK/src/etc" "$WORK/stub" "$WORK/bin"
echo ID=test >"$WORK/src/etc/os-release"
head -c 200000 /dev/urandom >"$WORK/src/etc/big"
(cd "$WORK/src" && tar -cf "$WORK/good.tar" etc)
head -c 100000 "$WORK/good.tar" >"$WORK/cut.tar"
(cd "$WORK/src" && rm -f etc/os-release etc/big && mkdir -p tmp && tar -cf "$WORK/noetc.tar" tmp)
printf '#!/bin/sh\nexit 0\n' >"$WORK/stub/jq"
printf '#!/bin/sh\nmkdir -p "$4/etc"\necho "tar: ./etc/os-release: Cannot open: Function not implemented" >&2\nexit 2\n' >"$WORK/bin/tar"
chmod +x "$WORK/stub/jq" "$WORK/bin/tar"
EXPORT=good.tar
docker_api() { # docker_api <path> -o <file>: the stream is $EXPORT
	[ "$EXPORT" != none ] || { echo "curl: (22) 404" >&2 && return 22; }
	cp "$WORK/$EXPORT" "$3"
}
unpack() { # unpack <export> [PATH prefix]: export_container into a fresh dir
	rm -rf "${WORK:?}/root"
	EXPORT=$1 PATH="${2:+$2:}$WORK/stub:$PATH" export_container c1 "$WORK/root"
}
check "export_container unpacks a valid export" 0 sh -c "$(sed -n '/^export_container()/,/^}/p' agent/labwarden-agent.sh)
	WORK=$WORK; PATH=$WORK/stub:\$PATH
	docker_api() { cp $WORK/good.tar \"\$3\"; }
	export_container c1 $WORK/ok && [ -s $WORK/ok/etc/os-release ] && [ ! -e $WORK/export.tar ]"
check "export_container fails on a truncated export" 1 unpack cut.tar
check "export_container removes the export file" 1 test -e "$WORK/export.tar"
check "export_container fails when tar exits 2, even with etc/ unpacked" 1 unpack good.tar "$WORK/bin"
check "the failed tar left etc/ behind" 0 test -d "$WORK/root/etc"
check "the tar error is kept" 0 grep -q "tar exit 2: .*Function not implemented" "$WORK/export.err"
check "export_container fails when the export fails" 1 unpack none
check "the export error is kept" 0 grep -q "curl: (22)" "$WORK/export.err"
check "export_container fails without etc or usr" 1 unpack noetc.tar
if ! command -v jq >/dev/null 2>&1; then
	cat >"$WORK/bin/docker" <<EOT
#!/bin/sh
[ "\$1 \$2" = "export -o" ] && cp "$WORK/\$EXPORT" "\$3"
EOT
	chmod +x "$WORK/bin/docker"
	rm -f "$WORK/bin/tar"
	check "export_container over the docker CLI unpacks a valid export" 0 env EXPORT=good.tar PATH="$WORK/bin:$PATH" sh -c "WORK=$WORK; $(sed -n '/^export_container()/,/^}/p' agent/labwarden-agent.sh)
export_container c1 $WORK/cli && [ -s $WORK/cli/etc/os-release ]"
	check "export_container over the docker CLI fails on a truncated export" 1 env EXPORT=cut.tar PATH="$WORK/bin:$PATH" sh -c "WORK=$WORK; $(sed -n '/^export_container()/,/^}/p' agent/labwarden-agent.sh)
export_container c1 $WORK/cli2"
fi
rm -rf "$WORK"

# A watcher that is stopped right after it was started, as when Syft fails at
# once, must not hold up a run, which has traps of its own.
check "a scan that ends at once does not wait for its watcher" 0 timeout -s KILL 20 sh -c "trap : EXIT INT TERM
$(sed -n '/^watch_scan()/,/^}/p; /^stop_watch()/,/^}/p' agent/labwarden-agent.sh)"'
WORK=/nonexistent i=0
while [ $i -lt 30 ]; do
	watch_scan 1 1 >/dev/null 2>&1 &
	stop_watch $!
	i=$((i + 1))
done'

# Upload spool lifecycle: transient failure keeps spooled pairs, permanent HTTP
# rejection drops the bad pair and keeps flushing newer ones, and spool() bounds
# the queue to 20 pairs without leaving orphan .query files behind.
eval "$(sed -n '/^upload()/,/^}/p; /^rejected()/,/^}/p; /^flush_spool()/,/^}/p; /^spool()/,/^}/p' agent/labwarden-agent.sh)"
WORK=$(mktemp -d)
LABWARDEN_SPOOL="$WORK/spool"
: >"$WORK/events"
log() { printf '%s %s\n' "$1" "$2" >>"$WORK/log"; }
event() { printf '%s %s\n' "$1" "$2" >>"$WORK/events"; }
api() {
	_path=$1
	shift 3
	_out=""
	while [ $# -gt 0 ]; do
		if [ "$1" = "-o" ]; then _out=$2; shift 2; continue; fi
		shift
	done
	case "$_path" in
	*code=503*)
		[ -n "$_out" ] && printf 'busy' >"$_out"
		printf 503
		return 22 ;;
	*code=413*)
		[ -n "$_out" ] && printf 'too large' >"$_out"
		printf 413
		return 22 ;;
	*code=202*)
		[ -n "$_out" ] && printf '{"ok":true}' >"$_out"
		printf 202
		return 0 ;;
	*)
		printf 000
		return 7 ;;
	esac
}
printf 'gz' >"$WORK/sample.sbom.gz"
check "upload returns 1 on transient 503" 0 sh -c "WORK=$WORK; $(sed -n '/^upload()/,/^}/p' agent/labwarden-agent.sh)
	api() { printf 503; return 22; }
	upload '$WORK/sample.sbom.gz' 'q=1'; [ \$? -eq 1 ]"
check "upload returns 2 on permanent 413 rejection" 0 sh -c "WORK=$WORK; $(sed -n '/^upload()/,/^}/p' agent/labwarden-agent.sh)
	api() { printf 413; return 22; }
	upload '$WORK/sample.sbom.gz' 'q=1'; [ \$? -eq 2 ]"
spool "$WORK/sample.sbom.gz" "target=retry&code=503"
check "spool creates 0700 directory with paired files" 0 eval '
	[ "$(ls -ld "$LABWARDEN_SPOOL" | cut -c1-10)" = "drwx------" ] &&
	[ "$(find "$LABWARDEN_SPOOL" -name "*.sbom.gz" | wc -l)" -eq 1 ] &&
	[ "$(find "$LABWARDEN_SPOOL" -name "*.query" | wc -l)" -eq 1 ]'
check "flush_spool keeps files on transient 503" 0 eval '
	flush_spool &&
	[ "$(find "$LABWARDEN_SPOOL" -name "*.sbom.gz" | wc -l)" -eq 1 ] &&
	[ "$(find "$LABWARDEN_SPOOL" -name "*.query" | wc -l)" -eq 1 ]'
rm -rf "$LABWARDEN_SPOOL" && mkdir -p "$LABWARDEN_SPOOL"
printf 'bad' >"$LABWARDEN_SPOOL/01-bad.sbom.gz"
printf 'target=bad&code=413' >"$LABWARDEN_SPOOL/01-bad.query"
printf 'good' >"$LABWARDEN_SPOOL/02-good.sbom.gz"
printf 'target=good&code=202' >"$LABWARDEN_SPOOL/02-good.query"
check "flush_spool drops rejected 413 item and continues to upload newer item" 0 eval '
	flush_spool &&
	[ ! -e "$LABWARDEN_SPOOL/01-bad.sbom.gz" ] && [ ! -e "$LABWARDEN_SPOOL/01-bad.query" ] &&
	[ ! -e "$LABWARDEN_SPOOL/02-good.sbom.gz" ] && [ ! -e "$LABWARDEN_SPOOL/02-good.query" ]'
check "flush_spool records rejection reason and uploaded event" 0 eval '
	grep -q "^error dashboard rejected spooled SBOM 01-bad.sbom.gz (HTTP 413: too large); dropped it$" "$WORK/events" &&
	grep -q "^info uploaded spooled SBOM 02-good.sbom.gz$" "$WORK/events"'
rm -rf "$LABWARDEN_SPOOL" && mkdir -p "$LABWARDEN_SPOOL"
_i=0
while [ "$_i" -lt 22 ]; do
	_i=$((_i + 1))
	spool "$WORK/sample.sbom.gz" "n=$_i"
done
check "spool bounds queue to 20 paired files without orphan queries" 0 eval '
	[ "$(find "$LABWARDEN_SPOOL" -name "*.sbom.gz" | wc -l)" -eq 20 ] &&
	[ "$(find "$LABWARDEN_SPOOL" -name "*.query" | wc -l)" -eq 20 ]'
rm -rf "$WORK"

# Docker agent entrypoint: drops the legacy pre-2.0 grype-db, clears only its
# own TMPDIR, keeps looping across agent failures, and exits 0 on SIGTERM.
EP=$(mktemp -d)
mkdir -p /usr/local/bin /var/lib/labwarden/grype-db /var/lib/labwarden/tmp "$EP/other-tmp"
printf 'old' >/var/lib/labwarden/grype-db/legacy
printf 'leftover' >/var/lib/labwarden/tmp/stale
printf 'keep' >"$EP/other-tmp/keep"
: >"$EP/runs"
cat > /usr/local/bin/labwarden-agent <<EOT
#!/bin/sh
echo run >>"$EP/runs"
n=\$(wc -l <"$EP/runs")
[ "\$n" -eq 1 ] && exit 1
exit 0
EOT
chmod +x /usr/local/bin/labwarden-agent
LABWARDEN_INTERVAL=1 TMPDIR=/var/lib/labwarden/tmp sh agent/docker/entrypoint.sh >"$EP/out" 2>&1 &
ep_pid=$!
_wait=0
while [ "$(wc -l <"$EP/runs")" -lt 2 ] && [ "$_wait" -lt 50 ]; do
	sleep 0.1 2>/dev/null || sleep 1
	_wait=$((_wait + 1))
done
kill -TERM "$ep_pid" 2>/dev/null || true
wait "$ep_pid"
ep_rc=$?
check "entrypoint removes legacy grype-db directory" 1 test -d /var/lib/labwarden/grype-db
check "entrypoint clears its own TMPDIR and recreates it 0700" 0 eval '
	[ ! -e /var/lib/labwarden/tmp/stale ] &&
	[ -d /var/lib/labwarden/tmp ] &&
	[ "$(ls -ld /var/lib/labwarden/tmp | cut -c1-10)" = "drwx------" ]'
check "entrypoint keeps looping after a failing agent run" 0 test "$(wc -l <"$EP/runs")" -ge 2
check "entrypoint exits 0 on SIGTERM" 0 test "$ep_rc" -eq 0
: >"$EP/runs"
LABWARDEN_INTERVAL=60 TMPDIR="$EP/other-tmp" sh agent/docker/entrypoint.sh >/dev/null 2>&1 &
ep_pid2=$!
_wait=0
while [ "$(wc -l <"$EP/runs")" -lt 1 ] && [ "$_wait" -lt 50 ]; do
	sleep 0.1 2>/dev/null || sleep 1
	_wait=$((_wait + 1))
done
kill -TERM "$ep_pid2" 2>/dev/null || true
wait "$ep_pid2" || true
check "entrypoint does not clear a TMPDIR outside /var/lib/labwarden/tmp" 0 test -f "$EP/other-tmp/keep"
rm -rf "$EP" /usr/local/bin/labwarden-agent /var/lib/labwarden

# The unchanged-image cache, through whole agent runs with stub docker, syft
# and curl: an image is cataloged again unless the dashboard still holds the
# SBOM that this agent made of it, with these tools, not too long ago.
STUB=$(mktemp -d)
export STUB
mkdir "$STUB/bin" "$STUB/state"
# containers: "<container> <image ID> <ref>" lines; a ref names the first of them,
# or the ID in "moved" for redis:7. gone: the IDs of deleted images.
cat >"$STUB/bin/docker" <<'EOT'
#!/bin/sh
kept() { ! grep -qxF "$1" "$STUB/gone"; }
case "$1 $2" in
"ps -q") cut -d' ' -f1 "$STUB/containers" ;;
"inspect --format") grep "^$4 " "$STUB/containers" | awk '{printf "\"/%s\",\"ref\":\"%s\",\"image_id\":\"%s\"\n", $1, $3, $2}' ;;
"image inspect")
	eval "n=\${$#}"
	id=$(awk -v n="$n" '$3 == n || $2 == n {print $2; exit}' "$STUB/containers")
	[ "$n" != redis:7 ] || [ ! -e "$STUB/moved" ] || id=$(cat "$STUB/moved")
	[ ! -e "$STUB/no-lookup" ] || [ "$n" != redis:7 ] || { echo "Cannot connect to the Docker daemon" >&2 && exit 1; }
	kept "$id" || { echo "Error response from daemon: No such image: $n" >&2 && exit 1; }
	case "$4" in *RepoDigests*) echo '"repo_digests":[],"created":""' ;; *) echo "$id" ;; esac ;;
"save -o") kept "$4" && echo "$4" >"$3" ;;
"export -o") tar -cf "$3" -C "$STUB/rootfs" etc ;;
*) exit 1 ;;
esac
EOT
# An SBOM that tells what was read: the image's ID, or the container's files.
cat >"$STUB/bin/syft" <<'EOT'
#!/bin/sh
[ "$1" = version ] && echo "Version: $(cat "$STUB/syft-version")" && exit 0
echo "$2" >>"$STUB/cataloged"
[ ! -e "$STUB/stop" ] || kill -s "$(cat "$STUB/stop")" "$(cat "$STUB/state/agent.lock/pid")"
case "$2" in
docker:*)
	[ ! -e "$STUB/move" ] || mv "$STUB/move" "$STUB/moved"
	id=$(docker image inspect --format x "${2#docker:}") ;;
docker-archive:*) id=$(cat "${2#docker-archive:}") ;;
dir:*) id=files ;;
esac
echo "{\"image\":\"$id\"}"
EOT
dashboard_stub "$STUB/dashboard"
cat >"$STUB/bin/curl" <<'EOT'
#!/bin/sh
out=/dev/null w="" url="" body=""
while [ $# -gt 0 ]; do
	case "$1" in
	-o) out=$2 && shift ;;
	-w) w=1 ;;
	@*/run.json | @*.gz) body=${1#@} ;;
	http*) url=$1 ;;
	esac
	shift
done
case "$url" in
*/ingest/enroll) [ ! -e "$STUB/refuse" ] || { printf '{"error":"name in use"}' >"$out" && printf 409 && exit 0; }
	printf '{"credential":"vxa_new"}' >"$out" && printf 201 && exit 0 ;;
*/ingest/sboms) [ ! -e "$STUB/old" ] || exit 22 ;; # a dashboard without this answer
*/ingest/sbom*)
	[ -e "$STUB/fail-once" ] && rm "$STUB/fail-once" && { [ -n "$w" ] && printf 503; exit 22; }
	[ -e "$STUB/fail" ] && { [ -n "$w" ] && printf 503; exit 22; }
	[ ! -e "$STUB/unmatched" ] || { printf 202 && exit 0; } # taken, but never matched
	;;
esac
"$STUB/dashboard" "$url" "$body" "$out"
case "$url" in */ingest/sbom\?*) [ -e "$STUB/kill" ] && rm "$STUB/kill" && kill -9 "$(cat "$STUB/state/agent.lock/pid")" ;; esac
[ -n "$w" ] && printf 202
exit 0
EOT
chmod +x "$STUB/bin/"*
echo 1.0.0 >"$STUB/syft-version" && : >"$STUB/gone"
printf 'vxa_old' >"$STUB/state/credential" && printf h >"$STUB/state/credential.host"
# A file stands in for Docker's socket, as above.
sed 's/\[ -S /[ -f /' agent/labwarden-agent.sh >"$STUB/agent"
: >/run/docker.sock
agent_run() { # agent_run [VAR=value...]: one run; leaves what Syft cataloged in $STUB/cataloged
	: >"$STUB/cataloged"
	env PATH="$STUB/bin:$PATH" LABWARDEN_URL=http://127.0.0.1:9 LABWARDEN_STATE="$STUB/state" LABWARDEN_HOST=h \
		LABWARDEN_TOKEN=vxe_0123456789abcdef0123 LABWARDEN_SCAN_PATHS='' LABWARDEN_SCAN_DOCKER=true "$@" \
		sh "$STUB/agent" >"$STUB/out" 2>&1
}
cataloged() { [ "$(sort "$STUB/cataloged" | tr '\n' ' ')" = "$1" ]; }
held_line() { echo "$(printf '{"image":"%s"}\n' "$2" | sha256sum | cut -d' ' -f1) $1"; }
holds() { grep -qxF "$(held_line "$1" "$2")" "$STUB/dashboard.held"; } # holds <target> <what its SBOM was made of>
running() { printf '%s\n' "$@" >"$STUB/containers"; }
all="docker:nginx:latest docker:redis:7 "

running
: >"$STUB/refuse"
agent_run LABWARDEN_HOST=other LABWARDEN_STATE="$STUB/refused"
check "enroll: a refusal shows the dashboard's reason" 0 grep -q "enrollment refused: .*name in use" "$STUB/out"
rm -r "$STUB/refuse" "$STUB/refused"

running 'c1 sha256:i1 nginx:1' 'c2 sha256:i2 redis:7'
agent_run
check "cache: the first run catalogs every image" 0 cataloged "docker:nginx:1 docker:redis:7 "
agent_run
check "cache: an unchanged image is not cataloged again" 0 cataloged ""
check "cache: the run counts it as unchanged" 0 grep -q "2 unchanged" "$STUB/out"
check "cache: the dashboard keeps its SBOM" 0 holds redis:7 sha256:i2
running 'c1 sha256:i1 nginx:1' 'c2 sha256:i3 redis:7'
agent_run
check "cache: a new image ID is cataloged" 0 cataloged "docker:redis:7 "
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i3 redis:7'
agent_run
check "cache: a new name is cataloged" 0 cataloged "docker:nginx:latest "
running 'c2 sha256:i3 redis:7'
agent_run
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i3 redis:7'
agent_run
check "cache: an image that comes back is cataloged (its target was retired)" 0 cataloged "docker:nginx:latest "
agent_run LABWARDEN_RESCAN_DAYS=0
check "cache: LABWARDEN_RESCAN_DAYS=0 catalogs every image" 0 cataloged "$all"
agent_run LABWARDEN_RESCAN_DAYS=08
check "cache: a malformed LABWARDEN_RESCAN_DAYS catalogs every image" 0 cataloged "$all"
sed -i 's/^\(sha256:i3 [^ ]*\) [0-9]*/\1 1/' "$STUB/state/scanned"
agent_run
check "cache: an expired image is cataloged" 0 cataloged "docker:redis:7 "
sed -i 's/^\(sha256:i3 [^ ]*\) [0-9]*/\1 99999999999/' "$STUB/state/scanned"
agent_run
check "cache: an upload dated in the future is cataloged again" 0 cataloged "docker:redis:7 "
echo 1.1.0 >"$STUB/syft-version"
agent_run
check "cache: a new Syft catalogs every image" 0 cataloged "$all"
agent_run SYFT_FILE_METADATA_SELECTION="owned-by-package x"
check "cache: another Syft file selection catalogs every image" 0 cataloged "$all"
agent_run
check "cache: back to the default file selection catalogs every image" 0 cataloged "$all"
rm "$STUB/state/scanned"
agent_run
check "cache: without its list the agent catalogs every image" 0 cataloged "$all"

# What the dashboard holds decides, whatever the agent remembers.
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i4 redis:7'
touch "$STUB/unmatched"
agent_run
check "cache: a changed image is uploaded" 0 cataloged "docker:redis:7 "
rm "$STUB/unmatched"
agent_run
check "cache: an SBOM the dashboard did not match is sent again" 0 cataloged "docker:redis:7 "
agent_run
check "cache: once matched it is not" 0 cataloged ""
cp "$STUB/dashboard.held" "$STUB/backup"
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i5 redis:7'
agent_run
cp "$STUB/backup" "$STUB/dashboard.held"
agent_run
check "cache: after a restore the agent sends what the dashboard lacks" 0 cataloged "docker:redis:7 "
check "cache: and the dashboard has the running image again" 0 holds redis:7 sha256:i5
: >"$STUB/dashboard.held"
rm "$STUB/state/credential" "$STUB/state/credential.host"
agent_run
check "cache: a dashboard rebuilt from scratch gets every image" 0 cataloged "$all"
touch "$STUB/old"
agent_run
check "cache: with a dashboard that does not say what it holds, every image is cataloged" 0 cataloged "$all"
rm "$STUB/old"
agent_run LABWARDEN_SCAN_DOCKER=false # retires the images' targets
agent_run
check "cache: images are cataloged again after a run without Docker scanning" 0 cataloged "$all"

# A failed upload is spooled and sent on a later run, where it can replace the
# SBOM of a newer image.
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i6 redis:7'
touch "$STUB/fail"
agent_run
rm "$STUB/fail"
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i7 redis:7'
touch "$STUB/fail-once" # the spooled upload fails, the newer image's goes through
agent_run
check "cache: a spooled upload that fails again stays spooled" 0 test -n "$(ls "$STUB/state/spool")"
check "cache: the newer image is held" 0 holds redis:7 sha256:i7
agent_run
check "cache: a late spooled upload has every image cataloged" 0 cataloged "$all"
check "cache: so the newer image is held again" 0 holds redis:7 sha256:i7
agent_run
check "cache: then they are unchanged" 0 cataloged ""
held_line redis:7 sha256:i6 >"$STUB/dashboard.held" # the server matched the older upload last
held_line nginx:latest sha256:i1 >>"$STUB/dashboard.held"
agent_run
check "cache: an older upload that was matched last is replaced" 0 cataloged "docker:redis:7 "
check "cache: by the running image's" 0 holds redis:7 sha256:i7

# A rolling update: two running images under one reference. The one whose tag
# moved is scanned from an export, under a name with its image ID.
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i7 redis:7' 'c3 sha256:i8 redis:7'
agent_run
check "cache: of two images under one reference, only the added one is cataloged" 0 grep -q '^docker-archive:' "$STUB/cataloged"
check "cache: and no other" 0 test "$(wc -l <"$STUB/cataloged")" -eq 1
check "cache: the image the tag points to keeps the plain name" 0 holds redis:7 sha256:i7
check "cache: the other one is held under its ID" 0 holds redis:7@i8 sha256:i8
agent_run
check "cache: then both are unchanged" 0 cataloged ""
: >"$STUB/no-lookup"
agent_run
check "cache: a failed tag lookup fails the run" 0 grep -q 'could not look up which image redis:7 points to' "$STUB/out"
check "cache: and catalogs neither image" 0 cataloged ""
check "cache: and retires none" 0 eval 'holds redis:7 sha256:i7 && holds redis:7@i8 sha256:i8'
rm "$STUB/no-lookup"
agent_run
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i7 redis:7'
agent_run
check "cache: the image left is not cataloged again" 0 cataloged ""
check "cache: the target of the other one is retired" 1 holds redis:7@i8 sha256:i8

# Without its image, the container's own files are scanned, and those change
# under the same image ID.
mkdir -p "$STUB/rootfs/etc" && echo ID=test >"$STUB/rootfs/etc/os-release"
echo sha256:i8 >"$STUB/gone"
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i7 redis:7' 'c3 sha256:i8 redis:7'
one_dir() { [ "$(wc -l <"$STUB/cataloged")" -eq 1 ] && grep -q '^dir:' "$STUB/cataloged"; }
agent_run
check "cache: of two images under one reference, the deleted one is read from the container" 0 one_dir
check "cache: its files are held under its ID" 0 holds redis:7@i8 files
check "cache: the other image is still held" 0 holds redis:7 sha256:i7
agent_run
check "cache: and are cataloged on every run" 0 one_dir
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i7 redis:7'
agent_run
printf 'sha256:i1\nsha256:i7\n' >"$STUB/gone" # both are held
from_container() { [ "$(grep -c '^dir:' "$STUB/cataloged")" = 2 ] && [ "$(grep -c . "$STUB/cataloged")" = 2 ]; }
agent_run
check "cache: containers whose cached image was deleted are cataloged from their files" 0 from_container
agent_run
check "cache: a container's files are cataloged on every run" 0 from_container
: >"$STUB/gone"
agent_run
check "cache: an image pulled again is not taken for the container's files" 0 cataloged "$all"

# The tag moves to another image between the agent's look at it and Syft's.
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i9 redis:7'
echo sha256:other >"$STUB/move"
agent_run
check "cache: Syft read the image the tag moved to" 0 holds redis:7 sha256:other
agent_run
check "cache: that is not taken for the running image" 0 grep -q '^docker-archive:' "$STUB/cataloged"
check "cache: whose SBOM replaces it" 0 holds redis:7 sha256:i9
rm "$STUB/moved"
agent_run
check "cache: the other image is still unchanged" 0 grep -q "2 unchanged" "$STUB/out"

# A run killed after it uploaded a newer image, which is then rolled back.
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:j1 redis:7'
touch "$STUB/kill"
agent_run
check "cache: the run was killed after the upload" 0 holds redis:7 sha256:j1
running 'c1 sha256:i1 nginx:latest' 'c2 sha256:i9 redis:7'
agent_run
check "cache: an image rolled back to after a killed run is cataloged" 0 cataloged "docker:redis:7 "
check "cache: and held" 0 holds redis:7 sha256:i9

# A run that is stopped (systemctl stop, a reboot, Ctrl-C) while Syft reads the
# first of two images ends there: it must not go on without its lock.
mkdir "$STUB/tmp"
stopped() { # stopped <signal> <exit status>
	echo "$1" >"$STUB/stop"
	agent_run LABWARDEN_RESCAN_DAYS=0 TMPDIR="$STUB/tmp"
	_rc=$?
	check "stop: $1 ends the run with status $2" 0 test "$_rc" -eq "$2"
	check "stop: $1 leaves the other image alone" 0 test "$(wc -l <"$STUB/cataloged")" -eq 1
	check "stop: $1 removes the lock and the work files" 0 test -z "$(ls -d "$STUB/state/agent.lock" "$STUB/tmp/"* 2>/dev/null)"
	rm "$STUB/stop"
}
stopped TERM 143
stopped INT 130
agent_run LABWARDEN_RESCAN_DAYS=0
check "stop: the next run catalogs every image" 0 cataloged "$all"
rm -rf "$STUB" /run/docker.sock

[ "$fails" -eq 0 ] || { echo "$fails check(s) failed" && exit 1; }
