#!/bin/sh
# LabWarden agent: catalogs the packages on this machine with Syft and pushes the
# SBOMs to a LabWarden dashboard, which matches them against its vulnerability DB. Scans the root filesystem (VM mode) and/or every image used by a
# running container (Docker mode). Logs to stdout and to the dashboard.
#
# Configuration comes from the environment, optionally loaded from
# /etc/labwarden/agent.env (see install.sh):
#   LABWARDEN_URL          dashboard base URL (required), e.g. https://labwarden.lan:8443
#   LABWARDEN_CA_FILE      PEM CA certificate to trust for an https dashboard (e.g. self-signed)
#   LABWARDEN_TOKEN        enrollment token from Settings; needed until this host has
#                          enrolled, after which it uses its own credential
#   LABWARDEN_HOST         host name shown in the dashboard (default: hostname)
#   LABWARDEN_GROUP        host group (default: default)
#   LABWARDEN_KIND         vm | docker (default: docker when scanning containers, else vm)
#   LABWARDEN_SCAN_PATHS   space-separated directories to scan (default: /; empty disables)
#   LABWARDEN_SCAN_DOCKER  auto | true | false (default: auto = if a Docker socket is reachable)
#   LABWARDEN_DOCKER_SOCK  Docker socket path (default: /var/run/docker.sock)
#   LABWARDEN_DOCKER_URL   tcp://host:port of a read-only Docker socket proxy, used
#                          instead of the socket
#   LABWARDEN_DOCKER_LABEL only scan containers with this label, e.g. labwarden.scan=true
#   LABWARDEN_IP           address shown in the dashboard (default: this machine's; the Docker
#                          agent image cannot see its host's, so it reports none)
#   LABWARDEN_EXCLUDES     space-separated syft --exclude globs for directory scans
#   LABWARDEN_INTERVAL     seconds between runs, reported so the dashboard can flag silent hosts
#   LABWARDEN_STATE        directory for the host credential (default: /var/lib/labwarden)
#   LABWARDEN_SPOOL        directory for SBOMs that failed to upload (default: $LABWARDEN_STATE/spool)
set -u

# Set by release-please to the LabWarden release version.
AGENT_VERSION="0.7.3" # x-release-please-version

# The configuration is sourced as shell code, so only a file that nobody else
# can have written is trusted: owned by root (or this user), not group- or
# world-writable.
ENV_FILE=/etc/labwarden/agent.env
if [ -f "$ENV_FILE" ]; then
	_perm=$(ls -ln "$ENV_FILE" | awk '{print $1}') _owner=$(ls -ln "$ENV_FILE" | awk '{print $3}')
	case "$_perm" in ?????w* | ????????w*) echo "refusing $ENV_FILE: it is group- or world-writable" >&2 && exit 1 ;; esac
	case "$_owner" in 0 | "$(id -u)") ;; *) echo "refusing $ENV_FILE: it is not owned by root" >&2 && exit 1 ;; esac
	set -a
	# shellcheck disable=SC1090
	. "$ENV_FILE"
	set +a
fi

: "${LABWARDEN_URL:?LABWARDEN_URL is required}"
LABWARDEN_TOKEN=${LABWARDEN_TOKEN:-}
LABWARDEN_URL=${LABWARDEN_URL%/}
LABWARDEN_HOST=${LABWARDEN_HOST:-$(hostname 2>/dev/null || cat /etc/hostname)}
LABWARDEN_GROUP=${LABWARDEN_GROUP:-default}
LABWARDEN_SCAN_PATHS=${LABWARDEN_SCAN_PATHS-/}
LABWARDEN_SCAN_DOCKER=${LABWARDEN_SCAN_DOCKER:-auto}
LABWARDEN_DOCKER_SOCK=${LABWARDEN_DOCKER_SOCK:-/var/run/docker.sock}
LABWARDEN_DOCKER_URL=${LABWARDEN_DOCKER_URL:-}
LABWARDEN_CA_FILE=${LABWARDEN_CA_FILE:-}
LABWARDEN_DOCKER_LABEL=${LABWARDEN_DOCKER_LABEL:-}
LABWARDEN_IP=${LABWARDEN_IP:-}
# Set in the agent image: what this container sees of itself is not the host.
LABWARDEN_IN_CONTAINER=${LABWARDEN_IN_CONTAINER:-}
LABWARDEN_EXCLUDES=${LABWARDEN_EXCLUDES-./proc/** ./sys/** ./dev/** ./run/** ./tmp/** ./var/lib/docker/** ./var/lib/containerd/** ./var/lib/labwarden/** ./snap/** ./mnt/** ./media/**}
LABWARDEN_INTERVAL=${LABWARDEN_INTERVAL:-21600}
LABWARDEN_STATE=${LABWARDEN_STATE:-/var/lib/labwarden}
LABWARDEN_SPOOL=${LABWARDEN_SPOOL:-$LABWARDEN_STATE/spool}
CRED_FILE="$LABWARDEN_STATE/credential"
CRED=""
SYFT=${SYFT:-syft}
export SYFT_CHECK_FOR_APP_UPDATE=false
# Syft hashes every file a package owns by default. The dashboard's Grype
# matching never uses those hashes (identical findings without them), and
# skipping them saves 10-30% of the CPU and 10-40% of the SBOM size.
SYFT_FILE_METADATA_SELECTION=${SYFT_FILE_METADATA_SELECTION:-none}
export SYFT_FILE_METADATA_SELECTION
# Syft's Go garbage collector runs twice as often: about a third less memory
# on a large filesystem for about a seventh more CPU. Only Syft gets it.
SYFT_GOGC=${GOGC:-50}
# syft's docker: source and the docker CLI reach the engine through DOCKER_HOST.
if [ -n "$LABWARDEN_DOCKER_URL" ]; then DOCKER_HOST=$LABWARDEN_DOCKER_URL; else DOCKER_HOST="unix://$LABWARDEN_DOCKER_SOCK"; fi
export DOCKER_HOST

RUN_ID="$(date +%s)-$$"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/labwarden.XXXXXX") || exit 1
LOCK="$LABWARDEN_STATE/agent.lock"
trap 'rm -rf "$WORK"' EXIT INT TERM
(umask 077 && : >"$WORK/auth.hdr") # no credential yet: no Authorization header

log() { printf '%s [%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2"; }

# JSON string escaping for the few values we embed by hand. Control
# characters other than newline and tab are dropped, those two become spaces.
json_str() {
	# The quotes are added outside sed, which prints nothing for an empty value.
	printf '"%s"' "$(printf '%s' "$1" | tr '\n\t' '  ' | tr -d '\000-\037\177' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}

# printable <file>: up to 300 bytes of a server answer, safe to log.
printable() {
	head -c 300 "$1" 2>/dev/null | tr '\n\t' '  ' | tr -d '\000-\037\177'
}

# Secrets go to curl in a header file, never on its command line, where any
# local user could read them. Only [A-Za-z0-9_-] passes, so nothing can be
# injected into the header.
auth_header() { # auth_header <secret> <file>
	case "$1" in "" | *[!A-Za-z0-9_-]*) return 1 ;; esac
	(umask 077 && printf 'Authorization: Bearer %s\n' "$1" >"$2")
}

# plain_http_remote <url>: true for http:// to anything but this machine.
plain_http_remote() {
	case "$1" in http://*) ;; *) return 1 ;; esac
	_h=${1#http://}
	_h=${_h%%/*}
	case "$_h" in localhost | localhost:* | 127.* | "[::1]" | "[::1]:"*) return 1 ;; esac
}

# docker_url_ok <url>: tcp://host:port and nothing that could leave the URL.
docker_url_ok() {
	case "$1" in tcp://*[!]A-Za-z0-9.:[_-]* | tcp://) return 1 ;; tcp://*) return 0 ;; esac
	return 1
}

# dashboard_curl [curl args]: curl to the dashboard, trusting LABWARDEN_CA_FILE.
dashboard_curl() {
	if [ -n "$LABWARDEN_CA_FILE" ]; then
		curl --proto =http,https --cacert "$LABWARDEN_CA_FILE" "$@"
	else
		curl --proto =http,https "$@"
	fi
}

urlenc() {
	printf '%s' "$1" | od -An -tx1 -v | tr -d ' \n' | sed 's/\(..\)/%\1/g'
}

api() { # api <path> <content-type> <body-file> [extra curl args]
	_path=$1 _ctype=$2 _file=$3
	shift 3
	dashboard_curl -fsS --retry 3 --retry-delay 5 --max-time 120 \
		-H "@$WORK/auth.hdr" -H "Content-Type: ${_ctype}" -H "User-Agent: labwarden-agent/${AGENT_VERSION}" \
		--data-binary "@${_file}" "$@" "${LABWARDEN_URL}${_path}"
}

# event <level> <message>: log locally and ship to the dashboard (best effort).
event() {
	log "$1" "$2"
	printf '{"host":%s,"level":%s,"run_id":%s,"message":%s}' \
		"$(json_str "$LABWARDEN_HOST")" "$(json_str "$1")" "$(json_str "$RUN_ID")" "$(json_str "$2")" >"$WORK/event.json"
	api /api/v1/ingest/event application/json "$WORK/event.json" -o /dev/null 2>/dev/null || true
}

# The host credential: the dashboard hands it out once, at enrollment, and
# binds it to LABWARDEN_HOST. A credential stored for another host name (the
# machine was renamed) is not used.
load_credential() {
	CRED=""
	[ -f "$CRED_FILE" ] && [ "$(cat "$CRED_FILE.host" 2>/dev/null)" = "$LABWARDEN_HOST" ] || return 1
	CRED=$(cat "$CRED_FILE")
	auth_header "$CRED" "$WORK/auth.hdr" || { CRED="" && return 1; }
}

# enroll: trade LABWARDEN_TOKEN for this host's credential.
enroll() {
	if [ -z "$LABWARDEN_TOKEN" ]; then
		log error "this host is not enrolled and LABWARDEN_TOKEN is not set; re-run install.sh with an enrollment token from Settings"
		return 1
	fi
	if ! auth_header "$LABWARDEN_TOKEN" "$WORK/enroll.hdr"; then
		log error "LABWARDEN_TOKEN is not a valid enrollment token"
		return 1
	fi
	# The dashboard hands out a credential only once: make sure it can be kept.
	mkdir -p "$LABWARDEN_STATE" && chmod 700 "$LABWARDEN_STATE" && (umask 077 && : >"$CRED_FILE.tmp") ||
		{ log error "cannot write the credential to $LABWARDEN_STATE; not enrolling" && return 1; }
	printf '{"host":%s}' "$(json_str "$LABWARDEN_HOST")" >"$WORK/enroll.json"
	: >"$WORK/enrolled.json"
	_code=$(dashboard_curl -sS --max-time 60 -H "@$WORK/enroll.hdr" -H "Content-Type: application/json" \
		-H "User-Agent: labwarden-agent/${AGENT_VERSION}" --data-binary "@$WORK/enroll.json" \
		-o "$WORK/enrolled.json" -w '%{http_code}' "${LABWARDEN_URL}/api/v1/ingest/enroll")
	case "$_code" in
	201) ;;
	401) log error "enrollment refused: the token is unknown, revoked, expired or used up; create a new one in Settings and re-run install.sh" && return 1 ;;
	409) log error "$LABWARDEN_HOST is already enrolled; reset its agent credential on the host's page in the dashboard" && return 1 ;;
	*) log error "enrollment failed (HTTP ${_code:-none}); will try again on the next run" && return 1 ;;
	esac
	_cred=$(sed -n 's/.*"credential":"\([A-Za-z0-9_]*\)".*/\1/p' "$WORK/enrolled.json")
	auth_header "$_cred" "$WORK/auth.hdr" || { log error "enrollment answer carried no credential" && return 1; }
	mkdir -p "$LABWARDEN_STATE" && chmod 700 "$LABWARDEN_STATE"
	(umask 077 && printf '%s' "$_cred" >"$CRED_FILE.tmp" && printf '%s' "$LABWARDEN_HOST" >"$CRED_FILE.host") &&
		mv "$CRED_FILE.tmp" "$CRED_FILE" || { log error "could not store the credential in $CRED_FILE" && return 1; }
	CRED=$_cred
	log info "enrolled $LABWARDEN_HOST with the dashboard"
}

os_release() { # os_release <key>: its value in /etc/os-release, unquoted
	sed -n "s/^$1=//p" /etc/os-release | head -n1 | sed 's/^["'"'"']//; s/["'"'"']$//'
}

# host_os: the system of the machine, or nothing when it is not known. In the
# agent image /etc/os-release describes the image, so Docker is asked instead.
host_os() {
	if [ -n "$LABWARDEN_IN_CONTAINER" ]; then
		docker_api /info --max-time 30 2>/dev/null | jq -r '.OperatingSystem // "" | select(. != "<unknown>")' 2>/dev/null
		return 0
	fi
	# Read, never sourced: os-release is data, not a script.
	if [ -r /etc/os-release ]; then
		_os=$(os_release PRETTY_NAME)
		printf '%s' "${_os:-$(os_release NAME)}"
	else
		uname -s
	fi
}

# host_ip: the address of the machine, or nothing when it is not known. The
# container's own address leads nowhere, and Docker does not tell the host's.
host_ip() {
	if [ -n "$LABWARDEN_IP" ]; then
		printf '%s' "$LABWARDEN_IP"
		return
	fi
	[ -z "$LABWARDEN_IN_CONTAINER" ] || return 0
	(hostname -I 2>/dev/null || ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1) | awk '{print $1; exit}'
}

# host_repos: a JSON object with every installed OS package and the version the
# package manager would install now, read from the lists already on this
# machine (nothing is downloaded or refreshed, and nothing is written outside
# $WORK). The dashboard uses it to advise only what this host can install.
# Fails when there is no answer: no known package manager, or no lists.
host_repos() {
	mkdir -p "$WORK/repos" || return 1
	_run=""
	command -v timeout >/dev/null 2>&1 && _run="timeout 120"
	if command -v apt-cache >/dev/null 2>&1; then
		_age=$(newest_age /var/lib/apt/lists/*Release /var/lib/apt/periodic/update-success-stamp) || return 1
		dpkg-query -W -f '${db:Status-Status} ${db:Status-Want} ${Package}\n' | awk '$1 == "installed"' >"$WORK/repos/dpkg" || return 1
		_apt="$_run apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= policy"
		{
			awk '$2 == "hold" { print "hold " $3 }' "$WORK/repos/dpkg"
			echo "== sources"
			LC_ALL=C TMPDIR=$WORK $_apt || exit 1
			echo "== packages"
			awk '{ print $3 }' "$WORK/repos/dpkg" | sort -u | LC_ALL=C TMPDIR=$WORK xargs $_apt || exit 1
		} >"$WORK/repos/raw" 2>/dev/null || return 1
		apt_packages <"$WORK/repos/raw" >"$WORK/repos/new" || return 1
		awk -F'\t' '$3 != "" { print $1 }' "$WORK/repos/new" >"$WORK/repos/names"
		: >"$WORK/repos/show"
		if [ -s "$WORK/repos/names" ]; then
			# Without an answer the dashboard only calls some fixes not confirmed.
			LC_ALL=C TMPDIR=$WORK xargs $_run apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= \
				show --no-all-versions <"$WORK/repos/names" >"$WORK/repos/show" 2>/dev/null || true
		fi
		apt_sources "$WORK/repos/show" "$WORK/repos/new" >"$WORK/repos/tsv"
	elif command -v dnf >/dev/null 2>&1; then
		# dnf stamps the primary file of a repository at every refresh. It
		# wants to write to its cache and log: give it links in $WORK.
		if [ -d /var/cache/libdnf5 ]; then _c=/var/cache/libdnf5 _o=system_cachedir; else _c=/var/cache/dnf _o=cachedir; fi
		_age=$(newest_age "$_c"/*/repodata/*primary.xml*) || return 1
		cp -Rs "$_c" "$WORK/repos/cache" 2>/dev/null || return 1
		_nl='
'
		$_run dnf -C -q "--setopt=$_o=$WORK/repos/cache" "--setopt=logdir=$WORK/repos" repoquery --upgrades --latest-limit=1 \
			--qf "%{name}|%{epoch}:%{version}-%{release}|%{sourcerpm}$_nl" >"$WORK/repos/new" 2>/dev/null </dev/null || return 1
		_vendor=$(rpm -qf --qf '%{VENDOR}\n' /etc/os-release 2>/dev/null | head -n1)
		rpm -qa --qf '%{NAME}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}|%{VENDOR}\n' >"$WORK/repos/rpm" || return 1
		awk -F'|' -v OFS='\t' -v vendor="$_vendor" '
			FILENAME == ARGV[1] {
				if (NF != 3) next
				new[$1] = $2
				# name-version-release.src.rpm, without an epoch
				if (sub(/\.(no)?src\.rpm$/, "", $3) && match($3, /-[^-]+-[^-]+$/)) src[$1] = substr($3, RSTART + 1)
				next
			}
			$1 != "gpg-pubkey" { print $1, $2, new[$1], ($3 == vendor || $3 == "(none)" ? "" : $3), "", src[$1] }
		' "$WORK/repos/new" "$WORK/repos/rpm" >"$WORK/repos/tsv"
	elif command -v apk >/dev/null 2>&1; then
		_age=$(newest_age /var/cache/apk/APKINDEX.*) || return 1
		$_run apk --no-network version -v >"$WORK/repos/raw" 2>/dev/null || return 1
		awk -v OFS='\t' 'match($1, /-[0-9][^-]*-r[0-9]+$/) {
			print substr($1, 1, RSTART - 1), substr($1, RSTART + 1), ($2 == "<" ? $3 : ""), "", ""
		}' "$WORK/repos/raw" >"$WORK/repos/tsv"
	else
		return 1
	fi
	[ -s "$WORK/repos/tsv" ] || return 1
	repos_json "$_age" <"$WORK/repos/tsv"
}

# newest_age <file...>: seconds since the newest of them changed.
newest_age() {
	_t=$(stat -c %Y "$@" 2>/dev/null | sort -n | tail -n1)
	[ -n "$_t" ] || return 1
	_t=$(($(date +%s) - _t))
	[ "$_t" -ge 0 ] || _t=0
	echo "$_t"
}

# apt_packages: turn holds and "apt-cache policy" output into lines of
# "name <tab> installed <tab> newer candidate <tab> publisher <tab> held". The
# publisher is empty for the distribution's own builds: those from wherever
# base-files comes from, and anything that calls itself Debian or Ubuntu.
apt_packages() {
	awk -v OFS='\t' '
		function origin_of(v,   n, i, list, o, first) {
			n = split(from[v], list, "\n")
			first = ""
			for (i = 1; i <= n; i++) {
				o = org[list[i]]
				if (o == "") continue
				if (tolower(o) ~ /^(debian|ubuntu)/) return o
				if (first == "") first = o
			}
			return first
		}
		function flush(   o) {
			if (name != "" && inst != "" && inst != "(none)") {
				o = origin_of(inst)
				if (o == "" && cand != inst) o = origin_of(cand)
				if (name == "base-files") distro = o
				names[++count] = name; ver[count] = inst; new[count] = (cand == inst || cand == "(none)" ? "" : cand); pub[count] = o
			}
			name = inst = cand = at = ""
			split("", from)
		}
		/^hold / { hold[$2] = 1; next }
		$0 == "== sources" { part = 1; next }
		$0 == "== packages" { part = 2; next }
		part == 1 && /^ *-?[0-9]+ / { src = $0; sub(/^ *-?[0-9]+ /, "", src); next }
		part == 1 && /^ +release / {
			o = $0; sub(/^ +release /, "", o); o = "," o
			if (match(o, /,o=[^,]*/)) org[src] = substr(o, RSTART + 3, RLENGTH - 3)
			next
		}
		part == 1 && /^ +origin / { if (org[src] == "") org[src] = $2; next }
		part == 2 && /^[^ ].*:$/ { flush(); name = substr($0, 1, length($0) - 1); next }
		part == 2 && /^  Installed: / { inst = $2; next }
		part == 2 && /^  Candidate: / { cand = $2; next }
		part == 2 && /^ \*\*\* / { at = $2; next }
		part == 2 && /^     [^ ]/ { at = $1; next }
		part == 2 && /^        +-?[0-9]+ / { src = $0; sub(/^ *-?[0-9]+ /, "", src); from[at] = from[at] src "\n" }
		END {
			flush()
			for (i = 1; i <= count; i++) {
				o = pub[i]
				if (o == distro || tolower(o) ~ /^(debian|ubuntu)/) o = ""
				print names[i], ver[i], new[i], o, (names[i] in hold ? "held" : "")
			}
		}'
}

# apt_sources <apt-cache-show-output> <lines of apt_packages>: those lines, with
# the version of the source package each candidate was built from. Fixes are
# published for source versions, and a library can have a number of its own.
apt_sources() {
	awk -F'\t' -v OFS='\t' '
		function flush() { if (name != "") src[name, ver] = (from != "" ? from : ver); name = ver = from = "" }
		FILENAME == ARGV[1] {
			if ($0 ~ /^Package: /) { flush(); name = substr($0, 10) }
			else if ($0 ~ /^Version: /) ver = substr($0, 10)
			else if ($0 ~ /^Source: .*\(.*\)/) { from = $0; sub(/^[^(]*\(/, "", from); sub(/\).*/, "", from) }
			next
		}
		FNR == 1 { flush() }
		{ print $1, $2, $3, $4, $5, ($3 != "" ? src[$1, $3] : "") }
	' "$1" "$2"
}

# repos_json <age-of-the-lists>: those lines as JSON, without empty fields.
repos_json() {
	tr -d '\000-\010\013-\037\177' | LC_ALL=C awk -F'\t' -v age="$1" '
		function str(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); return "\"" s "\"" }
		BEGIN { printf "{\"age\":%d,\"packages\":[", age }
		{
			printf "%s{\"name\":%s,\"version\":%s", (NR > 1 ? "," : ""), str($1), str($2)
			if ($3 != "") printf ",\"candidate\":%s", str($3)
			if ($4 != "") printf ",\"origin\":%s", str($4)
			if ($5 != "") printf ",\"held\":true"
			if ($6 != "") printf ",\"source\":%s", str($6)
			printf "}"
		}
		END { printf "]}" }'
}

# run_status <started|ok|error> <message> [targets-json-array] [images-json-array] [repos-json-object]
run_status() {
	_imgs="" _repos=""
	[ -n "${4:-}" ] && _imgs=",\"images\":$4"
	[ -n "${5:-}" ] && _repos=",\"repos\":$5"
	printf '{"host":%s,"kind":%s,"group":%s,"os":%s,"arch":%s,"ip":%s,"agent_version":%s,"interval":%s,"run_id":%s,"status":%s,"message":%s,"targets":%s%s%s}' \
		"$(json_str "$LABWARDEN_HOST")" "$(json_str "$KIND")" "$(json_str "$LABWARDEN_GROUP")" "$(json_str "$HOST_OS")" \
		"$(json_str "$(uname -m)")" "$(json_str "$HOST_IP")" "$(json_str "$AGENT_VERSION")" "$LABWARDEN_INTERVAL" \
		"$(json_str "$RUN_ID")" "$(json_str "$1")" "$(json_str "$2")" "${3:-[]}" "$_imgs" "$_repos" >"$WORK/run.json"
	_code=$(api /api/v1/ingest/run application/json "$WORK/run.json" -o /dev/null -w '%{http_code}') && return 0
	# A dashboard older than this agent refuses the fields it does not know.
	if [ "$_code" = 400 ] && [ -n "$_repos" ]; then
		log warn "the dashboard does not accept the package versions this host can install (upgrade it); reporting the run without them"
		run_status "$1" "$2" "${3:-[]}" "${4:-}"
		return
	fi
	if [ "$_code" = 400 ] && [ -n "$_imgs" ]; then
		log warn "the dashboard does not accept the container list yet (upgrade it); reporting the run without it"
		run_status "$1" "$2" "${3:-[]}"
		return
	fi
	return 1
}

docker_enabled() {
	case "$LABWARDEN_SCAN_DOCKER" in
	true) return 0 ;;
	false) return 1 ;;
	esac
	[ -n "$LABWARDEN_DOCKER_URL" ] || [ -S "$LABWARDEN_DOCKER_SOCK" ]
}

docker_api() { # docker_api <path> [curl args]: Docker Engine API over the socket or the proxy
	_p=$1
	shift
	if [ -n "$LABWARDEN_DOCKER_URL" ]; then
		curl -fsS --proto =http "$@" "http://${LABWARDEN_DOCKER_URL#tcp://}$_p"
	else
		curl -fsS --unix-socket "$LABWARDEN_DOCKER_SOCK" "$@" "http://localhost$_p"
	fi
}

# One line per distinct running image: "<image-id> <container-id> <name>". The
# name is the image the container was started from, so it stays stable when a
# tag moves.
docker_images() {
	if command -v jq >/dev/null 2>&1; then
		_filter=""
		[ -n "$LABWARDEN_DOCKER_LABEL" ] && _filter="?filters=$(urlenc "{\"label\":[$(json_str "$LABWARDEN_DOCKER_LABEL")]}")"
		docker_api "/containers/json$_filter" | jq -r '.[].Id' | while read -r _c; do
			docker_api "/containers/$_c/json" | jq -r '.Image + " " + .Id + " " + .Config.Image'
		done
	elif command -v docker >/dev/null 2>&1; then
		if [ -n "$LABWARDEN_DOCKER_LABEL" ]; then
			docker ps -q --filter "label=$LABWARDEN_DOCKER_LABEL"
		else
			docker ps -q
		fi | while read -r _c; do
			docker inspect --format '{{.Image}} {{.Id}} {{.Config.Image}}' "$_c" </dev/null
		done
	else
		event error "docker scanning needs jq or the docker CLI"
		return 1
	fi | sort -u -k1,1
}

# docker_inventory: a JSON array with every running container, the image
# reference it was started from and that image's digests and build time, for
# the Images page. Also records "<image-id> <container-id> <ref>" lines in
# $WORK/images.raw so main() does not inspect every container a second time.
# Fails when any container cannot be listed or inspected: the dashboard
# replaces the host's list with what it gets, so a partial list would drop
# containers that still run. The next run tries again.
docker_inventory() {
	if command -v jq >/dev/null 2>&1; then
		_filter=""
		[ -n "$LABWARDEN_DOCKER_LABEL" ] && _filter="?filters=$(urlenc "{\"label\":[$(json_str "$LABWARDEN_DOCKER_LABEL")]}")"
		docker_api "/containers/json$_filter" >"$WORK/ps.json" || return 1
		jq -r '.[].Id' "$WORK/ps.json" >"$WORK/ps.txt" || return 1
		: >"$WORK/images.raw"
		mkdir -p "$WORK/img"
		# A redirected loop, not a pipe, so return leaves the function.
		while read -r _c; do
			# Config.Image from the inspect, not the list: the list shows an
			# image ID once the tag has moved on to a newer image.
			docker_api "/containers/$_c/json" >"$WORK/ci.json" 2>/dev/null || return 1
			_line=$(jq -r '[.Image, .Id, .Config.Image] | join(" ")' "$WORK/ci.json") || return 1
			printf '%s\n' "$_line" >>"$WORK/images.raw"
			_id=${_line%% *}
			_ikey=${_id#sha256:}
			case "$_ikey" in "" | *[!a-zA-Z0-9._-]*) _ijson="$WORK/ii.json"; _cached=0 ;; *) _ijson="$WORK/img/$_ikey.json"; _cached=1 ;; esac
			# A removed image still runs: list the container without digests.
			if [ "$_cached" -eq 0 ] || [ ! -f "$_ijson" ]; then
				docker_api "/images/$_id/json" >"$_ijson" 2>/dev/null || echo '{}' >"$_ijson"
			fi
			jq -c --slurpfile i "$_ijson" '{container: .Name, ref: .Config.Image, image_id: .Image,
				repo_digests: ($i[0].RepoDigests // []), created: ($i[0].Created // "")}' "$WORK/ci.json" || return 1
		done <"$WORK/ps.txt" >"$WORK/inventory.ndjson"
		jq -s -c . "$WORK/inventory.ndjson"
	elif command -v docker >/dev/null 2>&1; then
		if [ -n "$LABWARDEN_DOCKER_LABEL" ]; then
			docker ps -q --filter "label=$LABWARDEN_DOCKER_LABEL" >"$WORK/ps.txt" </dev/null || return 1
		else
			docker ps -q >"$WORK/ps.txt" </dev/null || return 1
		fi
		: >"$WORK/images.raw"
		_inv="["
		_sep=""
		while read -r _c; do
			_meta=$(docker inspect --format '"container":{{json .Name}},"ref":{{json .Config.Image}},"image_id":{{json .Image}}' "$_c" </dev/null 2>/dev/null) || return 1
			_id=${_meta##*\"image_id\":\"}
			_id=${_id%%\"*}
			_ref=${_meta#*\"ref\":\"}
			_ref=${_ref%%\"*}
			printf '%s %s %s\n' "$_id" "$_c" "$_ref" >>"$WORK/images.raw"
			_img=$(docker image inspect --format '"repo_digests":{{json .RepoDigests}},"created":{{json .Created}}' "$_id" </dev/null 2>/dev/null) ||
				_img='"repo_digests":[],"created":""'
			_inv="$_inv$_sep{$_meta,$_img}"
			_sep=,
		done <"$WORK/ps.txt"
		printf '%s]' "$_inv"
	else
		return 1
	fi
}

image_id_of() { # image_id_of <name>: current image ID behind a tag
	if command -v jq >/dev/null 2>&1; then
		docker_api "/images/$1/json" 2>/dev/null | jq -r '.Id'
	else
		docker image inspect --format '{{.Id}}' "$1" </dev/null 2>/dev/null
	fi
}

save_image() { # save_image <image-id> <file>
	if command -v jq >/dev/null 2>&1; then
		docker_api "/images/$1/get" -o "$2"
	else
		docker save -o "$2" "$1" </dev/null
	fi
}

# export_container <container-id> <dir>: unpack its filesystem. Fails when the
# export or tar fails (sh has no pipefail, so the export goes to a file first,
# removed right after unpacking); why is in $WORK/export.err.
export_container() {
	mkdir -p "$2"
	: >"$WORK/export.err"
	if command -v jq >/dev/null 2>&1; then
		docker_api "/containers/$1/export" -o "$WORK/export.tar" 2>"$WORK/export.err"
	else
		docker export -o "$WORK/export.tar" "$1" </dev/null 2>"$WORK/export.err"
	fi || {
		rm -f "$WORK/export.tar"
		return 1
	}
	tar -xof "$WORK/export.tar" -C "$2" 2>"$WORK/tar.err"
	_rc=$?
	rm -f "$WORK/export.tar"
	if [ "$_rc" -ne 0 ]; then
		{ printf 'tar exit %s: ' "$_rc" && tail -n 3 "$WORK/tar.err"; } >"$WORK/export.err"
		return 1
	fi
	# Busybox tar keeps setuid bits even with --no-same-permissions; nobody
	# needs them in a tree that is only cataloged.
	find "$2" -type f \( -perm -4000 -o -perm -2000 \) -exec chmod ug-s {} + 2>/dev/null
	[ -d "$2/etc" ] || [ -d "$2/usr" ] || {
		echo "no etc or usr in the export" >"$WORK/export.err"
		return 1
	}
}

# scan_image <image-id> <container-id> <name>. In order of preference:
#  1. by tag, when it still points at the running image;
#  2. an export of the image, when the tag moved but the image still exists;
#  3. the container's filesystem, when the image itself is gone (rebuilt and
#     removed while the container kept running).
scan_image() {
	if [ "$(image_id_of "$3")" = "$1" ]; then
		scan "docker:$3" "$3"
		return
	fi
	if save_image "$1" "$WORK/image.tar" 2>/dev/null; then
		log info "$3 no longer points at the running image; scanning an export of ${1#sha256:}"
		scan "docker-archive:$WORK/image.tar" "$3"
		_rc=$?
		rm -f "$WORK/image.tar"
		return $_rc
	fi
	rm -f "$WORK/image.tar"
	log info "image of $3 was removed while its container runs; scanning the container filesystem"
	if ! export_container "$2" "$WORK/rootfs"; then
		_why=$(printable "$WORK/export.err")
		event error "could not export container ${2%"${2#????????????}"} ($3)${_why:+: $_why}"
		rm -rf "$WORK/rootfs"
		return 1
	fi
	_ex=$LABWARDEN_EXCLUDES
	LABWARDEN_EXCLUDES=""
	scan "dir:$WORK/rootfs" "$3"
	_rc=$?
	LABWARDEN_EXCLUDES=$_ex
	rm -rf "$WORK/rootfs"
	return $_rc
}

query_for() { # query_for <target-name> <duration-ms>
	printf 'host=%s&kind=%s&group=%s&os=%s&arch=%s&ip=%s&agent_version=%s&interval=%s&run_id=%s&target=%s&duration_ms=%s' \
		"$(urlenc "$LABWARDEN_HOST")" "$KIND" "$(urlenc "$LABWARDEN_GROUP")" "$(urlenc "$HOST_OS")" "$(uname -m)" \
		"$(urlenc "$HOST_IP")" "$AGENT_VERSION" "$LABWARDEN_INTERVAL" "$RUN_ID" "$(urlenc "$1")" "$2"
}

# upload <gz-file> <query>: the server answers 202 and matches it in
# the background. Returns 2 when the server rejects the upload itself (bad, too
# large, or for another host), which no retry can fix; 1 for anything worth
# retrying later.
upload() {
	: >"$WORK/resp.json" # curl -f writes no body on an error; never report the last success
	_code=$(api "/api/v1/ingest/sbom?$2" application/json "$1" -H "Content-Encoding: gzip" \
		-o "$WORK/resp.json" -w '%{http_code}') && return 0
	case "$_code" in 400 | 403 | 413 | 415 | 422) return 2 ;; esac
	return 1
}

rejected() { # rejected <what>: why the server refused the last upload
	_body=$(printable "$WORK/resp.json")
	printf 'rejected %s (HTTP %s%s)' "$1" "$_code" "${_body:+: $_body}"
}

# Re-send SBOMs that failed to upload on an earlier run.
flush_spool() {
	[ -d "$LABWARDEN_SPOOL" ] || return 0
	for f in "$LABWARDEN_SPOOL"/*.sbom.gz; do
		[ -f "$f" ] || continue
		_base=${f%.sbom.gz}
		if upload "$f" "$(cat "$_base.query")" 2>/dev/null; then
			rm -f "$f" "$_base.query"
			event info "uploaded spooled SBOM $(basename "$f")"
		elif [ $? -eq 2 ]; then
			rm -f "$f" "$_base.query" # would block every newer spooled upload forever
			event error "dashboard $(rejected "spooled SBOM $(basename "$f")"); dropped it"
		else
			log warn "dashboard unreachable or busy; keeping spooled uploads"
			return 0
		fi
	done
}

spool() { # spool <gz-file> <query>
	mkdir -p "$LABWARDEN_SPOOL" && chmod 700 "$LABWARDEN_SPOOL"
	_name="$LABWARDEN_SPOOL/$(date +%s)-$$-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
	cp "$1" "$_name.sbom.gz" && printf '%s' "$2" >"$_name.query"
	# keep the spool bounded
	ls -1t "$LABWARDEN_SPOOL"/*.gz 2>/dev/null | tail -n +21 | while read -r old; do rm -f "$old" "${old%.*.gz}.query"; done
}

# lower_cmd: the command prefix that runs a scan at low CPU and I/O priority,
# unless whoever started the agent already lowered it (the systemd unit sets
# Nice=10 and the idle I/O class). Priority only ranks processes within one
# cgroup: it matters for the cron agent, while a Docker agent yields to other
# containers through its cpu_shares (see the Compose snippet).
lower_cmd() {
	[ "$(nice 2>/dev/null)" = 0 ] || return 0
	printf 'nice -n 10'
	ionice -c 3 true 2>/dev/null && printf ' ionice -c 3'
	return 0
}

# scan <syft-source> <target-name>
scan() {
	_src=$1 _name=$2
	log info "cataloging $_name"
	_start=$(date +%s)
	set -f # keep exclude globs literal
	_excl=""
	case "$_src" in dir:*) for e in $LABWARDEN_EXCLUDES; do _excl="$_excl --exclude $e"; done ;; esac
	# shellcheck disable=SC2086
	if ! GOGC=$SYFT_GOGC $LOWER "$SYFT" scan "$_src" -o syft-json -q $_excl >"$WORK/sbom.json" 2>"$WORK/syft.err"; then
		set +f
		event error "syft failed on $_name: $(tail -c 800 "$WORK/syft.err")"
		return 1
	fi
	set +f
	_dur=$((($(date +%s) - _start) * 1000))
	gzip -c "$WORK/sbom.json" >"$WORK/sbom.json.gz"
	_q=$(query_for "$_name" "$_dur")
	if upload "$WORK/sbom.json.gz" "$_q" 2>"$WORK/curl.err"; then
		log info "uploaded $_name: $(printable "$WORK/resp.json")"
	elif [ $? -eq 2 ]; then
		event error "dashboard $(rejected "the SBOM of $_name")"
		return 1
	else
		spool "$WORK/sbom.json.gz" "$_q"
		log error "upload of $_name failed ($(printable "$WORK/curl.err")); SBOM spooled for the next run"
		return 1
	fi
}

main() {
	(umask 077 && mkdir -p "$LABWARDEN_STATE") || { log error "cannot create $LABWARDEN_STATE" && exit 1; }
	if [ -n "$LABWARDEN_DOCKER_URL" ] && ! docker_url_ok "$LABWARDEN_DOCKER_URL"; then
		log error "LABWARDEN_DOCKER_URL must look like tcp://socket-proxy:2375" && exit 1
	fi
	if [ -n "$LABWARDEN_CA_FILE" ] && [ ! -r "$LABWARDEN_CA_FILE" ]; then
		log error "LABWARDEN_CA_FILE $LABWARDEN_CA_FILE is not readable" && exit 1
	fi
	if ! mkdir "$LOCK" 2>/dev/null; then
		# A run killed without its trap (SIGKILL, power loss, a stopped
		# container) leaves the lock behind; take it over if its owner is gone.
		_pid=$(cat "$LOCK/pid" 2>/dev/null)
		# Our own pid in there is a leftover too: a restarted container
		# often gets the same pid as the run that was killed.
		if [ -n "$_pid" ] && [ "$_pid" != "$$" ] && kill -0 "$_pid" 2>/dev/null &&
			{ [ ! -r "/proc/$_pid/cmdline" ] || grep -q labwarden-agent "/proc/$_pid/cmdline"; }; then
			log warn "another labwarden-agent run is in progress; exiting"
			exit 0
		fi
		log warn "removing stale lock left by pid ${_pid:-unknown}"
		rm -rf "$LOCK"
		mkdir "$LOCK" 2>/dev/null || { log warn "another labwarden-agent run took the lock; exiting"; exit 0; }
	fi
	printf '%s\n' "$$" >"$LOCK/pid"
	trap 'rm -rf "$WORK" "$LOCK"' EXIT INT TERM

	KIND=${LABWARDEN_KIND:-}
	if [ -z "$KIND" ]; then
		if docker_enabled; then KIND=docker; else KIND=vm; fi
	fi
	HOST_OS=$(host_os)
	HOST_IP=$(host_ip)
	if [ -n "$LABWARDEN_IN_CONTAINER" ] && [ -z "$HOST_OS" ]; then
		log warn "Docker did not say which system this host runs; if the agent uses a socket proxy, set INFO: \"1\" on the proxy"
	fi
	if plain_http_remote "$LABWARDEN_URL"; then
		log warn "$LABWARDEN_URL is plain http: the host credential and the SBOMs cross the network unencrypted; serve the dashboard over https"
	fi
	load_credential || enroll || log warn "not enrolled with the dashboard; SBOMs will be spooled"

	if ! command -v "$SYFT" >/dev/null 2>&1; then
		log error "syft not found (SYFT=$SYFT)"
		run_status error "syft is not installed on this host; re-run install.sh" 2>/dev/null
		exit 1
	fi

	LOWER=$(lower_cmd)
	_t0=$(date +%s)
	_started="scan run started (agent $AGENT_VERSION, $($SYFT version 2>/dev/null | awk '/^Version:/{print "syft " $2}'))"
	run_status started "$_started"
	# A credential that was reset, or a dashboard rebuilt from scratch: enroll again, once.
	if [ "$_code" = 401 ] && [ -n "$CRED" ]; then
		log warn "the dashboard no longer accepts this host's credential; enrolling again"
		rm -f "$CRED_FILE" "$CRED_FILE.host" "$WORK/auth.hdr"
		CRED=""
		enroll && run_status started "$_started"
	fi
	[ "$_code" = 202 ] || log warn "dashboard at $LABWARDEN_URL did not accept the run (HTTP ${_code:-none}); SBOMs will be spooled"
	flush_spool

	failed=0
	scanned=0
	targets=""
	add_target() { targets="$targets$(json_str "$1"),"; }

	for p in $LABWARDEN_SCAN_PATHS; do
		add_target "$p"
		if scan "dir:$p" "$p"; then scanned=$((scanned + 1)); else failed=$((failed + 1)); fi
	done

	images=""
	if docker_enabled; then
		if docker_inventory >"$WORK/inventory.json"; then
			images=$(cat "$WORK/inventory.json")
			sort -u -k1,1 "$WORK/images.raw" >"$WORK/images.txt"
		else
			log warn "could not list the running containers for the Images page"
			if ! docker_images >"$WORK/images.txt"; then
				event error "could not list containers via ${LABWARDEN_DOCKER_URL:-$LABWARDEN_DOCKER_SOCK}"
				failed=$((failed + 1))
				: >"$WORK/images.txt"
			fi
		fi
		while read -r id cid name; do
			[ -n "$id" ] || continue
			case "$name" in "" | sha256:*) name=$(printf '%.12s' "${id#sha256:}") ;; esac
			add_target "$name"
			if scan_image "$id" "$cid" "$name"; then scanned=$((scanned + 1)); else failed=$((failed + 1)); fi
		done <"$WORK/images.txt"
	fi

	# What the package manager offers says nothing about a container's host.
	repos=""
	case " $LABWARDEN_SCAN_PATHS " in *" / "*)
		if [ -z "$LABWARDEN_IN_CONTAINER" ]; then
			# In a subshell: "exit" inside must not end the run.
			if (host_repos) >"$WORK/repos.json" 2>/dev/null; then
				repos=$(cat "$WORK/repos.json")
			else
				log warn "could not read which package versions this host can install; the dashboard shows its package updates as not confirmed"
			fi
			rm -rf "$WORK/repos"
		fi
		;;
	esac

	msg="scanned $scanned target(s) in $(($(date +%s) - _t0))s"
	if [ "$failed" -gt 0 ]; then
		msg="$msg, $failed failed"
		run_status error "$msg" "[${targets%,}]" "$images" "$repos" || log error "could not report run status"
		log error "$msg"
		exit 1
	fi
	run_status ok "$msg" "[${targets%,}]" "$images" "$repos" || log error "could not report run status"
	log info "$msg"
}

main "$@"
