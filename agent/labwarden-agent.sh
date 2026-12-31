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
#   LABWARDEN_SCAN_DOCKER  auto | true | false (default: auto = if a Docker or Podman socket exists)
#   LABWARDEN_DOCKER_SOCK  space-separated Docker or Podman socket paths (default: Docker's,
#                          Podman's and that of every user with a rootless Podman socket)
#   LABWARDEN_DOCKER_URL   tcp://host:port of a read-only Docker socket proxy, used
#                          instead of the socket
#   LABWARDEN_DOCKER_LABEL only scan containers with this label, e.g. labwarden.scan=true
#   LABWARDEN_IP           address shown in the dashboard (default: this machine's; the Docker
#                          agent image cannot see its host's, so it reports none)
#   LABWARDEN_EXCLUDES     space-separated syft --exclude globs for directory scans
#   LABWARDEN_INTERVAL     seconds between runs, reported so the dashboard can flag silent hosts
#   LABWARDEN_STATE        directory for the host credential (default: /var/lib/labwarden)
#   LABWARDEN_SPOOL        directory for SBOMs that failed to upload (default: $LABWARDEN_STATE/spool)
#   LABWARDEN_RESCAN_DAYS  catalog an unchanged container image again after this many
#                          days (default: 7; 0 catalogs every image on every run)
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
LABWARDEN_DOCKER_SOCK=${LABWARDEN_DOCKER_SOCK:-}
LABWARDEN_DOCKER_URL=${LABWARDEN_DOCKER_URL:-}
LABWARDEN_CA_FILE=${LABWARDEN_CA_FILE:-}
LABWARDEN_DOCKER_LABEL=${LABWARDEN_DOCKER_LABEL:-}
LABWARDEN_IP=${LABWARDEN_IP:-}
# Set in the agent image: what this container sees of itself is not the host.
LABWARDEN_IN_CONTAINER=${LABWARDEN_IN_CONTAINER:-}
LABWARDEN_EXCLUDES=${LABWARDEN_EXCLUDES-./proc/** ./sys/** ./dev/** ./run/** ./tmp/** ./var/lib/docker/** ./var/lib/containerd/** ./var/lib/containers/** **/.local/share/containers/** ./var/lib/labwarden/** ./snap/** ./mnt/** ./media/**}
LABWARDEN_INTERVAL=${LABWARDEN_INTERVAL:-21600}
LABWARDEN_STATE=${LABWARDEN_STATE:-/var/lib/labwarden}
LABWARDEN_SPOOL=${LABWARDEN_SPOOL:-$LABWARDEN_STATE/spool}
LABWARDEN_RESCAN_DAYS=${LABWARDEN_RESCAN_DAYS:-7}
CRED_FILE="$LABWARDEN_STATE/credential"
SCANNED="$LABWARDEN_STATE/scanned"
TOOLS="$AGENT_VERSION" # agent and Syft version and file selection, set in main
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

# Users' engines share this many seconds of a run, after root's are done; the
# systemd unit ends a run after two hours.
USER_ENGINES_SEC=3600
# What a user's image may take on disk, once as exported and once as unpacked.
USER_IMAGE_KB=20971520 # 20 GiB
USER_IMAGE_SEC=900     # to export it, and again to scan it
USER_SCAN_KB=4194304   # 4 GiB of memory
# The dashboard takes 1000 containers and 1 MiB per report. Users' engines share
# what root's containers and the package versions leave of it.
REPORT_CONTAINERS=1000
REPORT_BYTES=950000

RUN_ID="$(date +%s)-$$"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/labwarden.XXXXXX") || exit 1
LOCK="$LABWARDEN_STATE/agent.lock"
trap 'rm -rf "$WORK"' EXIT
# A stopped run has to end: a trap that only cleans up would let it go on.
trap 'exit 130' INT
trap 'exit 143' TERM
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
		_os=$(docker_api /info --max-time 30 2>/dev/null | jq -r '.OperatingSystem // "" | select(. != "<unknown>")' 2>/dev/null)
		case "$_os" in
		"" | *[0-9]*) ;;
		*) # Podman names the distribution there and its version only in its own API.
			_ver=$(docker_api /v4.0.0/libpod/info --max-time 30 2>/dev/null | jq -r '.host.distribution.version // ""' 2>/dev/null)
			_os="$_os${_ver:+ $_ver}"
			;;
		esac
		printf '%s' "$_os"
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
	: >"$WORK/run.resp"
	_code=$(api /api/v1/ingest/run application/json "$WORK/run.json" --no-fail -o "$WORK/run.resp" -w '%{http_code}')
	case "$_code" in 2??) return 0 ;; 400) ;; *) return 1 ;; esac
	_why=$(printable "$WORK/run.resp")
	# A dashboard older than this agent refuses the fields it does not know.
	case "$_why" in *"unknown field"*images*)
		if [ -n "$_imgs" ]; then
			log warn "the dashboard does not accept the container list yet (upgrade it); reporting the run without it"
			run_status "$1" "$2" "${3:-[]}"
			return
		fi
		;;
	esac
	if [ -n "$_repos" ]; then
		log warn "the dashboard does not accept the package versions this host can install (upgrade it if it is older than this agent); reporting the run without them: $_why"
		run_status "$1" "$2" "${3:-[]}" "${4:-}"
		return
	fi
	# Not a matter of age: without its list this run must not pass for a good one.
	if [ -n "$_imgs" ] || [ "$1" = ok ]; then
		event error "the dashboard refused the report of this run: $_why"
		run_status error "$2; the dashboard refused the report: $_why"
	fi
	return 1
}

# docker_socks: the sockets to read, one per line. Unless configured: Docker's,
# Podman's (often what docker.sock links to, then listed once) and Podman's of
# every user. A user owns /run/user/<uid>, so only a socket of that same user
# counts there, not a link to someone else's. Podman is only read with jq; what
# is left out for want of it leaves $WORK/no-jq, for want of setpriv $WORK/no-setpriv.
docker_socks() {
	if [ -n "$LABWARDEN_DOCKER_SOCK" ]; then
		printf '%s\n' "$LABWARDEN_DOCKER_SOCK" | tr -s ' ' '\n' | sed '/^$/d'
		return
	fi
	_seen="
"
	for _s in /var/run/docker.sock /run/podman/podman.sock /run/user/*/podman/podman.sock; do
		[ -S "$_s" ] || continue
		case "$_s" in
		/run/user/*)
			_u=${_s#/run/user/}
			[ ! -L "$_s" ] && [ "$(sock_uid "$_s")" = "${_u%%/*}" ] || continue
			;;
		esac
		# With its owner: a user can link to another one's socket, but not have it
		# skipped. Nor by a name that reads like more than one path.
		_real=$(readlink -f "$_s")
		case "$_real" in *[[:space:]]*) continue ;; esac
		_owner=$(path_owner "$_s")
		_real="$_owner:$_real"
		case "$_seen" in *"
$_real
"*) continue ;; esac
		_seen="$_seen$_real
"
		# Switching podman.socket off leaves its file behind. systemd listens on
		# it, so a refused connection (7) is not an engine that is restarting.
		case "$_real" in */podman.sock)
			case "$_owner" in
			"" | 0) _as="" ;;
			*)
				can_be_user || {
					: >"$WORK/no-setpriv"
					continue
				}
				_as="as_user $_owner 20"
				;;
			esac
			_rc=0
			$_as curl -s --unix-socket "$_s" --max-time 10 http://localhost/_ping >/dev/null || _rc=$?
			[ "$_rc" -ne 7 ] || continue
			;;
		esac
		case "$_s" in */podman.sock)
			command -v jq >/dev/null 2>&1 || {
				: >"$WORK/no-jq"
				continue
			}
			;;
		esac
		printf '%s\n' "$_s"
	done
}

# can_be_user: whether as_user works here. BusyBox has a setpriv that cannot.
# An agent that is not root has no rights to give up. One in a container has not
# been given the right to, and only reaches the sockets mounted into it.
can_be_user() {
	[ -n "$LABWARDEN_IN_CONTAINER" ] || [ "$(id -u)" != 0 ] ||
		setpriv --euid=65534 --egid=65534 --clear-groups true 2>/dev/null
}

# as_user <uid> <seconds> <command...>: run it with no more access than that
# user has. Their socket can turn into a link to anything at any moment, which
# would lead root to sockets the user cannot open. The real user stays root:
# the user cannot trace the process or read its environment, which can hold
# tokens, but can stop it, so timeout has to end it from outside.
as_user() {
	_uid=$1 _secs=$2
	shift 2
	case "$_uid" in "" | 0) return 1 ;; esac
	if [ -n "$LABWARDEN_IN_CONTAINER" ] || [ "$(id -u)" != 0 ]; then
		"$@"
		return
	fi
	_name=$(user_name "$_uid")
	_gids=""
	[ -z "$_name" ] || _gids=$(id -G "$_name" 2>/dev/null | tr ' ' ',') # the primary one comes first
	_gids=${_gids:-$_uid}
	timeout -k 5 "$_secs" setpriv --euid="$_uid" --egid="${_gids%%,*}" --groups="$_gids" "$@"
}

user_name() { # user_name <uid>: nothing when it has none
	{ getent passwd "$1" 2>/dev/null || awk -F: -v u="$1" '$3 == u' /etc/passwd; } | head -n1 | cut -d: -f1
}

sock_uid() { # sock_uid <socket>: who owns it
	# shellcheck disable=SC2012 # one path, numeric owner only
	ls -lnL "$1" 2>/dev/null | awk '{print $3}'
}

# path_owner <path>: who decides what is found there: the first user other than
# root (or the agent's own) who owns a directory, a link or the file on the way,
# 65534 (nobody) if everyone can replace it, 0 if it is all root's. Nothing when
# it is not there. The walk stops at that user, who can change all that follows
# at any moment, so the answer does not depend on what is there right now.
path_owner() {
	case "$1" in /*) _rest=$1 ;; *) _rest=$PWD/$1 ;; esac
	_at="" _hops=0 _self=$(id -u)
	while [ -n "$_rest" ]; do
		_part=${_rest%%/*}
		case "$_rest" in */*) _rest=${_rest#*/} ;; *) _rest="" ;; esac
		case "$_part" in
		"" | .) continue ;;
		..)
			_at=${_at%/*}
			continue
			;;
		esac
		# shellcheck disable=SC2012 # one path, mode and numeric owner only
		_ls=$(ls -ldn "$_at/$_part" 2>/dev/null | awk 'NR == 1 { print $1, $3 }')
		case "${_ls#* }" in
		"") return 0 ;;
		esac
		# A user can mount a file system there that reports any owner: below
		# /run/user only the path says whose it is.
		case "$_at:$_part" in
		"/run/user:0" | "/run/user:$_self") ;;
		/run/user:*)
			echo "$_part"
			return 0
			;;
		esac
		case "${_ls#* }" in
		0 | "$_self") ;;
		*)
			echo "${_ls#* }"
			return 0
			;;
		esac
		case "$_ls" in
		l*)
			_hops=$((_hops + 1))
			[ "$_hops" -le 40 ] || return 0
			_to=$(readlink "$_at/$_part")
			case "$_to" in /*) _at="" ;; esac
			_rest=$_to/$_rest
			;;
		d???????w[!tT]*)
			echo 65534
			return 0
			;;
		*) _at=$_at/$_part ;;
		esac
	done
	echo 0
}

docker_enabled() { # once $WORK/engines has the engines this run found
	case "$LABWARDEN_SCAN_DOCKER" in
	true) return 0 ;;
	false) return 1 ;;
	esac
	[ -n "$LABWARDEN_DOCKER_URL" ] && return 0
	grep -qv ' unknown ' "$WORK/engines"
}

# docker_engines: "<label> <trust> <socket>" per engine. Two engines can run
# containers of the same name and hold different images under the same
# reference, so all but the first of root's get a label: the user name for a
# rootless socket, podman or docker for another one of root's. "-" is none. A
# user's gets none either where it stands for the host's only or main engine:
# as the one configured socket, or at Docker's own path.
# trust is "user" when an unprivileged user controls what the socket answers,
# and "unknown" when nobody owns it because it is not there: never read.
docker_engines() {
	if [ -n "$LABWARDEN_DOCKER_URL" ]; then
		echo "- root -"
		return
	fi
	# With container scans off no Podman is woken up; only host_os may ask Docker.
	_socks=""
	[ "$LABWARDEN_SCAN_DOCKER" = false ] || _socks=$(docker_socks)
	_labels=" "
	# shellcheck disable=SC2086 # one socket per word
	_only=$(set -- $LABWARDEN_DOCKER_SOCK && [ $# -eq 1 ] && echo 1)
	for _s in ${_socks:-/var/run/docker.sock}; do
		_u=$(path_owner "$_s")
		case "$_u" in
		"" | 0)
			_trust=root
			[ -n "$_u" ] || _trust=unknown
			case "$_labels" in *" - "*) case "$_s" in *podman*) _l=podman ;; *) _l=docker ;; esac ;; *) _l=- ;; esac
			;;
		*)
			_trust=user
			_l=$(user_name "$_u")
			case "$_l" in "" | -* | *[!A-Za-z0-9._-]*) _l="uid$_u" ;; esac
			case "$_only$_s$_labels" in 1* | "/var/run/docker.sock ") _l=- ;; esac
			;;
		esac
		_n=2 _base=$_l
		while :; do
			case "$_labels" in *" $_l "*) _l="$_base-$_n" _n=$((_n + 1)) ;; *) break ;; esac
		done
		_labels="$_labels$_l "
		printf '%s %s %s\n' "$_l" "$_trust" "$_s"
	done
}

# use_engine <label> <trust> <socket> [seconds]: the one the docker_* functions
# talk to, and how long it may take when it is a user's.
# Syft's docker: source and the docker CLI reach it through DOCKER_HOST.
use_engine() {
	ENGINE_DEADLINE=$(($(date +%s) + ${4:-60}))
	ENGINE_LABEL=${1#-} ENGINE_TRUST=$2 ENGINE_SOCK=$3 ENGINE_UID=""
	[ "$2" != user ] || ENGINE_UID=$(path_owner "$3")
	if [ -n "$LABWARDEN_DOCKER_URL" ]; then DOCKER_HOST=$LABWARDEN_DOCKER_URL; else DOCKER_HOST="unix://$ENGINE_SOCK"; fi
	export DOCKER_HOST
}

engine_time() { # seconds left for a user's engine
	echo $((ENGINE_DEADLINE - $(date +%s)))
}

user_image_kb() { # the same in KiB, less on a disk that would be nearly full then
	df -Pk "$WORK" 2>/dev/null | awk -v kb="$USER_IMAGE_KB" 'NR == 2 && $4 * 0.9 < kb { kb = int($4 * 0.9) } END { print kb }'
}

user_scan_kb() { # the memory Syft may take for a user's image: what leaves the host some
	awk -v kb="$USER_SCAN_KB" '/^MemAvailable:/ && $2 * 0.75 < kb { kb = int($2 * 0.75) } END { print kb }' /proc/meminfo
}

# docker_api <path> [-o <file>] [curl args]: Docker Engine API over the socket or
# the proxy. The shell opens the file: curl may run as a user who cannot.
docker_api() {
	_p=$1 _out=""
	shift
	if [ "${1:-}" = -o ]; then
		_out=$2
		shift 2
	fi
	if [ "$ENGINE_TRUST" = unknown ]; then
		echo "no socket at $ENGINE_SOCK" >&2
		return 7
	fi
	# A user must not be able to hang the run or fill the disk with an endless
	# answer. curl before 8.4 holds an answer without a length to no
	# --max-filesize, so the shell limits the files (in 512-byte blocks).
	_blocks=""
	if [ "$ENGINE_TRUST" = user ]; then
		if ! can_be_user; then
			echo "setpriv of util-linux is not installed; without it the agent does not use a user's socket" >&2
			return 1
		fi
		_time=60 _blocks=8192 # 4 MiB
		case "$_p" in /images/*/get) _time=$USER_IMAGE_SEC _blocks=$(($(user_image_kb) * 2)) ;; esac
		_left=$(engine_time)
		if [ "$_left" -le 0 ]; then
			echo "this user's containers took too long" >&2
			return 28
		fi
		[ "$_left" -ge "$_time" ] || _time=$_left
		set -- --max-time "$_time" "$@"
	fi
	_arc=0
	docker_curl "$@" >"${_out:-$WORK/answer}" || _arc=$?
	# Podman's service exits when idle; a request in that moment gets no answer
	# (52) or a reset (56), and the next one starts it again.
	case $_arc in 52 | 56)
		sleep 1
		if [ "$ENGINE_TRUST" = user ]; then
			_left=$(engine_time)
			[ "$_left" -gt 0 ] || return $_arc
			[ "$_left" -ge "$_time" ] || _time=$_left # docker_curl's limit too
			set -- "$@" --max-time "$_time"
		fi
		_arc=0
		docker_curl "$@" >"${_out:-$WORK/answer}" || _arc=$? # drops what came before the reset
		;;
	esac
	[ -n "$_out" ] || cat "$WORK/answer"
	return $_arc
}

docker_curl() { # docker_curl [curl args]: one request for $_p, files up to $_blocks
	(
		if [ -n "$_blocks" ]; then
			trap '' XFSZ # curl then fails to write instead of being killed
			ulimit -f "$_blocks" || exit 1
		fi
		if [ -n "$LABWARDEN_DOCKER_URL" ]; then
			curl -fsS --globoff --proto =http "$@" "http://${LABWARDEN_DOCKER_URL#tcp://}$_p"
		else
			_as=""
			[ "$ENGINE_TRUST" != user ] || _as="as_user ${ENGINE_UID:-0} $((_time + 10))"
			$_as curl -fsS --globoff --unix-socket "$ENGINE_SOCK" "$@" "http://localhost$_p"
		fi
	)
}

valid_id() { # valid_id <container or image ID without sha256:>: nothing that changes a URL or a path
	case "$1" in "" | *[!A-Za-z0-9]*) return 1 ;; esac
	[ ${#1} -le 64 ]
}

# docker_inventory: a JSON array with every running container of the current
# engine, the image reference it was started from and that image's digests and
# build time, for the Images page. A labelled engine's containers are named
# <label>/<container>. Also records "<image-id> <container-id> <ref>" lines in
# $WORK/images.raw, which main() scans.
# Fails when any container cannot be inspected: the dashboard replaces the
# host's list with what it gets, so a partial list would drop containers that
# still run. images.raw then has the others. The next run tries again.
# One value of the wrong type would make the dashboard refuse the whole report,
# so the jq filters take one document per answer, only strings, and cut them.
docker_inventory() {
	: >"$WORK/images.raw"
	_prefix=${ENGINE_LABEL:+$ENGINE_LABEL/}
	_bad=0
	if command -v jq >/dev/null 2>&1; then
		_filter=""
		[ -n "$LABWARDEN_DOCKER_LABEL" ] && _filter="?filters=$(urlenc "{\"label\":[$(json_str "$LABWARDEN_DOCKER_LABEL")]}")"
		docker_api "/containers/json$_filter" >"$WORK/ps.json" || return 1
		jq -nr 'input | .[].Id' "$WORK/ps.json" >"$WORK/ps.txt" || return 1
		# The dashboard takes 1000 containers per host; one user cannot use them all up.
		if [ "$ENGINE_TRUST" = user ] && [ "$(wc -l <"$WORK/ps.txt")" -gt 200 ]; then
			echo "more than 200 containers" >&2
			return 1
		fi
		rm -rf "$WORK/img" && mkdir -p "$WORK/img"
		while read -r _c; do
			valid_id "$_c" || {
				_bad=1
				continue
			}
			# Config.Image from the inspect, not the list: the list shows an
			# image ID once the tag has moved on to a newer image.
			docker_api "/containers/$_c/json" -o "$WORK/ci.json" 2>"$WORK/ci.err" || {
				grep -q 'error: 404' "$WORK/ci.err" || _bad=1 # 404: it was removed since the list was made
				continue
			}
			# Only printable characters: a line is one record. Cut first: exploding
			# megabytes takes a lot of memory.
			_line=$(jq -nr 'input | [.Image, .Config.Image] | map(. // "" | .[0:4096] | explode | map(select(. > 32 and . < 127)) | .[0:512] | implode) | join(" ")' "$WORK/ci.json") || {
				_bad=1
				continue
			}
			_id=${_line%% *}
			# Podman: the infra container of a pod, or one from a bare directory.
			case "$_id" in "" | sha256:) continue ;; esac
			valid_id "${_id#sha256:}" || {
				_bad=1
				continue
			}
			printf '%s %s %s\n' "$_id" "$_c" "${_line#* }" >>"$WORK/images.raw"
			_ijson="$WORK/img/${_id#sha256:}.json"
			if [ ! -f "$_ijson" ]; then
				# A removed image still runs: list the container without digests.
				docker_api "/images/$_id/json" >"$WORK/ii.json" 2>/dev/null || echo '{}' >"$WORK/ii.json"
				jq -nc 'input | {
					d: [(.RepoDigests? | arrays)[] | strings | .[0:512]][0:64],
					c: ((.Created? | strings) // "" | .[0:64])}' "$WORK/ii.json" >"$_ijson" 2>/dev/null || echo '{"d":[],"c":""}' >"$_ijson"
			fi
			jq -nc --slurpfile i "$_ijson" --arg p "$_prefix" --arg id "$_id" --arg ref "${_line#* }" 'input | {
				container: ($p + ((.Name? | strings) // "" | ltrimstr("/") | split("/") | join("_")) | .[0:256]),
				ref: $ref, image_id: $id, repo_digests: $i[0].d, created: $i[0].c}' "$WORK/ci.json" || _bad=1
		done <"$WORK/ps.txt" >"$WORK/inventory.ndjson"
		jq -s -c . "$WORK/inventory.ndjson" || return 1
	elif [ "$ENGINE_TRUST" = root ] && command -v docker >/dev/null 2>&1; then
		if [ -n "$LABWARDEN_DOCKER_LABEL" ]; then
			docker ps -q --filter "label=$LABWARDEN_DOCKER_LABEL" >"$WORK/ps.txt" </dev/null || return 1
		else
			docker ps -q >"$WORK/ps.txt" </dev/null || return 1
		fi
		_inv="["
		_sep=""
		while read -r _c; do
			_meta=$(docker inspect --format '{{json .Name}},"ref":{{json .Config.Image}},"image_id":{{json .Image}}' "$_c" </dev/null 2>/dev/null) || {
				_bad=1
				continue
			}
			_meta=${_meta#\"}
			_meta="\"container\":\"$_prefix${_meta#/}"
			_id=${_meta##*\"image_id\":\"}
			_id=${_id%%\"*}
			case "$_id" in "" | sha256:) continue ;; esac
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
		if [ "$ENGINE_TRUST" = unknown ]; then echo "no socket at $ENGINE_SOCK"; else echo "jq is not installed"; fi >&2
		return 1
	fi
	[ "$_bad" -eq 0 ] || echo "a container could not be inspected" >&2
	return "$_bad"
}

# image_target <image-id> <ref> [<suffix>]: the name of its scan. The dashboard
# links the container <label>/<name> to "<ref> (<label>)" and cuts names at 512
# bytes; suffix and label must survive that, or a user's scan would pass for
# root's. No image reference starts with "/", but the name of a scanned
# directory does.
image_target() {
	_name=$2 _end="${3:-}${ENGINE_LABEL:+ ($ENGINE_LABEL)}"
	case "$_name" in "" | sha256:* | /*) _name=$(short_id "$1") ;; esac
	[ -z "$_end" ] || _name=$(printf "%.$((512 - ${#_end}))s" "$_name")
	printf '%s%s' "$_name" "$_end"
}

short_id() { printf '%.12s' "${1#sha256:}"; }

# image_targets: the name of each image in $WORK/images.txt, one per line, into
# $WORK/names.txt. When a tag moved and only some of its containers were started
# again, several running images share a reference. The one the tag points to now
# keeps the plain name; the others are "<ref>@<image ID>", or the dashboard
# would show one of them for all. $WORK/images.raw has every reference of an
# image, images.txt only one. The name is empty when the engine does not say
# what the tag points to: a guess could put one image's result under the other.
image_targets() {
	while read -r id cid ref; do
		printf '%s %s\n' "$id" "$(image_target "$id" "$ref")"
	done <"$WORK/images.raw" | sort -u | cut -d' ' -f2- | sort | uniq -d >"$WORK/shared.txt"
	_last="" _tag=""
	sort -k3 "$WORK/images.raw" | while read -r id cid ref; do
		grep -qxF -e "$(image_target "$id" "$ref")" "$WORK/shared.txt" || continue
		[ "$ref" = "$_last" ] || _tag=$(image_id_of "$ref") || _tag="?"
		_last=$ref
		case "$(short_id "$_tag")" in
		"$(short_id "$id")") ;;
		"?") printf '%s \n' "$id" ;;
		*) printf '%s %s\n' "$id" "$(image_target "$id" "$ref" "@$(short_id "$id")")" ;;
		esac
	done >"$WORK/own.txt"
	while read -r id cid ref; do
		if grep -q "^$id " "$WORK/own.txt"; then
			grep "^$id " "$WORK/own.txt" | sort | head -n 1 | cut -d' ' -f2-
		else
			image_target "$id" "$ref" && echo
		fi
	done <"$WORK/images.txt" >"$WORK/names.txt"
}

# image_id_of <name>: the current image ID behind a tag, nothing when there is
# no such image. Fails when the engine does not say.
image_id_of() {
	if command -v jq >/dev/null 2>&1; then
		docker_api "/images/$1/json" >"$WORK/id.json" 2>"$WORK/id.err" || {
			grep -q 'error: 404' "$WORK/id.err"
			return
		}
		jq -nr 'input | .Id // empty' "$WORK/id.json"
	else
		docker image inspect --format '{{.Id}}' "$1" </dev/null 2>"$WORK/id.err" ||
			grep -qi -e 'no such image' -e 'image not known' "$WORK/id.err"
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

# The container images uploaded on earlier runs, one per line:
# "<image-id> <tools>/<engine trust> <epoch> <SHA-256 of the SBOM> <target-name>";
# only the name can hold spaces. The dashboard keeps each SBOM and matches it
# again against every new vulnerability DB, so an image that has not changed is
# not cataloged again until its line is LABWARDEN_RESCAN_DAYS old. That holds
# only while the dashboard has that very SBOM under that name (held_sboms): a
# retired target, a failed match, another image's upload that came later or a
# restored backup all end it. Each run rewrites the file with the images it
# still runs. An SBOM that may not be the image's own is never listed.

# held_sboms: ask which SBOMs the dashboard holds for this host, into
# $WORK/held: "<SHA-256 of the SBOM> <target-name>" lines. Without an answer (a
# dashboard older than this agent does not know the question), every image is
# cataloged.
held_sboms() {
	dashboard_curl -fsS --max-time 60 -H "@$WORK/auth.hdr" -H "User-Agent: labwarden-agent/${AGENT_VERSION}" \
		-o "$WORK/held" "${LABWARDEN_URL}/api/v1/ingest/sboms" 2>/dev/null || rm -f "$WORK/held"
}

# unchanged <image-id> <target-name>: prints "<epoch> <SHA-256>" of the image's
# last upload, if that was recent enough and the dashboard still holds it.
unchanged() {
	# Not a plain number (shell arithmetic would read 08 as bad octal): no cache.
	case "$LABWARDEN_RESCAN_DAYS" in "" | 0* | *[!0-9]*) return 1 ;; esac
	[ -f "$SCANNED" ] && [ -f "$WORK/held" ] || return 1
	_now=$(date +%s)
	# The name goes through the environment: awk -v would read its backslashes.
	_last=$(NAME=$2 awk -v id="$1" -v v="$TOOLS/$ENGINE_TRUST" -v max="$_now" -v min=$((_now - LABWARDEN_RESCAN_DAYS * 86400)) '
		$1 == id && $2 == v && $3 >= min && $3 <= max && substr($0, length($1 $2 $3 $4) + 5) == ENVIRON["NAME"] { last = $3 " " $4 }
		END { print last }' "$SCANNED")
	[ -n "$_last" ] && grep -qxF -e "${_last#* } $2" "$WORK/held" && printf '%s' "$_last"
}

# image_kept <image-id>: a container that outlived its image is scanned from its
# own files, on every run. Not so on a user's engine (see scan_image), so that
# one is not asked.
image_kept() { [ "$ENGINE_TRUST" = user ] || [ -n "$(image_id_of "$1")" ]; }

# keep_scanned <image-id> <target-name> <epoch> <SHA-256>: list the image in this run's file.
keep_scanned() { printf '%s %s %s %s %s\n' "$1" "$TOOLS/$ENGINE_TRUST" "$3" "$4" "$2" >>"$SCANNED.new"; }

# scan_image <image-id> <container-id> <ref> <target-name>. In order of preference:
#  1. by tag, when it still points at the running image;
#  2. an export of the image, when the tag moved but the image still exists;
#  3. the container's filesystem, when the image itself is gone (rebuilt and
#     removed while the container kept running).
# From a user's engine only an export: Syft would hand root's registry
# credentials to an engine that claims it has to pull the image first, and a
# user's file tree is not unpacked as root. Podman keeps the images it runs.
# Sets _own=0 when the SBOM may not be that of this very image.
scan_image() {
	if [ "$ENGINE_TRUST" = user ]; then
		if save_image "$1" "$WORK/image.tar" 2>"$WORK/export.err"; then
			scan "docker-archive:$WORK/image.tar" "$4"
			_rc=$?
		else
			event error "could not export the image of $4: $(printable "$WORK/export.err")"
			_rc=1
		fi
		rm -f "$WORK/image.tar"
		return $_rc
	fi
	if [ "$(image_id_of "$3")" = "$1" ]; then
		scan "docker:$3" "$4" || return
		# Syft looked the tag up again: if it moved in between, this may be
		# the SBOM of another image. The next run then scans an export.
		[ "$(image_id_of "$3")" = "$1" ] || _own=0
		return 0
	fi
	if save_image "$1" "$WORK/image.tar" 2>/dev/null; then
		log info "$3 no longer points at the running image; scanning an export of ${1#sha256:}"
		scan "docker-archive:$WORK/image.tar" "$4"
		_rc=$?
		rm -f "$WORK/image.tar"
		return $_rc
	fi
	rm -f "$WORK/image.tar"
	log info "image of $3 was removed while its container runs; scanning the container filesystem"
	_own=0
	if ! export_container "$2" "$WORK/rootfs"; then
		_why=$(printable "$WORK/export.err")
		event error "could not export container ${2%"${2#????????????}"} ($3)${_why:+: $_why}"
		rm -rf "$WORK/rootfs"
		return 1
	fi
	_ex=$LABWARDEN_EXCLUDES
	LABWARDEN_EXCLUDES=""
	scan "dir:$WORK/rootfs" "$4"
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
			# Once matched, it replaces what the dashboard holds under its
			# name, maybe a newer image's SBOM: catalog every image this run.
			rm -f "$WORK/held"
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

# watch_scan <disk KiB> <memory KiB>: stops the Syft whose pid is in
# $WORK/syft.pid once what it wrote or its memory takes more, and says so in
# $WORK/too-big. A small archive can unpack to any size and list any number of
# packages.
watch_scan() {
	while sleep 1 && kill -0 "$$" 2>/dev/null; do
		_pid=$(cat "$WORK/syft.pid")
		if [ "$(du -sk "$WORK/syft" | awk '{ print $1 }')" -gt "$1" ]; then
			_why="$(($1 / 1024)) MiB of disk space"
		elif [ "$(awk '/^Vm(RSS|Swap):/ { n += $2 } END { print n + 0 }' "/proc/$_pid/status")" -gt "$2" ]; then
			_why="$(($2 / 1024)) MiB of memory"
		else
			continue
		fi
		echo "this user's image needs more than $_why to scan" >"$WORK/too-big"
		kill "$_pid"
		sleep 10
		kill -9 "$_pid"
		return
	done
}

# stop_watch <pid>: ends watch_scan. With KILL, because a TERM that arrives while
# the new shell still has this one's traps is lost, and wait would never return.
stop_watch() {
	kill -9 "$1" 2>/dev/null
	wait "$1" 2>/dev/null
}

# scan <syft-source> <target-name>
scan() {
	_src=$1 _name=$2
	log info "cataloging $_name"
	_start=$(date +%s)
	set -f # keep exclude globs literal
	_excl=""
	# What a user's image holds must not hold up the run either.
	_limit="" _watch=""
	case "$_src" in docker-archive:*)
		if [ "$ENGINE_TRUST" = user ]; then
			_left=$(engine_time)
			[ "$_left" -le "$USER_IMAGE_SEC" ] || _left=$USER_IMAGE_SEC
			[ "$_left" -gt 0 ] || _left=1 # 0 would be no limit
			_limit="timeout -k 10 $_left"
		fi
		;;
	esac
	case "$_src" in dir:*) for e in $LABWARDEN_EXCLUDES; do _excl="$_excl --exclude $e"; done ;; esac
	# In a directory of its own, with the SBOM: a scan that is killed leaves
	# unpacked layers, and watch_scan has to see all that Syft writes.
	mkdir -p "$WORK/syft"
	rm -f "$WORK/too-big" "$WORK/syft.pid"
	if [ -n "$_limit" ]; then
		watch_scan "$(user_image_kb)" "$(user_scan_kb)" >/dev/null 2>&1 &
		_watch=$!
	fi
	_rc=0
	# shellcheck disable=SC2086,SC2016 # $$ is that of the shell that becomes Syft
	GOGC=$SYFT_GOGC TMPDIR="$WORK/syft" $_limit sh -c 'echo $$ >"$0" && exec "$@"' "$WORK/syft.pid" \
		$LOWER "$SYFT" scan "$_src" -o syft-json -q $_excl >"$WORK/syft/sbom.json" 2>"$WORK/syft.err" || _rc=$?
	[ -z "$_watch" ] || stop_watch "$_watch"
	if [ "$_rc" -ne 0 ]; then
		set +f
		rm -rf "$WORK/syft"
		if [ -f "$WORK/too-big" ]; then
			cat "$WORK/too-big" >"$WORK/syft.err"
		elif [ -n "$_limit" ] && [ $(($(date +%s) - _start)) -ge "$_left" ]; then
			echo "this user's image took too long" >>"$WORK/syft.err"
		fi
		event error "syft failed on $_name: $(tail -c 800 "$WORK/syft.err")"
		return 1
	fi
	set +f
	_dur=$((($(date +%s) - _start) * 1000))
	_sha=$(sha256sum <"$WORK/syft/sbom.json" | cut -d' ' -f1) # the name the dashboard keeps it under
	gzip -c "$WORK/syft/sbom.json" >"$WORK/sbom.json.gz"
	rm -rf "$WORK/syft"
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
	trap 'rm -rf "$WORK" "$LOCK"' EXIT

	# Root's engines first: a user's cannot delay them.
	docker_engines | sort -s -k2,2 >"$WORK/engines"
	read -r label trust sock <"$WORK/engines"
	use_engine "$label" "$trust" "$sock" # the first one is asked for the host's system
	KIND=${LABWARDEN_KIND:-}
	if [ -z "$KIND" ]; then
		# Only an engine without a user's name is the host's own: any user can
		# put a socket in their directory.
		KIND=vm
		if docker_enabled && grep -q -e '^- ' -e ' root ' "$WORK/engines"; then KIND=docker; fi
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
	_syft=$($SYFT version 2>/dev/null | awk '/^Version:/{print $2}')
	# One field of a line in $SCANNED: no spaces.
	TOOLS="$AGENT_VERSION/${_syft:-unknown}/$(printf '%s' "$SYFT_FILE_METADATA_SELECTION" | tr -c 'A-Za-z0-9_-' '_')"
	_started="scan run started (agent $AGENT_VERSION, syft ${_syft:-unknown})"
	run_status started "$_started"
	# A credential that was reset, or a dashboard rebuilt from scratch: enroll again, once.
	if [ "$_code" = 401 ] && [ -n "$CRED" ]; then
		log warn "the dashboard no longer accepts this host's credential; enrolling again"
		rm -f "$CRED_FILE" "$CRED_FILE.host" "$WORK/auth.hdr"
		CRED=""
		enroll && run_status started "$_started"
	fi
	[ "$_code" = 202 ] || log warn "dashboard at $LABWARDEN_URL did not accept the run (HTTP ${_code:-none}); SBOMs will be spooled"
	[ "$_code" != 202 ] || held_sboms
	flush_spool

	failed=0
	scanned=0
	skipped=0
	targets=""
	add_target() { targets="$targets$(json_str "$1"),"; }

	for p in $LABWARDEN_SCAN_PATHS; do
		add_target "$p"
		if scan "dir:$p" "$p"; then scanned=$((scanned + 1)); else failed=$((failed + 1)); fi
	done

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

	images=""
	[ ! -f "$WORK/no-setpriv" ] || event warn "this host runs a user's Podman, but setpriv of util-linux is not installed; users' containers are not scanned"
	[ ! -f "$WORK/no-jq" ] || event warn "this host runs Podman, but jq is not installed; Podman's containers are not scanned"
	if docker_enabled; then
		_listed=1 _count=0 _bytes=$(printf '%s' "$repos" | wc -c)
		_users=$(grep -c ' user ' "$WORK/engines") _until=0
		: >"$SCANNED.new"
		while read -r label trust sock <&3; do
			_share=0
			if [ "$trust" = user ]; then
				# Each gets an equal part of what the ones before it left, of the
				# time and of the report.
				[ "$_until" -ne 0 ] || _until=$(($(date +%s) + USER_ENGINES_SEC))
				_share=$(((_until - $(date +%s)) / _users))
				_max_count=$(((REPORT_CONTAINERS - _count) / _users)) _max_bytes=$(((REPORT_BYTES - _bytes) / _users))
				_users=$((_users - 1))
			fi
			use_engine "$label" "$trust" "$sock" "$_share"
			if ! docker_inventory >"$WORK/inventory.json" 2>"$WORK/inventory.err"; then
				# An error run: nothing is retired and the dashboard keeps the last list.
				event error "could not list the containers of ${DOCKER_HOST}: $(printable "$WORK/inventory.err")"
				failed=$((failed + 1))
				_listed=0
				: >"$WORK/inventory.json"
			fi
			# With more than it takes, the dashboard would refuse root's list or the
			# package versions too. images.raw stands for the target names, which
			# the report also holds.
			_n=$(wc -l <"$WORK/images.raw") _b=$(($(wc -c <"$WORK/inventory.json") + $(json_str "$(cat "$WORK/images.raw")" | wc -c)))
			if [ "$trust" = user ] && { [ "$_n" -gt "$_max_count" ] || [ "$_b" -gt "$_max_bytes" ]; }; then
				event error "could not list the containers of ${DOCKER_HOST}: too many or too long for one report"
				failed=$((failed + 1))
				_listed=0
				continue
			fi
			_count=$((_count + _n)) _bytes=$((_bytes + _b))
			_inv=$(sed -e 's/^\[//' -e 's/\]$//' "$WORK/inventory.json")
			[ -z "$_inv" ] || images="$images${images:+,}$_inv"
			sort -u -k1,1 "$WORK/images.raw" >"$WORK/images.txt"
			image_targets
			while read -r id cid ref && IFS= read -r name <&4; do
				if [ -z "$name" ]; then
					event error "could not look up which image $ref points to; the image $(short_id "$id") was not scanned"
					failed=$((failed + 1))
					continue
				fi
				add_target "$name"
				if _last=$(unchanged "$id" "$name") && image_kept "$id"; then
					log info "$name has not changed since its last upload; not cataloged again"
					keep_scanned "$id" "$name" "${_last% *}" "${_last#* }"
					skipped=$((skipped + 1))
					continue
				fi
				if [ "$trust" = user ] && [ "$(engine_time)" -le 0 ]; then
					event error "the containers of ${DOCKER_HOST} took too long; $name and the images after it were not scanned"
					failed=$((failed + 1))
					break
				fi
				_own=1
				if scan_image "$id" "$cid" "$ref" "$name"; then
					[ "$_own" -eq 0 ] || keep_scanned "$id" "$name" "$(date +%s)" "$_sha"
					scanned=$((scanned + 1))
				else
					failed=$((failed + 1))
				fi
			done <"$WORK/images.txt" 4<"$WORK/names.txt"
		done 3<"$WORK/engines"
		mv "$SCANNED.new" "$SCANNED"
		if [ "$_listed" -eq 1 ]; then images="[$images]"; else images=""; fi
	fi

	msg="scanned $scanned target(s) in $(($(date +%s) - _t0))s"
	[ "$skipped" -eq 0 ] || msg="$msg, $skipped unchanged"
	if [ "$failed" -gt 0 ]; then
		msg="$msg, $failed failed"
		run_status error "$msg" "[${targets%,}]" "$images" "$repos" || log error "could not report run status"
		log error "$msg"
		exit 1
	fi
	run_status ok "$msg" "[${targets%,}]" "$images" "$repos" || { log error "the dashboard did not take the report of this run" && exit 1; }
	log info "$msg"
}

main "$@"
