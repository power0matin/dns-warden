#!/usr/bin/env bash
# DNS Warden - DNS resolver benchmark and safe switcher for Ubuntu
# Supported: Ubuntu 20.04+
# Requires: bash, dig (dnsutils), getent; uses less/nano when available.

###############################################################################
# Loader: sudo re-exec support
###############################################################################
case "${1:-}" in
  -h|--help|-V|--version) DNS_WARDEN_LAUNCHED=1 ;;
esac

if [[ -z "${DNS_WARDEN_LAUNCHED:-}" ]]; then
  export DNS_WARDEN_LAUNCHED=1

  _euid="${EUID:-$(id -u)}"
  _script_path="${BASH_SOURCE[0]:-}"

  if [[ -z "${_script_path}" || ! -r "${_script_path}" ]]; then
    _tmp="$(mktemp -t dns-warden.XXXXXX)"
    cat > "${_tmp}"
    chmod 0700 "${_tmp}"

    if [[ "${_euid}" -ne 0 ]]; then
      if command -v sudo >/dev/null 2>&1; then
        exec sudo -E bash "${_tmp}" "$@"
      else
        echo "ERROR: This script must run as root, and 'sudo' is not available." >&2
        exit 1
      fi
    else
      exec bash "${_tmp}" "$@"
    fi
  else
    if [[ "${_euid}" -ne 0 ]]; then
      if command -v sudo >/dev/null 2>&1; then
        exec sudo -E bash "${_script_path}" "$@"
      else
        echo "ERROR: This script must run as root, and 'sudo' is not available." >&2
        exit 1
      fi
    fi
  fi
fi

###############################################################################
# Strict mode
###############################################################################
set -euo pipefail
IFS=$'\n\t'
export LC_ALL=C

VERSION="1.6.0"
SCRIPT_NAME="$(basename "${BASH_SOURCE[0]:-dns-warden.sh}")"
APP_VERSION="${VERSION}"

DNS_COUNT_DEFAULT=1
DNS_TIMEOUT_DEFAULT=1
DNS_COUNT="${DNS_COUNT_DEFAULT}"
DNS_TIMEOUT="${DNS_TIMEOUT_DEFAULT}"
DNS_TEST_DOMAINS=("github.com" "api.github.com" "openai.com" "google.com" "steamcommunity.com")
FLAG_BIND_ONLY=0

SCRIPT_DIR=""
CONFIG_DIR="/etc/dns-warden"
BACKUP_DIR="/var/backups/dns-warden"
REPORT_DIR="/var/log/dns-warden"
LIST_FILE=""

TMP_DIR=""
LAST_RESULTS_FILE=""
LAST_TABLE_FILE=""
LAST_DETAILS_FILE=""

FLAG_TEST_ONLY=0
FLAG_APPLY_DNS=""
FLAG_METHOD=""     # auto|resolved|force
FLAG_YES=0
FLAG_LIST_OVERRIDE=""

###############################################################################
# Colors
###############################################################################
is_tty() { [[ -t 1 ]]; }

c_reset() { is_tty && printf "\033[0m" || true; }
c_dim()   { is_tty && printf "\033[2m" || true; }
c_bold()  { is_tty && printf "\033[1m" || true; }
c_red()   { is_tty && printf "\033[31m" || true; }
c_green() { is_tty && printf "\033[32m" || true; }
c_yellow(){ is_tty && printf "\033[33m" || true; }
c_blue()  { is_tty && printf "\033[34m" || true; }
c_cyan()  { is_tty && printf "\033[36m" || true; }
c_mag()   { is_tty && printf "\033[35m" || true; }

###############################################################################
# Logging
###############################################################################
log_info()  { printf "%s[INFO]%s %s\n"  "$(c_cyan)"  "$(c_reset)" "$*"; }
log_warn()  { printf "%s[WARN]%s %s\n"  "$(c_yellow)" "$(c_reset)" "$*"; }
log_error() { printf "%s[ERR ]%s %s\n"  "$(c_red)"  "$(c_reset)" "$*"; }
die()       { log_error "$*"; exit 1; }

###############################################################################
# Cleanup
###############################################################################
cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT INT TERM

###############################################################################
# Helpers
###############################################################################
have_command() { command -v "$1" >/dev/null 2>&1; }

ensure_dirs() {
  mkdir -p "${CONFIG_DIR}" "${BACKUP_DIR}" "${REPORT_DIR}"
  chmod 0755 "${CONFIG_DIR}" "${BACKUP_DIR}" "${REPORT_DIR}"
}

detect_script_dir() {
  if [[ -n "${BASH_SOURCE[0]:-}" && -r "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  else
    SCRIPT_DIR="$(pwd -P)"
  fi
}

detect_ubuntu_or_exit() {
  [[ -r /etc/os-release ]] || die "Cannot read /etc/os-release. This script requires Ubuntu 20.04+."
  local os_id os_ver
  # source only in a subshell to avoid polluting environment
  # shellcheck source=/dev/null
  mapfile -t _os < <( ( . /etc/os-release >/dev/null 2>&1; printf '%s\n%s\n' "${ID:-}" "${VERSION_ID:-}" ) )
  os_id="${_os[0]:-}"
  os_ver="${_os[1]:-0}"

  if [[ "${os_id}" != "ubuntu" ]]; then
    die "Unsupported OS: ID='${os_id:-unknown}'. This script supports Ubuntu 20.04+ only."
  fi

  local ver="${os_ver}"
  local major="${ver%%.*}"
  if [[ "${major}" =~ ^[0-9]+$ ]]; then
    (( major >= 20 )) || die "Unsupported Ubuntu version: ${ver}. Require Ubuntu 20.04+."
  else
    die "Could not parse Ubuntu version (VERSION_ID='${ver}')."
  fi
}

ensure_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    die "Root is required (this should have been handled by the loader)."
  fi
}

init_tmp() {
  TMP_DIR="$(mktemp -d -t dns-warden-tmp.XXXXXX)"
  chmod 0700 "${TMP_DIR}"
  LAST_RESULTS_FILE="${TMP_DIR}/results.raw"
  LAST_TABLE_FILE="${TMP_DIR}/results.table.txt"
  LAST_DETAILS_FILE="${TMP_DIR}/results.details.txt"
}

trim() {
  local s="${1:-}"
  # avoid useless subshell for empty string
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf "%s" "${s}"
}

is_ipv4() {
  local ip="$1"
  [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local o1 o2 o3 o4
  IFS='.' read -r o1 o2 o3 o4 <<< "${ip}"
  for o in "${o1}" "${o2}" "${o3}" "${o4}"; do
    [[ "${o}" =~ ^[0-9]+$ ]] || return 1
    (( o >= 0 && o <= 255 )) || return 1
  done
  return 0
}

is_ipv6() {
  local ip="$1"
  [[ "${ip}" == *:*:* ]] || return 1
  [[ "${ip}" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
  (( ${#ip} <= 39 )) || return 1
  return 0
}

resolve_prefer_v4_then_v6() {
  local host="$1"
  local ip=""
  if getent ahostsv4 "${host}" >/dev/null 2>&1; then
    ip="$(getent ahostsv4 "${host}" | awk 'NR==1 {print $1}')"
    [[ -n "${ip}" ]] && { printf "4 %s" "${ip}"; return 0; }
  fi
  if getent ahostsv6 "${host}" >/dev/null 2>&1; then
    ip="$(getent ahostsv6 "${host}" | awk 'NR==1 {print $1}')"
    [[ -n "${ip}" ]] && { printf "6 %s" "${ip}"; return 0; }
  fi
  return 1
}

init_list_file() {
  if [[ -n "${FLAG_LIST_OVERRIDE}" ]]; then
    LIST_FILE="${FLAG_LIST_OVERRIDE}"
    return 0
  fi

  if [[ -n "${SCRIPT_DIR}" && -r "${SCRIPT_DIR}/dns-list.txt" ]]; then
    LIST_FILE="${SCRIPT_DIR}/dns-list.txt"
    return 0
  fi

  LIST_FILE="${CONFIG_DIR}/dns-list.txt"
  if [[ ! -f "${LIST_FILE}" ]]; then
    cat > "${LIST_FILE}" <<'EOF'
# dns-warden default list
# One entry per line: IPv4, IPv6, or hostname
# Comments start with '#'

# Cloudflare
1.1.1.1
1.0.0.1
2606:4700:4700::1111
2606:4700:4700::1001

# Google
8.8.8.8
8.8.4.4
2001:4860:4860::8888
2001:4860:4860::8844

# Quad9
9.9.9.9
149.112.112.112
2620:fe::fe
2620:fe::9

# OpenDNS (Cisco)
208.67.222.222
208.67.220.220
2620:119:35::35
2620:119:53::53

# Hostname examples
# one.one.one.one
# dns.google
EOF
    chmod 0644 "${LIST_FILE}"
  fi
}

###############################################################################
# DNS list parsing
###############################################################################
read_dns_list() {
  local file="$1"
  [[ -r "${file}" ]] || die "DNS list file not readable: ${file}"

  local line raw
  local -a entries=()
  while IFS= read -r raw || [[ -n "${raw}" ]]; do
    line="$(trim "${raw}")"
    [[ -z "${line}" ]] && continue
    [[ "${line}" == \#* ]] && continue
    entries+=("${line}")
  done < "${file}"

  (( ${#entries[@]} > 0 )) || die "DNS list is empty after filtering comments/blank lines: ${file}"
  printf "%s\n" "${entries[@]}"
}

###############################################################################
# Direct DNS testing
###############################################################################
# A resolver must return valid DNS answers; ICMP ping is informational only and
# is not used as a health check or ranking signal.
query_dns() {
  local endpoint="$1" domain="$2" transport="${3:-udp}" dnssec_mode="${4:-default}"
  local -a transport_args=(+dnssec)
  [[ "${transport}" == "tcp" ]] && transport_args+=(+tcp)

  case "${dnssec_mode}" in
    ad) transport_args+=(+adflag) ;;
    cd) transport_args+=(+adflag +cdflag) ;;
    default) ;;
    *) die "Internal error: unknown DNSSEC query mode: ${dnssec_mode}" ;;
  esac

  local out status answers query_ms flags ad dig_rc answer_data
  set +e
  out="$(dig "${transport_args[@]}" +time="${DNS_TIMEOUT}" +tries=1 "@${endpoint}" "${domain}" A +noall +comments +stats +answer 2>&1)"
  dig_rc=$?
  set -e

  status="$(awk -F'status: ' '/HEADER/ {split($2,a,","); print a[1]; exit}' <<< "${out}")"
  answers="$(awk -F'ANSWER: ' '/QUERY:/ {split($2,a,","); print a[1]; exit}' <<< "${out}")"
  query_ms="$(awk '/Query time:/ {print $4; exit}' <<< "${out}")"
  flags="$(awk '/flags:/ {if (match($0,/flags: [^;]+/)) {x=substr($0,RSTART,RLENGTH); sub(/^flags: /,"",x); print x; exit}}' <<< "${out}")"
  answer_data="$(awk '$4 == "A" {if (result != "") result=result ","; result=result $5} END {print result}' <<< "${out}")"

  [[ "${status}" =~ ^[A-Z]+$ ]] || status="NO_RESPONSE"
  [[ "${answers}" =~ ^[0-9]+$ ]] || answers=0
  [[ "${query_ms}" =~ ^[0-9]+$ ]] || query_ms=9999
  ad="NO"
  [[ " ${flags} " == *" ad "* ]] && ad="YES"
  answer_data="${answer_data//|//}"
  answer_data="${answer_data//$'\t'/ }"

  local ok=0
  if [[ "${status}" == "NOERROR" ]] && (( answers > 0 )) && (( dig_rc == 0 )); then
    ok=1
  fi

  printf "%s|%s|%s|%s|%s|%s\n" "${status}" "${query_ms}" "${ok}" "${ad}" "${answers}" "${answer_data}"
}

classify_dnssec_validation() {
  local positive_status="$1" positive_answers="$2" positive_ad="$3"
  local bad_status="$4" bad_answers="$5"
  local cd_status="$6" cd_answers="$7"

  if [[ "${positive_status}" == "NOERROR" ]] &&
     (( positive_answers > 0 )) &&
     [[ "${bad_status}" == "SERVFAIL" ]] &&
     [[ "${cd_status}" == "NOERROR" ]] &&
     (( cd_answers > 0 )); then
    if [[ "${positive_ad}" == "YES" ]]; then
      printf "VALIDATES"
    else
      printf "LIKELY_VALIDATES"
    fi
  elif [[ "${positive_status}" == "NOERROR" ]] &&
       (( positive_answers > 0 )) &&
       [[ "${bad_status}" == "NOERROR" ]] &&
       (( bad_answers > 0 )) &&
       [[ "${cd_status}" == "NOERROR" ]] &&
       (( cd_answers > 0 )); then
    if [[ "${positive_ad}" == "YES" ]]; then
      printf "INCONSISTENT"
    else
      printf "DOES_NOT_VALIDATE"
    fi
  else
    printf "INCONCLUSIVE"
  fi
}

classify_dnssec_ad_signal() {
  local positive_status="$1" positive_answers="$2" positive_ad="$3"

  if [[ "${positive_status}" != "NOERROR" ]] || (( positive_answers == 0 )); then
    printf "INCONCLUSIVE"
  elif [[ "${positive_ad}" == "YES" ]]; then
    printf "AD_PRESENT"
  else
    printf "AD_ABSENT"
  fi
}

detect_bind_fingerprint() {
  local endpoint="$1" raw status value lower kind dig_rc
  set +e
  raw="$(dig +time="${DNS_TIMEOUT}" +tries=1 "@${endpoint}" version.bind TXT CH +noall +comments +answer +stats 2>&1)"
  dig_rc=$?
  set -e

  status="$(awk -F'status: ' '/HEADER/ {split($2,a,","); print a[1]; exit}' <<< "${raw}")"
  value="$(awk '$4 == "TXT" {for (i=5; i<=NF; i++) {gsub(/^"|"$/, "", $i); printf "%s%s", (i==5 ? "" : " "), $i} exit}' <<< "${raw}")"
  value="$(trim "${value}")"
  lower="${value,,}"
  value="${value//|//}"
  value="${value//$'\t'/ }"

  if (( dig_rc != 0 )) || grep -Eqi 'communications error|timed out|connection refused|no servers could be reached|network is unreachable|connection reset|malformed message' <<< "${raw}"; then
    kind="NO_RESPONSE"
    value="(query failed)"
  elif [[ "${status}" == "NOERROR" && -n "${value}" ]]; then
    if [[ "${lower}" == *bind* ]]; then
      kind="BIND_SIGNATURE"
    elif [[ "${value}" =~ ^[0-9]+\.[0-9]+([.-]|$) ]]; then
      kind="BIND_VERSION_LIKE"
    elif [[ "${lower}" == *unbound* || "${lower}" == *powerdns* || "${lower}" == *dnsmasq* || "${lower}" == *knot* || "${lower}" == *technitium* ]]; then
      kind="OTHER_IMPLEMENTATION"
    else
      kind="CUSTOM_VERSION"
    fi
  else
    kind="HIDDEN"
    value="(hidden or refused)"
  fi

  printf "%s|%s" "${kind}" "${value}"
}

test_dns_endpoint() {
  local endpoint="$1"
  local successful=0 total=0 latency_sum=0 latency_samples=0 ad_count=0
  local domain repetition result status query_ms ok ad answers answer_data

  for domain in "${DNS_TEST_DOMAINS[@]}"; do
    for ((repetition=1; repetition<=DNS_COUNT; repetition++)); do
      result="$(query_dns "${endpoint}" "${domain}" "udp")"
      IFS='|' read -r status query_ms ok ad answers answer_data <<< "${result}"
      total=$((total + 1))
      [[ "${ad}" == "YES" ]] && ad_count=$((ad_count + 1))
      printf "%s|%s|UDP|%s|%s|%s|%s|%s|\n" "${endpoint}" "${domain}" "${status}" "${answers}" "${query_ms}" "${ad}" "${answer_data}" >> "${LAST_DETAILS_FILE}"
      if [[ "${ok}" == "1" ]]; then
        successful=$((successful + 1))
        if [[ "${query_ms}" =~ ^[0-9]+$ ]] && (( query_ms < 9999 )); then
          latency_sum=$((latency_sum + query_ms))
          latency_samples=$((latency_samples + 1))
        fi
      fi
    done
  done

  local avg_ms="9999"
  if (( latency_samples > 0 )); then
    avg_ms="$(awk -v s="${latency_sum}" -v n="${latency_samples}" 'BEGIN { printf "%.2f", s/n }')"
  fi

  local tcp_result tcp_status bind_result bind_status bind_value
  tcp_result="$(query_dns "${endpoint}" "github.com" "tcp")"
  IFS='|' read -r status query_ms ok ad answers answer_data <<< "${tcp_result}"
  if [[ "${ok}" == "1" ]]; then tcp_status="OK"; else tcp_status="FAIL"; fi
  printf "%s|github.com|TCP|%s|%s|%s|%s|%s|\n" "${endpoint}" "${status}" "${answers}" "${query_ms}" "${ad}" "${answer_data}" >> "${LAST_DETAILS_FILE}"

  local dnssec_good dnssec_bad dnssec_bad_cd
  local good_status good_ad good_answers good_ms good_data
  local bad_status bad_ad bad_answers bad_ms bad_data
  local bad_cd_status bad_cd_ad bad_cd_answers bad_cd_ms bad_cd_data
  local dnssec_status dnssec_ad_status

  dnssec_good="$(query_dns "${endpoint}" "cloudflare.com" "udp" "ad")"
  IFS='|' read -r good_status good_ms ok good_ad good_answers good_data <<< "${dnssec_good}"

  dnssec_bad="$(query_dns "${endpoint}" "dnssec-failed.org" "udp" "ad")"
  IFS='|' read -r bad_status bad_ms ok bad_ad bad_answers bad_data <<< "${dnssec_bad}"

  dnssec_bad_cd="$(query_dns "${endpoint}" "dnssec-failed.org" "udp" "cd")"
  IFS='|' read -r bad_cd_status bad_cd_ms ok bad_cd_ad bad_cd_answers bad_cd_data <<< "${dnssec_bad_cd}"

  dnssec_status="$(classify_dnssec_validation \
    "${good_status}" "${good_answers}" "${good_ad}" \
    "${bad_status}" "${bad_answers}" \
    "${bad_cd_status}" "${bad_cd_answers}")"
  dnssec_ad_status="$(classify_dnssec_ad_signal "${good_status}" "${good_answers}" "${good_ad}")"

  {
    printf "%s|cloudflare.com|DNSSEC_POSITIVE|%s|%s|%s|%s|%s|\n" "${endpoint}" "${good_status}" "${good_answers}" "${good_ms}" "${good_ad}" "${good_data}"
    printf "%s|dnssec-failed.org|DNSSEC_NORMAL|%s|%s|%s|%s|%s|\n" "${endpoint}" "${bad_status}" "${bad_answers}" "${bad_ms}" "${bad_ad}" "${bad_data}"
    printf "%s|dnssec-failed.org|DNSSEC_CD|%s|%s|%s|%s|%s|\n" "${endpoint}" "${bad_cd_status}" "${bad_cd_answers}" "${bad_cd_ms}" "${bad_cd_ad}" "${bad_cd_data}"
  } >> "${LAST_DETAILS_FILE}"

  bind_result="$(detect_bind_fingerprint "${endpoint}")"
  bind_status="${bind_result%%|*}"
  bind_value="${bind_result#*|}"
  printf "%s|version.bind|CHAOS|%s|||||%s\n" "${endpoint}" "${bind_status}" "${bind_value}" >> "${LAST_DETAILS_FILE}"

  local tcp_penalty score
  tcp_penalty=0
  [[ "${tcp_status}" == "OK" ]] || tcp_penalty=1000
  score="$(awk -v ok="${successful}" -v total="${total}" -v avg="${avg_ms}" -v tcp="${tcp_penalty}" 'BEGIN { printf "%.2f", ((total-ok)*10000) + tcp + (avg*10) }')"

  printf "%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n" \
    "${endpoint}" "${successful}" "${total}" "${avg_ms}" "${tcp_status}" "${bind_status}" "${score}" "${ad_count}" "${bind_value}" "${dnssec_status}" "${dnssec_ad_status}"
}


filter_sorted_results() {
  local input="$1" output="$2"
  if (( FLAG_BIND_ONLY == 1 )); then
    awk -F'|' '$6 == "BIND_SIGNATURE" || $6 == "BIND_VERSION_LIKE"' "${input}" > "${output}"
  else
    cp "${input}" "${output}"
  fi
}

build_results_table() {
  [[ -s "${LAST_RESULTS_FILE}" ]] || die "No results to display."
  local sorted="${TMP_DIR}/results.sorted"
  local filtered="${TMP_DIR}/results.filtered"
  sort -t'|' -k7,7n "${LAST_RESULTS_FILE}" > "${sorted}"
  filter_sorted_results "${sorted}" "${filtered}"

  {
    printf "DNS Warden v%s\n" "${APP_VERSION}"
    printf "List file: %s\n" "${LIST_FILE}"
    printf "Reports:   %s\n" "${REPORT_DIR}"
    printf "Queries:   %s per domain; timeout=%ss\n" "${DNS_COUNT}" "${DNS_TIMEOUT}"
    printf "Domains:   %s\n" "${DNS_TEST_DOMAINS[*]}"
    if (( FLAG_BIND_ONLY == 1 )); then printf "Filter:    BIND fingerprint candidates only\n"; fi
    printf "\n"
    printf "Results (healthy DNS responses first, then lower latency)\n"
    printf -- "----------------------------------------------------------------------------------------------------------\n"
    printf "%-4s  %-39s  %-9s  %-9s  %-6s  %-18s  %-21s  %-14s  %-8s  %-10s  %-35s\n" "Rank" "Resolver" "DNS OK" "Avg(ms)" "TCP" "BIND check" "DNSSEC validation" "AD signal" "AD count" "Score" "Fingerprint"
    printf "%-4s  %-39s  %-9s  %-9s  %-6s  %-18s  %-21s  %-14s  %-8s  %-10s  %-35s\n" "----" "---------------------------------------" "---------" "---------" "------" "------------------" "---------------------" "--------------" "--------" "----------" "-----------------------------------"

    local rank=0 endpoint ok_count total avg tcp bind score ad_count bind_value dnssec ad_signal
    if [[ ! -s "${filtered}" ]]; then
      printf "\nNo resolver matched the active filter.\n"
    else
      while IFS='|' read -r endpoint ok_count total avg tcp bind score ad_count bind_value dnssec ad_signal; do
        rank=$((rank + 1))
        printf "%-4s  %-39s  %-9s  %-9s  %-6s  %-18s  %-21s  %-14s  %-8s  %-10s  %-35s\n" \
          "${rank}" "${endpoint}" "${ok_count}/${total}" "${avg}" "${tcp}" "${bind}" "${dnssec}" "${ad_signal}" "${ad_count}/${total}" "${score}" "${bind_value}"
      done < "${filtered}"
    fi

    printf "\nNotes:\n"
    printf -- "- DNS health is measured with direct A queries to each resolver over UDP.\n"
    printf -- "- TCP reachability is included in ranking; TCP failures receive a penalty.\n"
    printf -- "- DNSSEC checks use a signed positive control plus dnssec-failed.org queried normally and with CD.\n"
    printf -- "- VALIDATES requires normal SERVFAIL and CD NOERROR with answers; DOES_NOT_VALIDATE means both return answers.\n"
    printf -- "- DNSSEC AD signal is tested separately with +adflag; AD_ABSENT is not equivalent to DOES_NOT_VALIDATE.\n"
    printf -- "- The DNSSEC probes are indicative, not a formal audit; filtering or test-domain changes can make them inconclusive.\n"
    printf -- "- AD count is from the primary domain matrix and is separate from the DNSSEC AD signal.\n"
    printf -- "- BIND version query errors are NO_RESPONSE; non-BIND version strings are not classified as BIND.\n"
    printf -- "- Per-query RCODE, answer count, A records, latency and AD are in the .details.txt report.\n"
    printf -- "- Private resolver addresses work only when the current network routes them.\n"
  } > "${LAST_TABLE_FILE}"
}

test_dns_list() {
  local -a entries=()
  mapfile -t entries < <(read_dns_list "${LIST_FILE}")
  : > "${LAST_RESULTS_FILE}"
  printf "resolver|domain|test_type|rcode_or_status|answers|latency_ms|ad|answer_data|fingerprint\n" > "${LAST_DETAILS_FILE}"

  local total="${#entries[@]}" i=0 endpoint
  log_info "Testing ${total} resolver entries with direct DNS queries..."
  for endpoint in "${entries[@]}"; do
    i=$((i + 1))
    if is_tty; then
      printf "\r%sTesting DNS...%s %s/%s  " "$(c_cyan)" "$(c_reset)" "${i}" "${total}"
    fi
    test_dns_endpoint "${endpoint}" >> "${LAST_RESULTS_FILE}" || true
  done
  if is_tty; then printf "\r%sTesting DNS...%s done.           \n" "$(c_green)" "$(c_reset)"; fi

  build_results_table

  local ts
  ts="$(date +%Y%m%d-%H%M%S)"
  cp "${LAST_RESULTS_FILE}" "${REPORT_DIR}/dns-results-${ts}.txt"
  cp "${LAST_TABLE_FILE}" "${REPORT_DIR}/dns-results-${ts}.report.txt"
  cp "${LAST_DETAILS_FILE}" "${REPORT_DIR}/dns-results-${ts}.details.txt"
  log_info "Raw results: ${REPORT_DIR}/dns-results-${ts}.txt"
  log_info "Ranked report: ${REPORT_DIR}/dns-results-${ts}.report.txt"
  log_info "Per-domain details: ${REPORT_DIR}/dns-results-${ts}.details.txt"
}

###############################################################################
# DNS apply logic
###############################################################################
resolv_conf_is_symlink() { [[ -L /etc/resolv.conf ]]; }

resolv_conf_symlink_managed_by_systemd() {
  resolv_conf_is_symlink || return 1
  local target
  target="$(readlink -f /etc/resolv.conf || true)"
  [[ "${target}" == /run/systemd/resolve/* ]]
}

systemd_resolved_active() {
  have_command systemctl || return 1
  systemctl is-active --quiet systemd-resolved
}

backup_resolv_conf() {
  ensure_dirs
  [[ -e /etc/resolv.conf ]] || die "/etc/resolv.conf not found to backup."

  local ts backup meta
  ts="$(date +%Y%m%d-%H%M%S)"
  backup="${BACKUP_DIR}/resolv.conf.${ts}"
  meta="${backup}.meta"

  local is_link=0 target_rel="" target_abs=""
  if [[ -L /etc/resolv.conf ]]; then
    is_link=1
    target_rel="$(readlink /etc/resolv.conf || true)"
    target_abs="$(readlink -f /etc/resolv.conf || true)"
    cp -L --preserve=mode,ownership,timestamps /etc/resolv.conf "${backup}"
  else
    cp --preserve=mode,ownership,timestamps /etc/resolv.conf "${backup}"
  fi

  {
    printf "TIMESTAMP=%s\n" "${ts}"
    printf "IS_SYMLINK=%s\n" "${is_link}"
    printf "SYMLINK_TARGET_REL=%s\n" "${target_rel}"
    printf "SYMLINK_TARGET_ABS=%s\n" "${target_abs}"
  } > "${meta}"
  chmod 0600 "${meta}"
  printf "%s" "${backup}"
}

confirm() {
  local q="$1"
  if (( FLAG_YES == 1 )); then
    return 0
  fi
  printf "%s%s%s [y/N]: " "$(c_yellow)" "${q}" "$(c_reset)"
  local ans=""
  read -r ans || true
  [[ "${ans}" =~ ^[Yy]$ ]]
}

apply_force_resolv_conf() {
  local dns="$1"
  local backup
  backup="$(backup_resolv_conf)"

  if resolv_conf_is_symlink; then
    if ! confirm "Detected /etc/resolv.conf is a symlink. Force-write will BREAK the symlink. Proceed?"; then
      log_warn "Cancelled. No changes were made."
      return 1
    fi
    rm -f /etc/resolv.conf
  fi

  {
    printf "# Managed by dns-warden.sh\n"
    printf "nameserver %s\n" "${dns}"
    printf "options edns0 trust-ad\n"
  } > /etc/resolv.conf
  chmod 0644 /etc/resolv.conf

  log_info "Applied: wrote /etc/resolv.conf (nameserver ${dns})"
  log_info "Backup: ${backup}"
}

write_resolved_dropin() {
  local dns="$1"
  local dropin_dir="/etc/systemd/resolved.conf.d"
  local dropin_file="${dropin_dir}/99-dns-warden.conf"

  mkdir -p "${dropin_dir}"
  chmod 0755 "${dropin_dir}"

  local state_file="${BACKUP_DIR}/resolved.dropin.state"
  local state_tmp="${state_file}.tmp.$BASHPID"
  if [[ -f "${dropin_file}" ]]; then
    local ts backup
    ts="$(date +%Y%m%d-%H%M%S)"
    backup="${BACKUP_DIR}/resolved.dropin.${ts}"
    cp --preserve=mode,ownership,timestamps "${dropin_file}" "${backup}"
    printf '%s\n' "EXISTS=1" "BACKUP=${backup}" > "${state_tmp}"
  else
    printf '%s\n' "EXISTS=0" > "${state_tmp}"
  fi
  chmod 0600 "${state_tmp}"
  mv -f -- "${state_tmp}" "${state_file}"

  cat > "${dropin_file}" <<EOF
# Managed by dns-warden.sh
[Resolve]
DNS=${dns}
FallbackDNS=
EOF
  chmod 0644 "${dropin_file}"
}

apply_via_systemd_resolved() {
  local dns="$1"
  ensure_dirs

  if ! systemd_resolved_active; then
    log_warn "systemd-resolved is not active. Falling back to force-write method."
    apply_force_resolv_conf "${dns}"
    return 0
  fi

  local backup
  backup="$(backup_resolv_conf)"

  write_resolved_dropin "${dns}"
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl restart systemd-resolved

  log_info "Applied via systemd-resolved: DNS=${dns}"
  log_info "Backup of previous /etc/resolv.conf content: ${backup}"
}

verify_dns() {
  local out_file="${TMP_DIR}/verify.txt"
  {
    echo "=== Verification (DNS Warden) ==="
    echo
    echo "--- /etc/resolv.conf ---"
    if [[ -L /etc/resolv.conf ]]; then
      echo "SYMLINK: /etc/resolv.conf -> $(readlink /etc/resolv.conf)"
      echo "REALPATH: $(readlink -f /etc/resolv.conf || true)"
    fi
    cat /etc/resolv.conf 2>/dev/null || true
    echo
    if have_command resolvectl; then
      echo "--- resolvectl status (summary) ---"
      resolvectl status 2>/dev/null | head -n 80 || true
      echo
      echo "--- resolvectl query google.com ---"
      resolvectl query google.com 2>/dev/null || true
      echo
    fi
    echo "--- getent hosts google.com ---"
    if getent hosts google.com >/dev/null 2>&1; then
      echo "OK"
      getent hosts google.com | head -n 5 || true
    else
      echo "FAILED"
    fi
  } > "${out_file}"

  pager_file "${out_file}"
}

normalize_dns_target() {
  local target
  target="$(trim "${1:-}")"
  [[ -n "${target}" ]] || return 1

  if is_ipv4 "${target}" || is_ipv6 "${target}"; then
    printf "%s" "${target}"
    return 0
  fi

  [[ "${target}" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || return 1

  local resolved
  resolved="$(resolve_prefer_v4_then_v6 "${target}")" || return 1
  printf "%s" "${resolved#* }"
}

apply_dns_auto() {
  local dns method="${FLAG_METHOD:-auto}"
  dns="$(normalize_dns_target "$1")" || die "Invalid DNS target '$1': expected an IPv4/IPv6 address or a resolvable hostname."

  if [[ "${method}" == "auto" ]]; then
    if resolv_conf_symlink_managed_by_systemd; then
      method="resolved"
    else
      method="force"
    fi
  fi

  case "${method}" in
    resolved) apply_via_systemd_resolved "${dns}" ;;
    force)   apply_force_resolv_conf "${dns}" ;;
    *)       die "Unknown method: ${method} (use resolved|force|auto)" ;;
  esac
}

###############################################################################
# Backups restore
###############################################################################
revert_resolved_dropin() {
  local dropin_file="/etc/systemd/resolved.conf.d/99-dns-warden.conf"
  local state_file="${BACKUP_DIR}/resolved.dropin.state"
  [[ -f "${dropin_file}" ]] || return 0

  if ! confirm "Restore the pre-dns-warden systemd-resolved drop-in state?"; then
    log_warn "Drop-in kept: DNS may still be forced by ${dropin_file}"
    return 0
  fi

  if [[ ! -r "${state_file}" ]]; then
    log_warn "No saved drop-in state exists; refusing to delete the current file without a recoverable original."
    return 1
  fi

  local existed backup
  existed="$(meta_get "${state_file}" "EXISTS" || true)"
  if [[ "${existed}" == "1" ]]; then
    backup="$(meta_get "${state_file}" "BACKUP" || true)"
    if [[ -z "${backup}" || "${backup}" != "${BACKUP_DIR}"/resolved.dropin.* || ! -f "${backup}" ]]; then
      log_warn "Saved drop-in backup is missing or invalid; current configuration was left untouched."
      return 1
    fi
    cp --preserve=mode,ownership,timestamps "${backup}" "${dropin_file}"
    log_info "Restored previous systemd-resolved drop-in from: ${backup}"
  elif [[ "${existed}" == "0" ]]; then
    rm -f -- "${dropin_file}"
    log_info "Removed dns-warden drop-in; no drop-in existed before Apply."
  else
    log_warn "Saved drop-in state is invalid; current configuration was left untouched."
    return 1
  fi

  rm -f -- "${state_file}"
  if systemd_resolved_active; then
    systemctl daemon-reload
    systemctl restart systemd-resolved
  fi
}

list_backups() {
  local f
  for f in "${BACKUP_DIR}"/resolv.conf.*; do
    [[ -e "${f}" && "${f}" != *.meta ]] && printf "%s\n" "${f}"
  done
  return 0
}

meta_get() {
  local file="$1" key="$2"
  [[ -r "${file}" ]] || return 1
  awk -F'=' -v k="${key}" '$1==k {sub(/^[^=]*=/,""); print $0; exit}' "${file}" 2>/dev/null
}

restore_backup_cli() {
  local -a backups=()
  mapfile -t backups < <(list_backups)
  (( ${#backups[@]} > 0 )) || { log_warn "No backups found in ${BACKUP_DIR}"; return 0; }

  echo
  printf "%sAvailable backups:%s\n" "$(c_cyan)" "$(c_reset)"
  local i=0 b
  for b in "${backups[@]}"; do
    i=$((i+1))
    printf "  %s) %s\n" "${i}" "${b}"
  done
  echo

  local pick=""
  read -r -p "Select backup number (or Enter to cancel): " pick || true
  pick="$(trim "${pick}")"
  [[ -z "${pick}" ]] && return 0
  [[ "${pick}" =~ ^[0-9]+$ ]] || { log_warn "Invalid input."; return 0; }
  (( pick >= 1 && pick <= ${#backups[@]} )) || { log_warn "Out of range."; return 0; }

  local chosen="${backups[$((pick-1))]}"
  local meta="${chosen}.meta"
  local is_link="0" target_rel=""
  if [[ -r "${meta}" ]]; then
    is_link="$(meta_get "${meta}" "IS_SYMLINK" || echo "0")"
    target_rel="$(meta_get "${meta}" "SYMLINK_TARGET_REL" || echo "")"
  fi

  if [[ "${is_link}" == "1" && -n "${target_rel}" ]]; then
    echo
    printf "%sRestore mode:%s\n" "$(c_cyan)" "$(c_reset)"
    echo "  1) Recreate symlink (/etc/resolv.conf -> ${target_rel})"
    echo "  2) Restore file content (write file; breaks symlink)"
    echo
    local mode=""
    read -r -p "Choose [1-2] (Enter=cancel): " mode || true
    mode="$(trim "${mode}")"
    [[ -z "${mode}" ]] && return 0
    if [[ "${mode}" == "1" ]]; then
      confirm "Recreate symlink /etc/resolv.conf -> ${target_rel}. This removes current resolv.conf. Proceed?" || return 0
      rm -f /etc/resolv.conf
      ln -s "${target_rel}" /etc/resolv.conf
      log_info "Restored symlink: /etc/resolv.conf -> ${target_rel}"
    elif [[ "${mode}" == "2" ]]; then
      confirm "Restore backup content into /etc/resolv.conf (may break symlink). Proceed?" || return 0
      rm -f /etc/resolv.conf
      cp --preserve=mode,ownership,timestamps "${chosen}" /etc/resolv.conf
      log_info "Restored content from: ${chosen}"
    else
      log_warn "Cancelled."
      return 0
    fi
  else
    confirm "Restore backup content into /etc/resolv.conf? Proceed?" || return 0
    rm -f /etc/resolv.conf
    cp --preserve=mode,ownership,timestamps "${chosen}" /etc/resolv.conf
    log_info "Restored content from: ${chosen}"
  fi

  revert_resolved_dropin
  verify_dns
}

###############################################################################
# Pager / UI
###############################################################################
pager_file() {
  local f="$1"
  if have_command less; then
    less -R "${f}"
  else
    cat "${f}"
  fi
}

clear_screen() {
  if is_tty; then
    clear || true
  fi
}

ubuntu_pretty() {
  if [[ -r /etc/os-release ]]; then
    # shellcheck source=/dev/null
    . /etc/os-release
    printf "%s %s" "${NAME:-Ubuntu}" "${VERSION_ID:-}"
  else
    printf "Ubuntu"
  fi
}

dns_management_status() {
  if resolv_conf_symlink_managed_by_systemd; then
    printf "systemd-resolved (symlink)"
  elif resolv_conf_is_symlink; then
    printf "symlink (unknown target)"
  else
    printf "file"
  fi
}

current_nameserver_summary() {
  awk '/^nameserver[[:space:]]+/ {print $2; exit}' /etc/resolv.conf 2>/dev/null || true
}

print_banner() {
  clear_screen
  printf "%s" "$(c_blue)"
  cat <<'EOF'
 ____  _   _ ____   __        __              _
|  _ \| \ | / ___|  \ \      / /_ _ _ __   __| | ___ _ __
| | | |  \| \___ \   \ \ /\ / / _` | '_ \ / _` |/ _ \ '_ \
| |_| | |\  |___) |   \ V  V / (_| | | | | (_| |  __/ | | |
|____/|_| \_|____/     \_/\_/ \__,_|_| |_|\__,_|\___|_| |_|

EOF
  printf "%s" "$(c_reset)"

  local host ver mgmt ns
  host="$(hostname 2>/dev/null || echo "unknown")"
  ver="$(ubuntu_pretty)"
  mgmt="$(dns_management_status)"
  ns="$(current_nameserver_summary)"
  [[ -z "${ns}" ]] && ns="(unknown)"

  printf "%sVersion:%s v%s\n" "$(c_dim)" "$(c_reset)" "${APP_VERSION}"
  printf "%sOS:%s %s   %sHost:%s %s\n" "$(c_dim)" "$(c_reset)" "${ver}" "$(c_dim)" "$(c_reset)" "${host}"
  printf "%sDNS Mgmt:%s %s   %sCurrent NS:%s %s\n" "$(c_dim)" "$(c_reset)" "${mgmt}" "$(c_dim)" "$(c_reset)" "${ns}"
  printf "%sList:%s %s\n" "$(c_dim)" "$(c_reset)" "${LIST_FILE}"
  printf "%sBackups:%s %s\n" "$(c_dim)" "$(c_reset)" "${BACKUP_DIR}"
  printf "%sDNS test:%s count=%s/domain timeout=%ss\n" "$(c_dim)" "$(c_reset)" "${DNS_COUNT}" "${DNS_TIMEOUT}"
  echo
}

pause_any() {
  if is_tty; then
    printf "%sPress Enter to continue...%s" "$(c_dim)" "$(c_reset)"
    read -r _ || true
  fi
}

###############################################################################
# UX: Select DNS from ranked results
###############################################################################
select_dns_from_results() {
  [[ -s "${LAST_RESULTS_FILE}" ]] || test_dns_list

  local sorted="${TMP_DIR}/results.sorted"
  local filtered="${TMP_DIR}/results.selectable"
  sort -t'|' -k7,7n "${LAST_RESULTS_FILE}" > "${sorted}"
  filter_sorted_results "${sorted}" "${filtered}"

  print_banner
  printf "%sRanked DNS endpoints:%s\n" "$(c_cyan)" "$(c_reset)"
  echo

  local i=0 endpoint ok_count total avg tcp bind score ad_count bind_value dnssec ad_signal
  while IFS='|' read -r endpoint ok_count total avg tcp bind score ad_count bind_value dnssec ad_signal; do
    i=$((i+1))
    local col=""
    if [[ "${ok_count}" == "${total}" && "${tcp}" == "OK" ]]; then col="$(c_green)"; else col="$(c_yellow)"; fi
    printf "  %s%2d)%s %-39s DNS=%-5s avg=%-7sms TCP=%-4s DNSSEC=%-19s AD=%-14s BIND=%s\n" \
      "${col}" "${i}" "$(c_reset)" "${endpoint}" "${ok_count}/${total}" "${avg}" "${tcp}" "${dnssec}" "${ad_signal}" "${bind}"
    (( i >= 25 )) && break
  done < "${filtered}"

  echo
  local pick=""
  read -r -p "Select DNS number (Enter=cancel): " pick || true
  pick="$(trim "${pick}")"
  [[ -z "${pick}" ]] && { printf ""; return 0; }
  [[ "${pick}" =~ ^[0-9]+$ ]] || { log_warn "Invalid number."; printf ""; return 0; }

  local available
  available="$(wc -l < "${filtered}")"
  (( pick >= 1 && pick <= available )) || { log_warn "Out of range."; printf ""; return 0; }

  local selected
  selected="$(awk -F'|' -v n="${pick}" 'NR==n{print $1; exit}' "${filtered}")"
  printf "%s" "${selected}"
}

###############################################################################
# Flows
###############################################################################
view_current_dns_config() {
  local out="${TMP_DIR}/current.txt"
  {
    echo "=== Current DNS configuration ==="
    echo
    if [[ -L /etc/resolv.conf ]]; then
      echo "SYMLINK: /etc/resolv.conf -> $(readlink /etc/resolv.conf)"
      echo "REALPATH: $(readlink -f /etc/resolv.conf || true)"
      if resolv_conf_symlink_managed_by_systemd; then
        echo "Managed by systemd-resolved: YES"
      else
        echo "Managed by systemd-resolved: NO/UNKNOWN"
      fi
    else
      echo "/etc/resolv.conf is a regular file."
    fi
    echo
    echo "--- /etc/resolv.conf content ---"
    cat /etc/resolv.conf 2>/dev/null || true
    echo
    if have_command resolvectl; then
      echo "--- resolvectl status (summary) ---"
      resolvectl status 2>/dev/null | head -n 80 || true
    elif have_command systemd-resolve; then
      echo "--- systemd-resolve --status (summary) ---"
      systemd-resolve --status 2>/dev/null | head -n 80 || true
    else
      echo "No resolvectl/systemd-resolve available."
    fi
  } > "${out}"
  pager_file "${out}"
}

edit_dns_list() {
  local editor="${EDITOR:-}"
  if [[ -z "${editor}" ]]; then
    if have_command nano; then editor="nano"
    elif have_command vi; then editor="vi"
    elif have_command vim; then editor="vim"
    fi
  fi
  [[ -n "${editor}" ]] || { log_error "No editor found (nano/vi/vim). Install nano: apt-get install -y nano"; return 1; }
  clear_screen
  "${editor}" "${LIST_FILE}"
}

show_help_screen() {
  local out="${TMP_DIR}/help.txt"
  {
    cat <<EOF
DNS Warden v${APP_VERSION}

Usage (Interactive):
  sudo ./${SCRIPT_NAME}

Curl:
  curl -fsSL https://raw.githubusercontent.com/power0matin/dns-warden/main/dns-warden.sh | sudo bash

Non-interactive:
  --test
    sudo ./${SCRIPT_NAME} --test

  --apply <dns> [--method auto|resolved|force] --yes
    sudo ./${SCRIPT_NAME} --apply 1.1.1.1 --method auto --yes

Files:
  DNS list: ${LIST_FILE}
  Backups:  ${BACKUP_DIR}

Notes:
  - DNS testing uses dig and direct queries to each listed resolver.
  - --bind-only keeps only explicit/likely BIND version fingerprints; this is not proof.
  - If /etc/resolv.conf is managed by systemd-resolved, 'resolved' method is safest.
  - Force method can break the /etc/resolv.conf symlink.
EOF
  } > "${out}"
  pager_file "${out}"
}

###############################################################################
# CLI apply/test flows
###############################################################################
apply_dns_cli() {
  local dns="$1"
  dns="$(trim "${dns}")"
  [[ -n "${dns}" ]] || die "--apply value is empty"

  if (( FLAG_YES != 1 )); then
    die "Refusing to apply without explicit confirmation. Re-run with --yes."
  fi

  apply_dns_auto "${dns}"

  [[ -L /etc/resolv.conf ]] && log_info "SYMLINK: /etc/resolv.conf -> $(readlink /etc/resolv.conf)"
  log_info "Final /etc/resolv.conf:"
  cat /etc/resolv.conf
  if getent hosts google.com >/dev/null 2>&1; then
    log_info "DNS test: OK (getent hosts google.com)"
  else
    log_warn "DNS test: FAILED (getent hosts google.com)"
  fi
}

test_dns_cli() {
  test_dns_list
  cat "${LAST_TABLE_FILE}"
}

###############################################################################
# Args / help
###############################################################################
usage() {
  cat <<EOF
${SCRIPT_NAME} v${APP_VERSION} - DNS resolver benchmark and safe switcher for Ubuntu

Usage:
  sudo bash ${SCRIPT_NAME}

Options:
  -h, --help              Show this help
  -V, --version           Show version
  --list <path>           Use an alternate DNS list file
  --count <n>             DNS query repetitions per domain (default: ${DNS_COUNT_DEFAULT})
  --timeout <sec>         DNS query timeout in seconds (default: ${DNS_TIMEOUT_DEFAULT})
  --test                  Run direct DNS tests and print results (no TUI)
  --bind-only             Show/select only BIND fingerprint candidates
  --apply <dns|hostname>  Apply a specific DNS (requires --yes)
  --method <auto|resolved|force>
  --yes                   Non-interactive confirmation for --apply
EOF
}

parse_args() {
  while (( $# > 0 )); do
    case "$1" in
      -h|--help) usage; exit 0 ;;
      -V|--version) printf "%s\n" "${APP_VERSION}"; exit 0 ;;
      --list)    [[ $# -ge 2 ]] || die "--list requires a path"; FLAG_LIST_OVERRIDE="$2"; shift 2 ;;
      --count)      [[ $# -ge 2 ]] || die "--count requires a number"; DNS_COUNT="$2"; shift 2 ;;
      --timeout)    [[ $# -ge 2 ]] || die "--timeout requires seconds"; DNS_TIMEOUT="$2"; shift 2 ;;
      --test)       FLAG_TEST_ONLY=1; shift ;;
      --bind-only)  FLAG_BIND_ONLY=1; shift ;;
      --apply)   [[ $# -ge 2 ]] || die "--apply requires a DNS endpoint/hostname"; FLAG_APPLY_DNS="$2"; shift 2 ;;
      --method)  [[ $# -ge 2 ]] || die "--method requires auto|resolved|force"; FLAG_METHOD="$2"; shift 2 ;;
      --yes)     FLAG_YES=1; shift ;;
      --)        shift; break ;;
      *)         die "Unknown argument: $1 (use --help)" ;;
    esac
  done

  [[ "${DNS_COUNT}" =~ ^[0-9]+$ ]] || die "--count must be an integer"
  [[ "${DNS_TIMEOUT}" =~ ^[0-9]+$ ]] || die "--timeout must be an integer"
  (( DNS_COUNT >= 1 && DNS_COUNT <= 5 )) || die "--count must be in range 1..5"
  (( DNS_TIMEOUT >= 1 && DNS_TIMEOUT <= 10 )) || die "--timeout must be in range 1..10"

  if [[ -n "${FLAG_METHOD}" ]]; then
    case "${FLAG_METHOD}" in
      auto|resolved|force) ;;
      *) die "--method must be auto|resolved|force" ;;
    esac
  fi
}

###############################################################################
# Main Menu
###############################################################################
menu_loop() {
  while true; do
    print_banner
    printf "%s1.%s Test DNS list (real DNS queries + rank)\n" "$(c_green)" "$(c_reset)"
    printf "%s2.%s Select & Apply DNS\n"         "$(c_red)"   "$(c_reset)"
    printf "%s3.%s View current DNS config\n"    "$(c_blue)"  "$(c_reset)"
    printf "%s4.%s Edit DNS list\n"             "$(c_green)" "$(c_reset)"
    printf "%s5.%s Restore backup\n"            "$(c_green)" "$(c_reset)"
    printf "%s6.%s Help\n"                      "$(c_green)" "$(c_reset)"
    printf "%s0.%s Exit\n"                      "$(c_dim)"   "$(c_reset)"
    echo
    printf "%sEnter your choice [0-6]: %s" "$(c_cyan)" "$(c_reset)"

    local choice=""
    read -r choice || true
    choice="$(trim "${choice}")"

    case "${choice}" in
      1)
        test_dns_list
        pager_file "${LAST_TABLE_FILE}"
        pause_any
        ;;
      2)
        test_dns_list
        local selected=""
        selected="$(select_dns_from_results || true)"
        selected="$(trim "${selected}")"
        if [[ -z "${selected}" ]]; then
          log_warn "No DNS selected."
          pause_any
          continue
        fi

        local method="auto"
        [[ -n "${FLAG_METHOD}" ]] && method="${FLAG_METHOD}"
        if [[ "${method}" == "auto" ]]; then
          if resolv_conf_symlink_managed_by_systemd; then method="resolved"; else method="force"; fi
        fi

        echo
        printf "%sApply DNS:%s %s\n" "$(c_cyan)" "$(c_reset)" "${selected}"
        printf "%sMethod:%s %s\n"    "$(c_cyan)" "$(c_reset)" "${method}"
        echo
        confirm "Proceed to apply?" || { log_warn "Cancelled."; pause_any; continue; }

        FLAG_METHOD="${method}"
        apply_dns_auto "${selected}"
        verify_dns
        pause_any
        ;;
      3)
        view_current_dns_config
        pause_any
        ;;
      4)
        edit_dns_list
        ;;
      5)
        restore_backup_cli
        pause_any
        ;;
      6)
        show_help_screen
        pause_any
        ;;
      0|"")
        break
        ;;
      *)
        log_warn "Invalid choice."
        pause_any
        ;;
    esac
  done
}

###############################################################################
# main
###############################################################################
main() {
  detect_script_dir
  parse_args "$@"

  detect_ubuntu_or_exit
  ensure_root

  init_tmp
  ensure_dirs
  init_list_file

  have_command dig    || die "Missing dependency: dig. Install it with: apt-get update && apt-get install -y dnsutils"
  have_command getent || die "Missing dependency: getent (libc-bin)"

  if [[ -n "${FLAG_APPLY_DNS}" ]]; then
    apply_dns_cli "${FLAG_APPLY_DNS}"
    return 0
  fi

  if (( FLAG_TEST_ONLY == 1 )); then
    test_dns_cli
    return 0
  fi

  if [[ -t 0 && -t 1 ]]; then
    menu_loop
  else
    usage
    die "Non-interactive mode: use --test or --apply <dns> --yes"
  fi
}

if [[ "${DNS_WARDEN_SOURCE_ONLY:-0}" != "1" ]]; then
  main "$@"
fi
