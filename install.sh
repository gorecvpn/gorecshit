#!/usr/bin/env bash
# gorecshit v2.8.0 — one-command hardening for Remnawave VPN node servers (Debian 11+/Ubuntu 20.04+)
# Usage:
#   bash install.sh --panel-ip X.X.X.X [--node-port 2222] [--yes]
#   bash install.sh --check --panel-ip X.X.X.X
#   bash install.sh                      # interactive Russian menu (TTY)
# Idempotent. No secrets. Panel IP / NODE_PORT via flags or GORECSHIT_* env.
# Does NOT restart Docker while remnanode/xray is live. Does NOT deploy itself.
set -Eeuo pipefail

VERSION="2.11.0"
SCRIPT_NAME="gorecshit"
BACKUP_ROOT="/root/hardening-backups"
# scanner-block ipset: one definition for the refresh script, ufw drop-in and repair (v2.8.1)
SCANNER_SET="scanner-block"
SCANNER_SET_OPTS="hash:net family inet maxelem 500000"
BOOT_ORDER_MARKER="/var/lib/gorecshit/boot-order-2.8.1.done"

# Optional snapshot only when BASH_SOURCE is a seekable regular file under /dev/fd
# (NOT a pipe — reading a pipe would consume the script for bash <(curl|cat …)).
_GORECSHIT_SELF_SNAPSHOT=""
_gorecshit_early_snapshot_self() {
  local raw="${BASH_SOURCE[0]:-$0}"
  case "$raw" in
    /dev/fd/*|/proc/self/fd/*|/proc/[0-9]*/fd/*)
      # -f is false for pipes; only snapshot seekable fd-backed files
      [[ -f "$raw" ]] || return 0
      _GORECSHIT_SELF_SNAPSHOT="$(mktemp /tmp/gorecshit-self.XXXXXX 2>/dev/null || mktemp 2>/dev/null || true)"
      [[ -n "$_GORECSHIT_SELF_SNAPSHOT" ]] || return 0
      if ! cp -f "$raw" "$_GORECSHIT_SELF_SNAPSHOT" 2>/dev/null; then
        rm -f "$_GORECSHIT_SELF_SNAPSHOT" 2>/dev/null || true
        _GORECSHIT_SELF_SNAPSHOT=""
        return 0
      fi
      if ! head -1 "$_GORECSHIT_SELF_SNAPSHOT" 2>/dev/null | grep -q '^#!'; then
        rm -f "$_GORECSHIT_SELF_SNAPSHOT" 2>/dev/null || true
        _GORECSHIT_SELF_SNAPSHOT=""
      fi
      ;;
  esac
}
_gorecshit_early_snapshot_self
TS="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="${BACKUP_ROOT}/${TS}"
MARKER_DIR="/var/lib/gorecshit"

# Defaults (override via flags or GORECSHIT_* env)
PANEL_IP=""
NODE_PORT="auto"
CLIENT_PORTS="auto"       # CSV of TCP ports, or auto
CLIENT_UDP_PORTS="auto"   # CSV of UDP ports (hysteria2 etc), or auto
MODE="direct"             # direct | cdn
ALLOW_SSH_FROM=""
# HAProxy relays — never block (scanner ipset / fail2ban / UFW ACCEPT before DROP)
RELAY_IPS="188.225.24.250,188.225.27.46"
IPV6_OFF=0
DO_BLOCKLIST=1
DO_HOSTNAME=1
DO_DOCKER_USER=1
DO_NOFILE=1
DO_RESOLV_V4=1
DO_CERTBOT_HOOKS=1
DO_UFW=1
DO_FAIL2BAN=1
DO_SYSCTL=1
DO_SSH=1
DO_HIDE_PORTS=1
DO_ANTI_PROBE=1
DO_STEALTH=1
DO_DOCKER_JOURNAL=1
DO_EGRESS_GUARD=1        # --no-egress-guard: skip outbound SMTP block
EGRESS_BLOCK_PORTS="25"   # --egress-block-ports LIST (e.g. 25,465,587)
DO_DECOY_WEB=0           # --decoy-web: :80 → 301 https via existing nginx (else asks via /dev/tty, default no)
# v2.8.0 site camouflage (domain + Let's Encrypt + static site for REALITY self-steal, 12 random templates)
DO_SITE=0                # module "site" (needs --site-domain)
DO_SITE_ONLY=0           # --site / menu 10: run only the site module
SITE_STANDALONE=0
SITE_DOMAIN=""           # --site-domain node.example.ru
SITE_REPLACED_BY=""      # xhttp — домен переведён с сайта-маскировки REALITY
SITE_EMAIL=""            # --site-email (Let's Encrypt account, optional)
SITE_THEME=""            # --site-theme random|it|photo|…|travel (пусто = random при первой установке)
SITE_MODE="auto"         # --site-mode auto|selfsteal|public
SITE_MODE_ACTIVE=""
SITE_PORT=9443           # --site-port: local TLS port nginx serves for REALITY target
SITE_LISTEN="127.0.0.1"  # --site-listen: local address (docker bridge IP if remnanode is not host-network)
SITE_PP=0                # --site-proxy-protocol: nginx expects PROXY protocol (xver=1)
SITE_CLOSE80=0           # --site-close-80: close 80/tcp after issue; open briefly on renewal
SITE_SKIP_DNS=0          # --site-skip-dns-check
SITE_SEED=""             # --site-seed: fixed seed = reproducible site (theme+layout)
SITE_THEME_SET=""; SITE_SEED_SET=""
SITE_REGEN=0             # --site-regen: new random theme+seed on re-run
SITE_PREV_THEME=""; SITE_BRAND=""; SITE_CITY=""
SITE_ROOT=""
SITE_PORT_SET=""; SITE_LISTEN_SET=""; SITE_PP_SET=""
SITE_REALITY_PORT=443    # --reality-port: public port of the REALITY inbound (Xray, clients connect here)
SITE_REALITY_PORT_SET=""
SITE_UFW_REALITY=""      # port opened in UFW by the site module for REALITY (comment gorecshit-reality)
SITE_CA="auto"           # --site-ca: auto|letsencrypt|zerossl
SITE_CERT_CA=""          # CA of the installed site cert (letsencrypt|zerossl), saved in site.env
SITE_ACME_HOME="/var/lib/gorecshit/acme"   # pinned acme.sh for the ZeroSSL fallback
SITE_STRICT_FAIL=0       # final TLS 1.3 / HTTP/2 self-check failed
SITE_NET_HOST=2
SITE_DEFAULT80=1
SITE_GEN_THEME=""
AUDIT_PUB_IP=""
AUDIT_RU_NODES=()
AUDIT_FOREIGN_NODES=()
AUDIT_UFW_PUB4=" "
AUDIT_UFW_PUB6=" "
FORCE_DOCKER_RESTART=0   # --docker-restart: restart even with --yes / non-interactive
NO_DOCKER_RESTART=0      # --no-docker-restart: never restart
DO_TCP_TIMESTAMPS_OFF=0
SSH_PORT_NEW=""           # empty = keep 22 only; --ssh-port N adds N
BLOCKLIST_FROM=""         # ssh host or URL or local path
MODULES_CSV=""            # --modules ufw,blocklist,...
TZ_OPT=""                 # empty = leave; "auto" = geo; or IANA name
NO_UPGRADE=0              # --no-upgrade / GORECSHIT_NO_UPGRADE=1: skip apt full-upgrade
APT_TIMERS_PAUSED=0       # set when we stop apt-daily* / unattended-upgrades for the run
ASSUME_YES=0
CLI_ASSUME_YES=0          # set only by --yes / -y (not by menu)
FROM_MENU=0               # set when menu item 1/2 starts install
DRY_RUN=0
CHECK_ONLY=0
DO_ROLLBACK=0
DO_REFRESH_LISTS_ONLY=0
DO_STATUS_ONLY=0
DO_DPI_CHECK=0
DO_AUDIT=0
DO_FINGERPRINT_ONLY=0
DO_UPDATE_ONLY=0
DO_FIX_BOOT_ONLY=0
DO_SITE_FIX443_ONLY=0     # --site-fix-443: перевести сайт public → selfsteal (освободить 443 для Xray)
DO_SPEEDTEST=0            # --speedtest [quick|full]: замер скорости интернета на сервере
SPEEDTEST_MODE="quick"    # quick | full
SPEEDTEST_SERVER=""       # --speedtest-server ID (Ookla)
SPEEDTEST_TMP=""          # temp dir for the current speedtest run
# v2.10.0 VLESS XHTTP через nginx + TLS (без CDN)
DO_XHTTP_NGINX=0          # --xhttp-nginx: установить режим (меню 13)
DO_XHTTP_SITE=0           # --xhttp-site [T]: сменить только сайт на /
DO_XHTTP_JSON=0           # --xhttp-json: показать JSON для панели
XH_DOMAIN=""              # --xhttp-domain D
XH_DOMAIN_SET=""          # 1, если домен задан флагом --xhttp-domain
XH_PATH="/xh"             # --xhttp-path P
XH_PATH_SET=""
XH_PORT=10000             # --xhttp-port N (Xray на 127.0.0.1)
XH_PORT_SET=""
XH_EMAIL=""               # --xhttp-email E
XH_THEME=""               # --xhttp-theme none|random|<шаблон>
XH_THEME_SET=""
XH_SITE_SWITCH=""         # значение --xhttp-site
XH_SEED=""
XH_SKIP_DNS=0             # --xhttp-skip-dns-check
XH_FORCE=0                # --xhttp-force: перезаписать сайт-маскировку REALITY без [y/N]
DO_SPEED_TUNE=0           # --speed-tune [all|sysctl|nginx]: BBR/буферы + nginx→Xray (меню 11 → 21)
SPEED_TUNE_PART="all"
XH_TAKEOVER_SITE=0        # домен занят gorecshit-site.conf, пользователь подтвердил перезапись
XH_TAKEOVER_CONF_BAK=""
XH_TAKEOVER_STATE_BAK=""
XH_THEME_DONE="none"
# v2.9.0 защита от обнаружения (всё opt-in, кроме аудита)
DO_FIND_SNI=0             # --find-sni [IP]: соседи по /24 с TLS1.3+h2 (только чтение)
FIND_SNI_IP=""
DO_SITE_REFRESH=0         # --site-refresh: новости/sitemap на сайте-маскировке (без nginx)
SITE_AUTOREFRESH=""       # --site-autorefresh on|off: таймер обновления контента
WEB_PROFILE=""            # --web-profile on|off: ping отвечает, закрытые порты → RST
HELPER_XHTTP=0            # --helper-xhttp [PORT]: JSON для xhttp+REALITY
HELPER_XHTTP_PORT=8443
HELPER_HY2=0              # --helper-hy2 [PORT]: JSON для Hysteria2
HELPER_HY2_PORT=443
OPEN_PORTS=0              # --open-ports: помощники сами открывают порт в UFW
DO_FREEZE_TEST=0          # --freeze-test: тест заморозки 16 КБ из РФ (check-host)
CONN_WARN_IPS=150         # --conn-warn IPS[:CONNS]: порог аудита «много пользователей на IP»
CONN_WARN_CONNS=3000
CONN_WARN_SET=""
SUB_CHECK_URL=""          # --sub-check URL: проверка подписки на «голый» IP ноды
DO_SUB_CHECK=0
SITE_ALIVE=""             # --site-alive on|off
BG_TRAFFIC=""             # --bg-traffic on|off (по умолчанию выкл)
DO_BG_RUN=0               # --bg-traffic-run (из таймера)
PROBE_ALERT=""            # --probe-alert on|off
DO_PROBE_SCAN=0           # --probe-scan
CANARY_MODE=""            # --canary on|off
CANARY_ADD=""             # --canary-add "HOST[:PORT] [SNI] [имя]"
DO_CANARY_RUN=0           # --canary-run
SPARE_EXPORT=""; DO_SPARE_EXPORT=0; SPARE_IMPORT=""
SPARE_THEME=""; SPARE_SEED=""
DO_SUGGEST=0              # --suggest-domains
DO_SELFCHECK=0            # --selfcheck: короткая самопроверка (rc 1 при проблемах)
SELFCHECK_MODE=""         # --selfcheck-install / --selfcheck-remove
SITE_TRAP=0               # --probe-alert: лог ловушки сканеров в nginx сайта
SITE_NEWS_DAYS=""         # --site-news-days N: шаг новостей «живого» сайта
SITE_STATE_DOMAIN=""      # домен из state-файла уже установленного сайта
SITE_ALLOW_VPN_WORD=0     # --site-allow-vpn-word: разрешить vpn/proxy в домене сайта (по умолчанию блок)
SITE_HTTP_PAGE=0          # --site-http-page: на :80 отдавать сайт, а не только 301
SITE_HTTP_PAGE_SET=""
SITE_EPOCH=""
# audit reachability side-channel (ICMP via check-host)
AUDIT_PING_DONE=0
AUDIT_PING_RU_OK=0
AUDIT_PING_RU_TOT=0
AUDIT_PING_FR_OK=0
AUDIT_PING_FR_TOT=0
AUDIT_XRAY_STDIN_CONFIG=0
AUDIT_XRAY_PID=""

INTERACTIVE=0
LOG_FILE="/var/log/gorecshit.log"

# Runtime detected
OS_ID=""
OS_VERSION=""
DETECTED_NODE_PORT=""
DETECTED_CLIENT_PORTS=()
DETECTED_CLIENT_UDP_PORTS=()
SSH_CLIENT_IP=""
CADDY_PRESENT=0
CHANGED_DOCKER=0
SKIPPED_DOCKER_RESTART=0
QDISC="fq"
NGINX_PRESENT=0

# Colors
if [[ -t 1 ]] || [[ "${FORCE_COLOR:-0}" == "1" ]]; then
  C_RESET='\033[0m'; C_RED='\033[0;31m'; C_GRN='\033[0;32m'
  C_YEL='\033[0;33m'; C_BLU='\033[0;34m'; C_CYN='\033[0;36m'; C_BOLD='\033[1m'
  C_DIM='\033[2m'; C_GREY='\033[90m'
else
  C_RESET=''; C_RED=''; C_GRN=''; C_YEL=''; C_BLU=''; C_CYN=''; C_BOLD=''
  C_DIM=''; C_GREY=''
fi

_log_ts() { date '+%Y-%m-%d %H:%M:%S %z'; }
_log_line() {
  local level="$1"; shift
  local msg="$*"
  local plain
  plain="[$(_log_ts)] [$level] $msg"
  if [[ -n "${LOG_FILE:-}" && "$DRY_RUN" -eq 0 && "$(id -u 2>/dev/null || echo 1)" -eq 0 ]]; then
    mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
    printf '%s\n' "$plain" >>"$LOG_FILE" 2>/dev/null || true
  fi
}
log()  { _log_line INFO "$*"; printf '%b[%s]%b %s\n' "${C_BLU}" "INFO" "${C_RESET}" "$*"; }
ok()   { _log_line OK "$*";   printf '%b[%s]%b %s\n' "${C_GRN}" " OK " "${C_RESET}" "$*"; }
warn() { _log_line WARN "$*"; printf '%b[%s]%b %s\n' "${C_YEL}" "WARN" "${C_RESET}" "$*"; }
err()  { _log_line ERR "$*";  printf '%b[%s]%b %s\n' "${C_RED}" "ERR " "${C_RESET}" "$*" >&2; }
step() { _log_line STEP "$*"; printf '\n%b==>%b %b%s%b\n' "${C_CYN}" "${C_RESET}" "${C_BOLD}" "$*" "${C_RESET}"; }

# Interactive I/O: under `curl|bash` / `bash <(curl)` stdin is the script; use /dev/tty.
can_prompt_user() {
  [[ "$ASSUME_YES" -eq 0 ]] || return 1
  [[ -r /dev/tty ]] && return 0
  [[ -t 0 && -t 1 ]] && return 0
  return 1
}

read_user_input() {
  # read_user_input VAR — reads one line from /dev/tty if available, else stdin
  local __ru_var="$1"
  if [[ -r /dev/tty ]]; then
    IFS= read -r "$__ru_var" < /dev/tty || true
  else
    IFS= read -r "$__ru_var" || true
  fi
}

prompt_user() {
  # prompt_user "text" VAR — print prompt (to tty if possible) and read answer
  local __msg="$1" __var="$2"
  if [[ -w /dev/tty ]]; then
    printf '%s' "$__msg" > /dev/tty
  else
    printf '%s' "$__msg"
  fi
  read_user_input "$__var"
}

rollback_hint_cmd() {
  # Prefer installed CLI; avoid printing /dev/fd/63 from bash <(curl)
  if [[ -x /usr/local/sbin/gorecshit ]] || command -v gorecshit >/dev/null 2>&1; then
    printf 'gorecshit --rollback'
  elif [[ -f /usr/local/sbin/gorecshit ]]; then
    printf 'bash /usr/local/sbin/gorecshit --rollback'
  else
    local src="${BASH_SOURCE[0]:-$0}"
    case "$src" in
      /dev/fd/*|/proc/self/fd/*|/proc/*/fd/*|-|'')
        printf 'bash install.sh --rollback   # или: curl … | bash — затем gorecshit --rollback'
        ;;
      *)
        printf 'bash %q --rollback' "$src"
        ;;
    esac
  fi
}

on_error() {
  local ec=$?
  err "Failed at line ${BASH_LINENO[0]} (exit ${ec}). Backups: ${BACKUP_DIR:-n/a}"
  err "Откат: $(rollback_hint_cmd)   (или ${BACKUP_DIR:-/root/hardening-backups/<ts>}/rollback.sh)"
  exit "$ec"
}
on_exit() {
  # Always put apt-daily / unattended-upgrades back if we paused them.
  restore_apt_timers 2>/dev/null || true
}
trap on_error ERR
trap on_exit EXIT

usage() {
  cat <<'EOF'
gorecshit — Remnawave VPN node hardening (Debian 11+ / Ubuntu 20.04+)

Usage:
  install.sh --panel-ip X.X.X.X [options]
  install.sh                         # interactive menu (Russian UI, TTY)
  gorecshit                          # same menu after install (/usr/local/bin/gorecshit)
  gorecshit --update                 # self-update from GitHub / jsDelivr
  install.sh --rollback | --uninstall
  install.sh --dry-run --panel-ip X.X.X.X [options]
  install.sh --refresh-lists         # only refresh scanner blocklist
  install.sh --status                # show hardening status
  install.sh --version               # print version
  install.sh --dpi-check             # node egress DNS/TLS checks + RU reachability/16 KB freeze test
  install.sh --audit                 # RU reachability + detectability self-audit (read-only)
  install.sh --speedtest [quick|full]  # server internet speed (download/upload/ping)
  install.sh --xhttp-nginx [--xhttp-domain D]  # VLESS XHTTP via nginx+TLS (no CDN) + panel JSON
  install.sh --speed-tune [all|sysctl|nginx]   # node speed-up: BBR/fq/buffers + nginx→Xray (xhttp); add --dry-run for a plan
  install.sh --stealth               # hide server fingerprints (banners/MOTD/ICMP FP/…)
  install.sh --site-domain D [--site-email E]   # node subdomain + Let's Encrypt + decoy website

Required (non-interactive apply):
  --panel-ip IP              Management/panel host allowed to reach NODE_PORT

Options:
  --node-port PORT|auto      remnanode API port (default: auto from /opt/remnanode/.env)
  --client-ports LIST|auto   TCP client ports (default: auto from xray inbounds / LISTEN ss, not ephemeral)
  --client-udp-ports LIST|auto  UDP client ports (default: auto from xray inbounds; ss fallback excludes ephemeral)
  --mode direct|cdn          direct: open detected xray ports; cdn: open 80/443, keep internal xray closed
  --allow-ssh-from IP,...    Extra IPs always allowed (SSH ignore + never-block)
  --ssh-port N               Add SSH listen port N (ufw first, sshd -t, keep 22 until confirmed)
  --blocklist-from SRC       Copy/fetch blocklist from ssh-host, URL, or local path (fallback)
  --modules LIST             Comma modules: ufw,blocklist,hide_ports,anti_probe,ssh,stealth,
                             fail2ban,sysctl,hostname,docker,egress_guard,decoy_web,site
                             (default: all enabled except decoy_web and site)
  --ipv6-off                 Opt-in: disable IPv6 via sysctl (default: keep IPv6 on; safer under dual-stack xray)
  --no-ipv6-off              Keep IPv6 enabled (default; retained for compatibility)
  --no-blocklist             Skip scanner ipset blocklist
  --no-hostname              Do not change hostname
  --no-hide-ports            Skip ICMP/closed-port hiding
  --no-anti-probe            Skip client-port rate limits
  --no-stealth               Skip stealth / not-look-like-VPN tweaks
  --no-egress-guard          Skip outbound SMTP block (abuse guard) for host + docker
  --egress-block-ports LIST  Outbound TCP ports to block (default: 25; e.g. 25,465,587)
  --decoy-web                Port 80 → 301 https via existing nginx (only if safe; else skip)
  --site                     Only the site module (menu 10): subdomain + Let's Encrypt + website
  --site-domain DOMAIN       Node subdomain (A record → this IP, Cloudflare "DNS only").
                             Alone = --site; with --panel-ip = added to full install
  --site-email EMAIL         Let's Encrypt account e-mail (optional)
  --site-theme T             random (default) or a fixed template:
                               it, photo, translate, coffee   — classic layout
                               architect  — architecture bureau (magazine layout)
                               bakery     — bakery (soft, pill menu, tiles)
                               bike       — bicycle repair (dark theme, price rows)
                               accounting — bookkeeping firm (sidebar, price table)
                               lingua     — language school (landing, big type)
                               florist    — flower shop (two columns, art block)
                               furniture  — joinery workshop (ledger grid)
                               travel     — travel blog (minimal single column)
                             Re-run keeps the installed site; random/--site-regen = new one
  --site-mode M              auto|selfsteal|public (auto: remnanode on host or 443 busy → selfsteal;
                             public only without remnanode; public on a node needs confirmation/--yes)
  --site-port N              Local TLS port for REALITY target (default 9443)
  --reality-port N           Public port of the REALITY inbound in the panel (Xray; default 443,
                             or the value saved in site.env). Menu 10 asks for it interactively
  --site-ca C                Menu 10 certificate: auto (default: Let's Encrypt, on rate limit / CA
                             down -> ZeroSSL via pinned acme.sh) | letsencrypt (no fallback) | zerossl
  --site-listen IP           Local listen address (default 127.0.0.1; docker0 IP if remnanode not host-net)
  --site-proxy-protocol      nginx expects PROXY protocol on the local port (set xver=1 in panel)
  --site-close-80            Close 80/tcp after issuing; certbot opens it briefly on renewal
  --site-seed S              Fixed seed: same domain+seed(+theme) = same site (reproducible)
  --site-regen               Re-run: new random template, palette, layout and texts
  --site-skip-dns-check      Skip A/AAAA → this IP check
  --tcp-timestamps-off       DEPRECATED (v2.9.0): ignored — timestamps=0 itself marks the server
  --tz ZONE|auto             Set timezone (default: leave as-is). auto = IP geolocation
  --yes                      Non-interactive (still requires --panel-ip or GORECSHIT_PANEL_IP)
  --relay-ips IP,...         Extra never-block / ACCEPT IPs (default: HAProxy relays)
  --no-docker-user           Skip DOCKER-USER NODE_PORT restriction (bridge publish)
  --docker-restart          After daemon.json change, restart Docker even with --yes (non-interactive)
  --no-docker-restart       Never restart Docker for daemon.json (skip apply)
  --no-nofile                Skip nofile 1048576 limits
  --no-resolv-v4             Keep IPv6 nameservers in resolv.conf even when IPv6 off
  --no-certbot-hooks         Skip certbot renew reload hooks for caddy/nginx
  --no-upgrade               Skip system apt full-upgrade before installing packages
  --dry-run, --check         Print actions / verify plan only; make no changes
  --refresh-lists            Only run scanner-block refresh
  --status                   Show current hardening status
  --update                   Self-update from GitHub by commit SHA (jsDelivr / cache-buster fallback)
  --fix-boot                 Rewrite ufw/scanner-block/anti-probe units (boot order) and repair a
                             half-loaded UFW via ufw reload (keeps SSH); also runs after --update
                             (v2.8.3+: also moves a public-mode site off 443 on a remnanode host)
  --site-fix-443             Site module: public → selfsteal (nginx leaves 443 to Xray, site only on
                             127.0.0.1:9443); backup + nginx -t + reload, restore on failure
  --version                  Print script version and exit

Anti-detection (v2.9.0; all opt-in, audit is read-only):
  --find-sni [IP]            Scan this /24 for neighbours with TLS1.3 + h2 + valid cert (slow, read-only)
  --site-refresh             Add dated news + sitemap to the decoy site (no nginx changes)
  --site-autorefresh on|off  Daily timer for --site-refresh
  --site-http-page           Site module: serve the site on :80 too (default: 301 → https)
  --site-allow-vpn-word      Site module: allow vpn/proxy/… in the domain (blocked by default)
  --web-profile on|off       "Normal website": ping replies, closed TCP ports send RST (via UFW rules)
  --helper-xhttp [PORT]      Print panel JSON for VLESS+xhttp(packet-up)+REALITY on PORT (default 8443)
  --helper-hy2 [PORT]        Print panel JSON for Hysteria2 + Salamander on UDP PORT (default 443)
  --open-ports               With --helper-*: open the port in UFW without asking
  --freeze-test              RU reachability + "16 KB freeze" test via check-host (needs decoy site)
  --selfcheck                Short self-check (443, site, cert, DNS, RU reachability); rc 1 on problems
  --selfcheck-install        Daily self-check timer (optional Telegram: GORECSHIT_TG_TOKEN/_CHAT or prompt)
  --selfcheck-remove         Remove the daily self-check timer
  --site-alive [on|off]      "Live" decoy site: daily timer adds news (every --site-news-days N, default 3),
                             updates sitemap.xml lastmod and rss.xml (no nginx changes)
  --bg-traffic on|off        OFF by default. Light random outbound HTTPS to ordinary sites (check hoster ToS)
  --probe-alert on|off       Scanner trap: nginx site log + 10-min parser, Telegram alert per /24 (rate-limited)
  --probe-scan               Parse the trap log now
  --canary on|off            Run on a RU VPS: hourly TCP+TLS(SNI) check of nodes in /etc/gorecshit/canary.list
  --canary-add "H[:P] [SNI] [name]"  Add a node to the canary list;  --canary-run  check now
  --spare-export [FILE]      Reserve bundle for a replacement node (no keys/certs/tokens) + bringup.sh
  --spare-import FILE        Unpack a reserve bundle and show the steps
  --suggest-domains          Neutral domain ideas + random theme/seed (unique site per node)
  --conn-warn IPS[:CONNS]    Audit threshold "too many users on one IP" (default 150:3000; env GORECSHIT_CONN_WARN)
  --sub-check [URL]          Check a subscription link: warn if this node's raw IP is used instead of a domain
                             (URL or env GORECSHIT_SUB_URL; the URL is never printed; with --audit runs inside it)
  --dpi-check                Egress DNS/TLS from this node + RU reachability / 16 KB freeze test (check-host)
  --audit                    RU block check + Shodan InternetDB + port/IPv6 exposure + active
                             REALITY probe + giveaways (PTR/banners/MTU/egress) — read-only
  --speedtest [quick|full]   Server internet speed test (default: quick). Prefers official
                             Ookla CLI if present; otherwise offers to install the official
                             tgz (x86_64/aarch64, --accept-license --accept-gdpr) when you
                             confirm or pass --yes; else curl to Cloudflare, Hetzner, OVH
                             and Selectel (RU). Does not change the system or touch Xray.
  --speedtest-server ID      Optional Ookla server id (together with --speedtest)

VLESS XHTTP via nginx + TLS (v2.10.0, direct, no CDN; menu 13):
  --xhttp-nginx              Install: domain → A-record check → nginx (nginx.org stable) + certbot
                             → Let's Encrypt (webroot /var/www/certbot) → /etc/nginx/conf.d/DOMAIN.conf
                             (location PATH → 127.0.0.1:PORT) → JSON for the Remnawave profile + host
  --xhttp-domain D           Domain (A record → this server, Cloudflare grey cloud only)
  --xhttp-path P             XHTTP path (default /xh; must match profile and host)
  --xhttp-port N             Local Xray port on 127.0.0.1 (default 10000); NODE_PORT is not changed
  --xhttp-email E            Let's Encrypt e-mail (optional)
  --xhttp-theme T            Site on /: none (404, default with --yes), random or a template name
  --xhttp-site [T]           Later: switch only the site on / (none|random|template); asks if omitted
  --xhttp-json               Print the panel JSON again (saved in /var/lib/gorecshit/xhttp-D-*.json)
  --xhttp-skip-dns-check     Skip the A-record check
  --speed-tune [PART]        BBR+fq+buffers (/etc/sysctl.d/99-zz-bbr.conf) and nginx→Xray tuning for xhttp
                             (upstream keepalive 64, no buffering, Connection "", 300s timeouts, http2).
                             PART = all (default) | sysctl | nginx. Backups: /var/lib/gorecshit/. Use --dry-run for a plan.
  --xhttp-force              Overwrite the REALITY decoy site on this domain after a warning
                             (same consent as --yes). If Xray/REALITY holds 443, still refused.
  --stealth                  Hide server fingerprints (SSH banner/MOTD/TTL/ICMP FP; ask before risky)
  --rollback / --uninstall   Restore latest backup under /root/hardening-backups/
  -h, --help                 Show this help

Env: GORECSHIT_PANEL_IP, GORECSHIT_NODE_PORT, GORECSHIT_RELAY_IPS, GORECSHIT_LOG_FILE,
     GORECSHIT_BLOCKLIST_FROM, GORECSHIT_MODULES, GORECSHIT_NO_UPGRADE=1

One-liner:
  bash <(curl -Ls https://raw.githubusercontent.com/gorecvpn/gorecshit/main/install.sh) --panel-ip X.X.X.X --yes
EOF
}

is_ipv4() {
  local ip="$1"
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS=.
  # shellcheck disable=SC2086
  set -- $ip
  [[ $1 -le 255 && $2 -le 255 && $3 -le 255 && $4 -le 255 ]]
}

is_ipv6() {
  # Bracketed literal, optional zone/CIDR; hex/colons or IPv4-mapped tail.
  local ip="${1-}"
  [[ -n "$ip" ]] || return 1
  if [[ "$ip" == \[* ]]; then
    [[ "$ip" == *']'* ]] || return 1
    ip="${ip#\[}"
    ip="${ip%%]*}"
  fi
  ip="${ip%%/*}"
  ip="${ip%%\%*}"
  [[ "$ip" == *:* ]] || return 1
  [[ "$ip" != *::*::* ]] || return 1
  if [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]]; then
    return 0
  fi
  if [[ "$ip" =~ ^[0-9a-fA-F:]*:[fF]{4}:([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    return 0
  fi
  if [[ "$ip" =~ ^::[fF]{4}:([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    return 0
  fi
  return 1
}

_site_normalize_domain_input() {
  # trim, lowercase, strip scheme/path/trailing dot
  local d="${1-}"
  d="$(tr -d ' \r' <<<"$d")"
  d="${d,,}"
  d="${d#http://}"
  d="${d#https://}"
  d="${d%%/*}"
  d="${d%.}"
  printf '%s' "$d"
}

_site_input_is_ip() {
  # true if the user pasted an IPv4/IPv6 (optionally in brackets, with :port)
  local d="$1"
  d="$(_site_normalize_domain_input "$d")"
  [[ -n "$d" ]] || return 1
  if [[ "$d" =~ ^\[([0-9a-f:.]{2,})\](:[0-9]+)?$ ]]; then
    is_ipv6 "${BASH_REMATCH[1]}" && return 0
    return 1
  fi
  if [[ "$d" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]+)?$ ]]; then
    is_ipv4 "${d%%:*}" && return 0
    return 1
  fi
  is_ipv4 "$d" && return 0
  is_ipv6 "$d" && return 0
  return 1
}

_site_ip_hint() {
  err "Нужен поддомен, а не IP-адрес. Создайте A-запись «домен → IP этой ноды» (в Cloudflare — серое облако, DNS only), подождите 1–5 минут и введите имя вроде cdn.example.com."
}


is_port() {
  local p="$1"
  [[ "$p" =~ ^[0-9]+$ ]] && (( p >= 1 && p <= 65535 ))
}

ss_local_addr() {
  # First Local Address:Port token from an ss line (column layout varies by ss version)
  local line="$1"
  awk '{
    for (i=1; i<=NF; i++) {
      if ($i ~ /^\*:([0-9]+)$/) { print $i; exit }
      if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+%[A-Za-z0-9._-]+:[0-9]+$/) { print $i; exit }
      if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$/) { print $i; exit }
      if ($i ~ /^\[[0-9a-fA-F:]+\]:[0-9]+$/) { print $i; exit }
      if ($i ~ /^::1:[0-9]+$/) { print $i; exit }
    }
  }' <<<"$line"
}

ss_is_loopback_addr() {
  local addr="$1"
  [[ "$addr" == 127.* || "$addr" == \[::1\]:* || "$addr" == ::1:* || "$addr" == *%lo:* ]]
}


run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b %s\n' "${C_YEL}" "${C_RESET}" "$*"
    return 0
  fi
  "$@"
}

run_sh() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b sh -c %q\n' "${C_YEL}" "${C_RESET}" "$*"
    return 0
  fi
  bash -c "$*"
}

write_content() {
  local path="$1"
  local content="$2"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b write %s (%d bytes)\n' "${C_YEL}" "${C_RESET}" "$path" "${#content}"
    return 0
  fi
  mkdir -p "$(dirname "$path")"
  printf '%s' "$content" >"$path"
}

backup_file() {
  local f="$1"
  [[ -e "$f" ]] || return 0
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b backup %s -> %s\n' "${C_YEL}" "${C_RESET}" "$f" "${BACKUP_DIR}${f}"
    return 0
  fi
  local dest="${BACKUP_DIR}${f}"
  mkdir -p "$(dirname "$dest")"
  cp -a "$f" "$dest"
}

# ---- sshd config test / reload helpers (v2.8.2) ----
# Ubuntu 22.10+/24.04 run sshd via ssh.socket: the privilege separation dir /run/sshd is a
# RuntimeDirectory of ssh.service and does not exist until sshd has actually been started, so
# `sshd -t` fails with "Missing privilege separation directory: /run/sshd" whatever the config
# says. Every sshd -t / -T in this script goes through sshd_run → sshd_prepare_test.
SSHD_BIN=""
SSHD_TEST_ERR=""
sshd_bin() {
  if [[ -z "$SSHD_BIN" ]]; then
    SSHD_BIN="$(command -v sshd 2>/dev/null || true)"
    if [[ -z "$SSHD_BIN" && -x /usr/sbin/sshd ]]; then SSHD_BIN=/usr/sbin/sshd; fi
  fi
  [[ -n "$SSHD_BIN" ]] || return 1
  printf '%s' "$SSHD_BIN"
}
sshd_prepare_test() {
  install -d -m 0755 -o root -g root /run/sshd 2>/dev/null || mkdir -p /run/sshd 2>/dev/null || true
  if [[ ! -d /var/run/sshd ]]; then
    install -d -m 0755 -o root -g root /var/run/sshd 2>/dev/null || mkdir -p /var/run/sshd 2>/dev/null || true
  fi
  return 0
}
# sshd_run ARGS… — run sshd (e.g. -t, -T, -t -f FILE) after preparing /run/sshd.
# stdout passes through; stderr is kept in SSHD_TEST_ERR. Returns sshd's exit code.
sshd_run() {
  local bin rc=0 errf
  SSHD_TEST_ERR=""
  if ! bin="$(sshd_bin)"; then
    SSHD_TEST_ERR="sshd binary not found"
    return 127
  fi
  sshd_prepare_test
  errf="$(mktemp)"
  "$bin" "$@" 2>"$errf" || rc=$?
  SSHD_TEST_ERR="$(cat "$errf" 2>/dev/null || true)"
  rm -f "$errf"
  return "$rc"
}
sshd_test() { sshd_run -t "$@" >/dev/null; }
# Print the captured sshd stderr (multi-line) as warnings.
sshd_print_err() {
  local line
  [[ -n "$SSHD_TEST_ERR" ]] || { warn "  (sshd не вывел текст ошибки)"; return 0; }
  while IFS= read -r line; do
    [[ -n "$line" ]] && warn "  sshd: ${line}"
  done <<<"$SSHD_TEST_ERR"
  return 0
}
# sshd_probe_option "Keyword value" [base_body]
#   0 = supported, 1 = unsupported (sshd says Bad configuration option / Unsupported option),
#   2 = inconclusive (any other error; details in SSHD_TEST_ERR).
sshd_probe_option() {
  local opt="$1" base="${2:-}" key testconf rc=0
  key="${opt%% *}"
  testconf="$(mktemp)"
  printf '%s\n%s\n' "$base" "$opt" >"$testconf"
  sshd_test -f "$testconf" || rc=$?
  rm -f "$testconf"
  [[ "$rc" -eq 0 ]] && return 0
  if grep -qiE "(Bad configuration option|Unsupported option)[: ]+${key}\b" <<<"$SSHD_TEST_ERR"; then
    return 1
  fi
  return 2
}
ssh_socket_mode() {
  command -v systemctl >/dev/null 2>&1 || return 1
  systemctl is-active --quiet ssh.socket 2>/dev/null
}
ssh_port_listening() {
  local out
  out="$(ss -Hlnt 2>/dev/null || true)"
  awk -v p="$1" '{n=split($4,a,":"); if (a[n]==p) f=1} END{exit f?0:1}' <<<"$out"
}
# sshd_apply_config [ports_changed=0|1] — apply an already validated sshd config without
# locking anyone out. Existing sessions survive (KillMode=process, socket restart keeps them).
#  * ssh.socket (Ubuntu 22.10+): Port/ListenAddress live in the socket unit generated by
#    sshd-socket-generator → daemon-reload + restart ssh.socket; other options → reload
#    ssh.service only if it runs (otherwise the next connection reads the new config).
#  * classic ssh.service / sshd.service: reload (SIGHUP re-exec, re-binds ports), else restart.
sshd_apply_config() {
  local ports_changed="${1:-0}" p
  if ssh_socket_mode; then
    if [[ "$ports_changed" -eq 1 ]]; then
      log "ssh.socket: daemon-reload + restart ssh.socket (Port/ListenAddress)"
      systemctl daemon-reload 2>/dev/null || true
      if ! systemctl restart ssh.socket 2>/dev/null; then
        warn "restart ssh.socket не удался — возвращаю ssh.service"
        systemctl start ssh.socket 2>/dev/null || systemctl restart ssh.service 2>/dev/null || true
      fi
    fi
    if systemctl is-active --quiet ssh.service 2>/dev/null; then
      systemctl reload ssh.service 2>/dev/null || true
    fi
  else
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || \
      systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
  fi
  # Lockout guard: 22 (or whatever sshd was on) must still listen
  sleep 1
  if ! ssh_port_listening 22 && [[ -n "$(sshd_bin 2>/dev/null)" ]]; then
    local -a want=()
    mapfile -t want < <(sshd_run -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -u || true)
    for p in "${want[@]}"; do
      ssh_port_listening "$p" && return 0
    done
    warn "sshd не слушает порт после применения — пробую поднять ssh снова"
    if ssh_socket_mode || systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
      systemctl start ssh.socket 2>/dev/null || true
    fi
    systemctl start ssh 2>/dev/null || systemctl start sshd 2>/dev/null || true
  fi
  return 0
}
# sshd_restart_after_restore — after rollback: only touch ssh if the restored config is valid.
sshd_restart_after_restore() {
  if ! sshd_test; then
    warn "sshd -t после восстановления не прошёл — ssh не перезапускаю (текущий sshd продолжает работать):"
    sshd_print_err
    return 0
  fi
  sshd_apply_config 1
}

foreach_csv() {
  local csv="$1" a
  local IFS=,
  for a in $csv; do
    a="$(echo "$a" | tr -d ' ')"
    [[ -n "$a" ]] && printf '%s\n' "$a"
  done
}

foreach_csv_ip() { foreach_csv "$1"; }

apply_modules_csv() {
  local csv="$1"
  [[ -z "$csv" ]] && return 0
  # If modules specified, first disable all optional modules then enable listed
  DO_UFW=0; DO_BLOCKLIST=0; DO_HIDE_PORTS=0; DO_ANTI_PROBE=0
  DO_SSH=0; DO_STEALTH=0; DO_FAIL2BAN=0; DO_SYSCTL=0
  DO_HOSTNAME=0; DO_DOCKER_JOURNAL=0; DO_DOCKER_USER=0; DO_NOFILE=0
  DO_RESOLV_V4=0; DO_CERTBOT_HOOKS=0; DO_EGRESS_GUARD=0
  local m
  while IFS= read -r m; do
    case "$m" in
      ufw) DO_UFW=1 ;;
      blocklist|mirrors|sources) DO_BLOCKLIST=1 ;;
      hide_ports|hide|icmp) DO_HIDE_PORTS=1 ;;
      anti_probe|antiprobing|probe) DO_ANTI_PROBE=1 ;;
      ssh) DO_SSH=1 ;;
      stealth|stealthy) DO_STEALTH=1 ;;
      fail2ban|f2b) DO_FAIL2BAN=1 ;;
      sysctl|bbr) DO_SYSCTL=1; DO_NOFILE=1 ;;
      hostname|tz) DO_HOSTNAME=1 ;;
      egress_guard|egress|smtp) DO_EGRESS_GUARD=1 ;;
      decoy_web|decoy) DO_DECOY_WEB=1 ;;
      site|camouflage|website) DO_SITE=1 ;;
      docker|journald|journal)
        DO_DOCKER_JOURNAL=1; DO_DOCKER_USER=1; DO_RESOLV_V4=1; DO_CERTBOT_HOOKS=1; DO_NOFILE=1 ;;
      all)
        DO_UFW=1; DO_BLOCKLIST=1; DO_HIDE_PORTS=1; DO_ANTI_PROBE=1
        DO_SSH=1; DO_STEALTH=1; DO_FAIL2BAN=1; DO_SYSCTL=1
        DO_HOSTNAME=1; DO_DOCKER_JOURNAL=1; DO_DOCKER_USER=1; DO_NOFILE=1
        DO_RESOLV_V4=1; DO_CERTBOT_HOOKS=1; DO_EGRESS_GUARD=1 ;;
      minimum|min)
        DO_UFW=1; DO_SSH=1; DO_FAIL2BAN=1; DO_SYSCTL=1; DO_BLOCKLIST=1
        DO_HIDE_PORTS=1; DO_DOCKER_USER=1; DO_EGRESS_GUARD=1 ;;
      *) warn "Unknown module: $m" ;;
    esac
  done < <(foreach_csv "$csv")
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --panel-ip) PANEL_IP="${2:-}"; shift 2 ;;
      --node-port) NODE_PORT="${2:-}"; shift 2 ;;
      --client-ports) CLIENT_PORTS="${2:-}"; shift 2 ;;
      --client-udp-ports) CLIENT_UDP_PORTS="${2:-}"; shift 2 ;;
      --mode) MODE="${2:-}"; shift 2 ;;
      --allow-ssh-from) ALLOW_SSH_FROM="${2:-}"; shift 2 ;;
      --ssh-port) SSH_PORT_NEW="${2:-}"; shift 2 ;;
      --blocklist-from) BLOCKLIST_FROM="${2:-}"; shift 2 ;;
      --modules) MODULES_CSV="${2:-}"; shift 2 ;;
      --ipv6-off) IPV6_OFF=1; shift ;;
      --no-ipv6-off) IPV6_OFF=0; shift ;;
      --no-blocklist) DO_BLOCKLIST=0; shift ;;
      --no-hostname) DO_HOSTNAME=0; shift ;;
      --no-hide-ports) DO_HIDE_PORTS=0; shift ;;
      --no-anti-probe) DO_ANTI_PROBE=0; shift ;;
      --no-stealth) DO_STEALTH=0; shift ;;
      --no-egress-guard) DO_EGRESS_GUARD=0; shift ;;
      --egress-block-ports) EGRESS_BLOCK_PORTS="${2:-}"; shift 2 ;;
      --decoy-web) DO_DECOY_WEB=1; shift ;;
      --site) DO_SITE_ONLY=1; shift ;;
      --site-domain) SITE_DOMAIN="${2:-}"; shift 2 ;;
      --site-email) SITE_EMAIL="${2:-}"; shift 2 ;;
      --site-theme)
        SITE_THEME="${2:-random}"; SITE_THEME_SET=1; shift 2
        if [[ "$SITE_THEME" == "auto" || "$SITE_THEME" == "random" ]]; then SITE_THEME="random"; SITE_REGEN=1; fi
        ;;
      --site-regen) SITE_REGEN=1; shift ;;
      --site-mode) SITE_MODE="${2:-auto}"; shift 2 ;;
      --site-port) SITE_PORT="${2:-}"; SITE_PORT_SET=1; shift 2 ;;
      --reality-port) SITE_REALITY_PORT="${2:-}"; SITE_REALITY_PORT_SET=1; shift 2 ;;
      --site-ca)
        SITE_CA="${2:-auto}"
        case "$SITE_CA" in auto|letsencrypt|zerossl) ;; *) err "--site-ca: auto|letsencrypt|zerossl"; exit 2 ;; esac
        shift 2 ;;
      --site-listen) SITE_LISTEN="${2:-}"; SITE_LISTEN_SET=1; shift 2 ;;
      --site-proxy-protocol) SITE_PP=1; SITE_PP_SET=1; shift ;;
      --site-close-80) SITE_CLOSE80=1; shift ;;
      --site-seed) SITE_SEED="${2:-}"; SITE_SEED_SET=1; shift 2 ;;
      --site-skip-dns-check) SITE_SKIP_DNS=1; shift ;;
      --tcp-timestamps-off)
        warn "--tcp-timestamps-off устарел (v2.9.0) и игнорируется: tcp_timestamps=0 сам выделяет сервер. Вернуть: gorecshit --stealth"
        shift ;;
      --find-sni)
        DO_FIND_SNI=1
        if [[ "${2:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then FIND_SNI_IP="$2"; shift 2; else shift; fi ;;
      --site-refresh) DO_SITE_REFRESH=1; shift ;;
      --site-autorefresh)
        SITE_AUTOREFRESH="${2:-}"
        [[ "$SITE_AUTOREFRESH" == "on" || "$SITE_AUTOREFRESH" == "off" ]] || { err "--site-autorefresh on|off"; exit 2; }
        shift 2 ;;
      --site-http-page) SITE_HTTP_PAGE=1; SITE_HTTP_PAGE_SET=1; shift ;;
      --site-allow-vpn-word) SITE_ALLOW_VPN_WORD=1; shift ;;
      --web-profile)
        if [[ "${2:-}" == "on" || "${2:-}" == "off" ]]; then WEB_PROFILE="$2"; shift 2; else WEB_PROFILE="on"; shift; fi ;;
      --helper-xhttp)
        HELPER_XHTTP=1
        if [[ "${2:-}" =~ ^[0-9]+$ ]]; then HELPER_XHTTP_PORT="$2"; shift 2; else shift; fi ;;
      --helper-hy2)
        HELPER_HY2=1
        if [[ "${2:-}" =~ ^[0-9]+$ ]]; then HELPER_HY2_PORT="$2"; shift 2; else shift; fi ;;
      --open-ports) OPEN_PORTS=1; shift ;;
      --freeze-test) DO_FREEZE_TEST=1; shift ;;
      --selfcheck) DO_SELFCHECK=1; shift ;;
      --selfcheck-install) SELFCHECK_MODE="on"; shift ;;
      --selfcheck-remove) SELFCHECK_MODE="off"; shift ;;
      --site-alive)
        if [[ "${2:-}" == "on" || "${2:-}" == "off" ]]; then SITE_ALIVE="$2"; shift 2; else SITE_ALIVE="on"; shift; fi ;;
      --site-news-days)
        [[ "${2:-}" =~ ^[0-9]+$ && "$2" -ge 1 && "$2" -le 60 ]] || { err "--site-news-days 1..60"; exit 1; }
        SITE_NEWS_DAYS="$2"; shift 2 ;;
      --bg-traffic)
        if [[ "${2:-}" == "on" || "${2:-}" == "off" ]]; then BG_TRAFFIC="$2"; shift 2; else BG_TRAFFIC="on"; shift; fi ;;
      --bg-traffic-run) DO_BG_RUN=1; shift ;;
      --probe-alert)
        if [[ "${2:-}" == "on" || "${2:-}" == "off" ]]; then PROBE_ALERT="$2"; shift 2; else PROBE_ALERT="on"; shift; fi ;;
      --probe-scan) DO_PROBE_SCAN=1; shift ;;
      --canary)
        if [[ "${2:-}" == "on" || "${2:-}" == "off" ]]; then CANARY_MODE="$2"; shift 2; else CANARY_MODE="on"; shift; fi ;;
      --canary-add) CANARY_ADD="${2:-}"; [[ -n "$CANARY_ADD" ]] || { err "--canary-add \"HOST[:PORT] [SNI] [имя]\""; exit 1; }; shift 2 ;;
      --canary-run) DO_CANARY_RUN=1; shift ;;
      --spare-export)
        DO_SPARE_EXPORT=1
        if [[ -n "${2:-}" && "${2:-}" != --* ]]; then SPARE_EXPORT="$2"; shift 2; else shift; fi ;;
      --spare-import) SPARE_IMPORT="${2:-}"; [[ -n "$SPARE_IMPORT" ]] || { err "--spare-import ФАЙЛ"; exit 1; }; shift 2 ;;
      --suggest-domains) DO_SUGGEST=1; shift ;;
      --conn-warn)
        if [[ "${2:-}" =~ ^[0-9]+(:[0-9]+)?$ ]]; then
          CONN_WARN_SET=1; CONN_WARN_IPS="${2%%:*}"; [[ "$2" == *:* ]] && CONN_WARN_CONNS="${2##*:}"; shift 2
        else
          err "--conn-warn IPS[:CONNS], например --conn-warn 200:5000"; exit 1
        fi ;;
      --sub-check)
        if [[ "${2:-}" =~ ^https?:// ]]; then SUB_CHECK_URL="$2"; shift 2; else SUB_CHECK_URL=""; shift; fi
        DO_SUB_CHECK=1 ;;
      --tz) TZ_OPT="${2:-}"; shift 2 ;;
      --relay-ips) RELAY_IPS="${2:-}"; shift 2 ;;
      --no-docker-user) DO_DOCKER_USER=0; shift ;;
      --docker-restart) FORCE_DOCKER_RESTART=1; shift ;;
      --no-docker-restart) NO_DOCKER_RESTART=1; shift ;;
      --no-nofile) DO_NOFILE=0; shift ;;
      --no-resolv-v4) DO_RESOLV_V4=0; shift ;;
      --no-certbot-hooks) DO_CERTBOT_HOOKS=0; shift ;;
      --no-upgrade) NO_UPGRADE=1; shift ;;
      --yes|-y) ASSUME_YES=1; CLI_ASSUME_YES=1; shift ;;
      --dry-run|--check) DRY_RUN=1; CHECK_ONLY=1; shift ;;
      --refresh-lists) DO_REFRESH_LISTS_ONLY=1; shift ;;
      --status) DO_STATUS_ONLY=1; shift ;;
      --update) DO_UPDATE_ONLY=1; shift ;;
      --fix-boot|--repair-firewall) DO_FIX_BOOT_ONLY=1; shift ;;
      --site-fix-443) DO_SITE_FIX443_ONLY=1; shift ;;
      --version|-V) printf '%s\n' "$VERSION"; exit 0 ;;
      --speedtest)
        DO_SPEEDTEST=1
        if [[ -n "${2:-}" && "${2:-}" != --* ]]; then
          case "${2,,}" in
            quick|full) SPEEDTEST_MODE="${2,,}"; shift 2 ;;
            *) err "Неизвестный режим --speedtest: $2 (нужно quick или full)"; exit 2 ;;
          esac
        else
          shift
        fi ;;
      --speedtest-server)
        SPEEDTEST_SERVER="${2:-}"
        [[ "$SPEEDTEST_SERVER" =~ ^[0-9]+$ ]] || { err "--speedtest-server принимает числовой ID сервера Ookla"; exit 2; }
        shift 2 ;;
      --xhttp-nginx) DO_XHTTP_NGINX=1; shift ;;
      --xhttp-domain) XH_DOMAIN="${2:-}"; XH_DOMAIN_SET=1; shift 2 ;;
      --xhttp-path)
        XH_PATH="${2:-}"; XH_PATH_SET=1
        [[ "$XH_PATH" == /* ]] || XH_PATH="/${XH_PATH}"
        _xh_valid_path "$XH_PATH" || { err "--xhttp-path: путь вида /xh (латиница, цифры, . _ ~ -)"; exit 2; }
        shift 2 ;;
      --xhttp-port)
        XH_PORT="${2:-}"; XH_PORT_SET=1
        { is_port "$XH_PORT" && [[ "$XH_PORT" != 80 && "$XH_PORT" != 443 ]]; } || { err "--xhttp-port: 1–65535, не 80/443"; exit 2; }
        shift 2 ;;
      --xhttp-email) XH_EMAIL="${2:-}"; shift 2 ;;
      --xhttp-theme)
        XH_THEME="${2:-}"; XH_THEME_SET=1
        _xh_valid_theme "$XH_THEME" || { err "--xhttp-theme: none|random|${SITE_THEMES// /|}"; exit 2; }
        shift 2 ;;
      --xhttp-site)
        DO_XHTTP_SITE=1
        if [[ -n "${2:-}" && "${2:-}" != --* ]]; then
          XH_SITE_SWITCH="$2"
          _xh_valid_theme "$XH_SITE_SWITCH" || { err "--xhttp-site: none|random|${SITE_THEMES// /|}"; exit 2; }
          shift 2
        else
          shift
        fi ;;
      --xhttp-json) DO_XHTTP_JSON=1; shift ;;
      --xhttp-skip-dns-check) XH_SKIP_DNS=1; shift ;;
      --xhttp-force) XH_FORCE=1; shift ;;
      --speed-tune)
        DO_SPEED_TUNE=1
        if [[ -n "${2:-}" && "${2,,}" =~ ^(all|sysctl|nginx)$ ]]; then SPEED_TUNE_PART="${2,,}"; shift 2; else shift; fi ;;
      --dpi-check) DO_DPI_CHECK=1; shift ;;
      --audit) DO_AUDIT=1; shift ;;
      --stealth) DO_FINGERPRINT_ONLY=1; shift ;;
      --rollback|--uninstall) DO_ROLLBACK=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) err "Unknown option: $1"; usage; exit 2 ;;
    esac
  done
  if [[ -z "$PANEL_IP" && -n "${GORECSHIT_PANEL_IP:-}" ]]; then
    PANEL_IP="$GORECSHIT_PANEL_IP"
  fi
  if [[ "$NODE_PORT" == "auto" && -n "${GORECSHIT_NODE_PORT:-}" ]]; then
    NODE_PORT="$GORECSHIT_NODE_PORT"
  fi
  if [[ -n "${GORECSHIT_RELAY_IPS:-}" ]]; then
    RELAY_IPS="$GORECSHIT_RELAY_IPS"
  fi
  if [[ -n "${GORECSHIT_LOG_FILE:-}" ]]; then
    LOG_FILE="$GORECSHIT_LOG_FILE"
  fi
  if [[ -z "$BLOCKLIST_FROM" && -n "${GORECSHIT_BLOCKLIST_FROM:-}" ]]; then
    BLOCKLIST_FROM="$GORECSHIT_BLOCKLIST_FROM"
  fi
  if [[ -z "$MODULES_CSV" && -n "${GORECSHIT_MODULES:-}" ]]; then
    MODULES_CSV="$GORECSHIT_MODULES"
  fi
  if [[ -n "$MODULES_CSV" ]]; then
    apply_modules_csv "$MODULES_CSV"
  fi
  case "${GORECSHIT_NO_UPGRADE:-}" in
    1|true|TRUE|yes|YES|on|ON) NO_UPGRADE=1 ;;
  esac
  if [[ -n "$SSH_PORT_NEW" ]] && ! is_port "$SSH_PORT_NEW"; then
    err "Invalid --ssh-port: $SSH_PORT_NEW"; exit 2
  fi
  if [[ -n "$SITE_LISTEN_SET" ]] && ! is_ipv4 "$SITE_LISTEN"; then
    err "Invalid --site-listen: $SITE_LISTEN (IPv4)"; exit 2
  fi
  # --site-domain: alone → site-only run; with --panel-ip → part of the full install
  if [[ -n "$SITE_DOMAIN" ]]; then
    SITE_DOMAIN="$(_site_normalize_domain_input "$SITE_DOMAIN")"
    if _site_input_is_ip "$SITE_DOMAIN"; then
      _site_ip_hint
      err "Флаг --site-domain принимает имя поддомена, не IP."
      exit 2
    fi
    if [[ -n "$PANEL_IP" ]]; then DO_SITE=1; else DO_SITE_ONLY=1; fi
  fi
  # --xhttp-domain: тот же отказ для IP, что и у --site-domain
  if [[ -n "$XH_DOMAIN" ]]; then
    XH_DOMAIN="$(_site_normalize_domain_input "$XH_DOMAIN")"
    if _site_input_is_ip "$XH_DOMAIN"; then
      _site_ip_hint
      err "Флаг --xhttp-domain принимает имя поддомена, не IP."
      exit 2
    fi
    if ! _site_valid_domain "$XH_DOMAIN"; then
      err "Некорректный --xhttp-domain: ${XH_DOMAIN} (нужно вида xh.example.com)"
      exit 2
    fi
  fi
  if [[ -n "$XH_EMAIL" && ! "$XH_EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]]; then
    err "Некорректный --xhttp-email: ${XH_EMAIL}"; exit 2
  fi
}


prompt_panel_ip() {
  if [[ -n "$PANEL_IP" ]]; then return 0; fi
  if [[ "$DO_ROLLBACK" -eq 1 || "$DO_STATUS_ONLY" -eq 1 || "$DO_REFRESH_LISTS_ONLY" -eq 1 || "$DO_DPI_CHECK" -eq 1 || "$DO_AUDIT" -eq 1 || "$DO_SPEEDTEST" -eq 1 || "$DO_FINGERPRINT_ONLY" -eq 1 || "$DO_UPDATE_ONLY" -eq 1 || "$DO_FIX_BOOT_ONLY" -eq 1 || "$DO_SITE_FIX443_ONLY" -eq 1 ]]; then return 0; fi
  if [[ "$ASSUME_YES" -eq 1 ]]; then
    err "--panel-ip is required (or set GORECSHIT_PANEL_IP). Refusing non-interactive without it."
    exit 2
  fi
  if ! can_prompt_user; then
    err "Нет интерактива (/dev/tty) и --panel-ip не задан. Передайте --panel-ip X.X.X.X"
    exit 2
  fi
  local ans=""
  while true; do
    prompt_user 'Введите IPv4 панели / management (обязательно): ' ans
    if is_ipv4 "$ans"; then
      PANEL_IP="$ans"
      break
    fi
    warn "Некорректный IPv4: $ans"
  done
}

detect_ssh_client() {
  SSH_CLIENT_IP=""
  if [[ -n "${SSH_CLIENT:-}" ]]; then
    SSH_CLIENT_IP="${SSH_CLIENT%% *}"
  elif [[ -n "${SSH_CONNECTION:-}" ]]; then
    SSH_CLIENT_IP="${SSH_CONNECTION%% *}"
  fi
  if [[ -n "$SSH_CLIENT_IP" ]] && ! is_ipv4 "$SSH_CLIENT_IP"; then
    SSH_CLIENT_IP=""
  fi
}

whitelist_ips_csv() {
  local out=("127.0.0.1/8" "::1")
  if [[ -n "$PANEL_IP" ]]; then out+=("$PANEL_IP"); fi
  if [[ -n "$SSH_CLIENT_IP" ]]; then out+=("$SSH_CLIENT_IP"); fi
  local a
  while IFS= read -r a; do out+=("$a"); done < <(foreach_csv_ip "$ALLOW_SSH_FROM")
  while IFS= read -r a; do out+=("$a"); done < <(foreach_csv_ip "$RELAY_IPS")
  printf '%s ' "${out[@]}"
}

remnanode_running() {
  command -v docker >/dev/null 2>&1 || return 1
  docker ps --format '{{.Names}}' 2>/dev/null | grep -qiE 'remnanode|rw-core|xray' && return 0
  return 1
}

# ---------- Interactive Russian menu ----------
menu_sep() {
  printf '%b%s%b\n' "${C_DIM}" "────────────────────────────────────────" "${C_RESET}"
}

# Compact one-line status for the menu header (no secrets).
print_menu_status_line() {
  local ufw_s="ufw off" f2b_s="fail2ban off" ipset_n=0 ports="" active=1
  local marker_ok=0

  if [[ -d "$MARKER_DIR" ]] || [[ -x /usr/local/sbin/scanner-block-refresh.sh ]]; then
    marker_ok=1
  fi

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiE 'Status:\s*active'; then
    ufw_s="ufw on"
  else
    active=0
  fi

  if command -v fail2ban-client >/dev/null 2>&1 && fail2ban-client ping 2>/dev/null | grep -qi pong; then
    f2b_s="fail2ban on"
  else
    # also accept systemd active without ping
    if systemctl is-active --quiet fail2ban 2>/dev/null; then
      f2b_s="fail2ban on"
    else
      active=0
    fi
  fi

  if command -v ipset >/dev/null 2>&1 && ipset list scanner-block >/dev/null 2>&1; then
    ipset_n="$(ipset list scanner-block 2>/dev/null | grep -cE '^[0-9]' || true)"
    ipset_n="${ipset_n:-0}"
  else
    active=0
  fi

  # Client ports: same filters as install (exclude ephemeral ip_local_port_range + service ports)
  load_ephemeral_port_range
  local node_ex=3000 np line addr port proc
  if [[ -n "${NODE_PORT:-}" && "${NODE_PORT}" =~ ^[0-9]+$ ]]; then
    node_ex="$NODE_PORT"
  elif [[ -f /opt/remnanode/.env ]]; then
    np="$(grep -E '^(NODE_PORT|APP_PORT)=' /opt/remnanode/.env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\"\r' || true)"
    [[ "$np" =~ ^[0-9]+$ ]] && node_ex="$np"
  fi
  local -a _menu_ports=()
  if command -v ss >/dev/null 2>&1; then
    while IFS= read -r line; do
      addr="$(ss_local_addr "$line")"
      port="${addr##*:}"; port="${port%%]*}"
      [[ "$port" =~ ^[0-9]+$ ]] || continue
      is_excluded_service_port "$port" "$node_ex" && continue
      ss_is_loopback_addr "$addr" && continue
      is_ephemeral_port "$port" && continue
      proc=""
      if [[ "$line" == *'users:(('* ]]; then
        proc="$(sed -n 's/.*users:(("\([^"]*\).*/\1/p' <<<"$line" | head -1 || true)"
      fi
      case "$proc" in
        xray|rw-core|remnanode|rw-node|Xray|sing-box|singbox|hysteria|hysteria2|hy2|xhttp)
          _menu_ports+=("$port") ;;
      esac
    done < <(ss -lntp 2>/dev/null | awk 'NR>1' || true)
  fi
  if [[ ${#_menu_ports[@]} -gt 0 ]]; then
    ports="$(printf '%s\n' "${_menu_ports[@]}" | sort -n -u | head -8 | paste -sd, -)"
  elif command -v ufw >/dev/null 2>&1; then
    ports="$(
      ufw status 2>/dev/null | grep -oE 'client-[0-9]+' | grep -oE '[0-9]+' | sort -nu | head -8 | paste -sd, - || true
    )"
  fi
  if [[ -z "$ports" ]]; then
    ports="—"
  fi

  if [[ "$marker_ok" -eq 0 && "$active" -eq 1 ]]; then
    # tools present but gorecshit may not have been applied
    :
  fi

  if [[ "$active" -eq 1 && "$ipset_n" -gt 0 ]]; then
    printf '%b✅ Защита: активна%b%b · %s · %s · ipset %s подсетей · порты: %s%b\n' \
      "${C_GRN}" "${C_RESET}" "${C_GREY}" "$ufw_s" "$f2b_s" "$ipset_n" "$ports" "${C_RESET}"
  elif [[ "$ufw_s" == "ufw on" ]]; then
    printf '%b⚠️  Защита: частично%b%b · %s · %s · ipset %s подсетей · порты: %s%b\n' \
      "${C_YEL}" "${C_RESET}" "${C_GREY}" "$ufw_s" "$f2b_s" "$ipset_n" "$ports" "${C_RESET}"
  else
    printf '%b❌ Защита: не активна%b%b · %s · %s · ipset %s подсетей · порты: %s%b\n' \
      "${C_RED}" "${C_RESET}" "${C_GREY}" "$ufw_s" "$f2b_s" "$ipset_n" "$ports" "${C_RESET}"
  fi
}

show_status_summary() {
  step "Статус hardening"
  echo "Версия скрипта: ${VERSION}"
  echo "Hostname: $(hostname 2>/dev/null || true)"
  print_menu_status_line
  if command -v ufw >/dev/null 2>&1; then
    echo "---- UFW ----"
    ufw status verbose 2>/dev/null | head -35 || true
  fi
  echo "---- listeners ----"
  ss -lntup 2>/dev/null | head -40 || true
  if command -v ipset >/dev/null 2>&1 && ipset list scanner-block >/dev/null 2>&1; then
    echo "---- ipset scanner-block ----"
    echo "entries: $(ipset list scanner-block 2>/dev/null | grep -cE '^[0-9]' || echo 0)"
  else
    echo "ipset scanner-block: нет"
  fi
  if command -v fail2ban-client >/dev/null 2>&1; then
    echo "---- fail2ban ----"
    fail2ban-client status 2>/dev/null || true
  fi
  if [[ -f "$SITE_STATE_FILE" ]]; then
    echo "---- сайт-маскировка ----"
    grep -E '^SITE_(DOMAIN|MODE_ACTIVE|LISTEN|PORT|PP|THEME|SKIN|SEED|BRAND)=' "$SITE_STATE_FILE" 2>/dev/null || true
  fi
  if remnanode_running; then ok "remnanode/xray контейнер жив"; else warn "remnanode не найден в docker ps"; fi
  if [[ -d "$BACKUP_ROOT" ]]; then
    echo "Бэкапы: $(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l) шт. в $BACKUP_ROOT"
  fi
  return 0
}

# ---------- DPI / DNS / TLS egress checks (bash + curl/openssl/timeout) ----------
# Inspired by Runnin4ik/dpi-detector, adapted for a VPN *node* (outbound path).
# No GitHub installs, no Python/rich/httpx. Never prints secrets.

_dpi_have() { command -v "$1" >/dev/null 2>&1; }

_dpi_pad() {
  # ~4KB alphanumeric pad for fat-header probes (TCP 16–20KB style)
  local n="${1:-4000}"
  if [[ -r /dev/urandom ]]; then
    head -c "$((n * 2))" /dev/urandom 2>/dev/null | base64 2>/dev/null | tr -d '\n+/=' | head -c "$n"
  else
    printf '%*s' "$n" '' | tr ' ' 'A'
  fi
}

_dpi_resolve_doh() {
  # Resolve A via Cloudflare DoH JSON (truth reference). Prints first A or empty.
  local host="$1"
  local raw
  raw="$(timeout 8 curl -fsS -H 'accept: application/dns-json' \
    "https://cloudflare-dns.com/dns-query?name=${host}&type=A" 2>/dev/null || true)"
  printf '%s' "$raw" | tr '{}' '\n' | grep -oE '"data":"[0-9.]+"' | head -1 | cut -d'"' -f4
}

_dpi_resolve_system() {
  local host="$1"
  local ip=""
  ip="$(getent ahostsv4 "$host" 2>/dev/null | awk '/STREAM|RAW|DGRAM/ {print $1; exit}')"
  if [[ -z "$ip" ]]; then
    ip="$(getent hosts "$host" 2>/dev/null | awk '{print $1; exit}')"
  fi
  printf '%s' "$ip"
}

_dpi_tls_probe() {
  # Args: host [sni] [ip]  → prints STATUS|detail
  local host="$1"
  local sni="${2:-$1}"
  local ip="${3:-}"
  local connect_to
  if [[ -n "$ip" ]]; then
    connect_to="${ip}:443"
  else
    connect_to="${host}:443"
  fi
  local out ec=0
  # -brief is OpenSSL 1.1.1+; fall back to classic output on older builds
  out="$(timeout 8 openssl s_client -connect "$connect_to" -servername "$sni" -brief </dev/null 2>&1)" || ec=$?
  if ! printf '%s' "$out" | grep -qiE 'CONNECTION ESTABLISHED|Protocol version|Cipher|Verify return code'; then
    ec=0
    out="$(timeout 8 openssl s_client -connect "$connect_to" -servername "$sni" </dev/null 2>&1)" || ec=$?
  fi
  if printf '%s' "$out" | grep -qiE 'CONNECTION ESTABLISHED|Protocol version|Cipher|Verify return code|SSL-Session'; then
    local proto cipher
    proto="$(printf '%s' "$out" | grep -iE 'Protocol version|Protocol *:' | head -1 | sed 's/.*: *//' | tr -d '\r')"
    cipher="$(printf '%s' "$out" | grep -iE 'Cipher *(|Ciphersuite|Cipher is)' | head -1 | sed 's/.*: *//;s/.*Cipher is //' | tr -d '\r')"
    printf 'OK|%s %s' "${proto:-tls}" "${cipher:-ok}"
    return 0
  fi
  if [[ "$ec" -eq 124 ]]; then
    printf 'TLS DROP|handshake timeout (возможный SNI/DPI drop)'
    return 1
  fi
  if printf '%s' "$out" | grep -qiE 'Connection reset|errno=104|ECONNRESET'; then
    printf 'TLS RST|TCP RST на ClientHello'
    return 1
  fi
  if printf '%s' "$out" | grep -qiE 'Connection refused|ECONNREFUSED'; then
    printf 'REFUSED|порт закрыт'
    return 1
  fi
  if printf '%s' "$out" | grep -qiE 'Name or service not known|getaddrinfo|NXDOMAIN'; then
    printf 'DNS FAIL|не резолвится'
    return 1
  fi
  printf 'FAIL|%s' "$(printf '%s' "$out" | tr '\n' ' ' | head -c 80)"
  return 1
}

_dpi_tcp_connect() {
  local host="$1" port="${2:-443}"
  if timeout 5 bash -c "echo >/dev/tcp/${host}/${port}" 2>/dev/null; then
    printf 'OK'
    return 0
  fi
  printf 'FAIL'
  return 1
}

_dpi_fat_probe() {
  # Lightweight TCP 16–20KB style: keep-alive HTTP/1.1 HEAD with growing X-Pad.
  # Target: host:443 via curl. Returns OK|DETECTED@Nkb|TIMEOUT|FAIL
  local host="$1"
  local ip="${2:-}"
  local pad i sent_kb=0
  local resolve=()
  pad="$(_dpi_pad 4000)"
  [[ -z "$pad" ]] && pad="$(printf 'A%.0s' {1..4000})"
  if [[ -n "$ip" ]]; then
    resolve=(--resolve "${host}:443:${ip}")
  fi
  # warmup (no pad)
  if ! timeout 10 curl -fsS -o /dev/null --http1.1 --connect-timeout 5 -m 8 \
      "${resolve[@]}" "https://${host}/" -I 2>/dev/null; then
    # try without -I / allow insecure for DPI labs
    if ! timeout 10 curl -ksS -o /dev/null --http1.1 --connect-timeout 5 -m 8 \
        "${resolve[@]}" "https://${host}/" -I 2>/dev/null; then
      printf 'UNREACH|не удалось установить TLS'
      return 1
    fi
  fi
  for i in 1 2 3 4 5 6 7 8; do
    sent_kb=$((i * 4))
    if ! timeout 12 curl -ksS -o /dev/null --http1.1 --connect-timeout 5 -m 10 \
        "${resolve[@]}" -H "X-Pad: ${pad}" -H "Connection: keep-alive" \
        "https://${host}/" -I 2>/dev/null; then
      if [[ "$sent_kb" -ge 12 ]]; then
        printf 'DETECTED|обрыв около %sKB (TCP16-20 стиль)' "$sent_kb"
      else
        printf 'TIMEOUT|обрыв рано (~%sKB)' "$sent_kb"
      fi
      return 1
    fi
  done
  printf 'OK|прошли ~%sKB без обрыва' "$sent_kb"
  return 0
}

_dpi_row() {
  # printf table row: col1 col2 col3
  printf '  %-22s %-14s %s\n' "$1" "$2" "$3"
}

run_dpi_check() {
  step "Проверка DPI / DNS / TLS (egress с ноды) + доступность из РФ"
  echo "Разделы 1–5 смотрят связь С НОДЫ наружу (как DNS/TLS работают у хостера). Блокирует ли Россия саму ноду,"
  echo "они не покажут — для этого раздел 6 (точки check-host в РФ) и тест заморозки «16 КБ»."
  echo "Источник идей: github.com/Runnin4ik/dpi-detector — облегчённый bash-порт для VPN-ноды."
  echo "Инструменты: bash, curl, openssl, timeout (без Python/GitHub-установок)."
  echo

  local have_curl=0 have_openssl=0
  _dpi_have curl && have_curl=1
  _dpi_have openssl && have_openssl=1
  if [[ "$have_curl" -eq 0 ]]; then
    err "нужен curl"; return 1
  fi

  # --- 1) DNS spoof / stub check ---
  echo "=== 1) DNS: систем vs DoH (Cloudflare) ==="
  _dpi_row "домен" "результат" "system → doh"
  menu_sep
  local doms=( "vk.ru" "google.com" "discord.com" "meduza.io" "instagram.com" "youtube.com" "x.com" "cloudflare.com" )
  # Known RU ISP stub / sinkhole patterns (subset; heuristic only)
  local stub_re='^(1\.1\.1\.1|0\.0\.0\.0|127\.|10\.|192\.0\.2\.|198\.18\.|198\.51\.100\.|203\.0\.113\.|255\.255\.255\.255)'
  local d sys doh verdict
  for d in "${doms[@]}"; do
    sys="$(_dpi_resolve_system "$d")"
    doh="$(_dpi_resolve_doh "$d")"
    if [[ -z "$sys" && -z "$doh" ]]; then
      verdict="DNS FAIL"
    elif [[ -z "$sys" ]]; then
      verdict="DNS FAIL (system)"
    elif [[ -n "$sys" && "$sys" =~ $stub_re ]]; then
      verdict="DNS FAKE/stub?"
    elif [[ -n "$doh" && -n "$sys" && "$sys" != "$doh" ]]; then
      # Different A is not always spoof (CDN geo); flag only if sys looks private/stub-like
      if [[ "$sys" =~ ^(100\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.) ]]; then
        verdict="DNS FAKE?"
      else
        verdict="DIFF (CDN/geo)"
      fi
    else
      verdict="OK"
    fi
    _dpi_row "$d" "$verdict" "${sys:-—} → ${doh:-—}"
  done
  echo

  # --- 2) TLS reachability to known domains ---
  echo "=== 2) TLS reachability (SNI=hostname) ==="
  _dpi_row "домен" "результат" "деталь"
  menu_sep
  local tdoms=( "vk.ru" "google.com" "cloudflare.com" "discord.com" "meduza.io" "www.instagram.com" "www.youtube.com" "github.com" )
  local res detail status
  if [[ "$have_openssl" -eq 1 ]]; then
    for d in "${tdoms[@]}"; do
      res="$(_dpi_tls_probe "$d" "$d" || true)"
      status="${res%%|*}"
      detail="${res#*|}"
      _dpi_row "$d" "$status" "$detail"
    done
  else
    warn "openssl не найден — TLS-пробы через curl -I"
    for d in "${tdoms[@]}"; do
      if timeout 8 curl -ksS -o /dev/null --connect-timeout 5 -m 8 -I "https://${d}/" 2>/dev/null; then
        _dpi_row "$d" "OK" "HTTP HEAD ok"
      else
        _dpi_row "$d" "FAIL" "curl HEAD failed"
      fi
    done
  fi
  echo

  # --- 3) SNI-based drop: same Cloudflare IP, different SNI ---
  echo "=== 3) SNI-фильтр (один IP Cloudflare, разный SNI) ==="
  local cf_ip
  cf_ip="$(_dpi_resolve_doh www.cloudflare.com)"
  [[ -z "$cf_ip" ]] && cf_ip="$(_dpi_resolve_system www.cloudflare.com)"
  [[ -z "$cf_ip" ]] && cf_ip="1.1.1.1"
  echo "IP: ${cf_ip}"
  _dpi_row "SNI" "результат" "деталь"
  menu_sep
  local snis=( "www.cloudflare.com" "discord.com" "meduza.io" "www.instagram.com" "vk.ru" )
  if [[ "$have_openssl" -eq 1 ]]; then
    for d in "${snis[@]}"; do
      res="$(_dpi_tls_probe "$cf_ip" "$d" "$cf_ip" || true)"
      status="${res%%|*}"
      detail="${res#*|}"
      # Cert mismatch on open CDN IP is normal if SNI host isn't served there —
      # distinguish handshake drop vs cert/alert.
      _dpi_row "$d" "$status" "$detail"
    done
  else
    warn "openssl нет — секция SNI пропущена"
  fi
  echo

  # --- 4) TCP 16–20KB-style fat probes on a few CDNs ---
  echo "=== 4) TCP 16–20KB-стиль (fat HEAD / X-Pad ~32KB) ==="
  _dpi_row "цель" "результат" "деталь"
  menu_sep
  # Compact targets (host + optional pin IP). Keep short for node health.
  local targets=(
    "cloudflare.com|"
    "www.cloudflare.com|"
    "discord.com|"
    "github.com|"
  )
  local t host tip
  for t in "${targets[@]}"; do
    host="${t%%|*}"
    tip="${t#*|}"
    res="$(_dpi_fat_probe "$host" "$tip" || true)"
    status="${res%%|*}"
    detail="${res#*|}"
    _dpi_row "$host" "$status" "$detail"
  done
  echo

  # --- 5) Quick TCP connect to common ports / self REALITY note ---
  echo "=== 5) Локальные слушатели (нода) ==="
  local lp
  lp="$(ss -lntH 2>/dev/null | awk '{print $4}' | grep -oE '[0-9]+$' | sort -nu | tr '\n' ' ')"
  echo "  TCP listen: ${lp:-нет данных}"
  if remnanode_running 2>/dev/null; then
    ok "remnanode/xray контейнер жив (DPI-check его не трогает)"
  else
    warn "remnanode не виден — проверьте docker ps отдельно"
  fi
  echo
  echo "=== 6) Снаружи из России (check-host) ==="
  local _pub=""
  _pub="$(_audit_detect_public_ipv4 2>/dev/null || true)"
  if [[ -n "$_pub" ]]; then
    _audit_ensure_client_ports 2>/dev/null || true
    local -a _dports=()
    [[ ${#DETECTED_CLIENT_PORTS[@]} -gt 0 ]] && _dports=("${DETECTED_CLIENT_PORTS[@]}")
    [[ ${#_dports[@]} -gt 0 ]] || _dports=(443)
    AUDIT_PUB_IP="$_pub"
    _audit_reachability_from_russia "$_pub" "${_dports[@]}" || true
    run_freeze_test || true
  else
    warn "Публичный IPv4 не определён — проверку из РФ пропускаем"
  fi
  echo
  ok "DPI-check завершён. Разделы 1–5 на зарубежной VPS почти всегда OK — DPI стоит у провайдера в РФ (раздел 6)."
  echo "Если DETECTED/TLS DROP в разделах 1–5 — смотрите firewall/маршрут хостера, не «российский DPI»."
}

# ---------- Node block / detectability audit (read-only; --audit / menu 8) ----------
# Uses public check-host.net API + local xray config. Changes nothing (no UFW/iptables/sysctl).

_audit_ok()   { printf '  %b✅%b %s\n' "${C_GRN}" "${C_RESET}" "$*"; }
_audit_warn() { printf '  %b⚠️%b  %s\n' "${C_YEL}" "${C_RESET}" "$*"; }
_audit_info() { printf '  %b•%b  %s\n' "${C_CYN}" "${C_RESET}" "$*"; }
_audit_err()  { printf '  %b❌%b %s\n' "${C_RED}" "${C_RESET}" "$*"; }

_audit_http_get() {
  # usage: _audit_http_get URL [timeout_sec]
  local url="$1" t="${2:-15}"
  curl -fsS --connect-timeout 5 --max-time "$t" \
    -H 'Accept: application/json' -A 'gorecshit-audit/2.4.0' \
    "$url" 2>/dev/null || true
}

_audit_detect_public_ipv4() {
  local ip="" src
  for src in \
    'https://api.ipify.org' \
    'https://ifconfig.me/ip' \
    'https://ipv4.icanhazip.com' \
    'https://checkip.amazonaws.com'; do
    ip="$(curl -fsS --connect-timeout 4 --max-time 8 -A 'gorecshit-audit/2.4.0' "$src" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      printf '%s\n' "$ip"
      return 0
    fi
  done
  # last resort: default route iface
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      printf '%s\n' "$ip"
      return 0
    fi
  fi
  return 1
}

_audit_ensure_client_ports() {
  # Fill DETECTED_CLIENT_PORTS if empty (reuse existing detectors; read-only).
  if [[ ${#DETECTED_CLIENT_PORTS[@]} -gt 0 ]]; then
    return 0
  fi
  load_ephemeral_port_range
  local exclude_port=3000 np
  if [[ -n "${NODE_PORT:-}" && "${NODE_PORT}" =~ ^[0-9]+$ && "${NODE_PORT}" != "auto" ]]; then
    exclude_port="$NODE_PORT"
  elif [[ -f /opt/remnanode/.env ]]; then
    np="$(grep -E '^(NODE_PORT|APP_PORT)=' /opt/remnanode/.env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\"\r' || true)"
    [[ "$np" =~ ^[0-9]+$ ]] && exclude_port="$np"
  fi
  DETECTED_NODE_PORT="${DETECTED_NODE_PORT:-$exclude_port}"
  DETECTED_CLIENT_PORTS=()
  DETECTED_CLIENT_UDP_PORTS=()
  detect_ports_from_inbounds_config || true
  if [[ ${#DETECTED_CLIENT_PORTS[@]} -eq 0 ]]; then
    detect_ports_from_ss_filtered "$exclude_port" 0 || true
  fi
  if [[ ${#DETECTED_CLIENT_PORTS[@]} -gt 0 ]]; then
    mapfile -t DETECTED_CLIENT_PORTS < <(printf '%s\n' "${DETECTED_CLIENT_PORTS[@]}" | sort -n -u)
  fi
  if [[ ${#DETECTED_CLIENT_PORTS[@]} -eq 0 && -n "${CLIENT_PORTS:-}" && "${CLIENT_PORTS}" != "auto" ]]; then
    local p
    IFS=',' read -ra _ap <<< "$CLIENT_PORTS"
    for p in "${_ap[@]}"; do
      p="$(echo "$p" | tr -d '[:space:]')"
      [[ "$p" =~ ^[0-9]+$ ]] && DETECTED_CLIENT_PORTS+=("$p")
    done
  fi
}

_audit_json_get() {
  # Very small JSON helpers: prefer python3, then jq, then grep/sed.
  # _audit_json_get FIELD_PATH stdin — prints value or empty
  local expr="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json,sys
raw=sys.stdin.read()
try:
  d=json.loads(raw)
except Exception:
  sys.exit(0)
path=sys.argv[1].split(".")
cur=d
for p in path:
  if isinstance(cur, dict) and p in cur:
    cur=cur[p]
  else:
    sys.exit(0)
if cur is None:
  sys.exit(0)
if isinstance(cur,(dict,list)):
  print(json.dumps(cur,ensure_ascii=False))
else:
  print(cur)
' "$expr" 2>/dev/null || true
  elif command -v jq >/dev/null 2>&1; then
    jq -r ".$expr // empty" 2>/dev/null || true
  else
    # crude fallback for request_id / ok
    case "$expr" in
      request_id) grep -oE '"request_id"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"([^"]+)"/\1/' ;;
      ok) grep -oE '"ok"[[:space:]]*:[[:space:]]*[0-9]+' | head -1 | sed -E 's/.*://;s/ //g' ;;
      *) return 0 ;;
    esac
  fi
}

_audit_pick_checkhost_nodes() {
  # Sets AUDIT_RU_NODES and AUDIT_FOREIGN_NODES (bash arrays) from nodes/hosts
  AUDIT_RU_NODES=()
  AUDIT_FOREIGN_NODES=()
  local body
  body="$(_audit_http_get 'https://check-host.net/nodes/hosts' 20)"
  [[ -n "$body" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    local picked
    picked="$(printf '%s' "$body" | python3 -c '
import json,sys
d=json.load(sys.stdin)
nodes=d.get("nodes") or {}
ru=[]; foreign=[]
pref=["de","nl","fi","pl","se","fr","gb","uk","us","cz","at","ch"]
for k,v in nodes.items():
  loc=v.get("location") if isinstance(v,dict) else None
  if not (isinstance(loc,list) and loc):
    continue
  cc=str(loc[0]).lower()
  if cc=="ru":
    ru.append(k)
# foreign: prefer western EU/US, skip ir/ru
seen=set()
for cc in pref:
  for k,v in nodes.items():
    loc=v.get("location") if isinstance(v,dict) else None
    if not (isinstance(loc,list) and loc):
      continue
    if str(loc[0]).lower()!=cc: continue
    if k in seen: continue
    foreign.append(k); seen.add(k)
    if len(foreign)>=3: break
  if len(foreign)>=3: break
if len(foreign)<2:
  for k,v in nodes.items():
    loc=v.get("location") if isinstance(v,dict) else None
    if not (isinstance(loc,list) and loc): continue
    cc=str(loc[0]).lower()
    if cc in ("ru","ir"): continue
    if k in seen: continue
    foreign.append(k); seen.add(k)
    if len(foreign)>=3: break
print("RU "+(" ".join(ru)))
print("FR "+(" ".join(foreign[:3])))
' 2>/dev/null || true)"
    local line
    while IFS= read -r line; do
      case "$line" in
        RU\ *) read -ra AUDIT_RU_NODES <<< "${line#RU }" ;;
        FR\ *) read -ra AUDIT_FOREIGN_NODES <<< "${line#FR }" ;;
      esac
    done <<<"$picked"
  else
    # grep fallback: node names start with country code
    mapfile -t AUDIT_RU_NODES < <(printf '%s' "$body" | grep -oE '"ru[0-9]+\.node\.check-host\.net"' | tr -d '"' | sort -u)
    mapfile -t AUDIT_FOREIGN_NODES < <(printf '%s' "$body" | grep -oE '"(de|nl|pl|se|fr|us)[0-9]+\.node\.check-host\.net"' | tr -d '"' | sort -u | head -3)
  fi
  [[ ${#AUDIT_RU_NODES[@]} -gt 0 || ${#AUDIT_FOREIGN_NODES[@]} -gt 0 ]]
}

_audit_checkhost_start() {
  # _audit_checkhost_start KIND TARGET  where KIND=tcp|ping, TARGET=ip:port or ip
  # prints request_id or empty
  local kind="$1" target="$2"
  shift 2
  local -a nodes=("$@")
  local qs="" n url body
  for n in "${nodes[@]}"; do
    [[ -n "$n" ]] || continue
    qs="${qs}&node=${n}"
  done
  [[ -n "$qs" ]] || return 1
  case "$kind" in
    tcp) url="https://check-host.net/check-tcp?host=${target}${qs}" ;;
    ping) url="https://check-host.net/check-ping?host=${target}${qs}" ;;
    *) return 1 ;;
  esac
  body="$(_audit_http_get "$url" 20)"
  [[ -n "$body" ]] || return 1
  if printf '%s' "$body" | grep -q 'limit_exceeded\|"error"'; then
    if printf '%s' "$body" | grep -q 'limit_exceeded'; then
      echo "LIMIT" >&2
    fi
    # still try to extract request_id if present
  fi
  local rid
  rid="$(printf '%s' "$body" | _audit_json_get request_id)"
  [[ -z "$rid" ]] && rid="$(printf '%s' "$body" | grep -oE '"request_id"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"([^"]+)"/\1/')"
  [[ -n "$rid" ]] || return 1
  printf '%s\n' "$rid"
}

_audit_checkhost_poll() {
  # _audit_checkhost_poll REQUEST_ID DEADLINE_EPOCH
  # prints raw JSON result (may still contain nulls if timed out)
  local rid="$1" deadline="$2"
  local body="" now
  while true; do
    now="$(date +%s)"
    (( now >= deadline )) && break
    body="$(_audit_http_get "https://check-host.net/check-result/${rid}" 10)"
    if [[ -n "$body" && "$body" != "null" ]]; then
      # unfinished nodes are null values — wait until none left or deadline
      if command -v python3 >/dev/null 2>&1; then
        if printf '%s' "$body" | python3 -c '
import json,sys
try:
  d=json.load(sys.stdin)
except Exception:
  raise SystemExit(1)
if not isinstance(d,dict) or not d:
  raise SystemExit(1)
# pending if any value is null
for v in d.values():
  if v is None:
    raise SystemExit(2)
raise SystemExit(0)
' 2>/dev/null; then
          printf '%s\n' "$body"
          return 0
        fi
      else
        # no python: if no ":null" left, done
        if ! printf '%s' "$body" | grep -qE '":\s*null'; then
          printf '%s\n' "$body"
          return 0
        fi
      fi
    fi
    sleep 1
  done
  [[ -n "$body" && "$body" != "null" ]] && printf '%s\n' "$body"
  return 0
}

_audit_summarize_tcp_result() {
  # stdin: check-result JSON; args: space-separated RU nodes, then --, then foreign nodes
  # prints: ru_ok ru_total foreign_ok foreign_total
  local -a ru_nodes=() fr_nodes=()
  local mode=ru
  local a
  for a in "$@"; do
    if [[ "$a" == "--" ]]; then mode=fr; continue; fi
    if [[ "$mode" == "ru" ]]; then ru_nodes+=("$a"); else fr_nodes+=("$a"); fi
  done
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json,sys
raw=sys.stdin.read()
try:
  d=json.loads(raw) if raw.strip() else {}
except Exception:
  d={}
ru=sys.argv[1].split(",") if sys.argv[1] else []
fr=sys.argv[2].split(",") if sys.argv[2] else []
def ok(v):
  if v is None: return None  # pending/unknown
  if isinstance(v,list) and v:
    item=v[0]
    if isinstance(item,dict):
      if "error" in item: return False
      if "time" in item or "address" in item: return True
      return False
    if isinstance(item,list) and item:
      # ping: ["OK", latency, addr] / ["TIMEOUT", ...]
      return str(item[0]).upper() in ("OK","OK!")
  return False
def count(keys):
  o=t=0
  for k in keys:
    if not k or k not in d: continue
    r=ok(d.get(k))
    if r is None: continue
    t+=1
    if r: o+=1
  return o,t
ro,rt=count(ru); fo,ft=count(fr)
print(f"{ro} {rt} {fo} {ft}")
' "$(IFS=,; echo "${ru_nodes[*]}")" "$(IFS=,; echo "${fr_nodes[*]}")" 2>/dev/null || echo "0 0 0 0"
  else
    # crude: count nodes without "error" near their key — best-effort
    echo "0 0 0 0"
  fi
}

_audit_reachability_from_russia() {
  local pub_ip="$1"
  shift
  local -a ports=("$@")
  local deadline=$(( $(date +%s) + 55 ))
  local started_at
  started_at="$(date +%s)"

  AUDIT_PING_DONE=0
  AUDIT_PING_RU_OK=0; AUDIT_PING_RU_TOT=0
  AUDIT_PING_FR_OK=0; AUDIT_PING_FR_TOT=0
  step "Доступность IP из России (check-host.net)"
  _audit_info "Публичный IPv4: ${pub_ip}"
  if [[ ${#ports[@]} -eq 0 ]]; then
    _audit_warn "Клиентские TCP-порты не найдены — TCP-проверку пропускаем (задайте --client-ports)"
  else
    _audit_info "Клиентские TCP-порты: $(IFS=,; echo "${ports[*]}")"
  fi

  if ! _audit_pick_checkhost_nodes; then
    _audit_err "Не удалось получить список узлов check-host.net — пропускаем внешнюю проверку"
    return 0
  fi
  _audit_info "Узлы РФ: ${AUDIT_RU_NODES[*]:-—}"
  _audit_info "Узлы зарубежье: ${AUDIT_FOREIGN_NODES[*]:-—}"

  local -a all_nodes=("${AUDIT_RU_NODES[@]}" "${AUDIT_FOREIGN_NODES[@]}")
  local port rid body ru_ok ru_tot fr_ok fr_tot verdict
  local any_ru_fail=0 any_fr_ok=0 limit_hit=0

  for port in "${ports[@]}"; do
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    now="$(date +%s)"
    if (( now >= deadline )); then
      _audit_warn "Лимит времени (~60с) — остальные порты не проверяем"
      break
    fi
    echo
    printf '%bПорт %s/tcp:%b\n' "${C_BOLD}" "$port" "${C_RESET}"
    rid="$(_audit_checkhost_start tcp "${pub_ip}:${port}" "${all_nodes[@]}" 2>/tmp/gorecshit-audit-ch.err || true)"
    if grep -q LIMIT /tmp/gorecshit-audit-ch.err 2>/dev/null; then
      limit_hit=1
    fi
    if [[ -z "$rid" ]]; then
      if [[ "$limit_hit" -eq 1 ]]; then
        _audit_warn "API check-host.net: limit_exceeded — повторите позже"
      else
        _audit_warn "Не удалось запустить check-tcp для ${pub_ip}:${port}"
      fi
      continue
    fi
    body="$(_audit_checkhost_poll "$rid" "$deadline")"
    if [[ -z "$body" ]]; then
      _audit_warn "Нет результата check-tcp (таймаут/ошибка API)"
      continue
    fi
    read -r ru_ok ru_tot fr_ok fr_tot < <(printf '%s' "$body" | _audit_summarize_tcp_result "${AUDIT_RU_NODES[@]}" -- "${AUDIT_FOREIGN_NODES[@]}")
    ru_ok="${ru_ok:-0}"; ru_tot="${ru_tot:-0}"; fr_ok="${fr_ok:-0}"; fr_tot="${fr_tot:-0}"
    _audit_info "из России: доступен ${ru_ok}/${ru_tot} узлов"
    _audit_info "из-за рубежа: доступен ${fr_ok}/${fr_tot} узлов"
    verdict=""
    if (( fr_tot > 0 && fr_ok > 0 && ru_tot > 0 && ru_ok == 0 )); then
      verdict="IP, вероятно, заблокирован в РФ (ТСПУ)"
      any_ru_fail=1
      any_fr_ok=1
      _audit_warn "$verdict"
    elif (( ru_tot > 0 && ru_ok > 0 )); then
      _audit_ok "из России порт отвечает (не похоже на полную блокировку IP/порта)"
    elif (( fr_tot > 0 && fr_ok == 0 && ru_tot > 0 && ru_ok == 0 )); then
      _audit_warn "Порт недоступен ни из РФ, ни из-за рубежа (фильтр/не слушает/файрвол хостера?)"
    else
      _audit_warn "Недостаточно данных для вердикта по порту ${port}"
    fi
    (( fr_ok > 0 )) && any_fr_ok=1
    (( ru_tot > 0 && ru_ok == 0 && fr_ok > 0 )) && any_ru_fail=1
  done

  # Ping comparison (one shot) if time left
  now="$(date +%s)"
  if (( now + 8 < deadline )) && [[ "$limit_hit" -eq 0 ]]; then
    echo
    printf '%bICMP ping (check-host):%b\n' "${C_BOLD}" "${C_RESET}"
    rid="$(_audit_checkhost_start ping "${pub_ip}" "${all_nodes[@]}" 2>/tmp/gorecshit-audit-ch.err || true)"
    if [[ -n "$rid" ]]; then
      body="$(_audit_checkhost_poll "$rid" "$deadline")"
      if [[ -n "$body" ]]; then
        read -r ru_ok ru_tot fr_ok fr_tot < <(printf '%s' "$body" | _audit_summarize_tcp_result "${AUDIT_RU_NODES[@]}" -- "${AUDIT_FOREIGN_NODES[@]}")
        AUDIT_PING_RU_OK="${ru_ok:-0}"
        AUDIT_PING_RU_TOT="${ru_tot:-0}"
        AUDIT_PING_FR_OK="${fr_ok:-0}"
        AUDIT_PING_FR_TOT="${fr_tot:-0}"
        AUDIT_PING_DONE=1
        _audit_info "ping из России: ${AUDIT_PING_RU_OK}/${AUDIT_PING_RU_TOT} узлов"
        _audit_info "ping из-за рубежа: ${AUDIT_PING_FR_OK}/${AUDIT_PING_FR_TOT} узлов"
      else
        _audit_warn "Нет результата check-ping"
      fi
    else
      if grep -q LIMIT /tmp/gorecshit-audit-ch.err 2>/dev/null; then
        _audit_warn "API check-host.net: limit_exceeded на ping — пропуск"
      else
        _audit_warn "Не удалось запустить check-ping"
      fi
    fi
  fi

  echo
  if (( any_ru_fail == 1 && any_fr_ok == 1 )); then
    _audit_warn "Итог доступности: зарубежье видит ноду, РФ — нет → вероятна блокировка IP в РФ (ТСПУ). Смените IP/хостера или используйте CDN/relay."
  fi
  local elapsed=$(( $(date +%s) - started_at ))
  _audit_info "Внешняя проверка заняла ~${elapsed}с (лимит ~60с)"
}

_audit_is_own_site() {
  # true, если строка dest/SNI/CN указывает на наш сайт-маскировку (v2.7.2 self-steal)
  local s="${1,,}" d="" l="" p=""
  [[ -f /var/lib/gorecshit/site.env ]] || return 1
  d="$(sed -n 's/^SITE_DOMAIN=//p' /var/lib/gorecshit/site.env | head -1)"
  l="$(sed -n 's/^SITE_LISTEN=//p' /var/lib/gorecshit/site.env | head -1)"
  p="$(sed -n 's/^SITE_PORT=//p' /var/lib/gorecshit/site.env | head -1)"
  [[ -n "$d" && "$s" == *"$d"* ]] && return 0
  [[ -n "$l" && -n "$p" && "$s" == *"${l}:${p}"* ]] && return 0
  return 1
}

_audit_openssl_dest() {
  # Check dest reachable via TLS1.3 + h2 from this server. Args: host [port=443]
  local host="$1" port="${2:-443}"
  host="${host%%/*}"; host="${host#*://}"; host="${host%%:*}"
  [[ -n "$host" ]] || { echo fail; return; }
  command -v openssl >/dev/null 2>&1 || { echo no_openssl; return; }
  local out
  out="$(timeout 8 openssl s_client -connect "${host}:${port}" -servername "$host" -tls1_3 -alpn h2 </dev/null 2>/dev/null | tr -d '\0' || true)"
  if printf '%s' "$out" | grep -qiE 'ALPN[[:space:]]+protocol:[[:space:]]*h2|Protocol[[:space:]]*:[[:space:]]*TLSv1\.3'; then
    if printf '%s' "$out" | grep -q 'ALPN' && printf '%s' "$out" | grep -qi 'h2'; then
      echo ok
      return
    fi
    # TLS1.3 without confirmed h2 — still partial ok
    if printf '%s' "$out" | grep -qi 'Protocol.*TLSv1\.3'; then
      echo tls13
      return
    fi
  fi
  # retry without forcing alpn to see any TLS
  out="$(timeout 8 openssl s_client -connect "${host}:${port}" -servername "$host" -tls1_3 </dev/null 2>/dev/null | tr -d '\0' || true)"
  if printf '%s' "$out" | grep -qi 'Protocol.*TLSv1\.3'; then
    echo tls13
  else
    echo fail
  fi
}


_audit_passive_reality_probe() {
  # Fallback when xray config is not readable: probe local client ports with openssl.
  # REALITY typically falls through to dest cert for unauthenticated probes.
  step "Пассивный REALITY/TLS-зонд (конфиг xray недоступен)"
  _audit_info "Конфиг из панели в runtime часто без файла — смотрим сертификат/ALPN на локальных клиентских портах (read-only)"
  command -v openssl >/dev/null 2>&1 || {
    _audit_warn "openssl нет — пассивный зонд невозможен"
    return 0
  }
  local -a ports=()
  if [[ ${#DETECTED_CLIENT_PORTS[@]} -gt 0 ]]; then
    ports=("${DETECTED_CLIENT_PORTS[@]}")
  fi
  if [[ ${#ports[@]} -eq 0 ]]; then
    _audit_warn "Нет клиентских портов для зонда (задайте --client-ports)"
    return 0
  fi
  local -a snis=(
    www.microsoft.com www.cloudflare.com www.google.com dl.google.com
    www.apple.com www.yahoo.com www.bing.com gateway.icloud.com
  )
  local port sni out proto alpn subj sans cn masked q
  local any=0
  for port in "${ports[@]}"; do
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    any=1
    echo
    printf '%bПорт %s (локальный TLS-зонд):%b\n' "${C_BOLD}" "$port" "${C_RESET}"
    if [[ "$port" == "443" ]]; then
      _audit_ok "Порт 443 — хорошо маскируется под HTTPS"
    else
      _audit_info "Порт ${port} ≠ 443 — основной вход лучше на 443; запасной порт полезен там, где провайдер режет TLS-сессии на 443"
    fi
    out=""
    masked=""
    proto=""
    alpn=""
    for sni in "${snis[@]}" ""; do
      if [[ -n "$sni" ]]; then
        out="$(timeout 6 openssl s_client -connect "127.0.0.1:${port}" -servername "$sni" -tls1_3 -alpn h2 </dev/null 2>/dev/null | tr -d '\0' || true)"
      else
        out="$(timeout 6 openssl s_client -connect "127.0.0.1:${port}" -tls1_3 -alpn h2 </dev/null 2>/dev/null | tr -d '\0' || true)"
      fi
      if printf '%s' "$out" | grep -qiE 'BEGIN CERTIFICATE|subject=|Protocol  *:'; then
        break
      fi
      out=""
    done
    if [[ -z "$out" ]]; then
      # retry without forcing tls1.3
      out="$(timeout 6 openssl s_client -connect "127.0.0.1:${port}" -servername www.microsoft.com -alpn h2 </dev/null 2>/dev/null | tr -d '\0' || true)"
    fi
    if [[ -z "$out" ]] || ! printf '%s' "$out" | grep -qiE 'BEGIN CERTIFICATE|subject='; then
      _audit_warn "TLS-ответ на 127.0.0.1:${port} не получен — порт не TLS/закрыт локально или нужен REALITY shortId"
      continue
    fi
    proto="$(printf '%s' "$out" | grep -iE '^[[:space:]]*Protocol[[:space:]]*:' | head -1 | sed -E 's/.*:[[:space:]]*//' | tr -d '\r')"
    alpn="$(printf '%s' "$out" | grep -iE 'ALPN[[:space:]]+protocol:' | head -1 | sed -E 's/.*:[[:space:]]*//' | tr -d '\r')"
    subj="$(printf '%s' "$out" | grep -iE '^subject=' | head -1 | tr -d '\r')"
    cn="$(printf '%s' "$subj" | sed -nE 's/.*CN[[:space:]]*=[[:space:]]*([^/,]+).*/\1/p' | head -1)"
    sans="$(printf '%s' "$out" | grep -i 'DNS:' | head -3 | tr '\n' ' ' | tr -d '\r')"
    masked="${cn:-}"
    if [[ -z "$masked" && -n "$sans" ]]; then
      masked="$(printf '%s' "$sans" | grep -oE 'DNS:[^, ]+' | head -1 | sed 's/DNS://')"
    fi
    if [[ -n "$masked" ]]; then
      _audit_info "Маскировочный сертификат/домен: ${masked}"
      [[ -n "$sans" ]] && _audit_info "SAN: ${sans}"
      _audit_reality_sni_report "" "$masked"
      # dest reachability from this server
      local tls_res
      tls_res="$(_audit_openssl_dest "$masked" 443)"
      case "$tls_res" in
        ok) _audit_ok "Маскировочный домен ${masked}:443 доступен (TLS1.3 + h2) с ноды" ;;
        tls13) _audit_warn "Маскировочный домен ${masked}:443 — TLS1.3 есть, h2 не подтверждён" ;;
        no_openssl) : ;;
        *) _audit_warn "Маскировочный домен ${masked}:443 не открылся по TLS1.3/h2 с ноды" ;;
      esac
      _audit_active_probe_reality "$port" "$masked" "$masked" 443
    else
      _audit_warn "Не удалось извлечь CN/SAN из сертификата на порту ${port}"
    fi
    if printf '%s' "$proto" | grep -qi 'TLSv1\.3'; then
      _audit_ok "TLS ${proto:-1.3}"
    else
      _audit_warn "Протокол «${proto:-unknown}» — для REALITY ожидается TLS1.3"
    fi
    if printf '%s' "$alpn" | grep -qi 'h2'; then
      _audit_ok "ALPN h2"
    else
      _audit_warn "ALPN «${alpn:-нет}» — желателен h2 (как у обычного HTTPS)"
    fi
  done
  [[ "$any" -eq 1 ]] || _audit_warn "Нечего зондировать"
  _audit_info "Полный разбор flow/shortIds/bittorrent без конфига недоступен — настройки панели не трогаем"
}

_audit_report_inbounds_from_json() {
  # Shared reporter used when JSON config is available (stdin: json).
  local json="$1"
  if ! command -v python3 >/dev/null 2>&1; then
    _audit_warn "python3 нет — детальный разбор inbounds ограничен"
    if printf '%s' "$json" | grep -qi 'xtls-rprx-vision'; then
      _audit_ok "Встречается flow xtls-rprx-vision"
    else
      _audit_warn "flow xtls-rprx-vision не найден — для VLESS+REALITY лучше vision"
    fi
    if printf '%s' "$json" | grep -qi 'bittorrent\|BitTorrent\|protocol.*bittorrent'; then
      _audit_ok "Похоже есть правило блокировки bittorrent"
    else
      _audit_warn "Нет явного block bittorrent в routing — добавьте block torrent (меньше жалоб хостеру)"
    fi
    return 0
  fi

  local report
  report="$(printf '%s' "$json" | python3 -c '
import json,sys,re
cfg=json.load(sys.stdin)
inbounds=cfg.get("inbounds") or []
if isinstance(inbounds,dict):
  inbounds=list(inbounds.values())
# API lsi sometimes returns {"inbounds":[...]} or a bare list
if isinstance(cfg,list):
  inbounds=cfg
routing=cfg.get("routing") or {} if isinstance(cfg,dict) else {}
rules=routing.get("rules") or []
bt=False
for r in rules:
  if not isinstance(r,dict):
    continue
  proto=r.get("protocol") or r.get("protocols") or []
  if isinstance(proto,str): proto=[proto]
  joined=" ".join(str(x).lower() for x in proto)
  if "bittorrent" in joined or "bit torrent" in joined:
    bt=True
  outbound=(r.get("outboundTag") or r.get("outbound_tag") or "")
  s=json.dumps(r).lower()
  if "bittorrent" in s and ("blocked" in str(outbound).lower() or "blackhole" in str(outbound).lower() or r.get("type")=="field"):
    bt=True
print("BT", "yes" if bt else "no")
idx=0
for ib in inbounds:
  if not isinstance(ib,dict):
    continue
  tag=str(ib.get("tag") or "")
  if tag.lower() in ("api","metrics","stats"):
    continue
  proto=(ib.get("protocol") or "").lower()
  if proto not in ("vless","vmess","trojan","shadowsocks"):
    continue
  port=ib.get("port")
  ss=ib.get("streamSettings") or ib.get("stream_settings") or {}
  security=(ss.get("security") or "").lower()
  network=(ss.get("network") or ib.get("network") or "tcp").lower()
  rs=ss.get("realitySettings") or ss.get("reality_settings") or {}
  ts=ss.get("tlsSettings") or ss.get("tls_settings") or {}
  clients=((ib.get("settings") or {}).get("clients")) or []
  flows=[]
  for c in clients:
    if isinstance(c,dict) and c.get("flow"):
      flows.append(str(c.get("flow")))
  flow=",".join(flows) if flows else ""
  sni=""
  dest=""
  short_ids=[]
  maxtd=""; lfu="no"; lfd="no"; xver=""
  xs=ss.get("xhttpSettings") or ss.get("splithttpSettings") or {}
  xpath=str(xs.get("path") or "") if isinstance(xs,dict) else ""
  if security=="reality" or rs:
    maxtd=str(rs.get("maxTimeDiff") or rs.get("maxTimediff") or "")
    lfu="yes" if rs.get("limitFallbackUpload") else "no"
    lfd="yes" if rs.get("limitFallbackDownload") else "no"
    xver=str(rs.get("xver") or "")
    sni=",".join(str(x) for x in (rs.get("serverNames") or rs.get("server_names") or [])[:6])
    dest=str(rs.get("dest") or rs.get("target") or "")
    short_ids=rs.get("shortIds") or rs.get("short_ids") or []
  elif security in ("tls","xtls"):
    sni=",".join(str(x) for x in (ts.get("serverName") or ts.get("serverNames") or [])[:6] if x) if isinstance(ts.get("serverNames"),list) else str(ts.get("serverName") or "")
  idx+=1
  sid_empty = (not short_ids) or (isinstance(short_ids,list) and all(not str(x) for x in short_ids))
  print("|".join([
    "IB", str(idx), proto, str(port or ""), security or "none", network,
    flow or "-", sni or "-", dest or "-",
    "sid_empty" if sid_empty else "sid_ok",
    "reality" if (security=="reality" or rs) else "other",
    str(len([x for x in short_ids if str(x)]) if isinstance(short_ids,list) else 0),
    maxtd or "-", lfu, lfd, xver or "-", (xpath or "-").replace("|","/"),
  ]))
' 2>/dev/null || true)"

  if [[ -z "$report" ]]; then
    _audit_warn "Не удалось разобрать JSON inbounds"
    _audit_passive_reality_probe
    return 0
  fi

  local bt_line ib_count=0
  bt_line="$(printf '%s\n' "$report" | grep '^BT ' | head -1 || true)"
  if [[ "$bt_line" == "BT yes" ]]; then
    _audit_ok "Есть routing-правило блокировки bittorrent"
  else
    _audit_warn "Нет block bittorrent в routing — рекомендуется blackhole/blocked для protocol bittorrent"
  fi

  local line _tag idx proto port security network flow sni dest sid_flag kind
  local sid_count maxtd lfu lfd xver xpath
  local dest_host dest_port tls_res
  while IFS= read -r line; do
    case "$line" in IB\|*) ;; *) continue ;; esac
    ib_count=$((ib_count+1))
    sid_count=0; maxtd="-"; lfu="no"; lfd="no"; xver="-"; xpath="-"
    IFS="|" read -r _tag idx proto port security network flow sni dest sid_flag kind sid_count maxtd lfu lfd xver xpath <<<"$line"
    [[ "$kind" == "reality" && -n "$port" ]] && AUDIT_REG_PORTS="${AUDIT_REG_PORTS:+${AUDIT_REG_PORTS},}${port}"
    [[ -n "$port" && ",${AUDIT_IB_PORTS}," != *",${port},"* ]] && AUDIT_IB_PORTS="${AUDIT_IB_PORTS:+${AUDIT_IB_PORTS},}${port}"
    echo
    printf '%bInbound #%s (%s port %s):%b\n' "${C_BOLD}" "${idx}" "$proto" "${port:-?}" "${C_RESET}"

    if [[ "$kind" == "reality" ]]; then
      if [[ "$port" == "443" ]]; then
        _audit_ok "Порт 443 — хорошо маскируется под HTTPS"
      else
        _audit_info "Порт ${port:-?} ≠ 443 — основной вход лучше на 443; запасной порт полезен там, где провайдер режет TLS-сессии на 443"
      fi
      if [[ "$network" == "xhttp" || "$network" == "splithttp" || "$network" == "grpc" ]]; then
        _audit_ok "${network}: flow не нужен (Vision только для raw/tcp)"
      elif [[ "$flow" == *xtls-rprx-vision* ]]; then
        _audit_ok "flow=xtls-rprx-vision"
      else
        _audit_warn "flow «${flow}» — для VLESS+REALITY рекомендуют xtls-rprx-vision"
      fi
      if [[ "$sid_flag" == "sid_empty" ]]; then
        _audit_warn "shortIds пустые — задайте несколько shortId (сложнее зондировать REALITY)"
      else
        _audit_ok "shortIds заданы"
      fi
      _audit_reality_sni_report "$dest" "$sni"
      _audit_reality_extra_fields "$sid_count" "$maxtd" "$lfu" "$lfd" "$xver" "$network" "$xpath" "$dest"
      dest_host="${dest%%:*}"
      dest_port=443
      if [[ "$dest" == *:* ]]; then
        dest_port="${dest##*:}"
        [[ "$dest_port" =~ ^[0-9]+$ ]] || dest_port=443
      fi
      _audit_active_probe_reality "$port" "$sni" "$dest_host" "$dest_port"
      if [[ -n "$dest_host" && "$dest_host" != "-" ]]; then
        tls_res="$(_audit_openssl_dest "$dest_host" "$dest_port")"
        case "$tls_res" in
          ok) _audit_ok "dest ${dest_host}:${dest_port} доступен (TLS1.3 + h2) с этой ноды" ;;
          tls13) _audit_warn "dest ${dest_host}:${dest_port} отвечает TLS1.3, но ALPN h2 не подтверждён — проверьте dest" ;;
          no_openssl) _audit_warn "openssl нет — проверку dest TLS пропустили" ;;
          *) _audit_warn "dest ${dest_host}:${dest_port} не открылся по TLS1.3/h2 с ноды — смените dest на живой сайт" ;;
        esac
      fi
    else
      if [[ "$security" == "none" || "$security" == "-" || -z "$security" ]]; then
        _audit_warn "Нет REALITY/TLS (${proto}/${network}) — трафик легче классифицировать как VPN"
      elif [[ "$network" == "ws" || "$network" == "websocket" ]]; then
        _audit_warn "Обычный TLS/WS без CDN — для РФ лучше REALITY или CDN (Cloudflare) перед нодой"
      else
        _audit_warn "Не REALITY (security=${security}, network=${network}) — выше риск палевности без CDN"
      fi
      if [[ "$port" != "443" && "$port" != "80" ]]; then
        _audit_warn "Порт ${port:-?} не 443/80 — заметнее для сканеров"
      fi
    fi
  done <<<"$report"

  if [[ "$ib_count" -eq 0 ]]; then
    _audit_warn "VLESS/VMESS/Trojan inbounds не найдены в конфиге — пробуем пассивный зонд"
    _audit_passive_reality_probe
  fi
}


_audit_xray_self() {
  step "Самоаудит палевности (локальный xray / REALITY)"
  local json
  json="$(collect_xray_config_json 2>/dev/null || true)"
  if [[ -n "$json" ]] && printf '%s' "$json" | grep -q '"inbounds"'; then
    _audit_ok "Конфиг xray прочитан (только чтение)"
    _audit_report_inbounds_from_json "$json"
    return 0
  fi
  _audit_warn "Статический конфиг xray недоступен (Remnawave часто отдаёт конфиг из панели в runtime / stdin)"
  if [[ "${AUDIT_XRAY_STDIN_CONFIG:-0}" -eq 1 ]]; then
    _audit_info "Обнаружен запуск xray с -config stdin: — пробуем API/зонд"
  fi
  # one more API attempt after discovery side-effects
  local cname cjson
  cname="$(_find_remnanode_container 2>/dev/null || true)"
  cjson="$(_try_xray_api_inbounds_json "${cname:-}" "${AUDIT_XRAY_PID:-}" 2>/dev/null || true)"
  if [[ -n "$cjson" ]] && printf '%s' "$cjson" | grep -q '"inbounds"'; then
    _audit_ok "Конфиг получен через xray API (read-only)"
    _audit_report_inbounds_from_json "$cjson"
    return 0
  fi
  _audit_passive_reality_probe
}


_audit_server_level() {
  step "Сервер: признаки «палевной» ноды (только проверка)"
  # Prefer external check-host ping (ground truth from the internet). Local heuristics only as fallback.
  local icmp_hidden=-1  # -1 unknown, 1 hidden, 0 visible
  if [[ "${AUDIT_PING_DONE:-0}" -eq 1 ]]; then
    local _ptot=$(( ${AUDIT_PING_RU_TOT:-0} + ${AUDIT_PING_FR_TOT:-0} ))
    local _pok=$(( ${AUDIT_PING_RU_OK:-0} + ${AUDIT_PING_FR_OK:-0} ))
    if (( _ptot > 0 )); then
      if (( _pok == 0 )); then
        icmp_hidden=1
        _audit_ok "ICMP снаружи скрыт (check-host ping ${_pok}/${_ptot} узлов) — нода не светится ping'ом"
      else
        icmp_hidden=0
        _audit_warn "ICMP снаружи отвечает (check-host ping ${_pok}/${_ptot}) — для стелса лучше DROP echo-request (не трогаем сами)"
      fi
    fi
  fi
  if [[ "$icmp_hidden" -eq -1 ]]; then
    local icmp_drop=0 ignore=0
    if [[ -r /proc/sys/net/ipv4/icmp_echo_ignore_all ]] && [[ "$(cat /proc/sys/net/ipv4/icmp_echo_ignore_all 2>/dev/null)" == "1" ]]; then
      ignore=1
      icmp_drop=1
    fi
    if command -v iptables >/dev/null 2>&1; then
      if iptables -S 2>/dev/null | grep -qiE 'icmp-type[[:space:]]*8.*DROP|DROP.*icmp-type[[:space:]]*8|icmp[[:space:]]+--icmp-type[[:space:]]+8[[:space:]]+-j[[:space:]]+DROP'; then
        icmp_drop=1
      fi
      if iptables -S INPUT 2>/dev/null | grep -qiE '\-p icmp .*(-j DROP|-j REJECT)'; then
        icmp_drop=1
      fi
    fi
    if command -v nft >/dev/null 2>&1; then
      if nft list ruleset 2>/dev/null | grep -qiE 'icmp.*(type[[:space:]]*)?(echo-request|8).*drop|drop.*icmp.*(echo-request|type 8)'; then
        icmp_drop=1
      fi
    fi
    if [[ -f /etc/ufw/before.rules ]]; then
      if grep -A2 -E 'ECHO REQUEST|icmp-type 8|icmp --icmp-type 8' /etc/ufw/before.rules 2>/dev/null | grep -qiE 'DROP|REJECT'; then
        icmp_drop=1
      fi
    fi
    if [[ -f /etc/ufw/before6.rules ]]; then
      if grep -A2 -E 'ECHO REQUEST|icmpv6-type.*(128|echo-request)' /etc/ufw/before6.rules 2>/dev/null | grep -qiE 'DROP|REJECT'; then
        icmp_drop=1
      fi
    fi
    if [[ "$icmp_drop" -eq 1 || "$ignore" -eq 1 ]]; then
      _audit_ok "ICMP echo-request, похоже, режется локально (iptables/nft/ufw/sysctl) — внешний check-host ping недоступен для подтверждения"
    else
      _audit_warn "Локально ICMP echo не выглядит отключённым (и нет данных check-host) — для стелса лучше DROP echo-request (не трогаем сами)"
    fi
  fi

  # SSH on 22
  local ssh22=0
  if command -v ss >/dev/null 2>&1; then
    if ss -lntp 2>/dev/null | awk 'NR>1' | grep -E ':22\b' | grep -qiE 'sshd|ssh'; then
      ssh22=1
    elif ss -lntp 2>/dev/null | awk 'NR>1' | grep -qE '[:.]22\s'; then
      # port 22 listen even without process name
      if ss -lntp '( sport = :22 )' 2>/dev/null | awk 'NR>1{print; exit}' | grep -q .; then
        ssh22=1
      fi
    fi
  fi
  if [[ "$ssh22" -eq 1 ]]; then
    _audit_warn "SSH слушает порт 22 — классический маркер; лучше --ssh-port N (оставив 22 до проверки)"
  else
    _audit_ok "SSH не на 22 (или не обнаружен) — меньше шаблонности"
  fi

  # ufw inactive
  local ufw_active=0
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiE 'Status:\s*active'; then
    ufw_active=1
  fi
  if [[ "$ufw_active" -eq 1 ]]; then
    _audit_ok "UFW активен"
  else
    _audit_warn "UFW неактивен — защита gorecshit не установлена/выключена; публичная поверхность шире (пункт меню 1)"
  fi

  # Extra public listeners (v4+v6, UFW/Docker aware): see _audit_exposure_listeners (v2.6.0)

  # ---- Fingerprint / stealth markers (read-only) ----
  step "Отпечатки сервера (аудит)"
  local host_now ttl_now
  host_now="$(hostname -s 2>/dev/null || hostname 2>/dev/null || true)"
  if declare -F _fp_hostname_suspicious >/dev/null 2>&1 && _fp_hostname_suspicious "$host_now"; then
    _audit_warn "Hostname «${host_now}» похож на шаблон VPN/провайдера — меню «9» / --stealth"
  else
    _audit_ok "Hostname «${host_now}»"
  fi
  if [[ -f /etc/ssh/sshd_config.d/99-gorecshit-fingerprint.conf ]] || grep -RqiE '^\s*DebianBanner\s+no' /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null; then
    _audit_ok "SSH Banner/DebianBanner скрытия настроены"
  else
    _audit_warn "SSH Banner/DebianBanner не скрыты — gorecshit --stealth"
  fi
  if [[ -f /etc/default/motd-news ]] && grep -qE '^ENABLED=0' /etc/default/motd-news 2>/dev/null; then
    _audit_ok "motd-news выключен"
  elif [[ -x /etc/update-motd.d/10-help-text || -x /etc/update-motd.d/50-motd-news ]]; then
    _audit_warn "update-motd help/news ещё исполняемые"
  else
    _audit_ok "motd ads не активны (или отсутствуют)"
  fi
  ttl_now="$(sysctl -n net.ipv4.ip_default_ttl 2>/dev/null || echo '?')"
  if [[ "$ttl_now" == "64" ]]; then
    _audit_ok "ip_default_ttl=${ttl_now}"
  else
    _audit_warn "ip_default_ttl=${ttl_now} (обычно 64)"
  fi
  if [[ "$(sysctl -n net.ipv4.conf.all.send_redirects 2>/dev/null || echo 1)" == "0" ]]; then
    _audit_ok "send_redirects=0"
  else
    _audit_warn "send_redirects включены"
  fi
  if [[ "$(sysctl -n net.ipv4.icmp_echo_ignore_broadcasts 2>/dev/null || echo 0)" == "1" ]]; then
    _audit_ok "icmp_echo_ignore_broadcasts=1"
  else
    _audit_warn "icmp_echo_ignore_broadcasts не 1"
  fi
  if command -v iptables >/dev/null 2>&1 && iptables -L GORECSHIT-FP -n >/dev/null 2>&1; then
    _audit_ok "Цепочка GORECSHIT-FP (ICMP timestamp/mask DROP) есть"
  else
    _audit_warn "Нет GORECSHIT-FP — ICMP timestamp/address-mask могут отвечать (--stealth)"
  fi
  if [[ -f /var/lib/gorecshit/fingerprint.done ]]; then
    _audit_ok "Маркер fingerprint.done есть"
  else
    _audit_warn "fingerprint.done нет — «Скрыть отпечатки» ещё не запускали"
  fi
  if ss -lntp 2>/dev/null | grep -qE '[:.]2375[[:space:]]|[:.]2376[[:space:]]'; then
    _audit_warn "Docker API на 2375/2376 слушает — закройте"
  else
    _audit_ok "Docker 2375/2376 не слушает"
  fi
  local _svc
  for _svc in rpcbind avahi-daemon cups snmpd; do
    if systemctl is-active --quiet "${_svc}.service" 2>/dev/null; then
      _audit_warn "Сервис ${_svc} активен — светит ОС"
    fi
  done
  if [[ -d /etc/nginx ]] && grep -RqiE '^\s*server_tokens\s+off' /etc/nginx 2>/dev/null; then
    _audit_ok "nginx server_tokens off"
  elif [[ -d /etc/nginx ]]; then
    _audit_warn "nginx есть, server_tokens off не найден"
  fi

}

# ---------- v2.6.0: exposure / active-probe / giveaway audit helpers (read-only) ----------

# Known "palevnye" ports: label shown when such a port is visible from outside.
_audit_port_label() {
  case "$1" in
    2222) echo "дефолтный NODE_PORT Remnawave" ;;
    3000|3001|6767) echo "порты панели/подписки Remnawave" ;;
    62050|62051) echo "дефолтный порт Marzban-node" ;;
    10085|62789|8080) echo "часто xray API / stats / прокси" ;;
    2053|2083|2087|2096|8880) echo "типичный порт xray (CF-порты) / 3x-ui" ;;
    54321|2095) echo "дефолт 3x-ui / x-ui" ;;
    1080|3128|8118|9050) echo "SOCKS/HTTP-прокси / Tor" ;;
    8388|8389) echo "Shadowsocks по умолчанию" ;;
    51820|51821) echo "WireGuard / wg-easy" ;;
    1194|1723|500|4500|1701) echo "OpenVPN / PPTP / IPsec / L2TP" ;;
    2375|2376) echo "Docker API" ;;
    9100|9090|9091|19999) echo "мониторинг (node_exporter/Prometheus/netdata)" ;;
    *) echo "" ;;
  esac
}

_audit_in_list() {
  # _audit_in_list needle item...
  local n="$1" x
  shift
  for x in "$@"; do [[ "$x" == "$n" ]] && return 0; done
  return 1
}

_audit_node_port() {
  local np="${DETECTED_NODE_PORT:-}"
  if [[ -z "$np" && -n "${NODE_PORT:-}" && "${NODE_PORT}" =~ ^[0-9]+$ ]]; then np="$NODE_PORT"; fi
  if [[ -f /opt/remnanode/.env ]]; then
    local e
    e="$(grep -E '^(NODE_PORT|APP_PORT)=' /opt/remnanode/.env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\"\r' || true)"
    [[ "$e" =~ ^[0-9]+$ ]] && np="$e"
  fi
  printf '%s' "${np:-3000}"
}

_audit_ssh_ports() {
  # SSH ports from ss (sshd process) + 22 + --ssh-port
  local -a out=(22)
  [[ -n "${SSH_PORT_NEW:-}" ]] && out+=("$SSH_PORT_NEW")
  local line addr port
  while IFS= read -r line; do
    [[ "$line" == *'"sshd"'* ]] || continue
    addr="$(ss_local_addr "$line")"
    port="${addr##*:}"
    [[ "$port" =~ ^[0-9]+$ ]] && out+=("$port")
  done < <(ss -Hlntp 2>/dev/null || true)
  printf '%s\n' "${out[@]}" | sort -nu
}

_audit_detect_public_ipv6() {
  local ip6=""
  ip6="$(curl -6 -fsS --connect-timeout 4 --max-time 8 -A "gorecshit-audit/${VERSION}" https://api64.ipify.org 2>/dev/null | tr -d '[:space:]' || true)"
  if [[ "$ip6" == *:* ]]; then printf '%s\n' "$ip6"; return 0; fi
  ip6="$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/ && !/deprecated/ {sub(/\/.*/,"",$2); print $2; exit}' || true)"
  if [[ "$ip6" == *:* && "$ip6" != fd* && "$ip6" != fc* ]]; then printf '%s\n' "$ip6"; return 0; fi
  return 1
}

_audit_internetdb() {
  # Shodan InternetDB (free, no key): what the internet already sees on this IP.
  local ip="$1"
  [[ -n "$ip" ]] || return 0
  local raw code body _try
  for _try in 1 2; do
    raw="$(curl -sS --connect-timeout 6 --max-time 12 -A "gorecshit-audit/${VERSION}" \
      -w '\n%{http_code}' "https://internetdb.shodan.io/${ip}" 2>/dev/null || true)"
    code="${raw##*$'\n'}"
    body="${raw%$'\n'*}"
    [[ "$code" == 200 || "$code" == 404 ]] && break
    sleep 2
  done
  echo
  printf '%bShodan InternetDB — %s:%b\n' "${C_BOLD}" "$ip" "${C_RESET}"
  case "$code" in
    200) ;;
    404)
      _audit_ok "Shodan про этот IP ничего не знает — сканеры его пока не каталогизировали"
      return 0 ;;
    *)
      _audit_warn "InternetDB недоступен (HTTP ${code:-нет ответа}) — пропуск, это не ошибка ноды"
      return 0 ;;
  esac
  local idb_ports="" tags="" cpes="" vulns="" hosts=""
  if command -v python3 >/dev/null 2>&1; then
    local parsed
    parsed="$(printf '%s' "$body" | python3 -c '
import json,sys
try:
  d=json.load(sys.stdin)
except Exception:
  sys.exit(0)
def j(k): return ",".join(str(x) for x in (d.get(k) or []))
print("P "+j("ports")); print("T "+j("tags")); print("C "+j("cpes")); print("V "+j("vulns")); print("H "+j("hostnames"))
' 2>/dev/null || true)"
    idb_ports="$(sed -n 's/^P //p' <<<"$parsed")"
    tags="$(sed -n 's/^T //p' <<<"$parsed")"
    cpes="$(sed -n 's/^C //p' <<<"$parsed")"
    vulns="$(sed -n 's/^V //p' <<<"$parsed")"
    hosts="$(sed -n 's/^H //p' <<<"$parsed")"
  else
    idb_ports="$(grep -oE '"ports":\[[^]]*\]' <<<"$body" | sed -E 's/.*\[//;s/\]//' || true)"
    tags="$(grep -oE '"tags":\[[^]]*\]' <<<"$body" | sed -E 's/.*\[//;s/\]//;s/"//g' || true)"
    cpes="$(grep -oE '"cpes":\[[^]]*\]' <<<"$body" | sed -E 's/.*\[//;s/\]//;s/"//g' || true)"
    vulns="$(grep -oE '"vulns":\[[^]]*\]' <<<"$body" | sed -E 's/.*\[//;s/\]//;s/"//g' || true)"
    hosts="$(grep -oE '"hostnames":\[[^]]*\]' <<<"$body" | sed -E 's/.*\[//;s/\]//;s/"//g' || true)"
  fi
  _audit_info "Порты, которые видит интернет: ${idb_ports:-нет}"
  [[ -n "$tags" ]] && _audit_info "Теги: ${tags}"
  [[ -n "$cpes" ]] && _audit_info "CPE (софт/версии): ${cpes}"
  [[ -n "$hosts" ]] && _audit_info "Hostnames: ${hosts}"

  local np t p lbl bad=0
  np="$(_audit_node_port)"
  local -a ssh_ports=()
  mapfile -t ssh_ports < <(_audit_ssh_ports)
  local IFS_OLD="$IFS"
  IFS=','
  for p in $idb_ports; do
    IFS="$IFS_OLD"
    [[ "$p" =~ ^[0-9]+$ ]] || continue
    if [[ "$p" == "$np" ]]; then
      _audit_err "Shodan видел NODE_PORT ${p} открытым — порт управления нодой светился в интернет (сейчас проверим ниже)"
      bad=1
    elif _audit_in_list "$p" "${DETECTED_CLIENT_PORTS[@]:-}" "${DETECTED_CLIENT_UDP_PORTS[@]:-}"; then
      if [[ "$p" != "443" ]]; then
        _audit_info "Клиентский порт ${p} виден сканерам (нормально; на 443 он менее заметен)"
      fi
    elif _audit_in_list "$p" "${ssh_ports[@]}"; then
      :
    else
      lbl="$(_audit_port_label "$p")"
      if [[ -n "$lbl" ]]; then
        _audit_warn "Порт ${p} виден снаружи — ${lbl}"
      else
        _audit_warn "Порт ${p} виден снаружи и не является клиентским/SSH — лишний сервис?"
      fi
      bad=1
    fi
    IFS=','
  done
  IFS="$IFS_OLD"
  for t in ${tags//,/ }; do
    case "$t" in
      vpn|proxy|tor|self-signed|compromised|malware|c2|honeypot|scanner|spam)
        _audit_warn "Тег Shodan «${t}» — IP уже помечен; это видят все, кто ищет VPN-ноды"
        bad=1 ;;
    esac
  done
  if [[ -n "$vulns" ]]; then
    local vn
    vn="$(tr ',' '\n' <<<"$vulns" | grep -c . || true)"
    _audit_warn "Shodan сопоставил ${vn} CVE (по версиям софта): $(tr ',' ' ' <<<"$vulns" | cut -d' ' -f1-5) — обновите систему (пункт 1 делает full-upgrade)"
  fi
  if [[ -n "$hosts" ]] && grep -qiE 'vpn|proxy|xray|vless|reality|remna|v2ray|tunnel|node' <<<"$hosts"; then
    _audit_warn "Hostname/PTR в Shodan содержит VPN-слова: ${hosts}"
    bad=1
  fi
  [[ "$bad" -eq 0 ]] && _audit_ok "В Shodan нет признаков VPN-ноды"
  _audit_info "Shodan обновляет данные раз в несколько дней — после закрытия портов они исчезнут не сразу"
  return 0
}

_audit_ufw_public_sets() {
  # Fills AUDIT_UFW_PUB4 / AUDIT_UFW_PUB6 with " port/proto " tokens open to Anywhere.
  AUDIT_UFW_PUB4=" "
  AUDIT_UFW_PUB6=" "
  command -v ufw >/dev/null 2>&1 || return 0
  local line to action from v6 port proto
  while IFS= read -r line; do
    [[ "$line" == *ALLOW* || "$line" == *LIMIT* ]] || continue
    v6=0
    [[ "$line" == *"(v6)"* ]] && v6=1
    line="${line//(v6)/}"
    # columns: To  Action  From
    to="$(awk '{print $1}' <<<"$line")"
    action="$(awk '{print $2}' <<<"$line")"
    from="$(awk '{for(i=3;i<=NF;i++){ if($i!="IN") {print $i; exit} }}' <<<"$line")"
    [[ "$action" == ALLOW || "$action" == LIMIT ]] || continue
    [[ "$from" == Anywhere ]] || continue
    port="${to%%/*}"
    proto="${to#*/}"
    [[ "$to" == */* ]] || proto="any"
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    if [[ "$proto" == any ]]; then
      if [[ "$v6" -eq 1 ]]; then AUDIT_UFW_PUB6+="${port}/tcp ${port}/udp "; else AUDIT_UFW_PUB4+="${port}/tcp ${port}/udp "; fi
    else
      if [[ "$v6" -eq 1 ]]; then AUDIT_UFW_PUB6+="${port}/${proto} "; else AUDIT_UFW_PUB4+="${port}/${proto} "; fi
    fi
  done < <(ufw status 2>/dev/null | awk 'NR>4' || true)
  return 0
}

_audit_exposure_listeners() {
  step "Внешняя поверхность: кто слушает порты (IPv4 + IPv6)"
  load_ephemeral_port_range
  local np ufw_on=0 ufw_v6="no" has_v6=0 v6_enabled=0
  np="$(_audit_node_port)"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiE 'Status:\s*active'; then ufw_on=1; fi
  if [[ -f /etc/default/ufw ]]; then
    ufw_v6="$(sed -n 's/^IPV6=//p' /etc/default/ufw 2>/dev/null | tr -d '"' | head -1 || true)"
  fi
  if [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)" == "0" ]]; then v6_enabled=1; fi
  if [[ "$v6_enabled" -eq 1 ]] && ip -6 addr show scope global 2>/dev/null | grep -q inet6; then has_v6=1; fi
  _audit_ufw_public_sets

  local -a ssh_ports=() docker_pub=()
  mapfile -t ssh_ports < <(_audit_ssh_ports)
  if command -v docker >/dev/null 2>&1; then
    mapfile -t docker_pub < <(docker ps --format '{{.Ports}}' 2>/dev/null | tr ',' '\n' | grep -oE '(0\.0\.0\.0|\[?::\]?):[0-9]+' | grep -oE '[0-9]+$' | sort -nu || true)
  fi

  local line proto addr port fam proc lbl shown=0 issues=0
  local -A seen=()
  while IFS= read -r line; do
    proto="$(awk '{print $1}' <<<"$line")"
    addr="$(ss_local_addr "$line")"
    [[ -n "$addr" ]] || continue
    port="${addr##*:}"
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    ss_is_loopback_addr "$addr" && continue
    case "$addr" in \[fe80*|fe80*) continue ;; esac
    if [[ "$addr" == \[* ]]; then fam=6; elif [[ "$addr" == \*:* ]]; then fam=46; else fam=4; fi
    if [[ "$proto" == udp ]]; then
      case "$port" in 68|546|5353|323) continue ;; esac
      # ephemeral UDP "listeners" are mostly outbound sockets (xray UDP relay, DNS); show only known service ports
      if is_ephemeral_port "$port" && ! _audit_in_list "$port" "${DETECTED_CLIENT_UDP_PORTS[@]:-}" \
         && [[ -z "$(_audit_port_label "$port")" ]]; then continue; fi
    fi
    [[ -n "${seen[$proto/$port/$fam]:-}" ]] && continue
    seen[$proto/$port/$fam]=1
    proc="$(sed -n 's/.*users:(("\([^"]*\).*/\1/p' <<<"$line" | head -1 || true)"
    shown=$((shown+1))
    local famtxt="IPv4"
    [[ "$fam" == 6 ]] && famtxt="IPv6"
    [[ "$fam" == 46 ]] && famtxt="IPv4+IPv6"
    local tag="${port}/${proto} (${proc:-?}, ${famtxt})"
    # classify
    if [[ "$proto" == tcp ]] && _audit_in_list "$port" "${DETECTED_CLIENT_PORTS[@]:-}"; then
      _audit_ok "${tag} — клиентский порт"
      continue
    fi
    if [[ "$proto" == udp ]] && _audit_in_list "$port" "${DETECTED_CLIENT_UDP_PORTS[@]:-}"; then
      _audit_ok "${tag} — клиентский UDP-порт"
      continue
    fi
    if [[ "$proto" == tcp ]] && _audit_in_list "$port" "${ssh_ports[@]}"; then
      _audit_ok "${tag} — SSH"
      continue
    fi
    local pub4=0 pub6=0 via_docker=0
    if [[ "$ufw_on" -eq 0 ]]; then
      pub4=1; pub6=1
    else
      [[ "$AUDIT_UFW_PUB4" == *" ${port}/${proto} "* ]] && pub4=1
      [[ "$AUDIT_UFW_PUB6" == *" ${port}/${proto} "* ]] && pub6=1
      [[ "$ufw_v6" != "yes" ]] && pub6=1
    fi
    [[ "$fam" == 4 ]] && pub6=0
    [[ "$fam" == 6 ]] && pub4=0
    [[ "$has_v6" -eq 0 ]] && pub6=0
    _audit_in_list "$port" "${docker_pub[@]:-}" && via_docker=1
    lbl="$(_audit_port_label "$port")"
    if [[ "$port" == "$np" && "$proto" == tcp ]]; then
      if (( pub4 == 1 || pub6 == 1 )); then
        _audit_err "${tag} — NODE_PORT открыт всем ($( ((pub4)) && echo IPv4)$( ((pub6)) && echo ' IPv6')) — главный признак ноды! Пункт 1 закроет его (только IP панели)"
        issues=$((issues+1))
      elif (( via_docker == 1 )); then
        _audit_warn "${tag} — NODE_PORT опубликован Docker (обходит UFW); проверьте цепочку DOCKER-USER"
      else
        _audit_ok "${tag} — NODE_PORT, снаружи закрыт UFW (только панель)"
      fi
      continue
    fi
    if (( via_docker == 1 )); then
      _audit_warn "${tag} — Docker publish 0.0.0.0 обходит UFW, порт виден снаружи${lbl:+ (${lbl})}; привяжите к 127.0.0.1 в compose"
      issues=$((issues+1))
    elif (( pub4 == 1 || pub6 == 1 )); then
      _audit_warn "${tag} — открыт наружу ($( ((pub4)) && echo IPv4)$( ((pub6)) && echo ' IPv6'))${lbl:+ — ${lbl}}: лишний признак, закройте или привяжите к 127.0.0.1"
      issues=$((issues+1))
    else
      _audit_info "${tag} — слушает, но UFW его закрывает (снаружи не виден)${lbl:+ — ${lbl}}"
    fi
  done < <(ss -Hlntup 2>/dev/null || true)
  [[ "$shown" -eq 0 ]] && _audit_info "ss не вернул слушателей (нет прав root?)"
  [[ "$issues" -eq 0 ]] && _audit_ok "Лишних открытых наружу портов не найдено"

  # ---- IPv6 parity ----
  echo
  printf '%bIPv6 (сканеры всё чаще проверяют и v6):%b\n' "${C_BOLD}" "${C_RESET}"
  if [[ "$has_v6" -eq 0 ]]; then
    _audit_info "Глобального IPv6 нет (или IPv6 выключен) — v6-поверхности нет"
  elif [[ "$ufw_on" -eq 1 && "$ufw_v6" != "yes" ]]; then
    _audit_err "У сервера есть IPv6, но UFW IPV6=${ufw_v6:-?} — по IPv6 открыты ВСЕ порты (включая NODE_PORT). Пункт 1 включит IPV6=yes"
  elif [[ "$ufw_on" -eq 1 ]]; then
    _audit_ok "UFW управляет и IPv6 (IPV6=yes)"
    if [[ "$AUDIT_UFW_PUB6" == *" ${np}/tcp "* ]]; then
      _audit_err "NODE_PORT ${np} разрешён всем по IPv6 — пункт 1 уберёт это правило (если панель не ходит по IPv6)"
    fi
    if [[ -f /etc/ufw/before6.rules ]] && grep -qE '^-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j ACCEPT' /etc/ufw/before6.rules 2>/dev/null; then
      _audit_warn "ping по IPv6 отвечает (before6.rules echo-request ACCEPT) — пункт 1 (hide_ports) закроет"
    else
      _audit_ok "ping по IPv6 скрыт"
    fi
  else
    if command -v ip6tables >/dev/null 2>&1 && ip6tables -S INPUT 2>/dev/null | head -1 | grep -qE -- '-P INPUT (DROP|REJECT)'; then
      _audit_ok "ip6tables INPUT policy DROP"
    else
      _audit_warn "IPv6 есть, а фаервол v6 не настроен — все слушатели доступны по IPv6"
    fi
  fi
  return 0
}

_audit_nodeport_external() {
  # Ground truth from the internet: NODE_PORT must NOT answer anyone except the panel.
  local pub_ip="$1" np
  np="$(_audit_node_port)"
  [[ -n "$pub_ip" && "$np" =~ ^[0-9]+$ ]] || return 0
  echo
  printf '%bNODE_PORT %s снаружи (check-host, не с IP панели):%b\n' "${C_BOLD}" "$np" "${C_RESET}"
  if [[ ${#AUDIT_RU_NODES[@]} -eq 0 && ${#AUDIT_FOREIGN_NODES[@]} -eq 0 ]]; then
    _audit_pick_checkhost_nodes || { _audit_warn "check-host недоступен — пропуск"; return 0; }
  fi
  local -a nodes=("${AUDIT_FOREIGN_NODES[@]}" "${AUDIT_RU_NODES[@]:0:2}")
  local rid body ro rt fo ft
  rid="$(_audit_checkhost_start tcp "${pub_ip}:${np}" "${nodes[@]}" 2>/dev/null || true)"
  if [[ -z "$rid" ]]; then
    _audit_warn "Не удалось запустить check-tcp (лимит API?) — пропуск"
    return 0
  fi
  body="$(_audit_checkhost_poll "$rid" "$(( $(date +%s) + 20 ))")"
  [[ -n "$body" ]] || { _audit_warn "Нет результата check-tcp"; return 0; }
  read -r ro rt fo ft < <(printf '%s' "$body" | _audit_summarize_tcp_result "${AUDIT_RU_NODES[@]:0:2}" -- "${AUDIT_FOREIGN_NODES[@]}")
  if (( ${ro:-0} + ${fo:-0} > 0 )); then
    _audit_err "NODE_PORT ${np} отвечает из интернета ($(( ro + fo ))/$(( rt + ft )) узлов) — любой сканер найдёт API ноды. Закройте: пункт 1"
  elif (( ${rt:-0} + ${ft:-0} > 0 )); then
    _audit_ok "NODE_PORT ${np} снаружи не отвечает (0/$(( rt + ft )) узлов) — API ноды скрыт"
  else
    _audit_warn "Недостаточно данных check-host по NODE_PORT"
  fi
  return 0
}

# ---- Active probing (like ТСПУ/GFW probers): node without REALITY auth vs real dest ----
_audit_tls_fp() {
  # _audit_tls_fp HOST PORT SNI [extra openssl args...] -> "OK|fp|subject|issuer|alpn|proto" or "ERR|reason"
  local host="$1" port="$2" sni="$3"
  shift 3
  local -a sn=()
  if [[ -n "$sni" ]]; then sn=(-servername "$sni"); else sn=(-noservername); fi
  local out ec=0 cert fp subj iss alpn proto
  out="$(timeout 7 openssl s_client -connect "${host}:${port}" "${sn[@]}" "$@" </dev/null 2>&1 | tr -d '\0')" || ec=$?
  if printf '%s' "$out" | grep -q 'BEGIN CERTIFICATE'; then
    cert="$(printf '%s\n' "$out" | openssl x509 -noout -fingerprint -sha256 -subject -issuer 2>/dev/null || true)"
    fp="$(grep -i 'fingerprint' <<<"$cert" | sed 's/.*=//' | tr -d ':' | cut -c1-16 || true)"
    subj="$(grep -i '^subject' <<<"$cert" | sed -E 's/^subject= ?//' | tr -d '\r' || true)"
    iss="$(grep -i '^issuer' <<<"$cert" | sed -E 's/^issuer= ?//' | tr -d '\r' || true)"
    alpn="$(printf '%s' "$out" | grep -iE '^ALPN protocol:|No ALPN negotiated' | head -1 | sed -E 's/ALPN protocol: *//;s/No ALPN negotiated/none/' | tr -d '\r' || true)"
    proto="$(printf '%s' "$out" | grep -oE 'TLSv1(\.[0-3])?' | head -1 || true)"
    printf 'OK|%s|%s|%s|%s|%s' "${fp:-?}" "${subj:-?}" "${iss:-?}" "${alpn:-none}" "${proto:-?}"
    return 0
  fi
  if [[ "$ec" -eq 124 ]]; then printf 'ERR|timeout'; return 0; fi
  if printf '%s' "$out" | grep -qiE 'reset by peer|errno=104'; then printf 'ERR|reset'; return 0; fi
  if printf '%s' "$out" | grep -qiE 'refused'; then printf 'ERR|refused'; return 0; fi
  local al
  al="$(printf '%s' "$out" | grep -oiE 'alert [a-z ]+' | head -1 || true)"
  if [[ -n "$al" ]]; then printf 'ERR|%s' "$al"; return 0; fi
  if printf '%s' "$out" | grep -qiE 'unexpected eof|write:errno|no peer certificate'; then printf 'ERR|eof'; return 0; fi
  printf 'ERR|fail'
  return 0
}

_audit_http_status() {
  # _audit_http_status URL [curl args...] -> "CODE server" or "ERR curlN"
  local url="$1"
  shift
  local hdr ec=0 code srv
  hdr="$(curl -sk -o /dev/null -D - --connect-timeout 5 -m 10 -A 'Mozilla/5.0' "$@" "$url" 2>/dev/null)" || ec=$?
  code="$(printf '%s' "$hdr" | grep -m1 -oE '^HTTP/[0-9.]+ [0-9]{3}' | awk '{print $2}' || true)"
  if [[ -z "$code" ]]; then
    case "$ec" in
      52) printf 'ERR empty' ;;
      56|35) printf 'ERR reset' ;;
      28) printf 'ERR timeout' ;;
      7) printf 'ERR refused' ;;
      *) printf 'ERR curl%s' "$ec" ;;
    esac
    return 0
  fi
  srv="$(printf '%s' "$hdr" | grep -i -m1 '^server:' | sed 's/^[Ss]erver: *//' | tr -d '\r' || true)"
  printf '%s %s' "$code" "${srv:--}"
  return 0
}

_audit_cmp_line() {
  # _audit_cmp_line LABEL NODE_RESULT DEST_RESULT SAME(0/1/2=inconclusive)
  if [[ "$4" -eq 2 ]]; then
    _audit_info "$1: одна из сторон не ответила вовремя — сравнение пропущено (нода «${2:0:40}», сайт «${3:0:40}»)"
  elif [[ "$4" -eq 1 ]]; then
    _audit_ok "$1: совпадает с настоящим сайтом (${2:0:70})"
  else
    _audit_warn "$1: нода «${2:0:60}» ≠ сайт «${3:0:60}»"
  fi
}

_audit_active_probe_reality() {
  # _audit_active_probe_reality PORT SNI DEST_HOST DEST_PORT
  local port="$1" sni="$2" dhost="$3" dport="${4:-443}"
  command -v openssl >/dev/null 2>&1 || { _audit_warn "openssl нет — активный зонд пропущен"; return 0; }
  [[ "$port" =~ ^[0-9]+$ ]] || return 0
  sni="${sni%%,*}"
  [[ "$sni" == "-" ]] && sni=""
  [[ "$dhost" == "-" ]] && dhost=""
  [[ -z "$dhost" ]] && dhost="$sni"
  [[ -z "$sni" ]] && sni="$dhost"
  if [[ -z "$sni" ]]; then
    _audit_warn "Нет SNI/dest для активного зонда порта ${port}"
    return 0
  fi
  case "$dhost" in
    /*|@*) _audit_info "dest — unix-сокет (${dhost}), selfsteal: сравнение с внешним сайтом не применимо"; return 0 ;;
  esac
  local tgt=""
  if timeout 3 bash -c "</dev/tcp/127.0.0.1/${port}" 2>/dev/null; then
    tgt="127.0.0.1"
  elif [[ -n "${AUDIT_PUB_IP:-}" ]] && timeout 3 bash -c "</dev/tcp/${AUDIT_PUB_IP}/${port}" 2>/dev/null; then
    tgt="$AUDIT_PUB_IP"
  else
    _audit_warn "Порт ${port} не принимает TCP локально — активный зонд пропущен"
    return 0
  fi
  echo
  printf '%bАктивный зонд порта %s без ключа REALITY (как это делает ТСПУ/сканер) vs %s:%s:%b\n' \
    "${C_BOLD}" "$port" "$dhost" "$dport" "${C_RESET}"
  case "$dhost" in
    127.*|localhost|::1) _audit_info "dest локальный (${dhost}) — selfsteal; домен ${sni} виден в Certificate Transparency (crt.sh), это нормально для selfsteal" ;;
  esac
  local mism=0 n d same rnd
  # 1) TLS with configured SNI
  n="$(_audit_tls_fp "$tgt" "$port" "$sni" -alpn h2,http/1.1)"
  d="$(_audit_tls_fp "$dhost" "$dport" "$sni" -alpn h2,http/1.1)"
  same=0
  if [[ "$n" == OK* && "$d" == OK* ]]; then
    local nf nsub nalpn df dsub dalpn _r niss
    IFS='|' read -r _r nf nsub niss nalpn _r <<<"$n"
    IFS='|' read -r _r df dsub _r dalpn _r <<<"$d"
    if [[ "$nf" == "$df" ]] || [[ "$nsub" == "$dsub" && "$nalpn" == "$dalpn" ]]; then same=1; fi
    _audit_cmp_line "TLS (SNI=${sni}) сертификат/ALPN" "${nsub} alpn=${nalpn}" "${dsub} alpn=${dalpn}" "$same"
    if [[ "$nsub" == "$niss" ]]; then
      _audit_warn "Сертификат на ноде самоподписанный (subject=issuer) — это видят все сканеры"
      mism=$((mism+1))
    fi
  else
    [[ "${n%%|*}" == "${d%%|*}" && "$n" == "$d" ]] && same=1
    _audit_cmp_line "TLS (SNI=${sni})" "$n" "$d" "$same"
  fi
  (( same == 0 )) && mism=$((mism+1))

  # 2) HTTPS request through node (unauthenticated -> must be proxied to dest)
  n="$(_audit_http_status "https://${sni}/" --connect-to "${sni}:443:${tgt}:${port}")"
  d="$(_audit_http_status "https://${sni}/" --connect-to "${sni}:443:${dhost}:${dport}")"
  same=0
  [[ "${n%% *}" == "${d%% *}" ]] && same=1
  [[ "$same" -eq 0 && ( "$n" == "ERR timeout" || "$d" == "ERR timeout" ) ]] && same=2
  _audit_cmp_line "HTTPS GET / (код + Server)" "$n" "$d" "$same"
  (( same == 0 )) && mism=$((mism+1))

  # 3) plain HTTP to the TLS port
  n="$(_audit_http_status "http://${tgt}:${port}/" -H "Host: ${sni}")"
  d="$(_audit_http_status "http://${dhost}:${dport}/" -H "Host: ${sni}")"
  same=0
  [[ "${n%% *}" == "${d%% *}" ]] && same=1
  [[ "$same" -eq 0 && ( "$n" == "ERR timeout" || "$d" == "ERR timeout" ) ]] && same=2
  _audit_cmp_line "Обычный HTTP на TLS-порт" "$n" "$d" "$same"
  (( same == 0 )) && mism=$((mism+1))

  # 4) random SNI
  rnd="$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 10).com"
  n="$(_audit_tls_fp "$tgt" "$port" "$rnd")"
  d="$(_audit_tls_fp "$dhost" "$dport" "$rnd")"
  same=0
  if [[ "$n" == OK* && "$d" == OK* ]]; then
    [[ "$(cut -d'|' -f3 <<<"$n")" == "$(cut -d'|' -f3 <<<"$d")" ]] && same=1
  elif [[ "$n" != OK* && "$d" != OK* ]]; then
    same=1
  fi
  _audit_cmp_line "Случайный SNI (${rnd})" "$(cut -d'|' -f1-3 <<<"$n")" "$(cut -d'|' -f1-3 <<<"$d")" "$same"
  (( same == 0 )) && mism=$((mism+1))

  # 5) TLS 1.2 only (Iran-style probes used TLS1.0–1.2)
  n="$(_audit_tls_fp "$tgt" "$port" "$sni" -tls1_2)"
  d="$(_audit_tls_fp "$dhost" "$dport" "$sni" -tls1_2)"
  same=0
  if [[ "$n" != OK* && "$d" != OK* ]]; then
    same=1
  elif [[ "$n" == OK* && "$d" == OK* && "$(cut -d'|' -f3 <<<"$n")" == "$(cut -d'|' -f3 <<<"$d")" ]]; then
    same=1
  fi
  _audit_cmp_line "Только TLS 1.2" "$(cut -d'|' -f1,3 <<<"$n")" "$(cut -d'|' -f1,3 <<<"$d")" "$same"
  (( same == 0 )) && mism=$((mism+1))

  if (( mism == 0 )); then
    _audit_ok "Активное зондирование: порт ${port} отвечает как настоящий ${dhost} — маскировка хорошая"
  else
    _audit_warn "Найдено расхождений: ${mism}. Небольшие отличия (разные edge-серверы CDN) бывают; стабильное расхождение = нода палится зондом"
    _audit_info "Что сделать в панели: REALITY на порту 443, dest = крупный зарубежный сайт с TLS1.3+h2 на том же ASN/рядом (проверьте RealiTLScanner), serverNames = домены этого dest, обновить xray ≥ 25.6.8"
  fi
  if [[ "$port" != "443" ]]; then
    _audit_warn "REALITY на порту ${port} — сайт ${sni} на нестандартном порту выглядит странно; лучше 443"
  fi
  return 0
}

_audit_xray_version() {
  local cname ver
  cname="$(_find_remnanode_container 2>/dev/null || true)"
  [[ -n "$cname" ]] || return 0
  ver="$(timeout 6 docker exec "$cname" xray version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
  if [[ -z "$ver" ]]; then
    ver="$(timeout 6 docker exec "$cname" /usr/local/bin/xray version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
  fi
  [[ -n "$ver" ]] || { _audit_info "Версию xray в контейнере ${cname} определить не удалось"; return 0; }
  if [[ "$(printf '%s\n%s\n' "25.6.8" "$ver" | sort -V | head -1)" == "25.6.8" ]]; then
    _audit_ok "xray ${ver} (≥ 25.6.8: есть защита от детекта REALITY по post-handshake/NewSessionTicket)"
  else
    _audit_warn "xray ${ver} < 25.6.8 — старый REALITY детектится по NewSessionTicket (Aparecium). Обновите образ remnanode в окне обслуживания"
  fi
  return 0
}

_audit_giveaways() {
  step "Мелкие признаки (баннеры, PTR, MTU, исходящий трафик)"
  local pub_ip="${AUDIT_PUB_IP:-}"
  # SSH banner as the internet sees it
  local p banner
  for p in $(_audit_ssh_ports); do
    banner="$(timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/${p}; head -1 <&3" 2>/dev/null | tr -d '\r' || true)"
    [[ -n "$banner" ]] || continue
    if grep -qiE 'ubuntu|debian|raspbian' <<<"$banner"; then
      _audit_warn "SSH-баннер :${p} «${banner}» выдаёт ОС/версию — меню 9 (DebianBanner no)"
    else
      _audit_ok "SSH-баннер :${p} «${banner}»"
    fi
    break
  done
  # PTR
  if [[ -n "$pub_ip" ]]; then
    local ptr=""
    if command -v python3 >/dev/null 2>&1; then
      ptr="$(timeout 6 python3 -c 'import socket,sys
try: print(socket.gethostbyaddr(sys.argv[1])[0])
except Exception: pass' "$pub_ip" 2>/dev/null || true)"
    else
      ptr="$(timeout 6 getent hosts "$pub_ip" 2>/dev/null | awk '{print $2; exit}' || true)"
    fi
    if [[ -z "$ptr" ]]; then
      _audit_info "PTR (обратный DNS) для ${pub_ip} не задан — допустимо; нейтральный PTR (как у обычного сайта) выглядит естественнее"
    elif grep -qiE 'vpn|proxy|xray|vless|reality|remna|v2ray|tunnel|wireguard|node|exit|relay' <<<"$ptr"; then
      _audit_err "PTR ${pub_ip} → ${ptr} — содержит VPN-слова. Смените PTR в панели хостера на нейтральный (например mail/web/имя сайта)"
    elif grep -qE '[0-9]+[-.][0-9]+[-.][0-9]+[-.][0-9]+' <<<"$ptr"; then
      _audit_info "PTR ${ptr} — дефолтный хостерский (норм; нейтральное имя домена выглядит лучше)"
    else
      _audit_ok "PTR ${pub_ip} → ${ptr}"
    fi
  fi
  # motd / issue words
  local f
  for f in /etc/motd /etc/issue /etc/issue.net; do
    [[ -s "$f" ]] || continue
    if grep -qiE 'vpn|xray|remna|vless|reality|v2ray|proxy|marzban' "$f" 2>/dev/null; then
      _audit_warn "${f} содержит VPN-слова — меню 9 очистит"
    fi
  done
  # HTTP Server headers on non-client web ports
  local wp res
  for wp in 80 8080 443 8443; do
    _audit_in_list "$wp" "${DETECTED_CLIENT_PORTS[@]:-}" && continue
    ss -Hltn "( sport = :${wp} )" 2>/dev/null | grep -q . || continue
    if [[ "$wp" == 443 || "$wp" == 8443 ]]; then
      res="$(_audit_http_status "https://127.0.0.1:${wp}/")"
    else
      res="$(_audit_http_status "http://127.0.0.1:${wp}/")"
    fi
    if grep -qE '/[0-9]' <<<"${res#* }"; then
      _audit_warn "HTTP :${wp} Server «${res#* }» — версия видна (server_tokens off / меню 9)"
    elif grep -qiE 'caddy|xray|v2ray' <<<"${res#* }"; then
      _audit_info "HTTP :${wp} Server «${res#* }»"
    else
      _audit_ok "HTTP :${wp} ответ «${res}»"
    fi
  done
  # MTU / MSS
  local iface mtu
  iface="$(ip -o route show default 2>/dev/null | awk '{print $5; exit}' || true)"
  if [[ -n "$iface" ]]; then
    mtu="$(cat "/sys/class/net/${iface}/mtu" 2>/dev/null || true)"
    if [[ "$mtu" == 1500 || -z "$mtu" ]]; then
      _audit_ok "MTU ${iface}=${mtu:-?} (MSS 1460 — обычный сервер)"
    else
      _audit_info "MTU ${iface}=${mtu} → MSS $((mtu-40)) — нестандартный MSS заметен для пассивного TCP-отпечатка (JA4T); у некоторых облаков это норма, менять не нужно"
    fi
  fi
  if command -v iptables >/dev/null 2>&1 && iptables -t mangle -S 2>/dev/null | grep -q 'TCPMSS'; then
    _audit_info "Есть правила TCPMSS в mangle — MSS клиентам отличается от обычного сервера: $(iptables -t mangle -S 2>/dev/null | grep -m1 TCPMSS)"
  fi
  _audit_info "tcp_timestamps=$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || echo '?') (оставляем как у обычного Linux; отключение само по себе выделяет сервер)"
  # Egress guard
  if command -v iptables >/dev/null 2>&1 && iptables -S GORECSHIT-EGRESS 2>/dev/null | grep -q -- '--dport 25'; then
    _audit_ok "Исходящий SMTP 25 заблокирован (спам с ноды → abuse хостеру невозможен)"
  else
    _audit_warn "Исходящий SMTP 25 не закрыт — через ноду можно слать спам → abuse-жалоба хостеру с вашим IP. Пункт 1 (egress_guard)"
  fi
  if command -v iptables >/dev/null 2>&1 && iptables -S GORECSHIT-EGRESS 2>/dev/null | grep -q 'port-unreachable'; then
    _audit_ok "Исходящие ICMP port-unreachable/time-exceeded режутся (закрытые UDP-порты не отвечают)"
  else
    _audit_info "Исходящие ICMP unreachable не режутся (UFW DROP уже скрывает большинство; пункт 1 добавит)"
  fi
  return 0
}

run_node_audit() {
  step "Проверка на блокировку и палевность ноды (read-only)"
  echo "Ничего не меняем: без правок firewall/sysctl/docker, без влияния на скорость клиентов (пишем только реестр ${GS_REGISTRY_FILE})."
  menu_sep

  local pub_ip=""
  if ! pub_ip="$(_audit_detect_public_ipv4)"; then
    _audit_err "Не удалось определить публичный IPv4 — внешнюю проверку пропускаем"
    pub_ip=""
  fi

  _audit_ensure_client_ports
  local -a ports=()
  if [[ ${#DETECTED_CLIENT_PORTS[@]} -gt 0 ]]; then
    ports=("${DETECTED_CLIENT_PORTS[@]}")
  fi

  AUDIT_PUB_IP="$pub_ip"
  AUDIT_PUB_CC=""; AUDIT_REG_PORTS=""; AUDIT_IB_PORTS=""; AUDIT_REG_SNI=""; AUDIT_REG_DEST=""; AUDIT_SNI_BAD=0
  AUDIT_SELFSTEAL_FIX_SHOWN=0; AUDIT_FP_ADVICE_SHOWN=0
  if [[ -n "$pub_ip" ]]; then
    _audit_node_country "$pub_ip"
    [[ -n "$AUDIT_PUB_CC" ]] && _audit_info "Страна IP ноды: ${AUDIT_PUB_CC}"
    _audit_reachability_from_russia "$pub_ip" "${ports[@]}"
  fi

  # What the internet already knows about this IP (Shodan InternetDB, no key)
  step "Что о сервере уже знает интернет (Shodan InternetDB)"
  local pub_ip6=""
  if [[ -n "$pub_ip" ]]; then _audit_internetdb "$pub_ip"; fi
  if pub_ip6="$(_audit_detect_public_ipv6)"; then _audit_internetdb "$pub_ip6"; fi
  [[ -z "$pub_ip" && -z "$pub_ip6" ]] && _audit_warn "Публичный IP не определён — пропуск"

  echo
  _audit_exposure_listeners
  if [[ -n "$pub_ip" ]]; then _audit_nodeport_external "$pub_ip"; fi

  echo
  _audit_xray_self
  _audit_xray_version
  echo
  _audit_server_level
  echo
  _audit_giveaways
  echo
  _audit_site
  echo
  _audit_site_port443
  _audit_v290_extras
  echo
  _audit_boot_order

  echo
  menu_sep
  ok "Аудит завершён (read-only). Рекомендации выше — применяйте вручную / пунктом установки защиты."
  echo "Полная карта способов вычислить ноду и что закрывает gorecshit: docs/detection-vectors.md (GitHub)"
  echo "Повтор: gorecshit --audit   |   пункт меню «Проверка на блокировку и палевность ноды»"
}

_cli_script_looks_valid() {
  # $1 = path; require shebang+bash and bash -n
  local f="$1" first
  [[ -n "$f" && -r "$f" ]] || return 1
  first="$(head -1 "$f" 2>/dev/null || true)"
  [[ "$first" == "#!"*bash* || "$first" == "#!/usr/bin/env bash" || "$first" == "#!/bin/bash" ]] || return 1
  # reject old symlink stub
  if [[ "$(wc -c <"$f" 2>/dev/null || echo 0)" -lt 200 ]]; then
    return 1
  fi
  bash -n "$f" 2>/dev/null || return 1
  return 0
}

_http_get_to() {
  # _http_get_to URL OUT — curl/wget; return 0 on HTTP success
  local url="$1" out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 8 --max-time 60 \
      -H 'Cache-Control: no-cache' -H 'Pragma: no-cache' \
      -A 'gorecshit-updater' \
      "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 60 --no-cache -U 'gorecshit-updater' -O "$out" "$url"
  else
    return 1
  fi
}

_http_get_body() {
  # stdout body; empty on failure
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 8 --max-time 20 \
      -H 'Accept: application/vnd.github+json' -A 'gorecshit-updater' "$url" 2>/dev/null || true
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 20 -U 'gorecshit-updater' -O - "$url" 2>/dev/null || true
  fi
}

github_main_sha() {
  # Resolve tip of main via GitHub API (no jq). Prints 40-hex SHA or empty.
  local body sha
  body="$(_http_get_body 'https://api.github.com/repos/gorecvpn/gorecshit/commits/main')"
  [[ -n "$body" ]] || return 1
  sha="$(printf '%s' "$body" | grep -oE '"sha"[[:space:]]*:[[:space:]]*"[0-9a-f]{40}"' | head -1 | grep -oE '[0-9a-f]{40}' || true)"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || return 1
  printf '%s\n' "$sha"
}

_latest_script_urls() {
  # Prints candidate URLs (newest-first): raw/<sha>, jsDelivr@sha, raw main?cachebust, @main mirrors
  local sha="${1:-}" bust
  bust="$(date +%s 2>/dev/null || echo 0)"
  if [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
    echo "https://raw.githubusercontent.com/gorecvpn/gorecshit/${sha}/install.sh"
    echo "https://cdn.jsdelivr.net/gh/gorecvpn/gorecshit@${sha}/install.sh"
    echo "https://fastly.jsdelivr.net/gh/gorecvpn/gorecshit@${sha}/install.sh"
    echo "https://raw.githubusercontent.com/gorecvpn/gorecshit/${sha}/gorecshit.sh"
    echo "https://cdn.jsdelivr.net/gh/gorecvpn/gorecshit@${sha}/gorecshit.sh"
    echo "https://fastly.jsdelivr.net/gh/gorecvpn/gorecshit@${sha}/gorecshit.sh"
  fi
  echo "https://raw.githubusercontent.com/gorecvpn/gorecshit/main/install.sh?t=${bust}"
  echo "https://raw.githubusercontent.com/gorecvpn/gorecshit/main/gorecshit.sh?t=${bust}"
  echo "https://cdn.jsdelivr.net/gh/gorecvpn/gorecshit@main/install.sh"
  echo "https://fastly.jsdelivr.net/gh/gorecvpn/gorecshit@main/install.sh"
  echo "https://cdn.jsdelivr.net/gh/gorecvpn/gorecshit@main/gorecshit.sh"
  echo "https://fastly.jsdelivr.net/gh/gorecvpn/gorecshit@main/gorecshit.sh"
}

_cli_download_full_script_to() {
  # Download full install.sh into $1 (tmp path). Sets global _CLI_DL_URL on success
  local out="$1" u sha=""
  _CLI_DL_URL=""
  sha="$(github_main_sha 2>/dev/null || true)"
  while IFS= read -r u; do
    [[ -n "$u" ]] || continue
    rm -f "$out"
    if _http_get_to "$u" "$out" 2>/dev/null && _cli_script_looks_valid "$out"; then
      _CLI_DL_URL="$u"
      return 0
    fi
    rm -f "$out"
  done < <(_latest_script_urls "$sha")
  return 1
}

install_cli_command() {
  # Install/refresh /usr/local/sbin/gorecshit (FULL script body) + /usr/local/bin/gorecshit symlink.
  # Works for: /path/script, bash <(curl …), curl | bash. Does NOT re-apply hardening.
  if [[ "$(id -u 2>/dev/null || echo 1)" -ne 0 ]]; then
    return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b install CLI -> /usr/local/sbin/gorecshit (+ /usr/local/bin/gorecshit)\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi
  local raw src dest link tmp how="file"
  raw="${BASH_SOURCE[0]:-$0}"
  dest="/usr/local/sbin/gorecshit"
  link="/usr/local/bin/gorecshit"
  mkdir -p /usr/local/sbin /usr/local/bin
  tmp="$(mktemp /usr/local/sbin/gorecshit.XXXXXX)"

  # Classify source: regular on-disk file vs process-substitution / pipe fd
  src=""
  if [[ -n "$raw" && "$raw" != "-" && "$raw" != "/dev/stdin" && "$raw" != "stdin" \
        && "$raw" != /dev/fd/* && "$raw" != /proc/self/fd/* && "$raw" != /proc/*/fd/* ]]; then
    # On-disk path — resolve symlinks only for real files
    if [[ -f "$raw" ]]; then
      src="$raw"
      if command -v readlink >/dev/null 2>&1; then
        src="$(readlink -f "$raw" 2>/dev/null || echo "$raw")"
      fi
    fi
  fi

  if [[ -n "$src" && -f "$src" ]] && _cli_script_looks_valid "$src"; then
    cp -f "$src" "$tmp"
    how="file:$src"
  else
    # Prefer early process-substitution snapshot (taken at script start)
    if [[ -n "${_GORECSHIT_SELF_SNAPSHOT:-}" && -f "${_GORECSHIT_SELF_SNAPSHOT}" ]] \
        && _cli_script_looks_valid "${_GORECSHIT_SELF_SNAPSHOT}"; then
      cp -f "${_GORECSHIT_SELF_SNAPSHOT}" "$tmp"
      how="snapshot:${_GORECSHIT_SELF_SNAPSHOT}"
    else
      # Try copying from BASH_SOURCE only if seekable regular file (never read a pipe — would break running script)
      local fd_src="$raw"
      if [[ -n "$fd_src" && "$fd_src" != "-" && -f "$fd_src" && -r "$fd_src" ]] \
          && [[ "$fd_src" == /dev/fd/* || "$fd_src" == /proc/self/fd/* ]]; then
        if cp -f "$fd_src" "$tmp" 2>/dev/null && _cli_script_looks_valid "$tmp"; then
          how="fd:$fd_src"
        else
          : >"$tmp"
        fi
      fi
    fi
    if ! _cli_script_looks_valid "$tmp"; then
      log "Источник не файл на диске (BASH_SOURCE=${raw:-?}) — скачиваю полный скрипт для установки команды"
      if _cli_download_full_script_to "$tmp"; then
        how="download:${_CLI_DL_URL}"
      else
        rm -f "$tmp"
        warn "Не удалось установить команду gorecshit (нет локального файла и не скачалось с GitHub/jsDelivr). BASH_SOURCE=${raw:-?}"
        return 0
      fi
    fi
  fi

  chmod 755 "$tmp"
  mv -f "$tmp" "$dest"
  chmod 755 "$dest"
  ln -sfn "$dest" "$link"
  hash -r 2>/dev/null || true
  ok "Команда gorecshit установлена ($dest → v${VERSION}; symlink $link; via ${how})"
}

self_update_from_github() {
  step "Обновление gorecshit с GitHub"
  if [[ "$(id -u)" -ne 0 ]]; then
    err "Обновление требует root"; exit 1
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b curl GitHub API SHA → raw/<sha>/install.sh → /usr/local/sbin/gorecshit\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi
  local oldv="$VERSION" newv="" sha="" u ok_url=""
  local tmp dest="/usr/local/sbin/gorecshit" link="/usr/local/bin/gorecshit"
  tmp="$(mktemp /tmp/gorecshit-update.XXXXXX)"

  sha="$(github_main_sha 2>/dev/null || true)"
  if [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
    log "Последний commit main: ${sha:0:12}…"
  else
    warn "Не удалось получить SHA с api.github.com — fallback raw/main + cache-buster / jsDelivr"
    sha=""
  fi

  while IFS= read -r u; do
    [[ -n "$u" ]] || continue
    log "Пробую: $u"
    rm -f "$tmp"
    if _http_get_to "$u" "$tmp" 2>/dev/null; then
      if head -1 "$tmp" | grep -qE '^#!.*bash' && bash -n "$tmp" 2>/tmp/gorecshit-bashn.err; then
        ok_url="$u"
        break
      fi
    fi
  done < <(_latest_script_urls "$sha")

  if [[ -z "$ok_url" ]]; then
    rm -f "$tmp"
    err "Не удалось скачать install.sh (GitHub API/raw и jsDelivr недоступны). Скопируйте файл вручную."
    exit 1
  fi
  if ! head -1 "$tmp" | grep -qE '^#!.*bash'; then
    rm -f "$tmp"
    err "Скачанный файл не похож на bash-скрипт ($ok_url)"
    exit 1
  fi
  if ! bash -n "$tmp" 2>/tmp/gorecshit-bashn.err; then
    err "bash -n не прошёл для скачанного скрипта"
    cat /tmp/gorecshit-bashn.err 2>/dev/null || true
    rm -f "$tmp"
    exit 1
  fi

  newv="$(grep -E '^VERSION=' "$tmp" | head -1 | cut -d= -f2 | tr -d '"')"
  newv="${newv:-?}"

  mkdir -p /usr/local/sbin /usr/local/bin
  chmod 755 "$tmp"
  mv -f "$tmp" "$dest"
  chmod 755 "$dest"
  ln -sfn "$dest" "$link"
  hash -r 2>/dev/null || true

  if [[ "$newv" == "$oldv" ]]; then
    ok "Уже последняя версия (${oldv}) ← $ok_url"
  else
    ok "Обновлено: ${oldv} → ${newv} ← $ok_url"
  fi
  ok "Команда gorecshit установлена ($dest → v${newv}; symlink $link)"
  # New code fixes units/scripts on this node right away (idempotent; v2.8.1+ knows --fix-boot)
  if grep -q -- '--fix-boot|' "$dest" 2>/dev/null; then
    "$dest" --fix-boot || warn "Миграция порядка запуска firewall не завершена — повтор: sudo gorecshit --fix-boot"
  fi
  ok "Запуск: gorecshit   |   gorecshit --status   |   gorecshit --update   |   gorecshit --version"
}

# ---------------------------------------------------------------------------
# Server internet speed test (v2.9.1): Ookla CLI if present, else curl
# towards Cloudflare / Hetzner / OVH (EU) / Selectel (RU).
# Read-only: no firewall/sysctl/service changes, nothing written except /dev/null
# and a temp dir that is removed before return. Does not touch Xray.
# ---------------------------------------------------------------------------
OOKLA_SPEEDTEST_VERSION="1.2.0"
OOKLA_SPEEDTEST_BASE="https://install.speedtest.net/app/cli"

_speedtest_ookla_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'x86_64' ;;
    aarch64|arm64) printf 'aarch64' ;;
    *) return 1 ;;
  esac
}

_speedtest_ookla_url() {
  local a
  a="$(_speedtest_ookla_arch)" || return 1
  printf '%s/ookla-speedtest-%s-linux-%s.tgz' "$OOKLA_SPEEDTEST_BASE" "$OOKLA_SPEEDTEST_VERSION" "$a"
}

_speedtest_tmpdir() {
  # не /tmp: на нодах часто noexec, проверка бинарника оттуда падает
  local d base opts
  for base in /var/tmp /root /var/lib/gorecshit; do
    [[ -d "$base" && -w "$base" ]] || continue
    d="$(mktemp -d "${base}/gorecshit-speedtest.XXXXXX" 2>/dev/null)" || continue
    [[ -n "$d" && -d "$d" ]] || continue
    opts="$(findmnt -n -o OPTIONS -T "$d" 2>/dev/null || true)"
    if [[ "$opts" == *noexec* ]]; then
      rmdir "$d" 2>/dev/null || true
      continue
    fi
    printf '%s' "$d"
    return 0
  done
  d="$(mktemp -d /tmp/gorecshit-speedtest.XXXXXX 2>/dev/null || mktemp -d)"
  printf '%s' "$d"
}

_speedtest_ookla_verout() {
  # вывод --version с флагами лицензии; без pipefail+grep -q (SIGPIPE)
  local bin="$1" out
  [[ -n "$bin" && -x "$bin" ]] || return 1
  out="$("$bin" --accept-license --accept-gdpr --version 2>&1)" || return 1
  grep -qi 'Ookla' <<<"$out" || return 1
  printf '%s' "$out"
}

_speedtest_find_ookla() {
  local c ver
  local -a cands=()
  if command -v speedtest >/dev/null 2>&1; then
    cands+=("$(command -v speedtest)")
  fi
  if command -v speedtest-cli >/dev/null 2>&1; then
    cands+=("$(command -v speedtest-cli)")
  fi
  [[ -x /usr/local/bin/speedtest ]] && cands+=("/usr/local/bin/speedtest")
  [[ -x /usr/local/sbin/speedtest ]] && cands+=("/usr/local/sbin/speedtest")
  [[ ${#cands[@]} -gt 0 ]] || return 1
  for c in "${cands[@]}"; do
    [[ -n "$c" && -x "$c" ]] || continue
    ver="$(_speedtest_ookla_verout "$c")" || continue
    printf '%s' "$c"
    return 0
  done
  return 1
}

_speedtest_mbps() {
  # bytes/s → Мбит/с (SI, 1 000 000 bit/s)
  awk -v s="${1:-0}" 'BEGIN { if (s+0 < 1) printf "0.0"; else printf "%.1f", s*8/1000000 }'
}

_speedtest_fmt_bytes() {
  awk -v b="${1:-0}" 'BEGIN {
    if (b+0 >= 1073741824) printf "%.1f ГБ", b/1073741824;
    else if (b+0 >= 1048576) printf "%.1f МБ", b/1048576;
    else if (b+0 >= 1024) printf "%.1f КБ", b/1024;
    else printf "%s Б", b+0;
  }'
}

_speedtest_fmt_sec() {
  awk -v t="${1:-0}" 'BEGIN { printf "%.1f с", t+0 }'
}

_speedtest_fmt_ms() {
  awk -v t="${1:-0}" 'BEGIN { printf "%.1f мс", t+0 }'
}

_speedtest_host_of() {
  local u="${1-}"
  u="${u#http://}"
  u="${u#https://}"
  u="${u%%/*}"
  if [[ "$u" == \[* ]]; then
    u="${u#\[}"
    u="${u%%\]*}"
  else
    u="${u%%:*}"
  fi
  printf '%s' "$u"
}

_speedtest_icmp_ms() {
  local host="$1" out avg
  command -v ping >/dev/null 2>&1 || return 1
  out="$(ping -n -c 3 -W 2 "$host" </dev/null 2>/dev/null || true)"
  avg="$(printf '%s\n' "$out" | awk -F'=' '/min\/avg\/max/ { split($2, a, "/"); gsub(/[ ms]/, "", a[2]); print a[2]; exit }')"
  [[ -n "$avg" ]] || return 1
  printf '%s' "$avg"
}

_speedtest_tcp_ms() {
  local url="$1" t
  t="$(curl -sS -o /dev/null --connect-timeout 5 --max-time 8 \
    -A "gorecshit-speedtest/${VERSION}" \
    -w '%{time_connect}' "$url" </dev/null 2>/dev/null || true)"
  [[ -n "$t" ]] || return 1
  awk -v t="$t" 'BEGIN { if (t+0 <= 0) exit 1; printf "%.1f", t*1000 }'
}

_speedtest_parse_curl_out() {
  # parse curl -w '%{http_code} %{size} %{speed} %{time_total} %{remote_ip}'
  local out="$1"
  ST_HTTP="000"; ST_BYTES=0; ST_BPS=0; ST_SEC=0
  # shellcheck disable=SC2086
  set -- $out
  ST_HTTP="${1:-000}"
  ST_BYTES="${2:-0}"
  ST_BPS="${3:-0}"
  ST_SEC="${4:-0}"
  [[ "$ST_BYTES" =~ ^[0-9]+([.][0-9]+)?$ ]] || ST_BYTES=0
  [[ "$ST_HTTP" =~ ^[0-9]+$ ]] || ST_HTTP="000"
}

_speedtest_curl_ok() {
  # enough bytes and (HTTP 200/206/201 or curl timeout 28)
  local ec="$1" minb="${2:-16384}"
  local bytes="${ST_BYTES%%.*}"
  [[ "$bytes" =~ ^[0-9]+$ ]] || bytes=0
  if [[ "$bytes" -lt "$minb" ]]; then
    return 1
  fi
  if [[ "$ST_HTTP" == "200" || "$ST_HTTP" == "206" || "$ST_HTTP" == "201" ]]; then
    return 0
  fi
  if [[ "$ec" -eq 28 ]]; then
    return 0
  fi
  return 1
}

_speedtest_curl_down() {
  # _speedtest_curl_down URL MAX_SEC [RANGE_BYTES]
  # sets ST_HTTP ST_BYTES ST_BPS ST_SEC; rc 0 if enough data arrived
  local url="$1" maxt="$2" range="${3:-}" out ec=0
  ST_HTTP="000"; ST_BYTES=0; ST_BPS=0; ST_SEC=0
  local -a cmd=(curl -sS -L --connect-timeout 6 --max-time "$maxt"
    -A "gorecshit-speedtest/${VERSION}"
    -o /dev/null
    -w '%{http_code} %{size_download} %{speed_download} %{time_total} %{remote_ip}')
  if command -v nice >/dev/null 2>&1; then
    cmd=(nice -n 10 "${cmd[@]}")
  fi
  if [[ -n "$range" ]]; then
    cmd+=(-r "0-$((range - 1))")
  fi
  out="$("${cmd[@]}" "$url" </dev/null)" || ec=$?
  _speedtest_parse_curl_out "$out"
  _speedtest_curl_ok "$ec" 16384
}

_speedtest_curl_up() {
  # _speedtest_curl_up URL BYTES MAX_SEC
  local url="$1" nbytes="$2" maxt="$3" out ec=0
  ST_HTTP="000"; ST_BYTES=0; ST_BPS=0; ST_SEC=0
  local -a cmd=(curl -sS --connect-timeout 6 --max-time "$maxt"
    -A "gorecshit-speedtest/${VERSION}"
    -X POST --data-binary @-
    -o /dev/null
    -w '%{http_code} %{size_upload} %{speed_upload} %{time_total} %{remote_ip}')
  if command -v nice >/dev/null 2>&1; then
    cmd=(nice -n 10 "${cmd[@]}")
  fi
  out="$(head -c "$nbytes" /dev/zero | "${cmd[@]}" "$url")" || ec=$?
  _speedtest_parse_curl_out "$out"
  _speedtest_curl_ok "$ec" 1024
}

_speedtest_quick_bytes() {
  local n="${GORECSHIT_SPEEDTEST_QUICK_BYTES:-8000000}"
  if [[ "$n" =~ ^[0-9]+$ && "$n" -ge 65536 && "$n" -le 104857600 ]]; then
    printf '%s' "$n"
  else
    printf '8000000'
  fi
}

_speedtest_list_endpoints() {
  # lines: label|region|url|mode   mode=cf  or  file  or  file:<range_bytes>
  local mode="$1" q f=104857600
  q="$(_speedtest_quick_bytes)"
  if [[ "$mode" == "full" ]]; then
    printf '%s\n' \
      "Cloudflare (anycast)|CF|https://speed.cloudflare.com/__down?bytes=${f}|cf" \
      "Hetzner (EU)|EU|https://nbg1-speed.hetzner.com/100MB.bin|file" \
      "OVH (EU)|EU|https://proof.ovh.net/files/100Mb.dat|file" \
      "Selectel (RU)|RU|https://speedtest.selectel.ru/100MB|file"
  else
    printf '%s\n' \
      "Cloudflare (anycast)|CF|https://speed.cloudflare.com/__down?bytes=${q}|cf" \
      "Hetzner (EU)|EU|https://nbg1-speed.hetzner.com/100MB.bin|file:${q}" \
      "OVH (EU)|EU|https://proof.ovh.net/files/10Mb.dat|file:${q}" \
      "Selectel (RU)|RU|https://speedtest.selectel.ru/10MB|file:${q}"
  fi
}

_speedtest_parse_ookla() {
  # stdin: JSON from official CLI; prints 10 lines: dl_mbps ul_mbps ping jitter id name location country isp extip
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json, sys
raw = sys.stdin.read().strip()
obj = None
try:
    obj = json.loads(raw)
except Exception:
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        if isinstance(o, dict) and (o.get("type") == "result" or "download" in o):
            obj = o
if not isinstance(obj, dict):
    sys.exit(1)

def mbps(bw):
    try:
        return "%.1f" % (float(bw) * 8 / 1000000.0)
    except Exception:
        return ""

ping = obj.get("ping") or {}
dl = obj.get("download") or {}
ul = obj.get("upload") or {}
srv = obj.get("server") or {}
iface = obj.get("interface") or {}
for v in (
    mbps(dl.get("bandwidth", "")),
    mbps(ul.get("bandwidth", "")),
    ping.get("latency", ""),
    ping.get("jitter", ""),
    srv.get("id", ""),
    srv.get("name", ""),
    srv.get("location", ""),
    srv.get("country", ""),
    obj.get("isp", ""),
    iface.get("externalIp", ""),
):
    print("" if v is None else v)
'
    return $?
  fi
  return 1
}

_speedtest_offer_ookla() {
  # rc 0 = user consents to install (or --yes)
  local ans=""
  if [[ "${CLI_ASSUME_YES:-0}" -eq 1 ]]; then
    return 0
  fi
  if _tty_usable; then
    echo "Официальный Speedtest CLI (Ookla) не найден. Можно поставить бинарник в /usr/local/bin/speedtest"
    echo "(~1 МБ, tgz с install.speedtest.net, архитектуры x86_64/aarch64; нужны флаги лицензии --accept-license --accept-gdpr)."
    prompt_user "Установить официальный Speedtest CLI? [y/N] " ans
    [[ "$ans" =~ ^[YyДд]$ ]]
    return $?
  fi
  return 1
}

_speedtest_install_ookla() {
  # качает официальный tgz, ставит в /usr/local/bin/speedtest (0755)
  local url tgz dest="/usr/local/bin/speedtest" ex work="" curlout="" http="" size="" ctype=""
  local members="" member="" bin="" ver="" curlerr="" tarerr="" fdesc=""
  url="$(_speedtest_ookla_url)" || {
    err "Для архитектуры $(uname -m) нет официального tgz Ookla (нужны x86_64 или aarch64)."
    return 1
  }
  if [[ "$(id -u)" -ne 0 ]]; then
    err "Установка Speedtest CLI требует root"
    return 1
  fi
  if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
    printf '%b[DRY]%b curl %s → %s\n' "${C_YEL}" "${C_RESET}" "$url" "$dest"
    return 0
  fi
  if ! command -v tar >/dev/null 2>&1; then
    err "Нужен tar, чтобы распаковать архив Ookla"
    return 1
  fi
  work="$(_speedtest_tmpdir)"
  if [[ -z "$work" || ! -d "$work" ]]; then
    err "Не удалось создать временный каталог для установки Ookla"
    return 1
  fi
  tgz="${work}/ookla.tgz"
  ex="${work}/extract"
  curlerr="${work}/curl.err"
  tarerr="${work}/tar.err"
  mkdir -p "$ex"
  log "Скачиваю официальный Speedtest CLI ${OOKLA_SPEEDTEST_VERSION}"
  log "URL: $url"
  curlout="$(curl -sS -fL --connect-timeout 10 --max-time 60     -A "gorecshit-speedtest/${VERSION}"     -o "$tgz" -w '%{http_code} %{size_download} %{content_type}'     "$url" 2>"$curlerr")" || {
    err "Не удалось скачать $url (HTTP ${curlout%% *}, скачано ${curlout#* } байт)$( [[ -s "$curlerr" ]] && printf ': %s' "$(tr '\n' ' ' <"$curlerr")")"
    rm -rf -- "$work"
    return 1
  }
  http="${curlout%% *}"
  ctype="${curlout##* }"
  size="${curlout#* }"; size="${size%% *}"
  [[ "$size" =~ ^[0-9]+$ ]] || size=0
  if [[ "$size" -lt 100000 ]] || { command -v file >/dev/null 2>&1 && file -b "$tgz" | grep -qiE 'HTML|ASCII|text|empty'; }; then
    fdesc="$(file -b "$tgz" 2>/dev/null || true)"
    err "Скачанное не похоже на архив Ookla (HTTP ${http}, ${size} байт, тип «${ctype:-?}»${fdesc:+, file: ${fdesc}} ) — установка отменена"
    rm -rf -- "$work"
    return 1
  fi
  # список файлов целиком, без «tar | grep -q»: при pipefail tar ловит SIGPIPE (141),
  # и проверка ложно срывалась с «в архиве нет speedtest», хотя бинарник там есть.
  members="$(tar -tzf "$tgz" 2>"$tarerr")" || {
    err "tar не смог прочитать архив Ookla (HTTP ${http}, ${size} байт): $(head -c 200 "$tarerr" | tr '\n' ' ')"
    rm -rf -- "$work"
    return 1
  }
  member="$(printf '%s\n' "$members" | awk 'BEGIN{FS="/"} $0=="speedtest" || $0=="./speedtest" || $NF=="speedtest" { print; exit }')"
  if [[ -z "$member" ]]; then
    err "В архиве нет бинарника speedtest (HTTP ${http}, ${size} байт). Содержимое: $(printf '%s' "$members" | tr '\n' ' ')"
    rm -rf -- "$work"
    return 1
  fi
  if ! tar --no-same-owner -xzf "$tgz" -C "$ex" "$member" 2>"$tarerr"; then
    err "Не удалось распаковать «${member}» из архива Ookla: $(head -c 200 "$tarerr" | tr '\n' ' ')"
    rm -rf -- "$work"
    return 1
  fi
  bin="$(find "$ex" -type f -name speedtest -print -quit 2>/dev/null)"
  if [[ -z "$bin" || ! -f "$bin" ]]; then
    err "После распаковки нет файла speedtest (член архива: ${member})"
    rm -rf -- "$work"
    return 1
  fi
  if ! install -m 0755 "$bin" "$dest"; then
    err "Не удалось записать ${dest}"
    rm -rf -- "$work"
    return 1
  fi
  chmod 755 "$dest"
  hash -r 2>/dev/null || true
  ver="$(_speedtest_ookla_verout "$dest")" || {
    err "Установленный ${dest} не запустился как Speedtest CLI Ookla (нужны --accept-license --accept-gdpr --version)"
    rm -rf -- "$work"
    return 1
  }
  rm -rf -- "$work"
  ok "Установлен $dest (${ver%%$'\n'*})"
}

_speedtest_run_ookla() {
  local bin="$1" json="" ec=0 parsed=""
  local -a cmd=("$bin" --accept-license --accept-gdpr --format=json --progress=no)
  if [[ -n "${SPEEDTEST_SERVER:-}" ]]; then
    cmd+=(-s "$SPEEDTEST_SERVER")
  fi
  if command -v nice >/dev/null 2>&1; then
    cmd=(nice -n 10 "${cmd[@]}")
  fi
  if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
    printf '%b[DRY]%b %s\n' "${C_YEL}" "${C_RESET}" "${cmd[*]}"
    return 0
  fi
  log "Запускаю Ookla Speedtest CLI…"
  if command -v timeout >/dev/null 2>&1; then
    json="$(timeout 90 "${cmd[@]}" 2>/dev/null)" || ec=$?
  else
    json="$("${cmd[@]}" 2>/dev/null)" || ec=$?
  fi
  if [[ -z "$json" ]]; then
    warn "Ookla CLI не вернул результат (код ${ec})"
    return 1
  fi
  parsed="$(_speedtest_parse_ookla <<<"$json" 2>/dev/null || true)"
  if [[ -z "$parsed" ]]; then
    warn "Не удалось разобрать JSON Ookla"
    return 1
  fi
  local dl ul ping jit sid sname sloc scountry isp extip
  dl="$(printf '%s\n' "$parsed" | sed -n '1p')"
  ul="$(printf '%s\n' "$parsed" | sed -n '2p')"
  ping="$(printf '%s\n' "$parsed" | sed -n '3p')"
  jit="$(printf '%s\n' "$parsed" | sed -n '4p')"
  sid="$(printf '%s\n' "$parsed" | sed -n '5p')"
  sname="$(printf '%s\n' "$parsed" | sed -n '6p')"
  sloc="$(printf '%s\n' "$parsed" | sed -n '7p')"
  scountry="$(printf '%s\n' "$parsed" | sed -n '8p')"
  isp="$(printf '%s\n' "$parsed" | sed -n '9p')"
  extip="$(printf '%s\n' "$parsed" | sed -n '10p')"
  echo
  echo "=== Ookla Speedtest ==="
  printf '  Сервер: %s%s%s%s\n' "${sname:-?}" "${sloc:+, $sloc}" "${scountry:+ ($scountry)}" "${sid:+, id $sid}"
  if [[ -n "$isp" ]]; then
    printf '  Провайдер: %s%s\n' "$isp" "${extip:+, IP $extip}"
  fi
  printf '  Пинг: %s    ↓  %s Мбит/с    ↑  %s Мбит/с' "${ping:+${ping} мс}" "${dl:-—}" "${ul:-—}"
  if [[ -n "$jit" ]]; then
    printf '    джиттер: %s мс' "$jit"
  fi
  printf '\n'
  if [[ -n "$dl" ]]; then
    ok "Ookla: ↓ ${dl} Мбит/с  ↑ ${ul:-—} Мбит/с  пинг ${ping:-—} мс"
  fi
  return 0
}

run_speedtest() {
  local mode="${SPEEDTEST_MODE:-quick}" tmp="" ec=0 ookla="" maxt=15 up_bytes=8000000
  case "$mode" in
    quick|full) ;;
    *) err "Неизвестный режим теста скорости: ${mode} (нужно quick или full)"; return 2 ;;
  esac
  step "Тест скорости интернета на сервере"
  echo "Замер с этой машины наружу. Конфиг, firewall и сервисы (Xray, remnanode) не трогаются:"
  echo "трафик пишется в /dev/null, каждый запрос ограничен по времени, процесс с nice 10."
  if [[ "$mode" == "full" ]]; then
    maxt=25
    up_bytes=25000000
    echo "Режим: полный (full) — больше объём, лимит ${maxt} с на направление."
  else
    maxt=15
    up_bytes="$(_speedtest_quick_bytes)"
    echo "Режим: быстрый (quick) — короткие замеры, лимит ${maxt} с на направление."
    echo "Полный тест: gorecshit --speedtest full"
  fi
  if ! command -v curl >/dev/null 2>&1; then
    err "Нужен curl"
    return 1
  fi

  if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
    echo "[DRY] план:"
    echo "  1) пинг ICMP + TCP к Cloudflare, Hetzner, OVH, Selectel"
    ookla="$(_speedtest_find_ookla || true)"
    if [[ -n "$ookla" ]]; then
      echo "  2) Ookla CLI: $ookla --accept-license --accept-gdpr${SPEEDTEST_SERVER:+ -s $SPEEDTEST_SERVER}"
    else
      echo "  2) Ookla CLI не найден — предложить установку или curl"
    fi
    echo "  3) загрузка (download) curl по направлениям CF / Hetzner EU / OVH EU / Selectel RU"
    echo "  4) отдача (upload) на speed.cloudflare.com/__up"
    return 0
  fi

  tmp="$(_speedtest_tmpdir)"
  SPEEDTEST_TMP="$tmp"
  # shellcheck disable=SC2064
  trap 'rm -rf -- "${SPEEDTEST_TMP:-}"; SPEEDTEST_TMP=""; trap - RETURN' RETURN

  # --- latency ---
  echo
  echo "=== Пинг / задержка ==="
  printf '  %-28s %-16s %s\n' "Направление" "ICMP ср." "TCP connect"
  menu_sep
  local label region url how host icmp tcp
  while IFS='|' read -r label region url how; do
    [[ -n "$label" ]] || continue
    host="$(_speedtest_host_of "$url")"
    icmp="$(_speedtest_icmp_ms "$host" || true)"
    tcp="$(_speedtest_tcp_ms "https://${host}/" || true)"
    printf '  %-28s %-16s %s\n' "$label" \
      "$(if [[ -n "$icmp" ]]; then _speedtest_fmt_ms "$icmp"; else printf '—'; fi)" \
      "$(if [[ -n "$tcp" ]]; then _speedtest_fmt_ms "$tcp"; else printf '—'; fi)"
  done < <(_speedtest_list_endpoints "$mode")

  # --- Ookla optional ---
  ookla="$(_speedtest_find_ookla || true)"
  if [[ -z "$ookla" ]]; then
    if _speedtest_ookla_arch >/dev/null 2>&1; then
      if _speedtest_offer_ookla; then
        if _speedtest_install_ookla; then
          ookla="$(_speedtest_find_ookla || true)"
        else
          warn "Продолжаю без Ookla — замер через curl"
        fi
      else
        log "Без установки: замер через curl (Cloudflare, Hetzner, OVH, Selectel)."
      fi
    else
      log "Официальный Ookla CLI для $(uname -m) недоступен — замер через curl."
    fi
  fi
  if [[ -n "$ookla" ]]; then
    _speedtest_run_ookla "$ookla" || warn "Ookla не удался, ниже результаты curl"
  fi

  # --- curl download ---
  echo
  echo "=== Загрузка (download), curl ==="
  printf '  %-28s %-10s %-10s %-14s %s\n' "Направление" "Регион" "Объём" "Время" "Скорость"
  menu_sep
  local ok_n=0 best_dl="" best_dl_v=0 mbps range_b
  while IFS='|' read -r label region url how; do
    [[ -n "$label" ]] || continue
    range_b=""
    if [[ "$how" == file:* ]]; then
      range_b="${how#file:}"
    fi
    if _speedtest_curl_down "$url" "$maxt" "$range_b"; then
      mbps="$(_speedtest_mbps "$ST_BPS")"
      printf '  %-28s %-10s %-10s %-14s %s Мбит/с\n' \
        "$label" "$region" "$(_speedtest_fmt_bytes "$ST_BYTES")" "$(_speedtest_fmt_sec "$ST_SEC")" "$mbps"
      ok_n=$((ok_n + 1))
      if awk -v a="$mbps" -v b="$best_dl_v" 'BEGIN { exit !(a+0 > b+0) }'; then
        best_dl="$label"
        best_dl_v="$mbps"
      fi
    else
      printf '  %-28s %-10s %-10s %-14s %s\n' "$label" "$region" "—" "—" "нет ответа (HTTP ${ST_HTTP})"
    fi
  done < <(_speedtest_list_endpoints "$mode")

  # --- curl upload (Cloudflare) ---
  echo
  echo "=== Отдача (upload), curl ==="
  printf '  %-28s %-10s %-10s %-14s %s\n' "Направление" "Регион" "Объём" "Время" "Скорость"
  menu_sep
  local best_ul="" best_ul_v=""
  if _speedtest_curl_up "https://speed.cloudflare.com/__up" "$up_bytes" "$maxt"; then
    mbps="$(_speedtest_mbps "$ST_BPS")"
    printf '  %-28s %-10s %-10s %-14s %s Мбит/с\n' \
      "Cloudflare (anycast)" "CF" "$(_speedtest_fmt_bytes "$ST_BYTES")" "$(_speedtest_fmt_sec "$ST_SEC")" "$mbps"
    best_ul="Cloudflare"
    best_ul_v="$mbps"
  else
    printf '  %-28s %-10s %-10s %-14s %s\n' "Cloudflare (anycast)" "CF" "—" "—" "нет ответа (HTTP ${ST_HTTP})"
  fi

  echo
  if [[ "$ok_n" -gt 0 ]]; then
    printf 'Итого: лучшая загрузка — %s, %s Мбит/с' "$best_dl" "$best_dl_v"
    if [[ -n "$best_ul_v" ]]; then
      printf '; отдача — %s, %s Мбит/с' "$best_ul" "$best_ul_v"
    fi
    printf '.\n'
    ok "Тест скорости завершён (${ok_n} направлений download ответили)"
    ec=0
  else
    warn "Ни одно направление download не ответило — проверьте исходящую сеть / DNS."
    ec=1
  fi

  rm -rf "$tmp"
  SPEEDTEST_TMP=""
  return "$ec"
}

# ---------------------------------------------------------------------------
# v2.10.0: VLESS XHTTP через nginx + TLS (прямое подключение, без CDN) —
# копия рабочей ноды «🇹🇷 Turkey»: nginx на 443 с Let's Encrypt проксирует PATH
# на Xray 127.0.0.1:PORT (security none, xhttp packet-up). На / — 404 или сайт.
# ---------------------------------------------------------------------------
XH_STATE_DIR="/var/lib/gorecshit"
XH_ACME_ROOT="/var/www/certbot"
XH_BACKUP_DIR="/var/lib/gorecshit/xhttp-backups"
XH_HOOK="/etc/letsencrypt/renewal-hooks/deploy/50-gorecshit-xhttp.sh"
# Официальные отпечатки ключей подписи пакетов nginx.org (все три живут в nginx_signing.key):
# https://docs.nginx.com/nginx/admin-guide/installing-nginx/installing-nginx-open-source/
# https://nginx.org/en/linux_packages.html («the output can contain other keys used to sign the packages»)
# 573B… 2011-08-19, signing-key@nginx.com, до 2027-05-24
# 8540… 2024-05-29, signing-key-2@nginx.com (сейчас подписывает репозиторий)
# 9E9B… 2024-05-29, signing-key-3@nginx.com
XH_NGINX_KEY_FPRS="573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62 8540A6F18833A80E9C1653A42FD21310B49F6B46 9E9BE90EACBCDE69FE9B204CBCDCD8A38D88A2B3"
XH_EXTRA='{"xmux":{"cMaxReuseTimes":0,"maxConnections":4,"hKeepAlivePeriod":30,"hMaxRequestTimes":"2000-3000","hMaxReusableSecs":"1800-2400"},"noSSEHeader":true,"noGRPCHeader":true,"uplinkDataKey":"X-Data","uplinkChunkSize":"8000-8000","uplinkHTTPMethod":"GET","scMaxBufferedPosts":256,"scMaxEachPostBytes":"12000-12000","uplinkDataPlacement":"header","scMinPostsIntervalMs":16,"serverMaxHeaderBytes":65536}'

_xh_state_file() { printf '%s/xhttp-%s.env' "$XH_STATE_DIR" "$1"; }
_xh_conf_file() { printf '/etc/nginx/conf.d/%s.conf' "$1"; }
_xh_profile_file() { printf '%s/xhttp-%s-profile.json' "$XH_STATE_DIR" "$1"; }
_xh_host_file() { printf '%s/xhttp-%s-host.json' "$XH_STATE_DIR" "$1"; }

_xh_valid_path() {
  # /xh, /a/b-c_1.2~ ; не «/» и не /.well-known
  local p="${1-}"
  [[ ${#p} -ge 2 && ${#p} -le 128 ]] || return 1
  [[ "$p" =~ ^/[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*$ ]] || return 1
  [[ "$p" != /.well-known* ]]
}

_xh_valid_theme() {
  local t="${1-}" x
  [[ "$t" == "none" || "$t" == "random" ]] && return 0
  for x in $SITE_THEMES; do [[ "$x" == "$t" ]] && return 0; done
  return 1
}

_xh_node_port() {
  # NODE_PORT remnanode (только чтение, не меняем)
  local np=""
  if [[ -f /opt/remnanode/.env ]]; then
    np="$(grep -E '^(NODE_PORT|APP_PORT)=' /opt/remnanode/.env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"\r' || true)"
  fi
  [[ "$np" =~ ^[0-9]+$ ]] || np=""
  printf '%s' "$np"
}

_xh_state_get() {
  # _xh_state_get FILE KEY
  sed -n "s/^${2}=//p" "$1" 2>/dev/null | head -1
}

_xh_state_domains() {
  local f d
  for f in "$XH_STATE_DIR"/xhttp-*.env; do
    [[ -f "$f" ]] || continue
    d="$(_xh_state_get "$f" XH_DOMAIN)"
    [[ -n "$d" ]] && printf '%s\n' "$d"
  done
}

_xh_any_installed() {
  [[ -n "$(_xh_state_domains)" ]]
}

_xh_conf_is_ours_443() {
  # rc 0 — какой-то наш xhttp-конфиг слушает 443 (для аудита)
  local d
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    grep -qE '^[[:space:]]*listen[[:space:]]+443[[:space:]]' "$(_xh_conf_file "$d")" 2>/dev/null && return 0
  done < <(_xh_state_domains)
  return 1
}

_xh_render_conf() {
  # _xh_render_conf DOMAIN PATH PORT PHASE(acme|full) THEME(none|<тема>)
  local d="$1" p="$2" port="$3" phase="$4" theme="${5:-none}" h2listen="" h2on=1
  if ! _site_nginx_ge_1251; then h2listen=" http2"; h2on=0; fi
  printf '# Managed by %s %s — VLESS XHTTP через nginx+TLS (%s, path %s → 127.0.0.1:%s, сайт: %s)\n' \
    "$SCRIPT_NAME" "$VERSION" "$d" "$p" "$port" "$theme"
  cat <<EOF
server {
    listen 80;
    server_name ${d};
    location /.well-known/acme-challenge/ { root ${XH_ACME_ROOT}; }
    location / { return 301 https://\$host\$request_uri; }
}
EOF
  [[ "$phase" == "full" ]] || return 0
  local up="gorecshit_xray_${d//[^A-Za-z0-9]/_}"
  cat <<EOF
upstream ${up} {
    server 127.0.0.1:${port};
    keepalive 64;
}
server {
    listen 443 ssl${h2listen};
EOF
  [[ "$h2on" -eq 1 ]] && echo "    http2 on;"
  cat <<EOF
    server_name ${d};
    ssl_certificate     /etc/letsencrypt/live/${d}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${d}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    large_client_header_buffers 8 64k;
    client_header_buffer_size 64k;
    client_max_body_size 0;
    location /.well-known/acme-challenge/ { root ${XH_ACME_ROOT}; }
    location ${p} {
        proxy_pass http://${up};
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
EOF
  if [[ "$theme" == "none" ]]; then
    echo "    location / { return 404; }"
  else
    cat <<EOF
    error_page 404 /404.html;
    location / {
        root /var/www/${d};
        index index.html;
        try_files \$uri \$uri/ =404;
    }
EOF
  fi
  echo "}"
}

_xh_nginx_reload() {
  if systemctl is-active --quiet nginx 2>/dev/null; then
    systemctl reload nginx
  else
    systemctl enable nginx >/dev/null 2>&1 || true
    systemctl restart nginx
  fi
}

_xh_backup_conf() {
  # копия перед каждой перезагрузкой: /var/lib/gorecshit/xhttp-backups/DOMAIN.conf.<время>
  local conf="$1" d="$2" dst
  [[ -f "$conf" ]] || return 0
  mkdir -p "$XH_BACKUP_DIR"
  dst="${XH_BACKUP_DIR}/${d}.conf.$(date +%Y%m%d-%H%M%S-%N).$$"
  cp -a "$conf" "$dst"
  if [[ -n "${BACKUP_DIR:-}" && -d "${BACKUP_DIR}" ]]; then backup_file "$conf"; fi
  # храним последние 10 копий
  find "$XH_BACKUP_DIR" -maxdepth 1 -type f -name "${d}.conf.*" -printf '%T@ %p\n' 2>/dev/null \
    | sort -rn | awk 'NR > 10 { print $2 }' | xargs -r rm -f --
  printf '%s' "$dst"
}

_xh_apply_conf() {
  # _xh_apply_conf DOMAIN CONTENT — бэкап → запись → nginx -t → reload; при ошибке откат
  local d="$1" content="$2" conf bak="" tmp had=0
  conf="$(_xh_conf_file "$d")"
  [[ -f "$conf" ]] && had=1
  bak="$(_xh_backup_conf "$conf" "$d")"
  tmp="$(dirname "$conf")/.${d}.conf.tmp.$$"
  printf '%s\n' "$content" >"$tmp"
  chmod 644 "$tmp"
  mv -f "$tmp" "$conf"
  if ! nginx -t >/dev/null 2>&1; then
    err "nginx -t не прошёл — возвращаю прежний конфиг:"
    nginx -t 2>&1 | tail -6 >&2
    if [[ "$had" -eq 1 && -n "$bak" ]]; then cp -a "$bak" "$conf"; else rm -f "$conf"; fi
    if nginx -t >/dev/null 2>&1; then _xh_nginx_reload >/dev/null 2>&1 || true; fi
    return 1
  fi
  if ! _xh_nginx_reload; then
    err "nginx не перезагрузился — возвращаю прежний конфиг (journalctl -u nginx)"
    if [[ "$had" -eq 1 && -n "$bak" ]]; then cp -a "$bak" "$conf"; else rm -f "$conf"; fi
    if nginx -t >/dev/null 2>&1; then _xh_nginx_reload >/dev/null 2>&1 || true; fi
    return 1
  fi
  ok "nginx: ${conf} применён (nginx -t OK${bak:+, бэкап ${bak}})"
}

_xh_codename() {
  local c=""
  # shellcheck disable=SC1091
  c="$(. /etc/os-release 2>/dev/null; printf '%s' "${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}")"
  [[ -n "$c" ]] || c="$(lsb_release -cs 2>/dev/null || true)"
  printf '%s' "$c"
}

_xh_gpg_primary_fps() {
  # отпечатки первичных ключей в файле (ASCII или keyring), по одному в строке, верхний регистр
  gpg --batch --no-tty --show-keys --with-colons "$1" 2>/dev/null \
    | awk -F: '$1=="pub"{w=1; next} $1=="fpr" && w && length($10)==40 { print toupper($10); w=0 }'
}

_xh_nginx_fpr_trusted() {
  local f p
  f="$(printf '%s' "$1" | tr -d ' \t' | tr '[:lower:]' '[:upper:]')"
  for p in $XH_NGINX_KEY_FPRS; do
    [[ "$f" == "$p" ]] && return 0
  done
  return 1
}

_xh_nginx_key_verify() {
  # _xh_nginx_key_verify FILE — rc 0, если есть ≥1 официальный отпечаток и нет посторонних.
  # При успехе печатает отпечатки в stdout через пробел; отказ — warn (на stderr, чтобы $(…) его не перехватил).
  local fps xh_fps=() good=0 bad=0 f out=""
  fps="$(_xh_gpg_primary_fps "$1")"
  if [[ -z "$fps" ]]; then
    warn "nginx.org: не удалось прочитать отпечатки ключа (gpg --show-keys)" >&2
    return 1
  fi
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    xh_fps+=("$f")
    if _xh_nginx_fpr_trusted "$f"; then good=$((good + 1)); else bad=$((bad + 1)); fi
  done <<<"$fps"
  out="${xh_fps[*]}"
  if [[ "$good" -lt 1 ]]; then
    warn "nginx.org: ни один отпечаток не совпал с официальными (${XH_NGINX_KEY_FPRS}). В файле: ${out} — репозиторий не подключаю, ставлю nginx из дистрибутива" >&2
    return 1
  fi
  if [[ "$bad" -gt 0 ]]; then
    warn "nginx.org: в ключе есть посторонний отпечаток (официальные: ${XH_NGINX_KEY_FPRS}; в файле: ${out}) — репозиторий не подключаю, ставлю nginx из дистрибутива" >&2
    return 1
  fi
  printf '%s' "$out"
  return 0
}

_xh_setup_nginx_org_repo() {
  # официальный репозиторий nginx.org (stable); rc 1 — не получилось (используем пакет дистрибутива)
  local id="" code key=/usr/share/keyrings/nginx-archive-keyring.gpg list=/etc/apt/sources.list.d/nginx.list
  local pin=/etc/apt/preferences.d/99nginx tmpk
  # shellcheck disable=SC1091
  id="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID:-}")"
  case "$id" in debian|ubuntu) ;; *) warn "nginx.org: ОС «${id:-?}» не Debian/Ubuntu — ставлю nginx из дистрибутива"; return 1 ;; esac
  code="$(_xh_codename)"
  [[ -n "$code" ]] || { warn "nginx.org: не определён codename ОС"; return 1; }
  if ! curl -fsS --connect-timeout 8 --max-time 20 -o /dev/null "https://nginx.org/packages/${id}/dists/${code}/Release"; then
    warn "nginx.org не публикует пакеты для ${id} ${code} — ставлю nginx из дистрибутива"
    return 1
  fi
  local kr="debian-archive-keyring"; [[ "$id" == ubuntu ]] && kr="ubuntu-keyring"
  apt_get_retry install -y -qq curl gnupg2 ca-certificates lsb-release "$kr" >/dev/null 2>&1 || true
  tmpk="$(mktemp)"; tmpa="$(mktemp)"
  if ! curl -fsS --connect-timeout 8 --max-time 30 -o "$tmpa" https://nginx.org/keys/nginx_signing.key; then
    rm -f "$tmpk" "$tmpa"; warn "nginx.org: не удалось скачать ключ"; return 1
  fi
  local key_fps=""
  if ! key_fps="$(_xh_nginx_key_verify "$tmpa")"; then
    rm -f "$tmpk" "$tmpa"; return 1
  fi
  if ! gpg --batch --no-tty --dearmor <"$tmpa" >"$tmpk" 2>/dev/null; then
    rm -f "$tmpk" "$tmpa"; warn "nginx.org: не удалось преобразовать ключ (gpg --dearmor)"; return 1
  fi
  # на старом gpg --dearmor может оставить только первый ключ — проверяем keyring ещё раз
  if ! _xh_nginx_key_verify "$tmpk" >/dev/null; then
    rm -f "$tmpk" "$tmpa"; return 1
  fi
  backup_file "$key"; backup_file "$list"; backup_file "$pin"
  install -m 0644 "$tmpk" "$key"
  rm -f "$tmpk" "$tmpa"
  printf 'deb [signed-by=%s] https://nginx.org/packages/%s %s nginx\n' "$key" "$id" "$code" >"$list"
  printf 'Package: *\nPin: origin nginx.org\nPin: release o=nginx\nPin-Priority: 900\n' >"$pin"
  ok "Подключён репозиторий nginx.org (stable) для ${id} ${code}, ключи ${key_fps}"
}

_xh_install_packages() {
  export DEBIAN_FRONTEND=noninteractive
  if command -v nginx >/dev/null 2>&1; then
    log "nginx уже установлен: $(nginx -v 2>&1 | sed 's/^nginx version: //') — не переустанавливаю"
  else
    apt_get_retry update -qq || warn "apt-get update не прошёл (продолжаю)"
    if _xh_setup_nginx_org_repo; then
      apt_get_retry update -qq || warn "apt-get update не прошёл (продолжаю)"
    fi
    if ! apt_get_retry install -y -qq nginx; then
      err "Не удалось установить nginx"; return 1
    fi
    ok "Установлен nginx $(nginx -v 2>&1 | sed 's/^nginx version: //')"
    systemctl enable --now nginx >/dev/null 2>&1 || true
  fi
  if ! command -v certbot >/dev/null 2>&1; then
    apt_get_retry install -y -qq certbot || { err "Не удалось установить certbot"; return 1; }
    ok "Установлен certbot"
  fi
  if ! _site_nginx_ge_1251; then
    warn "nginx старше 1.25.1: вместо «http2 on;» будет «listen 443 ssl http2;» (работает так же)"
  fi
  if [[ ! -d /etc/nginx/conf.d ]] || ! grep -RqsE 'include[[:space:]]+/etc/nginx/conf\.d/\*\.conf' /etc/nginx/nginx.conf; then
    err "nginx.conf не подключает /etc/nginx/conf.d/*.conf — нестандартный nginx, не трогаю"
    return 1
  fi
  # стандартные «Welcome to nginx» не должны торчать на IP ноды
  if [[ -f /etc/nginx/conf.d/default.conf ]] && grep -qs 'server_name[[:space:]]\+localhost' /etc/nginx/conf.d/default.conf \
     && grep -qs '/usr/share/nginx/html' /etc/nginx/conf.d/default.conf; then
    backup_file /etc/nginx/conf.d/default.conf
    mkdir -p "$XH_BACKUP_DIR"; cp -a /etc/nginx/conf.d/default.conf "${XH_BACKUP_DIR}/default.conf.nginx-org"
    rm -f /etc/nginx/conf.d/default.conf
    log "Убран стандартный default.conf nginx.org (копия: ${XH_BACKUP_DIR}/default.conf.nginx-org)"
  fi
  if [[ -e /etc/nginx/sites-enabled/default ]] && grep -qs 'Default server configuration' /etc/nginx/sites-enabled/default; then
    backup_file /etc/nginx/sites-enabled/default
    rm -f /etc/nginx/sites-enabled/default
    log "Убран стандартный sites-enabled/default (бэкап в ${BACKUP_DIR:-?})"
  fi
}

_xh_pick_theme() {
  # интерактивный выбор: none / random / тема → XH_THEME
  local ans="" t n=0
  local -a list=()
  echo "Сайт на / (что увидит браузер или сканер по адресу https://домен/):"
  echo "  0) без сайта — 404 (как у ноды «Turkey»)"
  for t in $SITE_THEMES; do
    n=$((n + 1)); list+=("$t")
    printf '  %d) %-10s — %s\n' "$n" "$t" "$(_site_theme_title "$t")"
  done
  echo "  r) случайный шаблон"
  while true; do
    local keep="${XH_THEME:-none}"
    prompt_user "Выбор [0-${n}/r] (Enter = ${keep}): " ans
    ans="$(tr -d ' \r' <<<"$ans")"
    case "$ans" in
      "") XH_THEME="$keep"; return 0 ;;
      0) XH_THEME="none"; return 0 ;;
      r|R|к|К) XH_THEME="random"; return 0 ;;
    esac
    if [[ "$ans" =~ ^[0-9]+$ && "$ans" -ge 1 && "$ans" -le "$n" ]]; then
      XH_THEME="${list[$((ans - 1))]}"; return 0
    fi
    if _xh_valid_theme "$ans"; then XH_THEME="$ans"; return 0; fi
    warn "Нет такого пункта: ${ans}"
  done
}

_xh_site_deploy() {
  # _xh_site_deploy DOMAIN THEME SEED — генерирует /var/www/DOMAIN; печатает выбранную тему в XH_THEME_DONE
  local d="$1" theme="$2" seed="$3" root="/var/www/$1" newroot
  XH_THEME_DONE="none"
  [[ "$theme" == "none" ]] && return 0
  newroot="${root}.new.$$"
  rm -rf "$newroot"
  mkdir -p "$(dirname "$root")" 2>/dev/null || true
  if ! site_generate "$newroot" "$d" "$theme" "$seed" || [[ ! -s "${newroot}/index.html" || ! -s "${newroot}/404.html" ]]; then
    err "Не удалось сгенерировать сайт в ${newroot} — сайт не меняю"
    rm -rf "$newroot"; return 1
  fi
  if ! _site_reject_if_forbidden "$newroot" "$d"; then
    rm -rf "$newroot"; return 1
  fi
  chmod -R a+rX "$newroot"
  if [[ -d "$root" ]]; then
    rm -rf "${root}.prev"
    mv "$root" "${root}.prev" || { err "Не удалось переместить ${root}"; rm -rf "$newroot"; return 1; }
  fi
  if ! mv "$newroot" "$root"; then
    err "Не удалось опубликовать сайт в ${root}"
    [[ -d "${root}.prev" ]] && mv "${root}.prev" "$root"
    rm -rf "$newroot"; return 1
  fi
  XH_THEME_DONE="$SITE_GEN_THEME"
  ok "Сайт: шаблон ${SITE_GEN_THEME} ($(_site_theme_title "$SITE_GEN_THEME")), «${SITE_G_BRAND}» → ${root}"
}

_xh_site_restore_prev() {
  local root="/var/www/$1"
  if [[ -d "${root}.prev" ]]; then rm -rf "$root"; mv "${root}.prev" "$root"; fi
}

_xh_write_state() {
  # только после успешной установки; отказ/ошибка это не вызывают
  # _xh_write_state DOMAIN PATH PORT THEME SEED EMAIL
  local f
  f="$(_xh_state_file "$1")"
  mkdir -p "$XH_STATE_DIR"
  {
    echo "# Managed by ${SCRIPT_NAME} ${VERSION} — VLESS XHTTP через nginx+TLS"
    echo "XH_DOMAIN=$1"
    echo "XH_PATH=$2"
    echo "XH_PORT=$3"
    echo "XH_THEME=$4"
    echo "XH_SEED=$5"
    echo "XH_EMAIL=$6"
    echo "XH_VERSION=${VERSION}"
  } >"$f"
  chmod 600 "$f"
}

_xh_profile_json() {
  # _xh_profile_json PATH PORT — inbound профиля Remnawave (компактно)
  printf '{"tag":"VLESS_XHTTP_NGINX","listen":"127.0.0.1","port":%s,"protocol":"vless","settings":{"clients":[],"decryption":"none"},"sniffing":{"enabled":true,"routeOnly":true,"destOverride":["http","tls","quic"]},"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","path":"%s","extra":%s}}}' \
    "$2" "$1" "$XH_EXTRA"
}

_xh_host_json() {
  # _xh_host_json DOMAIN PATH — хост Remnawave (компактно)
  printf '{"remark":"XHTTP %s","address":"%s","port":443,"path":"%s","sni":"%s","host":"%s","securityLayer":"TLS","alpn":"h2,http/1.1","fingerprint":"firefox","xhttpExtraParams":%s}' \
    "$1" "$1" "$2" "$1" "$1" "$XH_EXTRA"
}

_xh_pretty() {
  if command -v jq >/dev/null 2>&1; then jq . 2>/dev/null || cat; else cat; echo; fi
}

_xh_print_panel_json() {
  # _xh_print_panel_json DOMAIN PATH PORT [save=1]
  local d="$1" p="$2" port="$3" save="${4:-1}" prof host pf hf
  prof="$(_xh_profile_json "$p" "$port")"
  host="$(_xh_host_json "$d" "$p")"
  echo
  menu_sep
  printf '%b📋 Remnawave: что вставить в панель%b\n' "${C_BOLD}" "${C_RESET}"
  echo "1) Config Profiles → профиль ноды → inbounds → добавить этот inbound"
  echo "   (Xray слушает только 127.0.0.1:${port}, снаружи его видит лишь nginx):"
  printf '%s' "$prof" | _xh_pretty
  echo
  echo "2) Hosts → новый хост: inbound VLESS_XHTTP_NGINX, Security Layer = TLS, ALPN h2,http/1.1,"
  echo "   fingerprint firefox, xhttp extra (xhttpExtraParams) — как ниже:"
  printf '%s' "$host" | _xh_pretty
  echo
  echo "3) Привяжите хост к ноде: Hosts → хост → Nodes → отметьте эту ноду (иначе он не попадёт в подписку)."
  echo "Важно: path в профиле, в хосте и в nginx (location ${p}) должен совпадать — сейчас ${p}."
  echo "Важно: облако Cloudflare у ${d} — только серое (DNS only). Оранжевое ломает ping/подключение."
  echo "Параметры «OBHOD BS1» (/api/cart/sync, tokenish padding, cookie session) не используйте — с ними ломался ping."
  if [[ "$save" -eq 1 && "${DRY_RUN:-0}" -eq 0 ]]; then
    pf="$(_xh_profile_file "$d")"; hf="$(_xh_host_file "$d")"
    mkdir -p "$XH_STATE_DIR"
    printf '%s' "$prof" | _xh_pretty >"$pf"
    printf '%s' "$host" | _xh_pretty >"$hf"
    chmod 600 "$pf" "$hf"
    ok "JSON сохранён: ${pf} и ${hf}"
  fi
  menu_sep
}

_xh_prompt_domain() {
  # XH_DOMAIN ← ввод; Enter = $1 (сохранённый/предложенный), без подсказки пустой ввод — отмена
  local d="" def="${1:-}" msg
  def="$(_site_normalize_domain_input "$def")"
  if [[ -n "$def" ]]; then
    msg="Домен (Enter = ${def}): "
  else
    msg="Домен для XHTTP (поддомен, например xh.example.com; Enter — отмена): "
  fi
  while true; do
    prompt_user "$msg" d
    d="$(tr -d ' \r' <<<"$d")"
    d="$(_site_normalize_domain_input "$d")"
    if [[ -z "$d" ]]; then
      if [[ -n "$def" ]]; then d="$def"; else return 1; fi
    fi
    if _site_input_is_ip "$d"; then _site_ip_hint; continue; fi
    if ! _site_valid_domain "$d"; then
      err "Некорректный домен: ${d} (нужно вида xh.example.com; кириллицу — в punycode xn--…)"
      continue
    fi
    XH_DOMAIN="$d"
    return 0
  done
}

_xh_suggest_domain() {
  # подсказка для Enter: уже введённый, единственный xhttp-*.env, иначе SITE_DOMAIN из site.env
  local d
  local -a ds=()
  if [[ -n "$XH_DOMAIN" ]]; then
    printf '%s' "$(_site_normalize_domain_input "$XH_DOMAIN")"
    return 0
  fi
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    ds+=("$d")
  done < <(_xh_state_domains)
  if [[ ${#ds[@]} -eq 1 ]]; then
    printf '%s' "${ds[0]}"
    return 0
  fi
  d="$(_xh_decoy_state_domain 2>/dev/null || true)"
  d="$(_site_normalize_domain_input "${d:-}")"
  [[ -n "$d" ]] && printf '%s' "$d"
  return 0
}

_xh_sole_state_domain() {
  # rc 0 и печать, если установлен ровно один XHTTP-домен (успешный state)
  local d
  local -a ds=()
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    ds+=("$d")
  done < <(_xh_state_domains)
  [[ ${#ds[@]} -eq 1 ]] || return 1
  printf '%s' "${ds[0]}"
}

_xh_fill_from_state() {
  # path/port/theme/email/seed из успешного state, флаги не перетираем
  local d="$1" sf v
  [[ -n "$d" ]] || return 1
  sf="$(_xh_state_file "$d")"
  [[ -f "$sf" ]] || return 1
  if [[ -z "$XH_PATH_SET" ]]; then
    v="$(_xh_state_get "$sf" XH_PATH)"
    if [[ -n "$v" ]]; then
      [[ "$v" == /* ]] || v="/${v}"
      _xh_valid_path "$v" && XH_PATH="$v"
    fi
  fi
  if [[ -z "$XH_PORT_SET" ]]; then
    v="$(_xh_state_get "$sf" XH_PORT)"
    if is_port "$v" && [[ "$v" != 80 && "$v" != 443 ]]; then XH_PORT="$v"; fi
  fi
  if [[ -z "$XH_THEME_SET" ]]; then
    v="$(_xh_state_get "$sf" XH_THEME)"
    _xh_valid_theme "$v" && XH_THEME="$v"
  fi
  if [[ -z "$XH_EMAIL" ]]; then
    XH_EMAIL="$(_xh_state_get "$sf" XH_EMAIL)"
  fi
  if [[ -z "$XH_SEED" ]]; then
    v="$(_xh_state_get "$sf" XH_SEED)"
    [[ -n "$v" ]] && XH_SEED="$v"
  fi
  return 0
}

_xh_retire_old_domain() {
  # снять nginx-конфиг и state старого домена; сертификат Let's Encrypt не удалять
  local old="$1" new="$2" oldconf bak sf
  [[ -n "$old" && -n "$new" && "$old" != "$new" ]] || return 0
  oldconf="$(_xh_conf_file "$old")"
  if [[ -f "$oldconf" ]]; then
    mkdir -p "$XH_BACKUP_DIR"
    bak="${XH_BACKUP_DIR}/${old}.conf.$(date +%Y%m%d-%H%M%S-%N).$$"
    cp -a "$oldconf" "$bak"
    if [[ -n "${BACKUP_DIR:-}" && -d "${BACKUP_DIR}" ]]; then backup_file "$oldconf"; fi
    rm -f "$oldconf"
    warn "Домен сменился: ${old} → ${new}. Старый конфиг ${oldconf} сохранён в ${bak} и снят, чтобы два server не конфликтовали."
    log "Сертификат Let's Encrypt для ${old} не удаляю (/etc/letsencrypt/live/${old})."
    if command -v nginx >/dev/null 2>&1; then
      if nginx -t >/dev/null 2>&1; then
        _xh_nginx_reload >/dev/null 2>&1 || true
      else
        err "nginx -t после снятия ${oldconf} не прошёл — возвращаю старый конфиг"
        cp -a "$bak" "$oldconf"
        if nginx -t >/dev/null 2>&1; then _xh_nginx_reload >/dev/null 2>&1 || true; fi
        return 1
      fi
    fi
  else
    warn "Домен сменился: ${old} → ${new}. Конфига ${oldconf} уже не было."
    log "Сертификат Let's Encrypt для ${old} не удаляю (/etc/letsencrypt/live/${old})."
  fi
  sf="$(_xh_state_file "$old")"
  if [[ -f "$sf" ]]; then
    mkdir -p "$XH_BACKUP_DIR"
    cp -a "$sf" "${XH_BACKUP_DIR}/xhttp-${old}.env.$(date +%Y%m%d-%H%M%S-%N).$$"
    if [[ -n "${BACKUP_DIR:-}" && -d "${BACKUP_DIR}" ]]; then backup_file "$sf"; fi
    rm -f "$sf"
  fi
  return 0
}

_site_replaced_by_xhttp() {
  # rc 0 — домен сайта-маскировки уже переведён в XHTTP (меню 13)
  [[ "${SITE_REPLACED_BY:-}" == "xhttp" ]] && return 0
  [[ -f "$SITE_STATE_FILE" ]] || return 1
  [[ "$(sed -n 's/^SITE_REPLACED_BY=//p' "$SITE_STATE_FILE" 2>/dev/null | head -1)" == "xhttp" ]]
}

_xh_decoy_conf_has_domain() {
  local d="$1" re
  [[ -f "$SITE_NGINX_CONF" ]] || return 1
  re="${d//./\\.}"
  grep -qE "server_name[[:space:]]+([^;]*[[:space:]])?${re}([[:space:]]|;)" "$SITE_NGINX_CONF"
}

_xh_decoy_state_domain() {
  sed -n 's/^SITE_DOMAIN=//p' "$SITE_STATE_FILE" 2>/dev/null | head -1 | tr '[:upper:]' '[:lower:]'
}

_xh_decoy_uses_domain() {
  # домен указан в gorecshit-site.conf (server_name) или в /var/lib/gorecshit/site.env
  local d="${1,,}" sd
  _xh_decoy_conf_has_domain "$1" && return 0
  sd="$(_xh_decoy_state_domain)"
  [[ -n "$sd" && "$sd" == "$d" ]]
}

_xh_decoy_mode_of() {
  if _site_conf_has_public443; then printf '%s' public; return 0; fi
  local m
  m="$(sed -n 's/^SITE_MODE_ACTIVE=//p' "$SITE_STATE_FILE" 2>/dev/null | head -1)"
  printf '%s' "${m:-selfsteal}"
}

_xh_decoy_listen_desc() {
  local mode listen port
  listen="$(sed -n 's/^SITE_LISTEN=//p' "$SITE_STATE_FILE" 2>/dev/null | head -1)"
  port="$(sed -n 's/^SITE_PORT=//p' "$SITE_STATE_FILE" 2>/dev/null | head -1)"
  listen="${listen:-127.0.0.1}"
  port="${port:-9443}"
  mode="$(_xh_decoy_mode_of)"
  if [[ "$mode" == public ]]; then
    printf 'режим public: nginx слушает публичный 443 и %s:%s' "$listen" "$port"
  else
    printf 'режим selfsteal: nginx слушает %s:%s (и :80 для сертификата), публичный 443 не занимает' "$listen" "$port"
  fi
}

_xh_refuse_decoy_xray443() {
  # 443 держит Xray/REALITY — nginx туда не поставить, не ломая ноду
  local o="$1" np
  np="$(_xh_node_port)"
  local o2="" ans=""
  err "Домен ${XH_DOMAIN} — это сайт-маскировка REALITY (${SITE_NGINX_CONF}, $(_xh_decoy_listen_desc))."
  echo "Публичный 443 сейчас держит «${o}» (REALITY). Режим XHTTP ставит nginx на 443: два сервиса на одном 443 не уживаются."
  echo "Если отдать 443 nginx, REALITY на этой ноде перестанет работать, клиенты отвалятся. Ничего не перезаписываю, чтобы не сломать ноду."
  echo "На этом IP, пока REALITY держит публичный 443, другой поддомен тоже не поможет: 443 один — его займёт либо REALITY, либо nginx."
  echo
  echo "Что можно сделать:"
  echo "  • взять другую ноду (другой IP) для XHTTP — REALITY останется здесь;"
  echo "  • либо в панели убрать у этой ноды inbound REALITY с порта 443, дождаться, пока 443 освободится,"
  echo "    и продолжить здесь или снова запустить: sudo gorecshit --xhttp-nginx --xhttp-domain ${XH_DOMAIN}"
  echo "    Тогда скрипт снимет сайт-маскировку и поставит XHTTP на 443 — но только после предупреждения и подтверждения."
  if [[ -n "$np" ]]; then
    echo "NODE_PORT ${np} (канал панель ↔ нода) не трогается в любом случае."
  fi
  if [[ "${CLI_ASSUME_YES:-0}" -eq 1 || "${XH_FORCE:-0}" -eq 1 ]] || ! _tty_usable; then
    return 1
  fi
  while true; do
    prompt_user "Убрали REALITY с 443 в панели? Проверить снова [y/N] " ans
    if [[ ! "$ans" =~ ^[YyДд]$ ]]; then
      return 1
    fi
    o2="$(_site_port_owner 443)"
    if [[ -z "$o2" ]]; then
      ok "Публичный 443 свободен. Можно продолжить со снятием сайта-маскировки — будет предупреждение."
      return 0
    fi
    if [[ "$o2" == nginx* ]]; then
      ok "Публичный 443 теперь держит nginx. Можно продолжить со снятием сайта-маскировки — будет предупреждение."
      return 0
    fi
    warn "443 всё ещё держит «${o2}». Уберите inbound REALITY с 443 в панели и подождите, либо ответьте n."
  done
}

_xh_confirm_decoy_takeover() {
  # 443 свободен или его держит nginx: можно снять сайт-маскировку и отдать домен XHTTP
  local o443="${1:-}" ans="" listen port root np
  listen="$(sed -n 's/^SITE_LISTEN=//p' "$SITE_STATE_FILE" 2>/dev/null | head -1)"
  port="$(sed -n 's/^SITE_PORT=//p' "$SITE_STATE_FILE" 2>/dev/null | head -1)"
  root="$(sed -n 's/^SITE_ROOT=//p' "$SITE_STATE_FILE" 2>/dev/null | head -1)"
  listen="${listen:-127.0.0.1}"
  port="${port:-9443}"
  root="${root:-/var/www/${XH_DOMAIN}}"
  np="$(_xh_node_port)"

  warn "Домен ${XH_DOMAIN} уже занят сайтом-маскировкой REALITY."
  echo "  конфиг: ${SITE_NGINX_CONF} ($(_xh_decoy_listen_desc))"
  echo "  состояние: ${SITE_STATE_FILE}"
  echo "  файлы сайта: ${root}"
  if [[ -n "$o443" ]]; then
    echo "  сейчас 443 слушает «${o443}»"
  else
    echo "  сейчас публичный 443 свободен"
  fi
  echo
  echo "Один и тот же домен не может одновременно быть target/serverName для REALITY и принимать XHTTP через nginx на 443."
  echo
  echo "Что будет сделано после подтверждения:"
  echo "  • копия ${SITE_NGINX_CONF} и ${SITE_STATE_FILE} → ${XH_BACKUP_DIR}/ (и в бэкап запуска)"
  echo "  • ${SITE_NGINX_CONF} будет снят: nginx перестанет слушать ${listen}:${port} для этого домена"
  echo "  • вместо него будет записан XHTTP-конфиг $(_xh_conf_file "$XH_DOMAIN") (nginx на 80 и публичном 443)"
  echo "  • в ${SITE_STATE_FILE} будет отмечено, что домен перешёл в XHTTP"
  echo
  echo "Что сломается:"
  echo "  • REALITY, если в профиле target=${listen}:${port} и serverNames=[${XH_DOMAIN}], перестанет отдавать сайт (порт ${port} больше не слушается)"
  echo "  • после этого nginx займёт 443 — включить REALITY на 443 на этой же ноде уже не получится"
  if [[ -z "$o443" ]] && _site_remnanode_present; then
    echo "  • на ноде есть remnanode, сейчас 443 свободен: после установки nginx займёт 443, и REALITY на этом IP больше не сможет его слушать"
  fi
  if [[ -n "$np" ]]; then
    echo "  • NODE_PORT ${np} не меняется (панель ↔ нода как было)"
  fi
  echo "Откат этого запуска: sudo gorecshit --rollback  (вернёт сайт-маскировку из бэкапа)"
  echo "В панели потом: убрать inbound REALITY на 443 для этой ноды и добавить VLESS XHTTP (JSON скрипт выведет в конце)."
  echo

  if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
    printf '%b[DRY]%b после подтверждения перезапишу сайт-маскировку REALITY на XHTTP (443 → nginx)\n' "${C_YEL}" "${C_RESET}"
    XH_TAKEOVER_SITE=1
    return 0
  fi
  if [[ "${XH_FORCE:-0}" -eq 1 || "${CLI_ASSUME_YES:-0}" -eq 1 ]]; then
    log "Подтверждено (--yes / --xhttp-force): снимаю сайт-маскировку REALITY и ставлю XHTTP на 443"
    XH_TAKEOVER_SITE=1
    return 0
  fi
  if _tty_usable; then
    prompt_user "Перезаписать сайт-маскировку и поставить XHTTP на 443? [y/N] " ans
    if [[ "$ans" =~ ^[YyДд]$ ]]; then
      XH_TAKEOVER_SITE=1
      return 0
    fi
    warn "Отменено — сайт-маскировка REALITY не тронут, XHTTP не установлен"
    return 1
  fi
  err "Чтобы перезаписать сайт-маскировку, подтвердите в терминале или добавьте --yes либо --xhttp-force"
  return 1
}

_xh_takeover_decoy() {
  # снять gorecshit-site.conf, пометить site.env; вызывается после подтверждения, до записи XHTTP-конфига
  local ts dst_conf="" dst_state=""
  mkdir -p "$XH_BACKUP_DIR"
  ts="$(date +%Y%m%d-%H%M%S-%N)"
  if [[ -f "$SITE_NGINX_CONF" ]]; then
    dst_conf="${XH_BACKUP_DIR}/gorecshit-site.conf.${ts}.$$"
    cp -a "$SITE_NGINX_CONF" "$dst_conf"
    backup_file "$SITE_NGINX_CONF"
    rm -f "$SITE_NGINX_CONF"
    XH_TAKEOVER_CONF_BAK="$dst_conf"
    ok "Сайт-маскировка: ${SITE_NGINX_CONF} сохранён в ${dst_conf} и снят, чтобы не конфликтовать с XHTTP на 80/443"
  fi
  if [[ -f "$SITE_STATE_FILE" ]]; then
    dst_state="${XH_BACKUP_DIR}/site.env.${ts}.$$"
    cp -a "$SITE_STATE_FILE" "$dst_state"
    backup_file "$SITE_STATE_FILE"
    XH_TAKEOVER_STATE_BAK="$dst_state"
    if grep -q '^SITE_REPLACED_BY=' "$SITE_STATE_FILE"; then
      sed -i 's/^SITE_REPLACED_BY=.*/SITE_REPLACED_BY=xhttp/' "$SITE_STATE_FILE"
    else
      printf '\nSITE_REPLACED_BY=xhttp\n' >>"$SITE_STATE_FILE"
    fi
    if grep -q '^SITE_REPLACED_BACKUP=' "$SITE_STATE_FILE"; then
      sed -i "s|^SITE_REPLACED_BACKUP=.*|SITE_REPLACED_BACKUP=${dst_conf}|" "$SITE_STATE_FILE"
    else
      printf 'SITE_REPLACED_BACKUP=%s\n' "$dst_conf" >>"$SITE_STATE_FILE"
    fi
    SITE_REPLACED_BY=xhttp
  fi
  return 0
}

_xh_restore_decoy() {
  # вернуть сайт-маскировку, если XHTTP не доехал (nginx -t / сертификат)
  [[ "${XH_TAKEOVER_SITE:-0}" -eq 1 ]] || return 0
  if [[ -n "${XH_TAKEOVER_CONF_BAK:-}" && -f "$XH_TAKEOVER_CONF_BAK" ]]; then
    cp -a "$XH_TAKEOVER_CONF_BAK" "$SITE_NGINX_CONF"
    ok "Вернул сайт-маскировку REALITY: ${SITE_NGINX_CONF}"
  fi
  if [[ -n "${XH_TAKEOVER_STATE_BAK:-}" && -f "$XH_TAKEOVER_STATE_BAK" ]]; then
    cp -a "$XH_TAKEOVER_STATE_BAK" "$SITE_STATE_FILE"
    SITE_REPLACED_BY="$(sed -n 's/^SITE_REPLACED_BY=//p' "$SITE_STATE_FILE" 2>/dev/null | head -1)"
  fi
  if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then
    _xh_nginx_reload >/dev/null 2>&1 || true
  fi
}

_xh_check_ports() {
  # rc 1 — конфликт, который ломает Xray или nginx
  local o o443 np
  o443="$(_site_port_owner 443)"
  if [[ -n "$o443" && "$o443" != nginx* ]]; then
    if _xh_decoy_uses_domain "$XH_DOMAIN"; then
      _xh_refuse_decoy_xray443 "$o443" || return 1
      o443="$(_site_port_owner 443)"
      if [[ -n "$o443" && "$o443" != nginx* ]]; then
        return 1
      fi
    else
      err "443 занят «${o443}». Этот режим ставит nginx на публичный 443 (TLS), Xray остаётся на 127.0.0.1:${XH_PORT}."
      err "Если это Xray (REALITY на 443) — уберите inbound на 443 из профиля этой ноды или используйте другую ноду."
      return 1
    fi
  fi
  o="$(_site_port_owner 80)"
  if [[ -n "$o" && "$o" != nginx* ]]; then
    err "80 занят «${o}» — он нужен nginx для Let's Encrypt (HTTP-01) и редиректа на https"
    return 1
  fi
  np="$(_xh_node_port)"
  if [[ -n "$np" && "$np" == "$XH_PORT" ]]; then
    err "Порт ${XH_PORT} — это NODE_PORT remnanode. Выберите другой локальный порт Xray."
    return 1
  fi
  o="$(_site_port_owner "$XH_PORT")"
  if [[ -n "$o" ]] && ! _site_xray_proc "$o"; then
    err "Порт ${XH_PORT} занят «${o}», а не Xray — выберите другой (--xhttp-port)"
    return 1
  fi
  if _xh_decoy_uses_domain "$XH_DOMAIN"; then
    _xh_confirm_decoy_takeover "$o443" || return 1
  fi
  return 0
}

xhttp_nginx_setup() {
  step "VLESS XHTTP через nginx + TLS (прямое подключение, без CDN) — как нода «🇹🇷 Turkey»"
  echo "Схема: клиент → TLS 443 → nginx (сертификат Let's Encrypt) → location PATH → Xray 127.0.0.1:PORT (xhttp, security none)."
  echo "REALITY здесь не нужен. Cloudflare — только серое облако (DNS only)."
  local inter=0 xh_prev="" xh_def="" ans="" np pub4="" pub6="" a=""
  XH_TAKEOVER_SITE=0
  XH_TAKEOVER_CONF_BAK=""
  XH_TAKEOVER_STATE_BAK=""
  if [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable; then inter=1; fi
  if [[ "$(id -u)" -ne 0 && "${DRY_RUN:-0}" -eq 0 ]]; then err "Нужен root: sudo gorecshit --xhttp-nginx"; return 1; fi
  if [[ "$inter" -eq 0 && "${CLI_ASSUME_YES:-0}" -eq 0 && "${DRY_RUN:-0}" -eq 0 ]]; then
    err "Нет терминала для вопросов: запустите в TTY или добавьте --yes (согласие на установку nginx/certbot и выпуск сертификата)"
    return 1
  fi

  # --- 1) домен: в интерактиве всегда спрашиваем (Enter = сохранённый). Флаг / --yes — как раньше.
  if [[ -n "$XH_DOMAIN_SET" && -n "$XH_DOMAIN" ]]; then
    XH_DOMAIN="$(_site_normalize_domain_input "$XH_DOMAIN")"
    if _site_input_is_ip "$XH_DOMAIN"; then
      _site_ip_hint; XH_DOMAIN=""; XH_DOMAIN_SET=""
      [[ "$inter" -eq 1 ]] || return 1
    elif ! _site_valid_domain "$XH_DOMAIN"; then
      err "Некорректный домен: ${XH_DOMAIN}"; XH_DOMAIN=""; XH_DOMAIN_SET=""
      [[ "$inter" -eq 1 ]] || return 1
    fi
  fi
  if [[ -z "$XH_DOMAIN_SET" ]]; then
    if [[ "$inter" -eq 0 ]]; then
      err "Нужен домен: gorecshit --xhttp-nginx --xhttp-domain xh.example.com [--xhttp-path /xh] [--xhttp-port 10000]"
      return 1
    fi
    echo "Нужен поддомен с A-записью на IP этой ноды. В Cloudflare — серое облако (DNS only): оранжевое ломает ping."
    xh_def="$(_xh_suggest_domain)"
    _xh_prompt_domain "$xh_def" || { warn "Отменено"; return 1; }
  fi
  xh_prev="$(_xh_sole_state_domain || true)"
  if [[ -n "$xh_prev" && "$xh_prev" == "$XH_DOMAIN" ]]; then
    _xh_fill_from_state "$XH_DOMAIN" || true
    xh_prev=""
  elif [[ -n "$xh_prev" ]]; then
    _xh_fill_from_state "$XH_DOMAIN" || _xh_fill_from_state "$xh_prev" || true
  else
    _xh_fill_from_state "$XH_DOMAIN" || true
  fi
  if LC_ALL=C grep -qiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"$XH_DOMAIN"; then
    warn "В домене ${XH_DOMAIN} есть «$(LC_ALL=C grep -oiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"$XH_DOMAIN" | head -1)» — SNI и сертификат (CT-логи) видны всем, нейтральное имя надёжнее."
  fi
  warn "Cloudflare: облако у ${XH_DOMAIN} должно быть СЕРЫМ (DNS only). Оранжевый прокси ломает ping и XHTTP."
  if [[ "$XH_SKIP_DNS" -eq 1 ]]; then
    warn "Проверка DNS пропущена (--xhttp-skip-dns-check)"
  elif [[ "${DRY_RUN:-0}" -eq 0 ]]; then
    while true; do
      pub4="$(_audit_detect_public_ipv4 2>/dev/null || true)"
      pub6="$(_audit_detect_public_ipv6 2>/dev/null || true)"
      if _site_check_dns "$XH_DOMAIN" "$pub4" "$pub6"; then break; fi
      if [[ "$inter" -eq 1 ]]; then
        a=""
        prompt_user "A-запись ${XH_DOMAIN} не на ${pub4:-этот сервер}. [r] проверить снова / [n] другой домен / [0] отмена: " a
        case "$a" in
          n|N|т|Т)
            _xh_prompt_domain "$XH_DOMAIN" || { warn "Отменено"; return 1; }
            if LC_ALL=C grep -qiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"$XH_DOMAIN"; then
              warn "В домене ${XH_DOMAIN} есть «$(LC_ALL=C grep -oiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"$XH_DOMAIN" | head -1)» — SNI и сертификат (CT-логи) видны всем, нейтральное имя надёжнее."
            fi
            warn "Cloudflare: облако у ${XH_DOMAIN} должно быть СЕРЫМ (DNS only). Оранжевый прокси ломает ping и XHTTP."
            xh_prev="$(_xh_sole_state_domain || true)"
            if [[ -n "$xh_prev" && "$xh_prev" == "$XH_DOMAIN" ]]; then
              _xh_fill_from_state "$XH_DOMAIN" || true
              xh_prev=""
            elif [[ -n "$xh_prev" ]]; then
              _xh_fill_from_state "$XH_DOMAIN" || _xh_fill_from_state "$xh_prev" || true
            else
              _xh_fill_from_state "$XH_DOMAIN" || true
            fi
            ;;
          0) warn "Отменено"; return 1 ;;
          *) sleep 3 ;;
        esac
      else
        err "Исправьте DNS и повторите (или --xhttp-skip-dns-check)"
        return 1
      fi
    done
  fi

  # --- 2) путь, порт, NODE_PORT ---
  if [[ -z "$XH_PATH_SET" && "$inter" -eq 1 ]]; then
    while true; do
      prompt_user "Путь XHTTP (Enter = ${XH_PATH}): " ans
      ans="$(tr -d ' \r' <<<"$ans")"
      [[ -z "$ans" ]] && break
      [[ "$ans" == /* ]] || ans="/${ans}"
      if _xh_valid_path "$ans"; then XH_PATH="$ans"; break; fi
      warn "Путь вида /xh или /api/x (латиница, цифры, . _ ~ -)"
    done
  fi
  if [[ -z "$XH_PORT_SET" && "$inter" -eq 1 ]]; then
    while true; do
      prompt_user "Локальный порт Xray (Enter = ${XH_PORT}): " ans
      ans="$(tr -d ' \r' <<<"$ans")"
      [[ -z "$ans" ]] && break
      if is_port "$ans" && [[ "$ans" != 80 && "$ans" != 443 ]]; then XH_PORT="$ans"; break; fi
      warn "Порт 1–65535, не 80/443"
    done
  fi
  np="$(_xh_node_port)"
  if [[ -n "$np" ]]; then
    log "NODE_PORT remnanode: ${np} (не меняется; панель ↔ нода как было)"
  else
    log "NODE_PORT: /opt/remnanode/.env не найден — ничего не меняю"
  fi
  _xh_check_ports || return 1

  # --- сайт на / ---
  if [[ -z "$XH_THEME_SET" && "$inter" -eq 1 ]]; then
    local cur="${XH_THEME:-none}"
    while true; do
      prompt_user "Сайт на «/» (Enter = ${cur}; none / random / имя шаблона / 1 — список): " ans
      ans="$(tr -d ' \r' <<<"$ans")"
      if [[ -z "$ans" ]]; then XH_THEME="$cur"; break; fi
      if [[ "$ans" == 1 ]]; then _xh_pick_theme; break; fi
      if _xh_valid_theme "$ans"; then XH_THEME="$ans"; break; fi
      warn "none, random или имя шаблона (1 — список)"
    done
  fi
  [[ -n "$XH_THEME" ]] || XH_THEME="none"
  local seed="${XH_SEED:-}"
  [[ -n "$seed" ]] || seed="$(_site_random_seed)"

  echo
  log "Домен ${XH_DOMAIN} · path ${XH_PATH} → 127.0.0.1:${XH_PORT} · сайт: ${XH_THEME} · конфиг $(_xh_conf_file "$XH_DOMAIN")"
  if [[ "$inter" -eq 1 && "${DRY_RUN:-0}" -eq 0 ]]; then
    prompt_user 'Продолжить? [Y/n] ' ans
    if [[ "$ans" =~ ^[NnНн] ]]; then warn "Отменено"; return 1; fi
  fi

  if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
    printf '%b[DRY]%b nginx (nginx.org stable) + certbot; certbot --webroot -w %s -d %s --deploy-hook "systemctl reload nginx"; UFW 80/443 при необходимости\n' \
      "${C_YEL}" "${C_RESET}" "$XH_ACME_ROOT" "$XH_DOMAIN"
    echo "[DRY] $(_xh_conf_file "$XH_DOMAIN"):"
    _xh_render_conf "$XH_DOMAIN" "$XH_PATH" "$XH_PORT" full "$([[ "$XH_THEME" == none ]] && echo none || echo site)"
    _xh_print_panel_json "$XH_DOMAIN" "$XH_PATH" "$XH_PORT" 0
    if [[ -n "${xh_prev:-}" && "$xh_prev" != "$XH_DOMAIN" ]]; then
      warn "Домен сменится (${xh_prev} → ${XH_DOMAIN}). В панели на хосте смените address, sni и host на ${XH_DOMAIN}. Старый сертификат не удаляю."
    fi
    return 0
  fi

  # --- 3) пакеты ---
  _xh_install_packages || return 1

  local conf live="/etc/letsencrypt/live/${XH_DOMAIN}" conf_created=0 cert_new=0 ufw80=0 ufw443=0
  conf="$(_xh_conf_file "$XH_DOMAIN")"
  [[ -e "$conf" ]] || conf_created=1
  if [[ -e "$conf" ]] && ! grep -qs "Managed by ${SCRIPT_NAME}" "$conf"; then
    warn "${conf} уже существует (не наш) — сохраняю копию и перезаписываю"
  fi
  mkdir -p "${XH_ACME_ROOT}/.well-known/acme-challenge"

  if [[ "${XH_TAKEOVER_SITE:-0}" -eq 1 ]]; then
    _xh_takeover_decoy || return 1
  fi

  # UFW: 80 нужен для HTTP-01 (правило добавляется в user-rules, порядок scanner-block → ufw не меняется)
  if _site_ufw_active && ! _site_ufw_has_public 80; then
    ufw allow 80/tcp comment 'gorecshit-xhttp-80' >/dev/null 2>&1 && ufw80=1
    [[ "$ufw80" -eq 1 ]] && ok "UFW: открыт 80/tcp (Let's Encrypt + редирект)"
  fi

  # --- 4) сертификат ---
  if [[ ! -s "${live}/fullchain.pem" ]] || ! openssl x509 -checkend $((30 * 86400)) -noout -in "${live}/fullchain.pem" >/dev/null 2>&1; then
    if ! _xh_apply_conf "$XH_DOMAIN" "$(_xh_render_conf "$XH_DOMAIN" "$XH_PATH" "$XH_PORT" acme none)"; then
      _xh_restore_decoy
      return 1
    fi
    [[ -s "${live}/fullchain.pem" ]] || cert_new=1
    local -a xh_mail=(--register-unsafely-without-email)
    [[ -n "$XH_EMAIL" ]] && xh_mail=(--email "$XH_EMAIL")
    log "Выпуск сертификата Let's Encrypt для ${XH_DOMAIN} (HTTP-01, webroot ${XH_ACME_ROOT})…"
    certbot certonly --webroot -w "$XH_ACME_ROOT" -d "$XH_DOMAIN" --cert-name "$XH_DOMAIN" \
      --non-interactive --agree-tos "${xh_mail[@]}" --keep-until-expiring \
      --deploy-hook 'systemctl reload nginx' 2>&1 | tail -15 || true
    if [[ ! -s "${live}/fullchain.pem" ]]; then
      err "Сертификат не выпущен. Частые причины: A-запись не на этот IP, оранжевое облако Cloudflare, 80/tcp закрыт у хостера, лимит Let's Encrypt."
      err "Лог: /var/log/letsencrypt/letsencrypt.log"
      if [[ "$conf_created" -eq 1 ]]; then
        rm -f "$conf"
        if nginx -t >/dev/null 2>&1; then _xh_nginx_reload >/dev/null 2>&1 || true; fi
      fi
      if [[ "$ufw80" -eq 1 ]]; then ufw --force delete allow 80/tcp >/dev/null 2>&1 || true; fi
      _xh_restore_decoy
      return 1
    fi
    ok "Сертификат: ${live}/fullchain.pem (до $(openssl x509 -enddate -noout -in "${live}/fullchain.pem" | cut -d= -f2))"
  else
    ok "Сертификат для ${XH_DOMAIN} уже есть и действует > 30 дней — использую его"
  fi
  mkdir -p "$(dirname "$XH_HOOK")"
  backup_file "$XH_HOOK"
  printf '#!/bin/bash\n# Managed by %s %s — reload nginx after renewal (XHTTP)\nnginx -t >/dev/null 2>&1 && systemctl reload nginx\n' "$SCRIPT_NAME" "$VERSION" >"$XH_HOOK"
  chmod 755 "$XH_HOOK"
  if systemctl list-unit-files certbot.timer 2>/dev/null | grep -q certbot.timer; then
    systemctl enable --now certbot.timer >/dev/null 2>&1 || true
    ok "Автопродление: certbot.timer + deploy-hook (systemctl reload nginx)"
  elif [[ ! -f /etc/cron.d/certbot && ! -f /etc/cron.d/gorecshit-certbot ]]; then
    printf '# Managed by %s\n17 3,15 * * * root certbot renew -q\n' "$SCRIPT_NAME" >/etc/cron.d/gorecshit-certbot
    ok "Автопродление: /etc/cron.d/gorecshit-certbot + deploy-hook"
  fi

  # --- 6) сайт ---
  if ! _xh_site_deploy "$XH_DOMAIN" "$XH_THEME" "$seed"; then
    warn "Сайт не сгенерирован — на / будет 404"
    XH_THEME_DONE="none"
  fi

  # --- 5) полный конфиг ---
  if ! _xh_apply_conf "$XH_DOMAIN" "$(_xh_render_conf "$XH_DOMAIN" "$XH_PATH" "$XH_PORT" full "$XH_THEME_DONE")"; then
    _xh_site_restore_prev "$XH_DOMAIN"
    _xh_restore_decoy
    return 1
  fi
  rm -rf "/var/www/${XH_DOMAIN}.prev"

  # --- 7) UFW 443 ---
  if _site_ufw_active && ! _site_ufw_has_public 443; then
    ufw allow 443/tcp comment 'gorecshit-xhttp-443' >/dev/null 2>&1 && ufw443=1
    [[ "$ufw443" -eq 1 ]] && ok "UFW: открыт 443/tcp"
  fi

  _xh_write_state "$XH_DOMAIN" "$XH_PATH" "$XH_PORT" "$XH_THEME_DONE" "$seed" "$XH_EMAIL"
  if [[ -n "$xh_prev" && "$xh_prev" != "$XH_DOMAIN" ]]; then
    _xh_retire_old_domain "$xh_prev" "$XH_DOMAIN" || true
  fi

  # --- откат ---
  local rb
  rb="$(printf 'XH_RB_DOMAIN=%q\n' "$XH_DOMAIN")"
  if [[ "$conf_created" -eq 1 ]]; then
    rb+=$'\n'"rm -f $(printf '%q' "$conf") $(printf '%q' "$(_xh_state_file "$XH_DOMAIN")")"
    # shellcheck disable=SC2016
    rb+=$'\n''rm -rf "/var/www/${XH_RB_DOMAIN}"'
  fi
  # shellcheck disable=SC2016
  [[ "$cert_new" -eq 1 ]] && rb+=$'\n''certbot delete --cert-name "$XH_RB_DOMAIN" --non-interactive >/dev/null 2>&1 || true'
  [[ "$ufw80" -eq 1 ]] && rb+=$'\n''command -v ufw >/dev/null && ufw --force delete allow 80/tcp >/dev/null 2>&1 || true'
  [[ "$ufw443" -eq 1 ]] && rb+=$'\n''command -v ufw >/dev/null && ufw --force delete allow 443/tcp >/dev/null 2>&1 || true'
  rb+=$'\n''nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null || true'
  _rb_append_block "gorecshit-xhttp-${XH_DOMAIN}" "$rb"

  # --- самопроверка (локально, через 127.0.0.1) ---
  local c1 c2
  c1="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 4 --max-time 8 --resolve "${XH_DOMAIN}:443:127.0.0.1" "https://${XH_DOMAIN}/" 2>/dev/null || true)"
  c2="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 4 --max-time 8 --resolve "${XH_DOMAIN}:443:127.0.0.1" "https://${XH_DOMAIN}${XH_PATH}/" 2>/dev/null || true)"
  log "Самопроверка: https://${XH_DOMAIN}/ → ${c1:-нет ответа} (ожидается $([[ "$XH_THEME_DONE" == none ]] && echo 404 || echo 200)); ${XH_PATH} → ${c2:-нет ответа} (502 — Xray ещё не слушает 127.0.0.1:${XH_PORT}: добавьте inbound в профиль)"
  _xh_print_panel_json "$XH_DOMAIN" "$XH_PATH" "$XH_PORT" 1
  if [[ -n "${xh_prev:-}" && "$xh_prev" != "$XH_DOMAIN" ]]; then
    warn "Домен сменился (${xh_prev} → ${XH_DOMAIN}). В панели на хосте смените address, sni и host на ${XH_DOMAIN}."
  fi
  ok "Готово. Сменить сайт на /: gorecshit --xhttp-site   |   JSON ещё раз: gorecshit --xhttp-json"
}

_xh_select_domain() {
  # XH_DOMAIN из флага или единственного/выбранного состояния
  local -a ds=()
  local d n=0 a=""
  if [[ -n "$XH_DOMAIN" ]]; then
    XH_DOMAIN="$(_site_normalize_domain_input "$XH_DOMAIN")"
    [[ -f "$(_xh_state_file "$XH_DOMAIN")" ]] && return 0
    err "Для ${XH_DOMAIN} режим XHTTP не установлен (нет $(_xh_state_file "$XH_DOMAIN")) — сначала: gorecshit --xhttp-nginx"
    return 1
  fi
  while IFS= read -r d; do [[ -n "$d" ]] && ds+=("$d"); done < <(_xh_state_domains)
  if [[ ${#ds[@]} -eq 0 ]]; then
    err "Режим XHTTP через nginx ещё не установлен — сначала: gorecshit --xhttp-nginx (меню 13)"
    return 1
  fi
  if [[ ${#ds[@]} -eq 1 ]]; then XH_DOMAIN="${ds[0]}"; return 0; fi
  if [[ "${CLI_ASSUME_YES:-0}" -eq 1 ]] || ! _tty_usable; then
    err "Несколько доменов XHTTP — укажите: --xhttp-domain ${ds[0]}"
    return 1
  fi
  for d in "${ds[@]}"; do n=$((n + 1)); printf '  %d) %s\n' "$n" "$d"; done
  prompt_user "Домен [1-${n}]: " a
  if [[ "$a" =~ ^[0-9]+$ && "$a" -ge 1 && "$a" -le "$n" ]]; then XH_DOMAIN="${ds[$((a - 1))]}"; return 0; fi
  err "Нет такого пункта"; return 1
}

xhttp_site_switch() {
  # меняет только сайт на «/» (шаблон или 404); сертификат, путь, порт, UFW не трогает
  step "XHTTP: сменить сайт на «/»"
  if [[ "$(id -u)" -ne 0 && "${DRY_RUN:-0}" -eq 0 ]]; then err "Нужен root: sudo gorecshit --xhttp-site"; return 1; fi
  _xh_select_domain || return 1
  local sf p port cur seed
  sf="$(_xh_state_file "$XH_DOMAIN")"
  p="$(_xh_state_get "$sf" XH_PATH)"; port="$(_xh_state_get "$sf" XH_PORT)"
  cur="$(_xh_state_get "$sf" XH_THEME)"; seed="$(_xh_state_get "$sf" XH_SEED)"
  _xh_valid_path "$p" || { err "В ${sf} некорректный XH_PATH"; return 1; }
  is_port "$port" || { err "В ${sf} некорректный XH_PORT"; return 1; }
  log "Домен ${XH_DOMAIN}, сейчас на «/»: ${cur:-none}"
  if [[ -z "$XH_SITE_SWITCH" ]]; then
    if [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable; then
      _xh_pick_theme; XH_SITE_SWITCH="$XH_THEME"
    else
      err "Укажите шаблон: gorecshit --xhttp-site none|random|<шаблон>  (шаблоны: ${SITE_THEMES})"
      return 1
    fi
  fi
  # новый случайный / другой шаблон — новый сид, чтобы сайт реально сменился
  if [[ "$XH_SITE_SWITCH" == "random" || "$XH_SITE_SWITCH" != "$cur" ]]; then seed="$(_site_random_seed)"; fi
  if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
    echo "[DRY] $(_xh_conf_file "$XH_DOMAIN") → сайт ${XH_SITE_SWITCH}:"
    _xh_render_conf "$XH_DOMAIN" "$p" "$port" full "$([[ "$XH_SITE_SWITCH" == none ]] && echo none || echo site)"
    return 0
  fi
  command -v nginx >/dev/null 2>&1 || { err "nginx не установлен"; return 1; }
  if ! _xh_site_deploy "$XH_DOMAIN" "$XH_SITE_SWITCH" "$seed"; then return 1; fi
  if ! _xh_apply_conf "$XH_DOMAIN" "$(_xh_render_conf "$XH_DOMAIN" "$p" "$port" full "$XH_THEME_DONE")"; then
    _xh_site_restore_prev "$XH_DOMAIN"
    return 1
  fi
  rm -rf "/var/www/${XH_DOMAIN}.prev"
  _xh_write_state "$XH_DOMAIN" "$p" "$port" "$XH_THEME_DONE" "$seed" "$(_xh_state_get "$sf" XH_EMAIL)"
  if [[ "$XH_THEME_DONE" == none ]]; then
    ok "На https://${XH_DOMAIN}/ теперь 404 (файлы сайта оставлены в /var/www/${XH_DOMAIN})"
  else
    ok "На https://${XH_DOMAIN}/ теперь сайт «${XH_THEME_DONE}». Путь ${p} и Xray не тронуты."
  fi
}

xhttp_show_json() {
  _xh_select_domain || return 1
  local sf
  sf="$(_xh_state_file "$XH_DOMAIN")"
  _xh_print_panel_json "$XH_DOMAIN" "$(_xh_state_get "$sf" XH_PATH)" "$(_xh_state_get "$sf" XH_PORT)" 1
}

run_xhttp_nginx_only() {
  # одноразовый запуск из CLI/меню: бэкапы + rollback.sh как у сайта-маскировки
  if [[ "$(id -u)" -ne 0 && "${DRY_RUN:-0}" -eq 0 ]]; then err "Нужен root: sudo gorecshit --xhttp-nginx"; return 1; fi
  preflight
  write_rollback_script
  if ! xhttp_nginx_setup; then
    err "XHTTP через nginx не установлен — см. выше (nginx возвращается к прежнему конфигу). Откат запуска: $(rollback_hint_cmd)"
    return 1
  fi
  [[ "${DRY_RUN:-0}" -eq 1 ]] || ok "Откат: $(rollback_hint_cmd)   (или ${BACKUP_DIR}/rollback.sh)"
}

xhttp_menu() {
  local c=""
  while true; do
    echo
    printf '%b🚄 VLESS XHTTP через nginx + TLS (без CDN, как «🇹🇷 Turkey»):%b\n' "${C_BOLD}" "${C_RESET}"
    echo "  1) 🛠  Установить / перенастроить (домен, сертификат, nginx, JSON для панели)"
    echo "  2) 🌐 Сменить сайт на «/» (шаблон или 404), остальное не трогать"
    echo "  3) 📋 Показать JSON для панели ещё раз"
    echo "  0) ← Назад"
    prompt_user 'Пункт [0-3]: ' c
    case "$c" in
      1) run_xhttp_nginx_only || true ;;
      2) XH_SITE_SWITCH=""; xhttp_site_switch || true ;;
      3) xhttp_show_json || true ;;
      0|q|Q|"") return 0 ;;
      *) warn "Неизвестный пункт: $c" ;;
    esac
  done
}

interactive_menu() {
  local choice=""
  while true; do
    echo
    print_menu_status_line
    menu_sep
    printf '%b📋 Меню:%b\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b1)%b 🚀 Установить защиту (всё)\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b2)%b 🧩 Выборочная установка\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b3)%b 🔄 Обновить списки сканеров\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b4)%b 📊 Показать статус\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b5)%b 🔍 Проверка DPI/блокировок\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b6)%b ↩️  Откат\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b7)%b ⬆️  Обновить gorecshit (GitHub)\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b8)%b 🛡️  Проверка на блокировку и палевность ноды\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b9)%b 🕵️  Скрыть отпечатки сервера\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b10)%b 🌐 Сайт-маскировка (поддомен + сертификат + сайт для REALITY на 127.0.0.1:9443, 12 шаблонов)\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b11)%b 🧭 Защита от обнаружения: SNI-соседи, новости сайта, «обычный сайт», xhttp/Hysteria2, тест 16 КБ, самопроверка, подписка, нагрузка, ловушка, канарейка, запасная нода, ускорение (BBR, nginx)\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b12)%b ⚡ Тест скорости интернета на сервере\n' "${C_BOLD}" "${C_RESET}"
    printf '  %b13)%b 🚄 VLESS XHTTP через nginx + TLS (без CDN, как «🇹🇷 Turkey»)\n' "${C_BOLD}" "${C_RESET}"
    menu_sep
    printf '  %b0)%b 🚪 Выход\n' "${C_BOLD}" "${C_RESET}"
    printf '%bCLI: gorecshit [--status|--update|--audit|--speedtest|--xhttp-nginx|--stealth|--site-domain D|--yes|--modules …]%b\n' "${C_GREY}" "${C_RESET}"
    if [[ -w /dev/tty ]]; then
      printf '%bВыберите пункт [0-13]:%b ' "${C_BOLD}" "${C_RESET}" > /dev/tty
    else
      printf '%bВыберите пункт [0-13]:%b ' "${C_BOLD}" "${C_RESET}"
    fi
    read_user_input choice
    case "$choice" in
      1)
        apply_modules_csv "all"
        prompt_panel_ip
        FROM_MENU=1
        ASSUME_YES=1   # skip "Продолжить?"; does NOT imply CLI --yes
        return 0
        ;;
      2)
        interactive_select_modules
        prompt_panel_ip
        FROM_MENU=1
        ASSUME_YES=1
        return 0
        ;;
      3)
        DO_REFRESH_LISTS_ONLY=1
        return 0
        ;;
      4)
        show_status_summary
        ;;
      5)
        run_dpi_check
        ;;
      6)
        DO_ROLLBACK=1
        return 0
        ;;
      7)
        self_update_from_github
        # re-exec NEW script into menu (fresh VERSION / status line)
        if [[ -x /usr/local/sbin/gorecshit ]]; then
          exec /usr/local/sbin/gorecshit
        elif command -v gorecshit >/dev/null 2>&1; then
          exec gorecshit
        fi
        warn "Обновление записано, но re-exec не удался — перезапустите: gorecshit"
        ;;
      8)
        run_node_audit
        ;;
      9)
        DO_FINGERPRINT_ONLY=1
        return 0
        ;;
      10)
        DO_SITE_ONLY=1
        _site_menu_choose_theme
        return 0
        ;;
      11)
        anti_detect_menu
        ;;
      12)
        if _tty_usable; then
          local stans=""
          prompt_user 'Режим теста скорости: [Enter] быстрый / [f] полный: ' stans
          if [[ "$stans" =~ ^[FfПп] ]]; then SPEEDTEST_MODE="full"; else SPEEDTEST_MODE="quick"; fi
        fi
        run_speedtest
        ;;
      13)
        xhttp_menu
        ;;
      0|q|Q)
        exit 0
        ;;
      *)
        warn "Неизвестный пункт: $choice"
        ;;
    esac
  done
}

interactive_select_modules() {
  local selected=""
  echo "Модули (введите номера через запятую, Enter = все):"
  echo "  1 ufw  2 blocklist  3 hide_ports  4 anti_probe  5 ssh"
  echo "  6 stealth  7 fail2ban  8 sysctl  9 hostname  10 docker"
  echo "  11 egress_guard (исходящий SMTP)  12 decoy_web (:80 → https, опц.)"
  echo "  13 site (поддомен + сертификат + сайт для REALITY, нужен домен)"
  echo "  (или: minimum — UFW+SSH+fail2ban+blocklist+BBR)"
  local ans
  prompt_user 'Номера: ' ans
  if [[ -z "$ans" ]]; then
    selected="all"
  elif [[ "$ans" == "minimum" || "$ans" == "min" ]]; then
    selected="minimum"
  else
    local map=( "" ufw blocklist hide_ports anti_probe ssh stealth fail2ban sysctl hostname docker egress_guard decoy_web site )
    local n parts=()
    local IFS=,
    for n in $ans; do
      n="$(echo "$n" | tr -d ' ')"
      [[ "$n" =~ ^[0-9]+$ && "$n" -ge 1 && "$n" -le 13 ]] && parts+=("${map[$n]}")
    done
    local IFS=,
    selected="${parts[*]}"
  fi
  apply_modules_csv "${selected:-all}"
  log "Выбраны модули: ufw=$DO_UFW blocklist=$DO_BLOCKLIST hide=$DO_HIDE_PORTS probe=$DO_ANTI_PROBE ssh=$DO_SSH stealth=$DO_STEALTH f2b=$DO_FAIL2BAN sysctl=$DO_SYSCTL host=$DO_HOSTNAME docker=$DO_DOCKER_JOURNAL egress=$DO_EGRESS_GUARD decoy=$DO_DECOY_WEB site=$DO_SITE"
}

preflight() {
  step "Preflight"
  if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
    err "Запускайте от root"; exit 1
  fi
  detect_ssh_client
  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    # Save script VERSION — /etc/os-release defines VERSION= and would clobber it
    local _gs_ver="$VERSION"
    . /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_VERSION="${VERSION_ID:-unknown}"
    VERSION="$_gs_ver"
  else
    OS_ID="unknown"; OS_VERSION="unknown"
  fi
  case "$OS_ID" in
    debian|ubuntu) ok "OS: ${OS_ID} ${OS_VERSION}" ;;
    *) warn "Непроверенная ОС: ${OS_ID} ${OS_VERSION} (цель: Debian 11+/Ubuntu 20.04+)" ;;
  esac
  if [[ -n "$SSH_CLIENT_IP" ]]; then
    ok "SSH client IP (anti-lockout): ${SSH_CLIENT_IP}"
  else
    warn "SSH_CLIENT не задан; опираемся на --allow-ssh-from и IP панели"
  fi
  if [[ -n "$PANEL_IP" ]] && ! is_ipv4 "$PANEL_IP"; then
    err "Некорректный --panel-ip: $PANEL_IP"; exit 2
  fi
  if [[ "$DRY_RUN" -eq 0 ]]; then
    mkdir -p "$BACKUP_DIR" "$MARKER_DIR"
    ok "Бэкапы: $BACKUP_DIR"
  fi
}

# --- client port detection (inbounds over ephemeral ss noise) ---
EPHEMERAL_LO=32768
EPHEMERAL_HI=60999

load_ephemeral_port_range() {
  EPHEMERAL_LO=32768
  EPHEMERAL_HI=60999
  if [[ -r /proc/sys/net/ipv4/ip_local_port_range ]]; then
    read -r EPHEMERAL_LO EPHEMERAL_HI < /proc/sys/net/ipv4/ip_local_port_range || true
  fi
  [[ "$EPHEMERAL_LO" =~ ^[0-9]+$ ]] || EPHEMERAL_LO=32768
  [[ "$EPHEMERAL_HI" =~ ^[0-9]+$ ]] || EPHEMERAL_HI=60999
}

is_ephemeral_port() {
  local p="$1"
  [[ "$p" =~ ^[0-9]+$ ]] || return 1
  (( p >= EPHEMERAL_LO && p <= EPHEMERAL_HI ))
}

is_excluded_service_port() {
  local p="$1" node="${2:-}"
  case "$p" in
    22|53|68|323|2222|3000|4430|62789) return 0 ;;
  esac
  [[ -n "$node" && "$p" == "$node" ]] && return 0
  [[ -n "${SSH_PORT_NEW:-}" && "$p" == "$SSH_PORT_NEW" ]] && return 0
  return 1
}

parse_inbound_ports_from_json() {
  # JSON on stdin -> lines "tcp PORT" / "udp PORT"
  python3 -c '
import json, sys, re

def add_port(bucket, p):
    if p is None or isinstance(p, bool):
        return
    if isinstance(p, int):
        if 1 <= p <= 65535:
            bucket.append(p)
        return
    s = str(p).strip()
    if not s:
        return
    for part in re.split(r"[,\s]+", s):
        if not part:
            continue
        if "-" in part and not part.startswith("-"):
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                lo, hi = int(a), int(b)
                if 0 < lo <= hi <= 65535 and hi - lo <= 64:
                    bucket.extend(range(lo, hi + 1))
            continue
        if part.isdigit():
            x = int(part)
            if 1 <= x <= 65535:
                bucket.append(x)

def network_of(ib):
    ss = ib.get("streamSettings") or ib.get("stream_settings") or {}
    return (ss.get("network") or ib.get("network") or "").lower()

def proto_family(ib):
    p = (ib.get("protocol") or ib.get("type") or "").lower()
    net = network_of(ib)
    if p in ("hysteria", "hysteria2", "hy2", "tuic", "wireguard"):
        return "udp"
    if p in ("shadowsocks", "dokodemo-door"):
        return "both"
    if p in ("vless", "vmess", "trojan", "http", "socks"):
        if net in ("quic", "kcp"):
            return "udp"
        return "tcp"
    if net in ("quic", "http3", "kcp"):
        return "udp"
    return "tcp"

raw = sys.stdin.read()
if not raw.strip():
    raise SystemExit(0)
try:
    cfg = json.loads(raw)
except Exception:
    raise SystemExit(0)
if not isinstance(cfg, dict):
    raise SystemExit(0)
inbounds = cfg.get("inbounds") or cfg.get("inbound") or []
if isinstance(inbounds, dict):
    inbounds = list(inbounds.values())
if not isinstance(inbounds, list):
    raise SystemExit(0)
seen = set()
for ib in inbounds:
    if not isinstance(ib, dict):
        continue
    tag = str(ib.get("tag") or "").lower()
    if tag in ("api", "metrics", "stats"):
        continue
    fam = proto_family(ib)
    ports = []
    add_port(ports, ib.get("port"))
    add_port(ports, ib.get("listen_port"))
    for pr in ports:
        for f in (("tcp", "udp") if fam == "both" else (fam,)):
            key = (f, pr)
            if key in seen:
                continue
            seen.add(key)
            print("%s %s" % (f, pr))
' 2>/dev/null || true
}

_find_remnanode_container() {
  # Print best-effort running container name/id for Remnawave node (read-only).
  command -v docker >/dev/null 2>&1 || return 1
  local line id image names
  # Prefer image remnawave/node, then name remnanode / *node*
  while IFS=$'\t' read -r id image names; do
    [[ -n "$image" ]] || continue
    if printf '%s' "$image" | grep -qiE 'remnawave/node|remnanode'; then
      printf '%s\n' "${names%%,*}"
      return 0
    fi
  done < <(docker ps --format '{{.ID}}\t{{.Image}}\t{{.Names}}' 2>/dev/null || true)
  while IFS=$'\t' read -r id image names; do
    [[ -n "$names" ]] || continue
    if printf '%s' "$names" | grep -qiE 'remnanode|remnawave'; then
      printf '%s\n' "${names%%,*}"
      return 0
    fi
  done < <(docker ps --format '{{.ID}}\t{{.Image}}\t{{.Names}}' 2>/dev/null || true)
  while IFS=$'\t' read -r id image names; do
    [[ -n "$names" ]] || continue
    if printf '%s' "$names" | grep -qiE '(^|[-_])node($|[-_,])' \
      && ! printf '%s' "$names" | grep -qiE 'watchtower|portainer|nginx|caddy|postgres|redis|mariadb'; then
      printf '%s\n' "${names%%,*}"
      return 0
    fi
    if printf '%s' "$image" | grep -qiE 'remnawave'; then
      printf '%s\n' "${names%%,*}"
      return 0
    fi
  done < <(docker ps --format '{{.ID}}\t{{.Image}}\t{{.Names}}' 2>/dev/null || true)
  return 1
}

_xray_json_looks_valid() {
  local s="$1"
  [[ -n "$s" ]] || return 1
  printf '%s' "$s" | grep -q '"inbounds"' || return 1
  # reject tiny stubs
  [[ ${#s} -gt 40 ]] || return 1
  return 0
}

_read_config_via_proc_cmdline() {
  # Find xray/rw-core pid, parse -config / --config=, read file (host or /proc/pid/root).
  local pid cmdline arg next="" cfg="" cand
  for pid in $(pgrep -f 'xray|rw-core' 2>/dev/null || true); do
    [[ -r "/proc/$pid/cmdline" ]] || continue
    cmdline="$(tr '\0' '\n' <"/proc/$pid/cmdline" 2>/dev/null || true)"
    next=""
    while IFS= read -r arg; do
      if [[ -n "$next" ]]; then
        cfg="$arg"
        next=""
        break
      fi
      case "$arg" in
        -config|--config)
          next=1
          ;;
        -config=*|--config=*)
          cfg="${arg#*=}"
          break
          ;;
      esac
    done <<<"$cmdline"
    [[ -n "$cfg" ]] || continue
    case "$cfg" in
      stdin:|stdin|/dev/stdin|-|"" )
        # signal stdin-config via special return text on fd3? use global
        AUDIT_XRAY_STDIN_CONFIG=1
        AUDIT_XRAY_PID="$pid"
        continue
        ;;
    esac
    for cand in "$cfg" "/proc/$pid/root$cfg" "/proc/$pid/root/${cfg#/}"; do
      if [[ -f "$cand" ]] && grep -q '"inbounds"' "$cand" 2>/dev/null; then
        cat "$cand"
        return 0
      fi
    done
  done
  return 1
}

_try_xray_api_inbounds_json() {
  # Best-effort: docker exec xray api / curl local API. Prints JSON with inbounds or fails.
  local cname="${1:-}" pid="${2:-}" 
  local api_addr="" envline out cmd bin
  # Discover API listen from env / cmdline
  if [[ -n "$cname" ]]; then
    envline="$(docker exec "$cname" sh -c 'printenv | grep -iE "XRAY_API|API_PORT|XRAY_API_PORT|API_HOST" 2>/dev/null' 2>/dev/null || true)"
    if printf '%s' "$envline" | grep -qoE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+'; then
      api_addr="$(printf '%s' "$envline" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+' | head -1)"
    elif printf '%s' "$envline" | grep -qoE '(^|[^0-9])([1-9][0-9]{3,4})([^0-9]|$)'; then
      api_addr="127.0.0.1:$(printf '%s' "$envline" | grep -oE '[1-9][0-9]{3,4}' | head -1)"
    fi
    # cmdline inside container
    if [[ -z "$api_addr" ]]; then
      local cm
      cm="$(docker exec "$cname" sh -c 'tr "\0" " " < /proc/1/cmdline 2>/dev/null; for p in /proc/[0-9]*; do tr "\0" " " < $p/cmdline 2>/dev/null; echo; done | grep -iE "xray|rw-core" | head -3' 2>/dev/null || true)"
      if printf '%s' "$cm" | grep -qoE '([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:)?[1-9][0-9]{3,4}'; then
        # look specifically for api flag patterns
        api_addr="$(printf '%s' "$cm" | grep -oE '\-api[= ][^ ]+' | head -1 | sed -E 's/^-api[= ]//')"
      fi
    fi
    # common remnawave/xray local API ports
    local try_addr
    for try_addr in ${api_addr:+$api_addr} 127.0.0.1:8080 127.0.0.1:10085 127.0.0.1:11111 127.0.0.1:62789; do
      [[ -n "$try_addr" ]] || continue
      for bin in xray /usr/local/bin/xray /usr/bin/xray rw-core; do
        out="$(docker exec "$cname" sh -c "command -v $bin >/dev/null 2>&1 && $bin api lsi --server=$try_addr 2>/dev/null" 2>/dev/null || true)"
        if _xray_json_looks_valid "$out"; then
          printf '%s\n' "$out"
          return 0
        fi
        out="$(docker exec "$cname" sh -c "command -v $bin >/dev/null 2>&1 && $bin api inbound --server=$try_addr 2>/dev/null" 2>/dev/null || true)"
        if _xray_json_looks_valid "$out"; then
          printf '%s\n' "$out"
          return 0
        fi
        out="$(docker exec "$cname" sh -c "command -v $bin >/dev/null 2>&1 && $bin api adi --server=$try_addr 2>/dev/null" 2>/dev/null || true)"
        # adi may not be full config; skip unless inbounds present
        if _xray_json_looks_valid "$out"; then
          printf '%s\n' "$out"
          return 0
        fi
      done
    done
    # dump running config if binary supports it
    out="$(docker exec "$cname" sh -c 'command -v xray >/dev/null && xray run -test -c /dev/null 2>/dev/null; ls /tmp /run /var/tmp 2>/dev/null | head' 2>/dev/null || true)"
  fi
  if [[ -n "$pid" && -r "/proc/$pid/cmdline" ]]; then
    :
  fi
  return 1
}

collect_xray_config_json() {
  local cjson="" cand cname f pid
  AUDIT_XRAY_STDIN_CONFIG="${AUDIT_XRAY_STDIN_CONFIG:-0}"
  AUDIT_XRAY_PID="${AUDIT_XRAY_PID:-}"

  if command -v docker >/dev/null 2>&1; then
    cname="$(_find_remnanode_container || true)"
    if [[ -z "$cname" ]]; then
      cname="$(docker ps --format '{{.Names}}' 2>/dev/null | grep -iE 'remnanode' | head -1 || true)"
    fi
    if [[ -n "$cname" ]]; then
      for cand in \
        /var/lib/remnanode/xray/config.json \
        /var/lib/remnanode/config.json \
        /etc/xray/config.json \
        /usr/local/etc/xray/config.json \
        /tmp/xray/config.json \
        /tmp/config.json \
        /run/xray/config.json \
        /opt/xray/config.json \
        /app/config.json \
        /app/xray/config.json; do
        cjson="$(docker exec "$cname" sh -c "test -f '$cand' && cat '$cand'" 2>/dev/null || true)"
        if _xray_json_looks_valid "$cjson"; then
          printf '%s\n' "$cjson"
          return 0
        fi
      done
      # limited-depth find for any json with inbounds
      cand="$(docker exec "$cname" sh -c 'find /var/lib /etc /tmp /run /opt /app /usr/local/etc -maxdepth 4 -type f \( -name "config.json" -o -name "*.json" \) 2>/dev/null | head -40' 2>/dev/null || true)"
      while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        cjson="$(docker exec "$cname" sh -c "grep -l '\"inbounds\"' '$f' >/dev/null 2>&1 && cat '$f'" 2>/dev/null || true)"
        if _xray_json_looks_valid "$cjson"; then
          printf '%s\n' "$cjson"
          return 0
        fi
      done <<<"$cand"
      # xray API inside container (stdin-config case)
      cjson="$(_try_xray_api_inbounds_json "$cname" || true)"
      if _xray_json_looks_valid "$cjson"; then
        printf '%s\n' "$cjson"
        return 0
      fi
    fi
  fi

  for cand in \
    /var/lib/remnanode/xray/config.json \
    /var/lib/remnanode/config.json \
    /usr/local/etc/xray/config.json \
    /etc/xray/config.json \
    /tmp/xray/config.json \
    /run/xray/config.json; do
    if [[ -f "$cand" ]] && grep -q '"inbounds"' "$cand" 2>/dev/null; then
      cat "$cand"
      return 0
    fi
  done

  # /proc cmdline -config
  if cjson="$(_read_config_via_proc_cmdline)"; then
    if _xray_json_looks_valid "$cjson"; then
      printf '%s\n' "$cjson"
      return 0
    fi
  fi

  pid="$(pgrep -n rw-core 2>/dev/null || pgrep -n xray 2>/dev/null || true)"
  if [[ -n "$pid" && -d "/proc/$pid/root" ]]; then
    for cand in \
      "/proc/$pid/root/var/lib/remnanode/xray/config.json" \
      "/proc/$pid/root/var/lib/remnanode/config.json" \
      "/proc/$pid/root/etc/xray/config.json" \
      "/proc/$pid/root/usr/local/etc/xray/config.json" \
      "/proc/$pid/root/tmp/xray/config.json" \
      "/proc/$pid/root/run/xray/config.json"; do
      if [[ -f "$cand" ]] && grep -q '"inbounds"' "$cand" 2>/dev/null; then
        cat "$cand"
        return 0
      fi
    done
    # limited find under proc root
    while IFS= read -r f; do
      [[ -n "$f" ]] || continue
      if grep -q '"inbounds"' "$f" 2>/dev/null; then
        cat "$f"
        return 0
      fi
    done < <(find "/proc/$pid/root/var/lib" "/proc/$pid/root/etc" "/proc/$pid/root/tmp" "/proc/$pid/root/run" -maxdepth 4 -type f -name '*.json' 2>/dev/null | head -40 || true)
  fi

  # last: API without known container (host xray)
  if [[ "${AUDIT_XRAY_STDIN_CONFIG:-0}" -eq 1 ]]; then
    cname="$(_find_remnanode_container || true)"
    cjson="$(_try_xray_api_inbounds_json "${cname:-}" "${AUDIT_XRAY_PID:-}" || true)"
    if _xray_json_looks_valid "$cjson"; then
      printf '%s\n' "$cjson"
      return 0
    fi
  fi
  return 1
}

detect_ports_from_inbounds_config() {
  local json line fam port found=0
  json="$(collect_xray_config_json || true)"
  [[ -n "$json" ]] || return 1
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    fam="${line%% *}"
    port="${line##* }"
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    if is_excluded_service_port "$port" "${DETECTED_NODE_PORT:-}"; then
      continue
    fi
    if [[ "$fam" == "tcp" ]]; then
      DETECTED_CLIENT_PORTS+=("$port"); found=1
    elif [[ "$fam" == "udp" ]]; then
      DETECTED_CLIENT_UDP_PORTS+=("$port"); found=1
    fi
  done < <(printf '%s\n' "$json" | parse_inbound_ports_from_json)
  [[ "$found" -eq 1 ]]
}

detect_ports_from_ss_filtered() {
  local line addr port proc node_ex="${1:-3000}" have_cfg_udp="${2:-0}"
  command -v ss >/dev/null 2>&1 || return 0
  while IFS= read -r line; do
    addr="$(ss_local_addr "$line")"
    port="${addr##*:}"; port="${port%%]*}"
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    is_excluded_service_port "$port" "$node_ex" && continue
    ss_is_loopback_addr "$addr" && continue
    is_ephemeral_port "$port" && continue
    proc=""
    if [[ "$line" == *'users:(('* ]]; then
      proc="$(sed -n 's/.*users:(("\([^"]*\).*/\1/p' <<<"$line" | head -1 || true)"
    fi
    case "$proc" in
      xray|rw-core|remnanode|rw-node|Xray|sing-box|singbox|hysteria|hysteria2|hy2)
        DETECTED_CLIENT_PORTS+=("$port") ;;
    esac
  done < <(ss -lntp 2>/dev/null | awk 'NR>1' || true)

  [[ "$have_cfg_udp" -eq 1 ]] && return 0
  while IFS= read -r line; do
    addr="$(ss_local_addr "$line")"
    port="${addr##*:}"; port="${port%%]*}"
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    is_excluded_service_port "$port" "$node_ex" && continue
    ss_is_loopback_addr "$addr" && continue
    is_ephemeral_port "$port" && continue
    proc=""
    if [[ "$line" == *'users:(('* ]]; then
      proc="$(sed -n 's/.*users:(("\([^"]*\).*/\1/p' <<<"$line" | head -1 || true)"
    fi
    case "$proc" in
      xray|rw-core|remnanode|rw-node|Xray|sing-box|singbox|hysteria|hysteria2|hy2)
        DETECTED_CLIENT_UDP_PORTS+=("$port") ;;
    esac
  done < <(ss -lnup 2>/dev/null | awk 'NR>1' || true)
}


detect_remnanode() {
  step "Detect remnanode / listeners"
  DETECTED_NODE_PORT=""
  DETECTED_CLIENT_PORTS=()
  DETECTED_CLIENT_UDP_PORTS=()

  if [[ -f /opt/remnanode/.env ]]; then
    set +e
    local np
    np="$(grep -E '^(NODE_PORT|APP_PORT)=' /opt/remnanode/.env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\"\r' || true)"
    set -e
    if [[ "$np" =~ ^[0-9]+$ ]]; then
      DETECTED_NODE_PORT="$np"
      ok "Found /opt/remnanode/.env port=${DETECTED_NODE_PORT}"
    else
      warn "/opt/remnanode/.env present but NODE_PORT/APP_PORT not found"
    fi
  else
    warn "/opt/remnanode not found — will use --node-port or default 3000"
  fi

  CADDY_PRESENT=0
  NGINX_PRESENT=0
  if command -v caddy >/dev/null 2>&1 || [[ -d /etc/caddy ]]; then
    CADDY_PRESENT=1
  elif command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qi caddy; then
    CADDY_PRESENT=1
  fi
  if command -v nginx >/dev/null 2>&1 || [[ -d /etc/nginx ]]; then
    NGINX_PRESENT=1
  elif command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qiE 'nginx|remnawave-nginx'; then
    NGINX_PRESENT=1
  fi
  [[ "$CADDY_PRESENT" -eq 1 ]] && ok "Caddy detected"
  [[ "$NGINX_PRESENT" -eq 1 ]] && ok "nginx detected"

  if [[ -z "$DETECTED_NODE_PORT" ]]; then
    local alt np2
    for alt in /opt/remnanode-*/.env; do
      [[ -f "$alt" ]] || continue
      np2="$(grep -E '^(NODE_PORT|APP_PORT)=' "$alt" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\"\r' || true)"
      if [[ "$np2" =~ ^[0-9]+$ ]]; then
        DETECTED_NODE_PORT="$np2"
        ok "Found $alt port=${DETECTED_NODE_PORT}"
        break
      fi
    done
  fi

  local exclude_port="${DETECTED_NODE_PORT:-3000}"
  load_ephemeral_port_range
  log "Эфемерный диапазон: ${EPHEMERAL_LO}-${EPHEMERAL_HI} (исключаем из auto-detect)"

  local cfg_ok=0 have_cfg_udp=0
  DETECTED_CLIENT_PORTS=()
  DETECTED_CLIENT_UDP_PORTS=()
  if detect_ports_from_inbounds_config; then
    cfg_ok=1
    if [[ ${#DETECTED_CLIENT_UDP_PORTS[@]} -gt 0 ]]; then
      have_cfg_udp=1
    fi
    ok "Порты из xray inbounds: tcp=[${DETECTED_CLIENT_PORTS[*]:-}] udp=[${DETECTED_CLIENT_UDP_PORTS[*]:-}]"
  else
    log "Конфиг inbounds недоступен — fallback ss (без ephemeral ${EPHEMERAL_LO}-${EPHEMERAL_HI})"
  fi

  detect_ports_from_ss_filtered "$exclude_port" "$have_cfg_udp"

  if [[ ${#DETECTED_CLIENT_PORTS[@]} -gt 0 ]]; then
    mapfile -t DETECTED_CLIENT_PORTS < <(printf '%s\n' "${DETECTED_CLIENT_PORTS[@]}" | sort -n -u)
  fi
  if [[ ${#DETECTED_CLIENT_UDP_PORTS[@]} -gt 0 ]]; then
    mapfile -t DETECTED_CLIENT_UDP_PORTS < <(printf '%s\n' "${DETECTED_CLIENT_UDP_PORTS[@]}" | sort -n -u)
  fi

  if [[ "$NODE_PORT" == "auto" ]]; then
    NODE_PORT="${DETECTED_NODE_PORT:-3000}"
  fi
  if [[ "$CLIENT_PORTS" == "auto" ]]; then
    if [[ "$MODE" == "cdn" || "$CADDY_PRESENT" -eq 1 ]]; then
      CLIENT_PORTS="80,443"
    elif [[ ${#DETECTED_CLIENT_PORTS[@]} -gt 0 ]]; then
      local IFS=,
      CLIENT_PORTS="${DETECTED_CLIENT_PORTS[*]}"
      IFS=$' \t\n'
    else
      CLIENT_PORTS=""
      warn "Клиентские TCP-слушатели не найдены; укажите --client-ports (порты НЕ хардкодятся)"
    fi
  fi
  if [[ "$CLIENT_UDP_PORTS" == "auto" ]]; then
    if [[ ${#DETECTED_CLIENT_UDP_PORTS[@]} -gt 0 ]]; then
      local IFS=,
      CLIENT_UDP_PORTS="${DETECTED_CLIENT_UDP_PORTS[*]}"
      IFS=$' \t\n'
    else
      CLIENT_UDP_PORTS=""
    fi
  fi

  ok "NODE_PORT=${NODE_PORT}"
  ok "CLIENT_PORTS(tcp)=${CLIENT_PORTS:-<none>}"
  ok "CLIENT_UDP_PORTS=${CLIENT_UDP_PORTS:-<none>}"
  ok "MODE=${MODE} ephemeral_excluded=${EPHEMERAL_LO}-${EPHEMERAL_HI}"
}


do_rollback() {
  step "Rollback / uninstall"
  local latest
  if [[ ! -d "$BACKUP_ROOT" ]]; then
    err "Нет бэкапов в $BACKUP_ROOT"; exit 1
  fi
  latest="$(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d | sort | tail -1)"
  if [[ -z "$latest" ]]; then
    err "Каталоги бэкапов не найдены"; exit 1
  fi
  log "Используем бэкап: $latest"
  # v2.9.0: профиль «обычный сайт» и таймеры убираем всегда (RST-правило не должно пережить откат UFW)
  if [[ "$DRY_RUN" -eq 0 ]]; then
    _web_profile_strip 2>/dev/null || true
    _gs_all_timers_off
    if [[ -f "$SITE_NGINX_CONF" ]] && grep -q 'gs_trap' "$SITE_NGINX_CONF" 2>/dev/null; then
      sed -i -E 's#^([[:space:]]*)access_log [^;]* gs_trap;#\1access_log off;#' "$SITE_NGINX_CONF"
      rm -f "$GS_TRAP_FMT_CONF" /etc/logrotate.d/gorecshit-trap
      nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null || true
    fi
  fi
  if [[ -x "$latest/rollback.sh" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '%b[DRY]%b run %s\n' "${C_YEL}" "${C_RESET}" "$latest/rollback.sh"
      exit 0
    fi
    bash "$latest/rollback.sh"
    ok "Rollback script finished"
    exit 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b restore files from %s\n' "${C_YEL}" "${C_RESET}" "$latest"
    find "$latest" -type f | sed "s|^${latest}||" | head -50
    exit 0
  fi
  while IFS= read -r -d '' f; do
    local rel="${f#"$latest"}"
    mkdir -p "$(dirname "$rel")"
    cp -a "$f" "$rel"
    log "Restored $rel"
  done < <(find "$latest" -type f ! -name 'rollback.sh' ! -name 'MANIFEST.txt' -print0)
  systemctl daemon-reload 2>/dev/null || true
  sshd_restart_after_restore
  systemctl restart fail2ban 2>/dev/null || true
  if command -v ufw >/dev/null; then ufw --force reload 2>/dev/null || true; fi
  ok "Rollback complete from $latest"
  exit 0
}

write_rollback_script() {
  if [[ "$DRY_RUN" -eq 1 ]]; then return 0; fi
  local rb="${BACKUP_DIR}/rollback.sh"
  cat >"$rb" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
BACKUP_DIR="${BACKUP_DIR}"
echo "Restoring from \$BACKUP_DIR ..."
while IFS= read -r -d '' f; do
  rel="\${f#\$BACKUP_DIR}"
  if [[ "\$rel" == "/rollback.sh" || "\$rel" == "/MANIFEST.txt" ]]; then continue; fi
  mkdir -p "\$(dirname "\$rel")"
  cp -a "\$f" "\$rel"
  echo "restored \$rel"
done < <(find "\$BACKUP_DIR" -type f -print0)
systemctl daemon-reload 2>/dev/null || true
# sshd -t needs /run/sshd (absent with Ubuntu ssh.socket until sshd runs)
install -d -m 0755 -o root -g root /run/sshd 2>/dev/null || mkdir -p /run/sshd 2>/dev/null || true
if sshd -t; then
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl restart ssh.socket 2>/dev/null || systemctl start ssh.socket 2>/dev/null || true
    if systemctl is-active --quiet ssh.service 2>/dev/null; then systemctl reload ssh.service 2>/dev/null || true; fi
  else
    systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
  fi
else
  echo "WARN: sshd -t failed after restore; ssh NOT restarted (running sshd keeps working)"
fi
systemctl restart fail2ban 2>/dev/null || true
systemctl restart scanner-block.service 2>/dev/null || true
if command -v ufw >/dev/null; then ufw --force reload || true; fi
sysctl --system >/dev/null 2>&1 || true
echo "Rollback done."
EOF
  chmod 755 "$rb"
  {
    echo "panel_ip=${PANEL_IP}"
    echo "node_port=${NODE_PORT}"
    echo "client_ports=${CLIENT_PORTS}"
    echo "client_udp_ports=${CLIENT_UDP_PORTS}"
    echo "version=${VERSION}"
    echo "ts=${TS}"
  } >"${BACKUP_DIR}/MANIFEST.txt"
}


# True only for a real unattended-upgrade job.
# Ubuntu keeps unattended-upgrade-shutdown running forever; both truncate to
# comm "unattended-upgr" (15 chars), so pgrep -x unattended-upgr is a false positive.
_apt_real_unattended_running() {
  local pid cmd
  for pid in $(pgrep -f 'unattended-upgrade' 2>/dev/null || true); do
    [[ -r "/proc/${pid}/cmdline" ]] || continue
    cmd="$(tr '\0' ' ' <"/proc/${pid}/cmdline" 2>/dev/null || true)"
    case "$cmd" in
      *unattended-upgrade-shutdown*) continue ;;
      */usr/bin/unattended-upgrade*) return 0 ;;
    esac
  done
  return 1
}

_apt_lock_holders_reason() {
  # Prefer lock-file holders (fuser/lsof) over process-name matching.
  local locks=(
    /var/lib/dpkg/lock-frontend
    /var/lib/dpkg/lock
    /var/lib/apt/lists/lock
    /var/cache/apt/archives/lock
  )
  local lk
  for lk in "${locks[@]}"; do
    [[ -e "$lk" ]] || continue
    if command -v fuser >/dev/null 2>&1; then
      if fuser "$lk" >/dev/null 2>&1; then
        printf 'lock %s' "$lk"
        return 0
      fi
    elif command -v lsof >/dev/null 2>&1; then
      if lsof "$lk" >/dev/null 2>&1; then
        printf 'lock %s' "$lk"
        return 0
      fi
    fi
  done
  if [[ "$(id -u 2>/dev/null || echo 1)" -eq 0 ]] \
      && [[ -e /var/lib/dpkg/lock-frontend ]] && command -v flock >/dev/null 2>&1; then
    # Root-only flock probe (non-root gets EACCES → false busy)
    if ! flock -n /var/lib/dpkg/lock-frontend -c true 2>/dev/null; then
      printf 'flock /var/lib/dpkg/lock-frontend'
      return 0
    fi
  fi
  if pgrep -x apt-get >/dev/null 2>&1 \
    || pgrep -x apt >/dev/null 2>&1 \
    || pgrep -x dpkg >/dev/null 2>&1; then
    printf 'процесс apt/dpkg'
    return 0
  fi
  if _apt_real_unattended_running; then
    printf 'процесс unattended-upgrades'
    return 0
  fi
  return 1
}

wait_for_apt_locks() {
  # Wait until dpkg/apt locks are free. Ignores idle unattended-upgrade-shutdown.
  local timeout="${1:-600}" elapsed=0 next_msg=0
  local reason=""
  while (( elapsed < timeout )); do
    if reason="$(_apt_lock_holders_reason)"; then
      :
    else
      if (( elapsed > 0 )); then
        ok "apt/dpkg свободен (ждали ${elapsed}с)"
      fi
      return 0
    fi
    if (( elapsed >= next_msg )); then
      log "Ожидание apt/dpkg (${reason}; ${elapsed}/${timeout}с) — часто unattended-upgrades на свежей Ubuntu…"
      next_msg=$((elapsed + 15))
    fi
    sleep 5
    elapsed=$((elapsed + 5))
  done
  warn "Таймаут ${timeout}с ожидания apt/dpkg (${reason:-busy}) — пробуем всё равно"
  return 1
}

pause_apt_timers() {
  # Stop apt-daily* so they don't grab locks mid-run; ask unattended-upgrades to finish.
  # Never kill dpkg mid-install — systemctl stop waits for the current job.
  [[ "$DRY_RUN" -eq 1 ]] && return 0
  [[ "$(id -u 2>/dev/null || echo 1)" -eq 0 ]] || return 0
  command -v systemctl >/dev/null 2>&1 || return 0
  local u
  for u in apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service; do
    systemctl stop "$u" 2>/dev/null || true
  done
  if systemctl is-active --quiet unattended-upgrades.service 2>/dev/null \
      || systemctl is-active --quiet unattended-upgrades 2>/dev/null; then
    log "Останавливаем unattended-upgrades (дождётся завершения текущей установки)…"
    # ExecStop of this unit waits for an in-progress unattended-upgrade to finish.
    systemctl stop unattended-upgrades.service 2>/dev/null \
      || systemctl stop unattended-upgrades 2>/dev/null \
      || true
  fi
  APT_TIMERS_PAUSED=1
}

restore_apt_timers() {
  # Re-enable automatic security updates after our apt work.
  [[ "${APT_TIMERS_PAUSED:-0}" -eq 1 ]] || return 0
  APT_TIMERS_PAUSED=0
  [[ "$(id -u 2>/dev/null || echo 1)" -eq 0 ]] || return 0
  command -v systemctl >/dev/null 2>&1 || return 0
  systemctl start apt-daily.timer 2>/dev/null || true
  systemctl start apt-daily-upgrade.timer 2>/dev/null || true
  # Restart the shutdown helper so reboot still waits for upgrades.
  systemctl start unattended-upgrades.service 2>/dev/null \
    || systemctl start unattended-upgrades 2>/dev/null \
    || true
}

system_upgrade() {
  # Update the OS before installing packages. Skippable via --no-upgrade.
  if [[ "$NO_UPGRADE" -eq 1 ]]; then
    log "Обновление системы пропущено (--no-upgrade / GORECSHIT_NO_UPGRADE)"
    pause_apt_timers
    wait_for_apt_locks 600 || true
    return 0
  fi
  step "Обновление системы"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b stop apt-daily*; dpkg --configure -a; apt-get update; apt-get full-upgrade -y (force-confold)\n' \
      "${C_YEL}" "${C_RESET}"
    return 0
  fi
  export DEBIAN_FRONTEND=noninteractive
  pause_apt_timers
  wait_for_apt_locks 600 || true

  log "dpkg --configure -a…"
  if ! dpkg --configure -a; then
    warn "dpkg --configure -a вернул ошибку (продолжаем)"
  fi
  wait_for_apt_locks 120 || true

  if [[ "$IPV6_OFF" -eq 1 ]]; then
    mkdir -p /etc/apt/apt.conf.d
    echo 'Acquire::ForceIPv4 "true";' >/etc/apt/apt.conf.d/99force-ipv4
  fi

  apt_get_retry update -qq || warn "apt-get update не удался (продолжаем)"

  log "apt-get full-upgrade (сохраняем локальные конфиги)…"
  local upgrade_opts=(-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
  if ! apt_get_retry "${upgrade_opts[@]}" full-upgrade; then
    warn "full-upgrade не удался — пробуем upgrade…"
    apt_get_retry "${upgrade_opts[@]}" upgrade \
      || warn "upgrade тоже не удался (продолжаем установку пакетов)"
  fi

  apt_get_retry -y autoremove --purge -qq 2>/dev/null || true

  if [[ -f /var/run/reboot-required ]]; then
    warn "Требуется перезагрузка (/var/run/reboot-required) — НЕ перезагружаем автоматически"
    if [[ -f /var/run/reboot-required.pkgs ]]; then
      log "Пакеты, требующие reboot: $(tr '\\n' ' ' </var/run/reboot-required.pkgs | head -c 300)"
    fi
  else
    ok "Перезагрузка не требуется"
  fi
  ok "Система обновлена"
}

apt_get_cmd() {
  # apt-get with lock timeout option (APT 2.x / Ubuntu 24.04+)
  apt-get -o DPkg::Lock::Timeout=600 "$@"
}

apt_get_retry() {
  # apt_get_retry [apt-get args...]  — wait locks, up to 3 attempts
  local attempt=1 max=3 rc=0
  wait_for_apt_locks 600 || true
  while (( attempt <= max )); do
    if apt_get_cmd "$@"; then
      return 0
    fi
    rc=$?
    warn "apt-get не удался (попытка ${attempt}/${max}, exit ${rc})"
    if (( attempt < max )); then
      wait_for_apt_locks 120 || true
      sleep $(( attempt * 5 ))
    fi
    attempt=$((attempt + 1))
  done
  return "$rc"
}

install_packages() {
  step "Пакеты"
  local pkgs=(ufw fail2ban ipset chrony curl ca-certificates iptables)
  # hashlimit / connlimit need xtables modules usually already in iptables
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b apt-get install -y %s\n' "${C_YEL}" "${C_RESET}" "${pkgs[*]}"
    return 0
  fi
  export DEBIAN_FRONTEND=noninteractive
  if [[ "$IPV6_OFF" -eq 1 ]]; then
    mkdir -p /etc/apt/apt.conf.d
    echo 'Acquire::ForceIPv4 "true";' >/etc/apt/apt.conf.d/99force-ipv4
  fi
  wait_for_apt_locks 600 || true
  apt_get_retry update -qq || warn "apt-get update failed (продолжаем)"
  if ! apt_get_retry install -y -qq "${pkgs[@]}"; then
    apt_get_retry install -y "${pkgs[@]}" || {
      err "Не удалось установить пакеты (apt lock / сеть). Повторите позже: gorecshit …"
      return 1
    }
  fi
  # optional whiptail for future interactive runs on minimal images
  apt_get_retry install -y -qq whiptail 2>/dev/null || true
  ok "Пакеты установлены: ${pkgs[*]}"
}

configure_sysctl() {
  if [[ "$DO_SYSCTL" -eq 0 ]]; then
    log "sysctl/BBR пропущен"
    return 0
  fi
  step "sysctl BBR + буферы"
  backup_file /etc/sysctl.d/99-zz-bbr.conf
  backup_file /etc/sysctl.d/99-disable-ipv6.conf
  backup_file /etc/sysctl.d/99-gorecshit-stealth.conf

  # Pick qdisc
  if modprobe fq 2>/dev/null || [[ -d /sys/module/sch_fq ]]; then
    QDISC="fq"
  else
    QDISC="fq_codel"
  fi

  _speed_sysctl_body "# Managed by ${SCRIPT_NAME} ${VERSION} — BBR + ${QDISC} + throughput buffers" "$QDISC" 1
  local body="$SPEED_SYSCTL_BODY"
  write_content /etc/sysctl.d/99-zz-bbr.conf "$body"

  # Always liberal conntrack: UFW drops INVALID; without this, NAT/asymmetric TCP can kill live VPN flows
  write_content /etc/sysctl.d/99-conntrack-liberal.conf \
"# Managed by ${SCRIPT_NAME} ${VERSION}
net.netfilter.nf_conntrack_tcp_be_liberal = 1
"

  if [[ "$IPV6_OFF" -eq 1 ]]; then
    write_content /etc/sysctl.d/99-disable-ipv6.conf \
"net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
"
    # remove enable override if present
    if [[ "$DRY_RUN" -eq 0 && -f /etc/sysctl.d/99-enable-ipv6.conf ]]; then
      rm -f /etc/sysctl.d/99-enable-ipv6.conf
    fi
    ok "IPv6 disable sysctl written (--ipv6-off)"
  else
    # Default: keep IPv6. Remove prior disable file so re-runs heal dual-stack xray nodes.
    if [[ "$DRY_RUN" -eq 0 ]]; then
      if [[ -f /etc/sysctl.d/99-disable-ipv6.conf ]]; then
        backup_file /etc/sysctl.d/99-disable-ipv6.conf
        rm -f /etc/sysctl.d/99-disable-ipv6.conf
        ok "Removed 99-disable-ipv6.conf (IPv6 kept by default)"
      fi
      write_content /etc/sysctl.d/99-enable-ipv6.conf \
"# Managed by ${SCRIPT_NAME} ${VERSION} — xray often listens dual-stack; IPv6 off is opt-in (--ipv6-off)
net.ipv6.conf.all.disable_ipv6 = 0
net.ipv6.conf.default.disable_ipv6 = 0
net.ipv6.conf.lo.disable_ipv6 = 0
"
    fi
  fi

  if [[ "$DO_TCP_TIMESTAMPS_OFF" -eq 1 ]]; then
    write_content /etc/sysctl.d/99-gorecshit-tcp-timestamps.conf "net.ipv4.tcp_timestamps = 0\n"
    ok "tcp_timestamps=0"
  fi

  if [[ "$DRY_RUN" -eq 0 ]]; then
    sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-zz-bbr.conf >/dev/null 2>&1 || true
    # default_qdisc=fq only affects new devices; force fq + txqueuelen on default route iface
    local iface
    iface="$(ip -o route show default 2>/dev/null | awk '{print $5; exit}' || true)"
    if [[ -n "$iface" ]]; then
      tc qdisc replace dev "$iface" root fq 2>/dev/null || tc qdisc change dev "$iface" root fq 2>/dev/null || true
      ip link set dev "$iface" txqueuelen 10000 2>/dev/null || true
    fi
    # Persist NIC tune across reboot (no docker restart)
    write_content /usr/local/sbin/gorecshit-nic-tune.sh \
'#!/bin/bash
IFACE=$(ip -o route show default 2>/dev/null | awk '"'"'{print $5; exit}'"'"')
[ -n "$IFACE" ] || exit 0
ip link set dev "$IFACE" txqueuelen 10000 2>/dev/null || true
tc qdisc replace dev "$IFACE" root fq 2>/dev/null || true
'
    chmod 755 /usr/local/sbin/gorecshit-nic-tune.sh
    write_content /etc/systemd/system/gorecshit-nic-tune.service \
"[Unit]
Description=gorecshit NIC txqueuelen + fq
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/gorecshit-nic-tune.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
"
    systemctl daemon-reload
    systemctl enable --now gorecshit-nic-tune.service >/dev/null 2>&1 || true
    # irqbalance best-effort (spreads NIC IRQs; skip quietly if unavailable)
    if ! command -v irqbalance >/dev/null 2>&1; then
      wait_for_apt_locks 120 || true
      apt_get_retry install -y -qq irqbalance >/dev/null 2>&1 || true
    fi
    if command -v irqbalance >/dev/null 2>&1; then
      systemctl enable --now irqbalance >/dev/null 2>&1 || true
      ok "irqbalance enabled"
    fi
  else
    printf '%b[DRY]%b sysctl --system + tc fq + txqueuelen 10000 + irqbalance\n' "${C_YEL}" "${C_RESET}"
  fi
  ok "Sysctl applied (cc=bbr qdisc=${QDISC}; buffers=64MB; tcp_notsent_lowat=16384; tcp_be_liberal=1; ipv6_off=${IPV6_OFF})"
}

configure_ssh() {
  if [[ "$DO_SSH" -eq 0 ]]; then
    log "SSH hardening пропущен"
    return 0
  fi
  step "SSH hardening drop-in"
  local conf="/etc/ssh/sshd_config.d/99-hardening.conf"
  backup_file "$conf"
  backup_file /etc/ssh/sshd_config

  # Optional new SSH port: open UFW first, validate, keep 22
  if [[ -n "$SSH_PORT_NEW" && "$SSH_PORT_NEW" != "22" ]]; then
    step "Добавление SSH порта ${SSH_PORT_NEW} (22 сохраняем)"
    if [[ "$DRY_RUN" -eq 0 ]]; then
      if command -v ufw >/dev/null 2>&1; then
        ufw allow "${SSH_PORT_NEW}/tcp" comment 'SSH alt port' || true
        if [[ -n "$SSH_CLIENT_IP" ]]; then
          ufw allow from "$SSH_CLIENT_IP" to any port "$SSH_PORT_NEW" proto tcp comment 'SSH alt current client' || true
        fi
        ufw allow from "$PANEL_IP" to any port "$SSH_PORT_NEW" proto tcp comment 'SSH alt from panel' || true
      fi
      # Ensure Port directives: keep 22 + add new
      if ! grep -qE "^Port ${SSH_PORT_NEW}\b" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null; then
        echo "Port 22" >>"$conf"
        echo "Port ${SSH_PORT_NEW}" >>"$conf"
      fi
    else
      printf '%b[DRY]%b ufw allow %s/tcp; sshd Port 22 + %s\n' "${C_YEL}" "${C_RESET}" "$SSH_PORT_NEW" "$SSH_PORT_NEW"
    fi
  fi

  local body=""
  body+="Banner none"$'\n'
  body+="MaxAuthTries 3"$'\n'
  body+="LoginGraceTime 20"$'\n'
  body+="MaxStartups 10:30:60"$'\n'
  # Do NOT disable password/root login.
  body+="PasswordAuthentication yes"$'\n'
  body+="PermitRootLogin yes"$'\n'
  if [[ -n "$SSH_PORT_NEW" && "$SSH_PORT_NEW" != "22" ]]; then
    body+="Port 22"$'\n'
    body+="Port ${SSH_PORT_NEW}"$'\n'
  fi

  if [[ "$DRY_RUN" -eq 0 ]]; then
    local prc=0
    sshd_probe_option "DebianBanner no" "$body" || prc=$?
    case "$prc" in
      0) body="DebianBanner no"$'\n'"$body"; ok "DebianBanner no (supported)" ;;
      1) warn "DebianBanner not supported by this sshd; skipping" ;;
      *) warn "Проверка DebianBanner не удалась по другой причине — пропускаю DebianBanner:"
         sshd_print_err ;;
    esac
  else
    printf '%b[DRY]%b test sshd -t for DebianBanner\n' "${C_YEL}" "${C_RESET}"
    body="DebianBanner no"$'\n'"$body"
  fi

  write_content "$conf" "$body"

  if [[ "$DRY_RUN" -eq 0 ]]; then
    local ports_changed=0
    [[ -n "$SSH_PORT_NEW" && "$SSH_PORT_NEW" != "22" ]] && ports_changed=1
    if sshd_test; then
      sshd_apply_config "$ports_changed"
      if ssh_socket_mode; then
        ok "sshd config validated and applied (ssh.socket)"
      else
        ok "sshd config validated and reloaded"
      fi
      if [[ "$ports_changed" -eq 1 ]]; then
        warn "Новый SSH порт ${SSH_PORT_NEW} добавлен; порт 22 сохранён до вашей проверки доступности"
      fi
    else
      err "sshd -t failed; restoring previous config. Вывод sshd -t:"
      sshd_print_err
      if [[ -f "${BACKUP_DIR}${conf}" ]]; then
        cp -a "${BACKUP_DIR}${conf}" "$conf"
      else
        rm -f "$conf"
      fi
      if sshd_test; then
        ok "Прежний конфиг sshd восстановлен и проходит sshd -t; ssh не перезапускался"
      else
        warn "sshd -t не проходит и с прежним конфигом — дело не в gorecshit; ssh не трогаю:"
        sshd_print_err
      fi
      warn "SSH hardening пропущен, установка продолжается"
    fi
  else
    printf '%b[DRY]%b sshd -t && reload ssh\n' "${C_YEL}" "${C_RESET}"
  fi
}

configure_fail2ban() {
  if [[ "$DO_FAIL2BAN" -eq 0 ]]; then
    log "fail2ban пропущен"
    return 0
  fi
  step "fail2ban sshd + recidive"
  backup_file /etc/fail2ban/jail.local
  local ignore
  ignore="$(whitelist_ips_csv)"
  local jail="# Managed by ${SCRIPT_NAME} ${VERSION}
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 5
ignoreip = ${ignore}

[sshd]
enabled = true
port = ssh
filter = sshd
backend = systemd
maxretry = 5
bantime = 1h

[recidive]
enabled = true
filter = recidive
logpath = /var/log/fail2ban.log
banaction = iptables-multiport
bantime = 1w
findtime = 1d
maxretry = 3
"
  # Also ban scanner-set hits on SSH immediately via ignoreip inverse handled by ipset DROP already;
  # add dedicated jail action note in filter-less action using recidive above.
  write_content /etc/fail2ban/jail.local "$jail"$'\n'
  if [[ "$DRY_RUN" -eq 0 ]]; then
    systemctl enable fail2ban >/dev/null 2>&1 || true
    systemctl restart fail2ban
    ok "fail2ban configured (sshd + recidive; ignoreip includes panel + SSH client + relays)"
  else
    printf '%b[DRY]%b systemctl restart fail2ban\n' "${C_YEL}" "${C_RESET}"
  fi
}


hook_ufw_before_rules() {
  local rules="/etc/ufw/before.rules"
  backup_file "$rules"
  if [[ ! -f "$rules" ]]; then
    warn "Нет $rules — пропуск хука"
    return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b hook ufw before.rules (panel/relays ACCEPT + scanner DROP + ICMP)\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi

  # Remove previous gorecshit managed block if present
  if grep -q '# gorecshit-managed-begin' "$rules"; then
    sed -i '/# gorecshit-managed-begin/,/# gorecshit-managed-end/d' "$rules"
  fi

  local insert=""
  insert+="# gorecshit-managed-begin ${VERSION}"$'\n'
  insert+="# Accept management / anti-lockout / HAProxy relays before blocklist DROP"$'\n'
  insert+="-A ufw-before-input -s ${PANEL_IP} -j ACCEPT"$'\n'
  if [[ -n "$SSH_CLIENT_IP" ]]; then
    insert+="-A ufw-before-input -s ${SSH_CLIENT_IP} -j ACCEPT"$'\n'
  fi
  local a
  while IFS= read -r a; do
    insert+="-A ufw-before-input -s ${a} -j ACCEPT"$'\n'
  done < <(foreach_csv_ip "$ALLOW_SSH_FROM")
  while IFS= read -r a; do
    insert+="-A ufw-before-input -s ${a} -j ACCEPT"$'\n'
  done < <(foreach_csv_ip "$RELAY_IPS")
  if [[ "$DO_BLOCKLIST" -eq 1 ]]; then
    insert+="-A ufw-before-input -m conntrack --ctstate NEW -m set --match-set scanner-block src -j DROP"$'\n'
  fi
  insert+="# gorecshit-managed-end"$'\n'

  if grep -q 'ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT' "$rules"; then
    local tmp
    tmp="$(mktemp)"
    awk -v ins="$insert" '
      /ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT/ && !done {
        print; print ins; done=1; next
      }
      { print }
    ' "$rules" >"$tmp"
    mv "$tmp" "$rules"
  else
    # fallback: prepend after *filter
    local tmp
    tmp="$(mktemp)"
    awk -v ins="$insert" '
      BEGIN{done=0}
      /^\*filter/ && !done { print; print ins; done=1; next }
      { print }
    ' "$rules" >"$tmp"
    mv "$tmp" "$rules"
  fi

  # Hide ping: echo-request DROP (not ACCEPT)
  if [[ "$DO_HIDE_PORTS" -eq 1 ]]; then
    sed -i -E 's/^(-A ufw-before-input -p icmp --icmp-type echo-request -j) ACCEPT/\1 DROP/' "$rules" || true
    sed -i -E 's/^(-A ufw-before-forward -p icmp --icmp-type echo-request -j) ACCEPT/\1 DROP/' "$rules" || true
    # IPv6 ping too (v2.6.0): only echo-request; NDP / packet-too-big untouched
    if [[ -f /etc/ufw/before6.rules ]]; then
      backup_file /etc/ufw/before6.rules
      sed -i -E 's/^(-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j) ACCEPT/\1 DROP/' /etc/ufw/before6.rules || true
      sed -i -E 's/^(-A ufw6-before-forward -p icmpv6 --icmpv6-type echo-request -j) ACCEPT/\1 DROP/' /etc/ufw/before6.rules || true
    fi
    # Also destination-unreachable / time-exceeded stay ACCEPT for PMTU usually —
    # but for closed-port stealth we drop ICMP unreachable replies via sysctl/iptables below.
  fi
  ok "UFW before.rules hooked (panel+relays ACCEPT; scanner DROP; ping hide=${DO_HIDE_PORTS})"
}

configure_hide_ports() {
  if [[ "$DO_HIDE_PORTS" -eq 0 ]]; then
    log "Скрытие портов/ping пропущено"
    return 0
  fi
  step "Скрытие закрытых портов и ping (DROP, без RST/unreachable)"
  backup_file /etc/ufw/before.rules
  backup_file /etc/default/ufw
  backup_file /etc/sysctl.d/99-gorecshit-stealth-net.conf

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b ufw default deny incoming (DROP); logging low; ICMP echo DROP; disable RST for closed\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi

  # UFW: deny = DROP (not REJECT)
  sed -i 's/^DEFAULT_INPUT_POLICY=.*/DEFAULT_INPUT_POLICY="DROP"/' /etc/default/ufw || true
  # UFW IPv6 follows IPV6_OFF (default: keep IPv6)
  if [[ "$IPV6_OFF" -eq 1 ]]; then
    sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw 2>/dev/null || true
  else
    sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw 2>/dev/null || true
  fi
  ufw logging low || true
  ufw default deny incoming || true
  ufw default allow outgoing || true

  # Drop TCP RST / ICMP port-unreachable for closed ports (make them look filtered)
  # net.ipv4.icmp_echo_ignore_all is too blunt; we already DROP echo-request in before.rules
  write_content /etc/sysctl.d/99-gorecshit-stealth-net.conf \
"# Managed by ${SCRIPT_NAME} ${VERSION}
# Reduce leakage about closed ports (best-effort; UFW DROP is primary)
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
"
  sysctl -p /etc/sysctl.d/99-gorecshit-stealth-net.conf >/dev/null 2>&1 || true

  # iptables: ensure final UFW reject path uses DROP. ufw-reject-input usually REJECT — replace with DROP via after.rules tip:
  # UFW's deny uses DROP when DEFAULT_INPUT_POLICY=DROP; ufw-reject-input still may REJECT.
  # Soften: insert catch-all DROP before reject if possible.
  if iptables -L ufw-reject-input -n >/dev/null 2>&1; then
    iptables -C ufw-reject-input -j DROP 2>/dev/null || iptables -I ufw-reject-input 1 -j DROP 2>/dev/null || true
  fi
  ok "Закрытые порты/ping: DROP (без RST), logging=low"
}

_antiprobe_hook_tail() {
  # Tail of /usr/local/sbin/gorecshit-anti-probe.sh (from "# Hook into ufw-before-input" to EOF).
  # migrate_boot_order swaps this tail into scripts generated by older versions.
  cat <<'APTAIL'
# Hook into ufw-before-input (v2.8.1: never a fixed index — after RELATED,ESTABLISHED; else INPUT)
gs_est_pos() {
  # 1-based position of the first RELATED,ESTABLISHED ACCEPT in chain $1 (empty if none)
  iptables -S "$1" 2>/dev/null | grep '^-A ' \
    | grep -nE -- '--ctstate (RELATED,ESTABLISHED|ESTABLISHED,RELATED) -j ACCEPT' \
    | head -1 | cut -d: -f1 || true
}
gs_hook() {
  local chain="$1" n est pos
  iptables -C "$chain" -j "$CHAIN" 2>/dev/null && return 0
  n="$(iptables -S "$chain" 2>/dev/null | grep -c '^-A ' || true)"
  n="${n:-0}"
  est="$(gs_est_pos "$chain")"
  if [ -n "$est" ]; then pos=$((est + 1)); else pos=1; fi
  [ "$pos" -le $((n + 1)) ] || pos=$((n + 1))
  iptables -I "$chain" "$pos" -j "$CHAIN" 2>/dev/null || iptables -A "$chain" -j "$CHAIN"
}
if iptables -L ufw-before-input -n >/dev/null 2>&1; then
  gs_hook ufw-before-input || gs_hook INPUT
else
  gs_hook INPUT
fi
# INPUT hot-path: ACCEPT ESTABLISHED/RELATED before fail2ban/antiprobe jumps
while iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do
  iptables -D INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT || break
done
iptables -I INPUT 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
exit 0
APTAIL
}

_write_antiprobe_unit() {
  local script="$1" unit="$2"
  cat >"$unit" <<EOF
[Unit]
Description=gorecshit anti-probe rate limits on client ports (NEW only; ESTABLISHED first)
# v2.8.1: after ufw (chains loaded) and scanner-block (ipset); runs even if ufw failed (INPUT fallback)
After=network.target ufw.service scanner-block.service
Wants=ufw.service

[Service]
Type=oneshot
ExecStart=${script}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
}

configure_anti_probe() {
  if [[ "$DO_ANTI_PROBE" -eq 0 ]]; then
    log "Anti-probing пропущен"
    return 0
  fi
  step "Anti-probing на клиентских портах (hashlimit/connlimit)"
  local ports_tcp=() ports_udp=()
  local p
  while IFS= read -r p; do [[ -n "$p" ]] && ports_tcp+=("$p"); done < <(foreach_csv "$CLIENT_PORTS")
  while IFS= read -r p; do [[ -n "$p" ]] && ports_udp+=("$p"); done < <(foreach_csv "$CLIENT_UDP_PORTS")

  if [[ ${#ports_tcp[@]} -eq 0 && ${#ports_udp[@]} -eq 0 ]]; then
    warn "Нет клиентских портов для anti-probe — пропуск (задайте --client-ports / --client-udp-ports)"
    return 0
  fi

  local script="/usr/local/sbin/gorecshit-anti-probe.sh"
  local unit="/etc/systemd/system/gorecshit-anti-probe.service"
  backup_file "$script"
  backup_file "$unit"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b anti-probe TCP=%s UDP=%s (ESTABLISHED first; NEW-only hashlimit 600/min burst 1200, connlimit 2000; no recent-ban)\n' \
      "${C_YEL}" "${C_RESET}" "${CLIENT_PORTS}" "${CLIENT_UDP_PORTS}"
    return 0
  fi

  # Throughput rules:
  #  - ESTABLISHED,RELATED always bypass (never hashlimit/connlimit/ipset on hot path)
  #  - limits apply to NEW only; ceilings generous for CGNAT/home NAT
  #  - no xt_recent silent 10m ban (banned legit NAT clients after reconnect bursts)
  {
    echo '#!/bin/bash'
    echo "# Managed by ${SCRIPT_NAME} ${VERSION}"
    echo 'set -euo pipefail'
    echo 'CHAIN=GORECSHIT-ANTIPROBE'
    echo 'iptables -N "$CHAIN" 2>/dev/null || iptables -F "$CHAIN"'
    echo '# Hot path: established client traffic never rate-limited'
    echo 'iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN'
    echo '# never-block (panel / ssh client / relays)'
    echo "iptables -A \"\$CHAIN\" -s ${PANEL_IP} -j RETURN"
    [[ -n "$SSH_CLIENT_IP" ]] && echo "iptables -A \"\$CHAIN\" -s ${SSH_CLIENT_IP} -j RETURN"
    while IFS= read -r a; do
      echo "iptables -A \"\$CHAIN\" -s ${a} -j RETURN"
    done < <(foreach_csv_ip "$ALLOW_SSH_FROM")
    while IFS= read -r a; do
      echo "iptables -A \"\$CHAIN\" -s ${a} -j RETURN"
    done < <(foreach_csv_ip "$RELAY_IPS")
    for p in "${ports_tcp[@]}"; do
      echo "iptables -A \"\$CHAIN\" -p tcp --dport ${p} -m conntrack --ctstate NEW -m connlimit --connlimit-above 2000 --connlimit-mask 32 -j DROP"
      echo "iptables -A \"\$CHAIN\" -p tcp --dport ${p} -m conntrack --ctstate NEW -m hashlimit --hashlimit-name gs_ap_${p} --hashlimit-mode srcip --hashlimit-above 600/min --hashlimit-burst 1200 --hashlimit-htable-expire 120000 -j DROP"
    done
    for p in "${ports_udp[@]}"; do
      # NEW only — never limit established UDP flows (hy2/tuic data plane)
      echo "iptables -A \"\$CHAIN\" -p udp --dport ${p} -m conntrack --ctstate NEW -m hashlimit --hashlimit-name gs_apu_${p} --hashlimit-mode srcip --hashlimit-above 1200/min --hashlimit-burst 2400 --hashlimit-htable-expire 120000 -j DROP"
    done
    echo 'iptables -A "$CHAIN" -j RETURN'
    _antiprobe_hook_tail
  } >"$script"
  chmod 755 "$script"

  _write_antiprobe_unit "$script" "$unit"
  systemctl daemon-reload
  systemctl enable gorecshit-anti-probe.service >/dev/null 2>&1 || true
  "$script" || warn "anti-probe apply returned non-zero"
  ok "Anti-probe TCP=[${CLIENT_PORTS}] UDP=[${CLIENT_UDP_PORTS}] (ESTABLISHED bypass; NEW-only NAT-friendly limits; no recent-ban)"
}

configure_ufw() {
  if [[ "$DO_UFW" -eq 0 ]]; then
    log "UFW пропущен"
    return 0
  fi
  step "UFW"
  backup_file /etc/ufw/before.rules
  backup_file /etc/default/ufw

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b ufw default deny incoming / allow outgoing; limit 22; clients; NODE_PORT from panel\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi

  hook_ufw_before_rules
  configure_hide_ports

  # IPv6 parity (v2.6.0): with IPv6 on, UFW must manage ip6tables too — else every port is open over v6
  if [[ "$IPV6_OFF" -eq 0 && -f /etc/default/ufw ]] && grep -qE '^IPV6=' /etc/default/ufw \
     && ! grep -qE '^IPV6=yes' /etc/default/ufw; then
    sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw || true
    ok "UFW IPV6=yes — правила зеркалируются на IPv6"
  fi

  ufw default deny incoming
  ufw default allow outgoing

  # SSH
  ufw limit 22/tcp comment 'SSH rate-limit' || true
  if [[ -n "$SSH_CLIENT_IP" ]]; then
    ufw allow from "$SSH_CLIENT_IP" to any port 22 proto tcp comment 'SSH current client' || true
  fi
  if [[ -n "$ALLOW_SSH_FROM" ]]; then
    local a
    while IFS= read -r a; do
      ufw allow from "$a" to any port 22 proto tcp comment 'SSH allow-list' || true
    done < <(foreach_csv_ip "$ALLOW_SSH_FROM")
  fi
  ufw allow from "$PANEL_IP" to any port 22 proto tcp comment 'SSH from panel' || true
  if [[ -n "$SSH_PORT_NEW" && "$SSH_PORT_NEW" != "22" ]]; then
    ufw allow "${SSH_PORT_NEW}/tcp" comment 'SSH alt port' || true
  fi

  # Relays ACCEPT on client ports
  local p a
  while IFS= read -r p; do
    [[ -z "$p" ]] && continue
    ufw allow "${p}/tcp" comment "client-${p}" || true
    while IFS= read -r a; do
      ufw allow from "$a" to any port "$p" proto tcp comment "relay-client-${p}" || true
    done < <(foreach_csv_ip "$RELAY_IPS")
  done < <(foreach_csv "$CLIENT_PORTS")

  while IFS= read -r p; do
    [[ -z "$p" ]] && continue
    ufw allow "${p}/udp" comment "client-udp-${p}" || true
  done < <(foreach_csv "$CLIENT_UDP_PORTS")

  # NODE_PORT only from panel
  ufw allow from "$PANEL_IP" to any port "$NODE_PORT" proto tcp comment 'remnanode from panel' || true
  # Public "NODE_PORT ALLOW Anywhere" (v4/v6) = main node giveaway; panel-only allow above covers the link
  ufw_remove_public_node_port || true
  # Deny public NODE_PORT if somehow open (idempotent deny after allow-from)
  # ufw processes first match — allow from panel already added

  if [[ "$MODE" == "cdn" || "$CADDY_PRESENT" -eq 1 ]]; then
    ufw allow 80/tcp comment 'cdn-http' || true
    ufw allow 443/tcp comment 'cdn-https' || true
  fi

  # Deny common internal xray if present and not in CLIENT_PORTS
  ufw deny 4443/tcp comment 'deny-public-xray-4443' || true

  ufw --force enable
  ok "UFW enabled (SSH limited; NODE_PORT=${NODE_PORT}←panel; clients tcp=${CLIENT_PORTS} udp=${CLIENT_UDP_PORTS})"
}


_write_scanner_refresh_script() {
  # Static body (quoted heredoc). Shared by install_blocklist and migrate_boot_order.
  mkdir -p /etc/scanner-block /usr/local/sbin
  cat >/usr/local/sbin/scanner-block-refresh.sh <<'REFRESH_EOF'
#!/bin/bash
set -euo pipefail
# Refresh scanner-block ipset. Safe failure: keep old list if download fails.
# Mirrors: raw.githubusercontent.com → cdn.jsdelivr.net/gh → fastly.jsdelivr.net/gh
# Timeouts: connect 8s, max 20s. Parallel downloads. --blocklist-from fallback.
# --local-only: only load /etc/scanner-block/blocklist.txt (boot path, before ufw, no network;
#               always exits 0 and leaves at least an empty set so ufw before.rules loads)

LOCAL_ONLY=0
[ "${1:-}" = "--local-only" ] && LOCAL_ONLY=1

DIR=/etc/scanner-block
LIST="$DIR/blocklist.txt"
TMP="$DIR/blocklist.txt.new"
NEVER="$DIR/never-block.txt"
FROM_CONF="$DIR/blocklist-from.conf"
SET=scanner-block
CONNECT_TIMEOUT=8
MAX_TIME=20
mkdir -p "$DIR"

js_mirrors() {
  # js_mirrors <github_raw_url> → prints mirror URLs (jsdelivr) then original
  local url="$1"
  local owner repo ref path
  if [[ "$url" =~ ^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.*)$ ]]; then
    owner="${BASH_REMATCH[1]}"; repo="${BASH_REMATCH[2]}"; ref="${BASH_REMATCH[3]}"; path="${BASH_REMATCH[4]}"
    echo "https://cdn.jsdelivr.net/gh/${owner}/${repo}@${ref}/${path}"
    echo "https://fastly.jsdelivr.net/gh/${owner}/${repo}@${ref}/${path}"
  fi
  echo "$url"
}

fetch_one() {
  # fetch_one <outdir> <name> <url...>  (tries each URL)
  local outdir="$1" name="$2"; shift 2
  local u
  for u in "$@"; do
    if curl -fsSL --connect-timeout "$CONNECT_TIMEOUT" --max-time "$MAX_TIME" -o "${outdir}/${name}" "$u" 2>/dev/null; then
      return 0
    fi
  done
  return 1
}

fetch_gh() {
  # fetch_gh <outdir> <name> <raw_github_url>
  local outdir="$1" name="$2" raw="$3"
  local urls
  mapfile -t urls < <(js_mirrors "$raw")
  fetch_one "$outdir" "$name" "${urls[@]}"
}

import_from_source() {
  # import_from_source <src> → writes LIST if successful
  local src="$1"
  local dest="$LIST.from"
  if [[ -z "$src" ]]; then return 1; fi
  if [[ "$src" =~ ^https?:// ]]; then
    curl -fsSL --connect-timeout "$CONNECT_TIMEOUT" --max-time "$MAX_TIME" -o "$dest" "$src" || return 1
  elif [[ -f "$src" ]]; then
    cp -a "$src" "$dest" || return 1
  else
    # treat as SSH host: copy remote /etc/scanner-block/blocklist.txt
    scp -o ConnectTimeout=12 -o StrictHostKeyChecking=accept-new \
      "root@${src}:/etc/scanner-block/blocklist.txt" "$dest" 2>/dev/null || \
    scp -o ConnectTimeout=12 -o StrictHostKeyChecking=accept-new \
      "${src}:/etc/scanner-block/blocklist.txt" "$dest" 2>/dev/null || return 1
  fi
  if [[ -s "$dest" ]]; then
    grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' "$dest" | sort -u >"$TMP.raw" || true
    if [[ -s "$TMP.raw" ]]; then
      echo "IMPORTED from $src ($(wc -l <"$TMP.raw") lines)"
      return 0
    fi
  fi
  return 1
}

download_lists() {
  local tmpdir
  tmpdir=$(mktemp -d)
  # shellcheck disable=SC2064
  trap 'rm -rf "$tmpdir"' RETURN
  local ok=0
  local pids=()

  download_job() {
    local name="$1"; shift
    if fetch_one "$tmpdir" "$name" "$@"; then
      echo OK >"${tmpdir}/${name}.ok"
    fi
  }

  # OpenFilters scanner CIDRs (GitHub + jsDelivr mirrors)
  local BASE_RAW="https://raw.githubusercontent.com/OpenFilters/internet-scanners/main/cidr"
  local f
  for f in censys_v4.txt shodan_v4.txt binaryedge_v4.txt shadowserver_v4.txt driftnet_v4.txt \
    paloaltonetworks_v4.txt rapid7_v4.txt onyphe_v4.txt bitsight_v4.txt leakix_v4.txt cyberok_v4.txt \
    netlas_v4.txt zoomeye_v4.txt quake_v4.txt fofa_v4.txt hunter_v4.txt criminalip_v4.txt \
    internetmeasurementresearch_v4.txt researchscanner_v4.txt alphastrike_v4.txt \
    cyberresilience_v4.txt cybcube_v4.txt detectify_v4.txt hackertarget_v4.txt other_v4.txt; do
    (
      mapfile -t urls < <(js_mirrors "$BASE_RAW/$f")
      fetch_one "$tmpdir" "$f" "${urls[@]}" && echo OK >"${tmpdir}/${f}.ok"
    ) &
    pids+=($!)
  done

  # Extra verified sources (2026-11-01 curl-checked; 404s dropped)
  (
    mapfile -t urls < <(js_mirrors "https://raw.githubusercontent.com/tread-lightly/CyberOK_Skipa_ips/main/lists/skipa_cidr.txt")
    fetch_one "$tmpdir" "cyberok-skipa.txt" "${urls[@]}" && echo OK >"${tmpdir}/cyberok-skipa.txt.ok"
  ) &
  pids+=($!)
  (
    mapfile -t urls < <(js_mirrors "https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/main/public/antiscanner.list")
    fetch_one "$tmpdir" "antiscanner.list" "${urls[@]}" && echo OK >"${tmpdir}/antiscanner.list.ok"
  ) &
  pids+=($!)
  (
    mapfile -t urls < <(js_mirrors "https://raw.githubusercontent.com/Xorlent/Internet-Scanners/main/censys.txt")
    fetch_one "$tmpdir" "xorlent-censys.txt" "${urls[@]}" && echo OK >"${tmpdir}/xorlent-censys.txt.ok"
  ) &
  pids+=($!)
  for n in stretchoid binaryedge shadowserver censys internet-measurement.com; do
    (
      fetch_one "$tmpdir" "wdes-$n.txt" "https://security.wdes.eu/scanners/$n.txt" && echo OK >"${tmpdir}/wdes-$n.txt.ok"
    ) &
    pids+=($!)
  done
  for n in stretchoid censys binaryedge shadowserver; do
    (
      mapfile -t urls < <(js_mirrors "https://raw.githubusercontent.com/Xorlent/Internet-Scanners/main/$n.txt")
      fetch_one "$tmpdir" "xorlent-$n.txt" "${urls[@]}" && echo OK >"${tmpdir}/xorlent-$n.txt.ok"
    ) &
    pids+=($!)
  done

  # FireHOL level1/level2 (iplists + github mirrors). Filtered by never-block + prefixlen.
  (
    fetch_one "$tmpdir" "firehol_level1.netset" \
      "https://iplists.firehol.org/files/firehol_level1.netset" \
      "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_level1.netset" \
      "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset" \
      && echo OK >"${tmpdir}/firehol_level1.netset.ok"
  ) &
  pids+=($!)
  (
    fetch_one "$tmpdir" "firehol_level2.netset" \
      "https://iplists.firehol.org/files/firehol_level2.netset" \
      "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_level2.netset" \
      "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset" \
      && echo OK >"${tmpdir}/firehol_level2.netset.ok"
  ) &
  pids+=($!)

  # Spamhaus DROP/EDROP (official + github mirror)
  (
    fetch_one "$tmpdir" "spamhaus_drop.txt" \
      "https://www.spamhaus.org/drop/drop.txt" \
      "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/spamhaus_drop.netset" \
      "https://raw.githubusercontent.com/SecOps-Institute/SpamhausIPLists/master/drop.txt" \
      && echo OK >"${tmpdir}/spamhaus_drop.txt.ok"
  ) &
  pids+=($!)
  (
    fetch_one "$tmpdir" "spamhaus_edrop.txt" \
      "https://www.spamhaus.org/drop/edrop.txt" \
      "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/spamhaus_edrop.netset" \
      "https://raw.githubusercontent.com/SecOps-Institute/SpamhausIPLists/master/edrop.txt" \
      && echo OK >"${tmpdir}/spamhaus_edrop.txt.ok"
  ) &
  pids+=($!)

  # blocklist.de
  (
    fetch_one "$tmpdir" "blocklist_de_ssh.txt" "https://lists.blocklist.de/lists/ssh.txt" \
      "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/blocklist_de_ssh.ipset" \
      && echo OK >"${tmpdir}/blocklist_de_ssh.txt.ok"
  ) &
  pids+=($!)
  (
    fetch_one "$tmpdir" "blocklist_de_all.txt" "https://lists.blocklist.de/lists/all.txt" \
      && echo OK >"${tmpdir}/blocklist_de_all.txt.ok"
  ) &
  pids+=($!)

  # CINS army
  (
    fetch_one "$tmpdir" "cins_army.txt" "https://cinsscore.com/list/ci-badguys.txt" \
      && echo OK >"${tmpdir}/cins_army.txt.ok"
  ) &
  pids+=($!)

  # ipsum level 3 (reputation)
  (
    mapfile -t urls < <(js_mirrors "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt")
    fetch_one "$tmpdir" "ipsum3.txt" "${urls[@]}" && echo OK >"${tmpdir}/ipsum3.txt.ok"
  ) &
  pids+=($!)

  # Russian state scanner ranges: CyberOK Skipa (already) + C24Be AS_Network_List blacklist-v4
  (
    mapfile -t urls < <(js_mirrors "https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists/blacklist-v4.txt")
    fetch_one "$tmpdir" "c24be_v4.txt" "${urls[@]}" && echo OK >"${tmpdir}/c24be_v4.txt.ok"
  ) &
  pids+=($!)

  for pid in "${pids[@]}"; do
    wait "$pid" || true
  done

  ok=0
  for marker in "$tmpdir"/*.ok; do
    [ -f "$marker" ] || continue
    ok=1
    break
  done

  if [ "$ok" -eq 0 ]; then
    echo "DOWNLOAD_FAILED all mirrors" >&2
    # fallback: --blocklist-from / existing list
    local src=""
    if [ -f "$FROM_CONF" ]; then
      src="$(head -1 "$FROM_CONF" | tr -d '\r')"
    fi
    if [ -n "${GORECSHIT_BLOCKLIST_FROM:-}" ]; then
      src="${GORECSHIT_BLOCKLIST_FROM}"
    fi
    if import_from_source "$src"; then
      :
    elif [ -s "$LIST" ]; then
      echo "KEEPING existing $LIST" >&2
      return 1
    else
      echo "EMPTY blocklist — no sources reachable" >&2
      return 1
    fi
  else
    {
      cat "$tmpdir"/*_v4.txt 2>/dev/null || true
      cat "$tmpdir/cyberok-skipa.txt" 2>/dev/null || true
      grep -E '^[0-9]' "$tmpdir/antiscanner.list" 2>/dev/null || true
      for f in "$tmpdir"/wdes-*.txt "$tmpdir"/xorlent-*.txt; do
        [ -f "$f" ] || continue
        grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$f" | sed 's/\r//' | awk '{if($1!~/\//) print $1"/32"; else print $1}'
      done
      # firehol / spamhaus / blocklist.de / cins / ipsum / c24be — extract CIDRs/IPs
      for f in "$tmpdir"/firehol_level1.netset "$tmpdir"/firehol_level2.netset \
               "$tmpdir"/spamhaus_drop.txt "$tmpdir"/spamhaus_edrop.txt \
               "$tmpdir"/blocklist_de_ssh.txt "$tmpdir"/blocklist_de_all.txt \
               "$tmpdir"/cins_army.txt "$tmpdir"/ipsum3.txt "$tmpdir"/c24be_v4.txt; do
        [ -f "$f" ] || continue
        # Spamhaus DROP format: CIDR ; SBL...
        sed 's/\r//' "$f" | sed 's/[;#].*//' | awk '
          /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+/ {print $1; next}
          /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $1"/32"; next}
        '
      done
    } | sed 's/\r//' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' | sort -u >"$TMP.raw"
  fi

  if [ ! -s "$TMP.raw" ]; then
    echo "RAW empty after parse" >&2
    if [ -s "$LIST" ]; then return 1; fi
    # last chance: blocklist-from
    local src=""
    [ -f "$FROM_CONF" ] && src="$(head -1 "$FROM_CONF" | tr -d '\r')"
    import_from_source "$src" || return 1
  fi

  python3 - "$TMP.raw" "$TMP" "$NEVER" <<'PY'
import sys, ipaddress
raw, out, never_path = sys.argv[1:4]
never_nets = [
  "10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16",
  "0.0.0.0/8","100.64.0.0/10","192.0.0.0/24","192.0.2.0/24","198.18.0.0/15",
  "198.51.100.0/24","203.0.113.0/24","224.0.0.0/4","240.0.0.0/4","255.255.255.255/32",
]
try:
  for line in open(never_path):
    line=line.strip()
    if line and not line.startswith("#"):
      never_nets.append(line if "/" in line else line+"/32")
except FileNotFoundError:
  pass
never=[ipaddress.ip_network(n, strict=False) for n in never_nets]
kept=[]
for line in open(raw):
  line=line.strip()
  if not line: continue
  try: net=ipaddress.ip_network(line, strict=False)
  except ValueError: continue
  if net.version!=4: continue
  # Skip huge aggregates (bogons / whole continents) that could hit infra
  if net.prefixlen < 12: continue
  if any(net.overlaps(n) for n in never): continue
  kept.append(str(net))
kept=sorted(set(kept), key=lambda x: (ipaddress.ip_network(x).network_address.packed, ipaddress.ip_network(x).prefixlen))
open(out,"w").write("\n".join(kept)+"\n")
print(len(kept))
PY
  mv -f "$TMP" "$LIST"
  echo "UPDATED $(wc -l < "$LIST") entries"
}

ensure_set() {
  # Same type/options as load_ipset and the ufw.service drop-in (gorecshit-ipset.conf).
  # An empty set is enough for /etc/ufw/before.rules to load (v2.8.1).
  ipset create "$SET" hash:net family inet maxelem 500000 -exist 2>/dev/null \
    || ipset list -n "$SET" >/dev/null 2>&1 || true
}

est_pos() {
  # 1-based position of the first RELATED,ESTABLISHED ACCEPT in chain $1 (empty if none)
  iptables -S "$1" 2>/dev/null | grep '^-A ' \
    | grep -nE -- '--ctstate (RELATED,ESTABLISHED|ESTABLISHED,RELATED) -j ACCEPT' \
    | head -1 | cut -d: -f1 || true
}

load_ipset() {
  if [ ! -s "$LIST" ]; then
    echo "No blocklist at $LIST" >&2
    return 1
  fi
  ipset create "${SET}-new" hash:net family inet maxelem 500000 -exist
  ipset flush "${SET}-new"
  local n=0
  while read -r cidr; do
    [ -z "$cidr" ] && continue
    ipset add "${SET}-new" "$cidr" -exist 2>/dev/null && n=$((n+1)) || true
  done < "$LIST"
  if ! ipset list "$SET" >/dev/null 2>&1; then
    ipset rename "${SET}-new" "$SET"
  else
    ipset swap "${SET}-new" "$SET"
    ipset destroy "${SET}-new"
  fi
  # ufw already up and its before.rules has no scanner rule (old/hand-edited) → add one
  # after RELATED,ESTABLISHED (never a fixed index: a half-loaded chain may be short).
  # At boot (--local-only, before ufw) the chain does not exist yet → nothing to do.
  if iptables -L ufw-before-input -n >/dev/null 2>&1 \
     && ! grep -q -- "--match-set $SET src" <<<"$(iptables -S ufw-before-input 2>/dev/null)"; then
    local est
    est="$(est_pos ufw-before-input)"
    if [ -n "$est" ]; then
      iptables -I ufw-before-input "$((est + 1))" -m conntrack --ctstate NEW -m set --match-set "$SET" src -j DROP 2>/dev/null || \
      iptables -A ufw-before-input -m conntrack --ctstate NEW -m set --match-set "$SET" src -j DROP 2>/dev/null || true
    else
      iptables -A ufw-before-input -m conntrack --ctstate NEW -m set --match-set "$SET" src -j DROP 2>/dev/null || true
    fi
  fi
  # Immediate ban path for scanner IPs hitting SSH is the ipset DROP itself (before UFW user rules).
  echo "LOADED $n into ipset $SET (size=$(ipset list $SET 2>/dev/null | grep -cE '^[0-9]' || echo 0))"
}

if ! command -v ipset >/dev/null 2>&1; then
  echo "ipset not installed — nothing to load" >&2
  [ "$LOCAL_ONLY" -eq 1 ] && exit 0
  exit 1
fi
ensure_set

if [ "$LOCAL_ONLY" -eq 1 ]; then
  # Boot path: runs before ufw with no network. Never fails: ufw needs the set to exist,
  # the entries are a bonus (weekly timer / --refresh-lists fill it).
  load_ipset || echo "local list missing/empty — keeping empty ipset $SET (ufw still loads)"
  exit 0
fi

download_lists || echo "using existing list"
load_ipset
REFRESH_EOF
  chmod 755 /usr/local/sbin/scanner-block-refresh.sh
}

_write_scanner_block_units() {
  # v2.8.1: scanner-block runs BEFORE ufw and network-pre.target. ufw.service is itself
  # Before=network-pre.target, so the old "After=network-pre.target" + "Before=ufw.service"
  # was an ordering cycle → systemd dropped scanner-block at boot → no ipset →
  # ufw before.rules failed (half-loaded firewall, INPUT DROP, dead node).
  cat >/etc/systemd/system/scanner-block.service <<'EOF'
[Unit]
Description=Load scanner IP blocklist into ipset (before ufw)
Documentation=https://github.com/gorecvpn/gorecshit
# Managed by gorecshit (v2.8.1+). Early-boot unit: no network needed (--local-only).
DefaultDependencies=no
After=systemd-modules-load.service local-fs.target
Before=ufw.service network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/scanner-block-refresh.sh --local-only

[Install]
WantedBy=multi-user.target ufw.service
EOF

  cat >/etc/systemd/system/scanner-block-refresh.service <<'EOF'
[Unit]
Description=Refresh internet scanner IP blocklist
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/scanner-block-refresh.sh
Nice=10
EOF

  cat >/etc/systemd/system/scanner-block-refresh.timer <<'EOF'
[Unit]
Description=Weekly scanner blocklist refresh

[Timer]
OnCalendar=weekly
Persistent=true
RandomizedDelaySec=3600

[Install]
WantedBy=timers.target
EOF
}

_ipset_bin() {
  local b
  b="$(command -v ipset 2>/dev/null || true)"
  [[ "$b" == /* ]] || b=/usr/sbin/ipset
  printf '%s\n' "$b"
}

_write_ufw_ipset_dropin() {
  # Belt and braces: ufw.service itself creates an (empty) scanner-block set before
  # loading /etc/ufw/before.rules, so ufw can never fail on "Set scanner-block doesn't exist".
  command -v ufw >/dev/null 2>&1 || [[ -f /lib/systemd/system/ufw.service || -f /usr/lib/systemd/system/ufw.service ]] || return 0
  local d=/etc/systemd/system/ufw.service.d f
  f="${d}/gorecshit-ipset.conf"
  backup_file "$f"
  write_content "$f" "# Managed by ${SCRIPT_NAME} ${VERSION} — scanner-block ipset must exist before before.rules loads
[Unit]
Wants=scanner-block.service
After=scanner-block.service

[Service]
ExecStartPre=-$(_ipset_bin) create -exist ${SCANNER_SET} ${SCANNER_SET_OPTS}
"
}

# ---------- v2.8.1: boot order ufw ↔ scanner-block ↔ anti-probe (migration + repair) ----------

_ufw_load_state() {
  # off | ok | failed (chains missing) | half (no RELATED,ESTABLISHED) | unitfailed
  command -v ufw >/dev/null 2>&1 || { echo off; return 0; }
  command -v iptables >/dev/null 2>&1 || { echo off; return 0; }
  grep -qiE '^[[:space:]]*ENABLED[[:space:]]*=[[:space:]]*yes' /etc/ufw/ufw.conf 2>/dev/null || { echo off; return 0; }
  if ! iptables -L ufw-user-input -n >/dev/null 2>&1 || ! iptables -L ufw-before-input -n >/dev/null 2>&1; then
    echo failed; return 0
  fi
  # here-string, not a pipe: grep -q + pipefail could turn SIGPIPE into a false "half"
  if ! grep -qE -- '--ctstate (RELATED,ESTABLISHED|ESTABLISHED,RELATED) -j ACCEPT' \
       <<<"$(iptables -S ufw-before-input 2>/dev/null)"; then
    echo half; return 0
  fi
  if systemctl is-failed --quiet ufw.service 2>/dev/null; then
    echo unitfailed; return 0
  fi
  echo ok
}

_ensure_scanner_ipset() {
  command -v ipset >/dev/null 2>&1 || return 0
  ipset list -n "$SCANNER_SET" >/dev/null 2>&1 && return 0
  if [[ -x /usr/local/sbin/scanner-block-refresh.sh ]]; then
    /usr/local/sbin/scanner-block-refresh.sh --local-only >/dev/null 2>&1 || true
  fi
  ipset list -n "$SCANNER_SET" >/dev/null 2>&1 && return 0
  # shellcheck disable=SC2086  # SCANNER_SET_OPTS is a word list on purpose
  ipset create -exist "$SCANNER_SET" $SCANNER_SET_OPTS 2>/dev/null || true
}

_save_iptables_snapshot() {
  # Files at the top of BACKUP_ROOT (not a sub-dir → never picked as "latest" by --rollback)
  local tag="$1" f
  mkdir -p "$BACKUP_ROOT"
  f="${BACKUP_ROOT}/iptables-${TS}-${tag}"
  if command -v iptables-save >/dev/null 2>&1; then iptables-save >"${f}.v4" 2>/dev/null || true; fi
  if command -v ip6tables-save >/dev/null 2>&1; then ip6tables-save >"${f}.v6" 2>/dev/null || true; fi
  log "Снимок правил: ${f}.v4 / .v6"
}

_antiprobe_hooked() {
  iptables -C ufw-before-input -j GORECSHIT-ANTIPROBE 2>/dev/null \
    || iptables -C INPUT -j GORECSHIT-ANTIPROBE 2>/dev/null
}

_restart_antiprobe() {
  [[ -e /etc/systemd/system/gorecshit-anti-probe.service || -x /usr/local/sbin/gorecshit-anti-probe.sh ]] || return 0
  systemctl reset-failed gorecshit-anti-probe.service >/dev/null 2>&1 || true
  if [[ -e /etc/systemd/system/gorecshit-anti-probe.service ]] \
     && systemctl restart gorecshit-anti-probe.service >/dev/null 2>&1; then
    return 0
  fi
  [[ -x /usr/local/sbin/gorecshit-anti-probe.sh ]] && /usr/local/sbin/gorecshit-anti-probe.sh >/dev/null 2>&1
}

_reapply_gorecshit_fw_scripts() {
  # Everything hooked into chains that ufw reload rebuilds (all scripts are idempotent)
  _restart_antiprobe || warn "anti-probe: перезапуск не удался — journalctl -u gorecshit-anti-probe"
  local f
  for f in /usr/local/sbin/docker-user-*.sh /usr/local/sbin/gorecshit-egress-guard.sh \
           /usr/local/sbin/gorecshit-fingerprint-net.sh /usr/local/sbin/gorecshit-hotpath.sh; do
    [[ -x "$f" ]] || continue
    "$f" >/dev/null 2>&1 || warn "re-apply $(basename "$f") вернул ошибку"
  done
}

_repair_ufw_if_broken() {
  local st
  st="$(_ufw_load_state)"
  case "$st" in
    off) return 0 ;;
    ok)  ok "UFW загружен полностью (RELATED,ESTABLISHED на месте)"; return 0 ;;
  esac
  warn "UFW не загружен до конца (состояние: ${st}) — чиню: ipset → ufw reload (без disable/enable, SSH не рвётся)"
  _save_iptables_snapshot "before-ufw-repair"
  _ensure_scanner_ipset
  local out=""
  if ! out="$(ufw --force reload 2>&1)"; then
    warn "ufw reload: ${out}"
  fi
  # ufw-init start is a no-op once chains are loaded ("already started") → only marks the unit active
  systemctl reset-failed ufw.service >/dev/null 2>&1 || true
  systemctl start ufw.service >/dev/null 2>&1 || true
  _reapply_gorecshit_fw_scripts
  st="$(_ufw_load_state)"
  if [[ "$st" == "ok" ]]; then
    ok "UFW починен: правила загружены полностью, gorecshit-цепочки переприменены"
  else
    err "UFW всё ещё в состоянии «${st}» — смотрите: journalctl -u ufw -b; правила до починки: ${BACKUP_ROOT}/iptables-${TS}-before-ufw-repair.v4"
    return 1
  fi
}

_boot_order_units() {
  # Unit file paths (verify wants paths on older systemd); drop-ins/refs resolve by name
  local u d
  for u in scanner-block.service ufw.service gorecshit-anti-probe.service \
           gorecshit-fingerprint-net.service gorecshit-egress-guard.service gorecshit-nic-tune.service; do
    for d in /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
      if [[ -f "$d/$u" ]]; then printf '%s\n' "$d/$u"; break; fi
    done
  done
  for u in /etc/systemd/system/docker-user-*.service; do
    [[ -f "$u" ]] && printf '%s\n' "$u"
  done
  return 0
}

_boot_order_cycles() {
  # Prints "ordering cycle" lines found by systemd-analyze verify on gorecshit's units (empty = none)
  command -v systemd-analyze >/dev/null 2>&1 || return 0
  local -a units=()
  mapfile -t units < <(_boot_order_units)
  [[ ${#units[@]} -gt 0 ]] || return 0
  local man=()
  grep -q -- '--man' <<<"$(systemd-analyze verify --help 2>/dev/null)" && man=(--man=no)
  timeout 60 systemd-analyze verify "${man[@]}" "${units[@]}" 2>&1 | grep -i 'ordering cycle' | sort -u | head -10 || true
}

_boot_order_journal_cycles() {
  command -v journalctl >/dev/null 2>&1 || return 0
  journalctl -b 0 --no-pager -o cat 2>/dev/null | grep -i 'ordering cycle' \
    | grep -E 'scanner-block|ufw|gorecshit|docker-user' | sort -u | head -5 || true
}

_antiprobe_patch_script() {
  local sc=/usr/local/sbin/gorecshit-anti-probe.sh tmp
  [[ -f "$sc" ]] || return 0
  if ! grep -q '^# Hook into ufw-before-input' "$sc"; then
    warn "anti-probe: в $sc нет маркера «# Hook into ufw-before-input» — перегенерируйте пунктом 1"
    return 1
  fi
  tmp="$(mktemp)"
  awk '/^# Hook into ufw-before-input/{exit} {print}' "$sc" >"$tmp"
  _antiprobe_hook_tail >>"$tmp"
  if cmp -s "$tmp" "$sc"; then rm -f "$tmp"; return 0; fi
  if ! bash -n "$tmp" 2>/dev/null; then
    rm -f "$tmp"; warn "anti-probe: новый скрипт не прошёл bash -n — оставлен старый"; return 1
  fi
  backup_file "$sc"
  cat "$tmp" >"$sc"
  chmod 755 "$sc"
  rm -f "$tmp"
  ok "anti-probe: вставка в цепочку теперь после RELATED,ESTABLISHED (без фиксированного индекса)"
}

migrate_boot_order() {
  # $1=1 → explicit (--fix-boot): verbose, check ufw even without scanner-block/anti-probe
  local explicit="${1:-0}"
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then
    [[ "$explicit" -eq 1 ]] && { err "Нужен root: sudo gorecshit --fix-boot"; return 1; }
    return 0
  fi
  local have_sb=0 have_ap=0
  [[ -e /usr/local/sbin/scanner-block-refresh.sh || -e /etc/systemd/system/scanner-block.service ]] && have_sb=1
  [[ -e /usr/local/sbin/gorecshit-anti-probe.sh || -e /etc/systemd/system/gorecshit-anti-probe.service ]] && have_ap=1
  if [[ "$have_sb" -eq 0 && "$have_ap" -eq 0 && "$explicit" -eq 0 ]]; then
    return 0
  fi
  step "Порядок запуска firewall после перезагрузки (scanner-block → ufw → anti-probe)"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b rewrite scanner-block units/script, ufw.service.d/gorecshit-ipset.conf, anti-probe unit/hook; daemon-reload; ufw reload if half-loaded\n' \
      "${C_YEL}" "${C_RESET}"
    return 0
  fi
  # Full apply already has BACKUP_DIR+rollback.sh; standalone run keeps its file backups
  # outside BACKUP_ROOT so «--rollback» still picks the last real install.
  local BACKUP_DIR="$BACKUP_DIR"
  [[ -f "${BACKUP_DIR}/rollback.sh" ]] || BACKUP_DIR="/var/lib/gorecshit/backups/boot-order-${TS}"
  mkdir -p "$BACKUP_DIR"

  if [[ "$have_sb" -eq 1 ]]; then
    local f
    for f in /usr/local/sbin/scanner-block-refresh.sh /etc/systemd/system/scanner-block.service \
             /etc/systemd/system/scanner-block-refresh.service /etc/systemd/system/scanner-block-refresh.timer; do
      backup_file "$f"
    done
    _write_scanner_refresh_script
    _write_scanner_block_units
    _write_ufw_ipset_dropin
  elif [[ -f /etc/ufw/before.rules ]] && grep -q -- "--match-set ${SCANNER_SET} " /etc/ufw/before.rules; then
    _write_ufw_ipset_dropin
  fi
  if [[ "$have_ap" -eq 1 ]]; then
    _antiprobe_patch_script || true
    backup_file /etc/systemd/system/gorecshit-anti-probe.service
    _write_antiprobe_unit /usr/local/sbin/gorecshit-anti-probe.sh /etc/systemd/system/gorecshit-anti-probe.service
  fi
  systemctl daemon-reload >/dev/null 2>&1 || true
  if [[ "$have_sb" -eq 1 ]]; then
    systemctl reenable scanner-block.service >/dev/null 2>&1 || systemctl enable scanner-block.service >/dev/null 2>&1 || true
    systemctl is-active --quiet scanner-block.service 2>/dev/null \
      || systemctl start scanner-block.service >/dev/null 2>&1 || true
    _ensure_scanner_ipset
  fi
  [[ "$have_ap" -eq 1 ]] && { systemctl enable gorecshit-anti-probe.service >/dev/null 2>&1 || true; }
  ok "Юниты переписаны: scanner-block (до ufw, без After=network-pre), ufw drop-in с ipset, anti-probe после ufw"

  local cyc
  cyc="$(_boot_order_cycles)"
  if [[ -n "$cyc" ]]; then
    warn "systemd-analyze всё ещё видит цикл порядка запуска:"
    printf '%s\n' "$cyc" | sed 's/^/    /'
  else
    ok "Циклов порядка запуска нет (systemd-analyze verify)"
  fi

  local rc=0
  _repair_ufw_if_broken || rc=1
  if [[ "$have_ap" -eq 1 ]]; then
    if ! systemctl is-active --quiet gorecshit-anti-probe.service 2>/dev/null || ! _antiprobe_hooked; then
      if _restart_antiprobe && _antiprobe_hooked; then
        ok "anti-probe перезапущен и подключён"
      else
        warn "anti-probe не поднялся — journalctl -u gorecshit-anti-probe -b"; rc=1
      fi
    fi
  fi
  if [[ "$rc" -eq 0 ]]; then
    mkdir -p "$(dirname "$BOOT_ORDER_MARKER")"
    date -Is >"$BOOT_ORDER_MARKER" 2>/dev/null || true
  fi
  return "$rc"
}

run_fix_boot_only() {
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then
    err "Нужен root: sudo gorecshit --fix-boot"; exit 1
  fi
  # v2.8.3: сайт в режиме public на ноде → selfsteal (сюда же приходит --update из v2.8.1+)
  site_fix_443 0 || warn "Сайт-маскировка не переведена в selfsteal — повтор: sudo gorecshit --site-fix-443"
  if migrate_boot_order 1; then
    ok "Готово. После следующей перезагрузки проверьте: gorecshit --audit (раздел «Порядок запуска firewall»)"
  else
    exit 1
  fi
}

_audit_boot_order() {
  step "Порядок запуска firewall после перезагрузки (ufw / scanner-block / anti-probe)"
  local u=/etc/systemd/system/scanner-block.service
  if [[ -f "$u" ]]; then
    if grep -qE '^After=.*network-pre\.target' "$u"; then
      _audit_err "scanner-block.service старый (After=network-pre.target → цикл с ufw) — исправить: sudo gorecshit --fix-boot"
    else
      _audit_ok "scanner-block.service: запускается до ufw, без цикла"
    fi
    if [[ -f /etc/systemd/system/ufw.service.d/gorecshit-ipset.conf ]]; then
      _audit_ok "ufw drop-in создаёт ipset ${SCANNER_SET} перед загрузкой before.rules"
    else
      _audit_warn "Нет /etc/systemd/system/ufw.service.d/gorecshit-ipset.conf — sudo gorecshit --fix-boot"
    fi
    if systemctl is-active --quiet scanner-block.service 2>/dev/null; then
      _audit_ok "scanner-block.service active"
    else
      _audit_warn "scanner-block.service не active ($(systemctl is-active scanner-block.service 2>/dev/null || true))"
    fi
    if command -v ipset >/dev/null 2>&1 && ipset list -n "$SCANNER_SET" >/dev/null 2>&1; then
      _audit_ok "ipset ${SCANNER_SET} есть"
    else
      _audit_err "ipset ${SCANNER_SET} нет — ufw не сможет загрузить before.rules после reload/перезагрузки"
    fi
  fi
  local cyc jcyc
  cyc="$(_boot_order_cycles)"
  if [[ -n "$cyc" ]]; then
    _audit_err "Цикл порядка запуска (systemd-analyze verify):"
    printf '%s\n' "$cyc" | sed 's/^/      /'
  elif command -v systemd-analyze >/dev/null 2>&1; then
    _audit_ok "Циклов порядка запуска в юнитах gorecshit нет (systemd-analyze verify)"
  fi
  jcyc="$(_boot_order_journal_cycles)"
  if [[ -n "$jcyc" ]]; then
    if [[ -z "$cyc" && -f "$BOOT_ORDER_MARKER" ]]; then
      _audit_info "В журнале текущей загрузки был цикл (до исправления) — пропадёт после перезагрузки"
    else
      _audit_err "В журнале текущей загрузки есть «ordering cycle»:"
      printf '%s\n' "$jcyc" | sed 's/^/      /'
    fi
  fi
  local st
  st="$(_ufw_load_state)"
  case "$st" in
    ok)  _audit_ok "UFW active и загружен полностью (RELATED,ESTABLISHED в ufw-before-input)" ;;
    off) _audit_info "UFW не включён" ;;
    *)   _audit_err "UFW загружен не полностью (${st}) — нода может быть недоступна; чинить: sudo gorecshit --fix-boot" ;;
  esac
  if [[ -e /etc/systemd/system/gorecshit-anti-probe.service ]]; then
    if systemctl is-active --quiet gorecshit-anti-probe.service 2>/dev/null && _antiprobe_hooked; then
      _audit_ok "anti-probe active и подключён"
    else
      _audit_err "anti-probe не active или не подключён к цепочке — sudo gorecshit --fix-boot"
    fi
    if grep -q 'iptables -I ufw-before-input 4 ' /usr/local/sbin/gorecshit-anti-probe.sh 2>/dev/null; then
      _audit_warn "anti-probe.sh со старой вставкой по индексу 4 — sudo gorecshit --fix-boot"
    fi
  fi
}

install_blocklist() {
  if [[ "$DO_BLOCKLIST" -eq 0 ]]; then
    warn "Skipping scanner blocklist (--no-blocklist)"
    return 0
  fi
  step "Scanner blocklist (ipset + mirrors + weekly timer)"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b install /usr/local/sbin/scanner-block-refresh.sh (mirrors + parallel)\n' "${C_YEL}" "${C_RESET}"
    printf '%b[DRY]%b never-block + --blocklist-from fallback\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi

  mkdir -p /etc/scanner-block
  backup_file /usr/local/sbin/scanner-block-refresh.sh
  backup_file /etc/systemd/system/scanner-block.service
  backup_file /etc/systemd/system/scanner-block-refresh.service
  backup_file /etc/systemd/system/scanner-block-refresh.timer
  backup_file /etc/scanner-block/never-block.txt
  if [[ -n "$BLOCKLIST_FROM" ]]; then
    printf '%s\n' "$BLOCKLIST_FROM" >/etc/scanner-block/blocklist-from.conf
  fi

  {
    echo "# Managed by ${SCRIPT_NAME} — never include these in scanner-block"
    echo "$PANEL_IP"
    if [[ -n "$SSH_CLIENT_IP" ]]; then echo "$SSH_CLIENT_IP"; fi
    local a
    while IFS= read -r a; do echo "$a"; done < <(foreach_csv_ip "$ALLOW_SSH_FROM")
    while IFS= read -r a; do echo "$a"; done < <(foreach_csv_ip "$RELAY_IPS")
    echo "10.0.0.0/8"
    echo "172.16.0.0/12"
    echo "192.168.0.0/16"
    echo "127.0.0.0/8"
    echo "169.254.0.0/16"
    # Yandex / common CDN edge (harmless if unused)
    echo "5.45.192.0/18"
    echo "5.255.192.0/18"
    echo "37.9.64.0/18"
    echo "37.140.128.0/18"
    echo "77.88.0.0/18"
    echo "87.250.224.0/19"
    echo "93.158.128.0/18"
    echo "95.108.128.0/17"
    echo "141.8.128.0/18"
    echo "178.154.128.0/17"
    echo "213.180.192.0/19"
    echo "185.32.186.0/23"
    echo "185.32.184.0/22"
  } >/etc/scanner-block/never-block.txt

  _write_scanner_refresh_script

  _write_scanner_block_units
  _write_ufw_ipset_dropin

  systemctl daemon-reload
  # reenable: [Install] gained WantedBy=ufw.service in v2.8.1 → refresh the .wants symlinks
  systemctl reenable scanner-block.service >/dev/null 2>&1 || systemctl enable scanner-block.service >/dev/null 2>&1 || true
  systemctl enable --now scanner-block-refresh.timer >/dev/null 2>&1 || true

  # If --blocklist-from set and current list empty / first run preference
  if [[ -n "$BLOCKLIST_FROM" && ! -s /etc/scanner-block/blocklist.txt ]]; then
    log "Пробуем --blocklist-from=${BLOCKLIST_FROM} до сетевой загрузки"
  fi

  /usr/local/sbin/scanner-block-refresh.sh || warn "Initial blocklist refresh failed; will retry via timer / --blocklist-from"
  systemctl start scanner-block.service || true
  local cnt
  cnt="$(ipset list scanner-block 2>/dev/null | grep -cE '^[0-9]' || echo 0)"
  if [[ "${cnt:-0}" -eq 0 ]]; then
    warn "ipset scanner-block пуст после refresh — проверьте сеть/зеркала/--blocklist-from"
  else
    ok "Scanner blocklist установлен (${cnt} entries)"
  fi
}


# ---------- Hide server fingerprints (menu «Скрыть отпечатки» / --stealth) ----------
# Safe: no speed knobs, no IPv6 flip, no client-port/firewall rewrite, no panel edits.
# Risky stops/renames ask via /dev/tty (default No).

_fp_ask_yn() {
  # _fp_ask_yn "question" default_no=1 -> returns 0 if yes
  local q="$1" def_no="${2:-1}" ans=""
  if ! can_prompt_user; then
    # non-interactive: skip risky actions
    return 1
  fi
  if [[ "$def_no" -eq 1 ]]; then
    prompt_user "${q} [y/N] " ans
    [[ "$ans" =~ ^[Yy]$ ]]
  else
    prompt_user "${q} [Y/n] " ans
    [[ -z "$ans" || "$ans" =~ ^[Yy]$ ]]
  fi
}

_fp_hostname_suspicious() {
  local h="$1"
  h="$(printf '%s' "$h" | tr '[:upper:]' '[:lower:]')"
  case "$h" in
    *vpn*|*node*|*xray*|*vless*|*reality*|*proxy*|*remna*|*v2ray*|*singbox*|*sing-box*|*hysteria*|*trojan*)
      return 0 ;;
  esac
  case "$h" in
    vm-*|vps-*|server-*|cloud-*|ubuntu-*|debian-*|centos-*|rocky-*|alma-*|host-*|dedicated-*|kvm-*|lxc-*|openvz-*)
      return 0 ;;
  esac
  # ip-style / bare numeric hostnames
  if [[ "$h" =~ ^ip-[0-9]+-[0-9]+-[0-9]+-[0-9]+ ]]; then return 0; fi
  if [[ "$h" =~ ^[0-9]+-[0-9]+-[0-9]+-[0-9]+ ]]; then return 0; fi
  if [[ "$h" =~ ^(host|srv|s|n)[0-9]{2,}$ ]]; then return 0; fi
  return 1
}

_fp_note_masked_service() {
  local s="$1"
  [[ -n "$s" ]] || return 0
  mkdir -p "$BACKUP_DIR" 2>/dev/null || true
  if [[ "$DRY_RUN" -eq 0 ]]; then
    grep -qxF "$s" "${BACKUP_DIR}/fingerprint-masked-services.txt" 2>/dev/null || \
      echo "$s" >>"${BACKUP_DIR}/fingerprint-masked-services.txt"
  fi
}

_fp_ensure_rollback_extras() {
  # Append fingerprint restore helpers into rollback.sh (idempotent marker).
  [[ "$DRY_RUN" -eq 0 ]] || return 0
  local rb="${BACKUP_DIR}/rollback.sh"
  [[ -f "$rb" ]] || return 0
  if grep -q 'gorecshit-fingerprint-restore' "$rb" 2>/dev/null; then
    return 0
  fi
  cat >>"$rb" <<'RBEOF'

# gorecshit-fingerprint-restore
if [[ -f "$BACKUP_DIR/fingerprint-masked-services.txt" ]]; then
  while IFS= read -r _svc; do
    [[ -n "$_svc" ]] || continue
    systemctl unmask "$_svc" 2>/dev/null || true
  done < "$BACKUP_DIR/fingerprint-masked-services.txt"
fi
if [[ -f /etc/hostname ]]; then
  hostnamectl set-hostname "$(tr -d ' \t\r\n' </etc/hostname)" 2>/dev/null || true
fi
# reload ssh after banner restore (only if the restored config is valid)
install -d -m 0755 -o root -g root /run/sshd 2>/dev/null || mkdir -p /run/sshd 2>/dev/null || true
if sshd -t 2>/dev/null; then
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    if systemctl is-active --quiet ssh.service 2>/dev/null; then systemctl reload ssh.service 2>/dev/null || true; fi
  else
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  fi
fi
RBEOF
}

configure_fingerprint_hiding() {
  step "Скрытие отпечатков сервера (без потери скорости)"
  echo "Не трогаем: IPv6, клиентские порты UFW, Docker compose, настройки панели (tcp_timestamps — только вернуть как у Linux, по вопросу)."
  local -a done_msgs=()

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b fingerprint: SSH banners/motd, optional hostname, TTL/ICMP fingerprint sysctl, closed-port DROP tip, mask noisy services (ask), docker listen report, server_tokens\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi

  mkdir -p "$BACKUP_DIR" "$MARKER_DIR" 2>/dev/null || true

  # ---- SSH banners / MOTD ----
  step "SSH / MOTD: убрать версию и рекламу"
  backup_file /etc/ssh/sshd_config
  backup_file /etc/ssh/sshd_config.d/99-hardening.conf
  backup_file /etc/ssh/sshd_config.d/99-gorecshit-fingerprint.conf
  backup_file /etc/issue.net
  backup_file /etc/issue
  backup_file /etc/motd

  local ssh_fp="/etc/ssh/sshd_config.d/99-gorecshit-fingerprint.conf"
  local ssh_body="# Managed by ${SCRIPT_NAME} ${VERSION} — fingerprint hide (Banner/DebianBanner)
Banner none
DebianBanner no
"
  # Validate DebianBanner support
  local prc=0
  sshd_probe_option "DebianBanner no" "Banner none" || prc=$?
  if [[ "$prc" -ne 0 ]]; then
    ssh_body="# Managed by ${SCRIPT_NAME} ${VERSION}
Banner none
"
    if [[ "$prc" -eq 1 ]]; then
      warn "DebianBanner не поддерживается этим sshd — только Banner none"
    else
      warn "Проверка DebianBanner не удалась по другой причине — только Banner none:"
      sshd_print_err
    fi
  fi
  write_content "$ssh_fp" "$ssh_body"
  if sshd_test; then
    sshd_apply_config 0
    ok "SSH: Banner none, DebianBanner no (если поддерживается)"
    done_msgs+=("SSH-баннер версии скрыт")
  else
    warn "sshd -t после fingerprint drop-in не прошёл — откатываю drop-in. Вывод sshd -t:"
    sshd_print_err
    rm -f "$ssh_fp"
    if [[ -f "${BACKUP_DIR}${ssh_fp}" ]]; then
      cp -a "${BACKUP_DIR}${ssh_fp}" "$ssh_fp" 2>/dev/null || true
    fi
  fi

  # Clear issue.net / issue ads (keep empty file so Banner none still fine)
  if [[ -f /etc/issue.net ]]; then
    if [[ -s /etc/issue.net ]]; then
      : >/etc/issue.net
      ok "Очищен /etc/issue.net"
      done_msgs+=("очищен /etc/issue.net")
    fi
  fi
  if [[ -f /etc/motd ]] && [[ -s /etc/motd ]]; then
    # only blank if looks like vendor ad
    if grep -qiE 'ubuntu|debian|welcome|authorized|legal|cloud|vpn|xray|remna|vless|reality|v2ray|proxy|marzban' /etc/motd 2>/dev/null; then
      : >/etc/motd
      ok "Очищен /etc/motd"
      done_msgs+=("очищен /etc/motd")
    fi
  fi

  # Disable update-motd news/ads (chmod -x, don't delete — reversible via backup)
  local motd_f
  for motd_f in \
    /etc/update-motd.d/10-help-text \
    /etc/update-motd.d/50-motd-news \
    /etc/update-motd.d/80-livepatch \
    /etc/update-motd.d/91-release-upgrade \
    /etc/update-motd.d/91-contract-ua-esm-status \
    /etc/update-motd.d/92-unattended-upgrade \
    /etc/update-motd.d/95-hwe-eol \
    /etc/update-motd.d/97-overlayroot \
    /etc/update-motd.d/98-fsck-at-reboot \
    /etc/update-motd.d/98-reboot-required; do
    if [[ -f "$motd_f" && -x "$motd_f" ]]; then
      backup_file "$motd_f"
      chmod a-x "$motd_f" 2>/dev/null || true
    fi
  done
  if [[ -f /etc/default/motd-news ]]; then
    backup_file /etc/default/motd-news
    if grep -qE '^ENABLED=' /etc/default/motd-news; then
      sed -i 's/^ENABLED=.*/ENABLED=0/' /etc/default/motd-news
    else
      echo 'ENABLED=0' >>/etc/default/motd-news
    fi
    ok "motd-news отключён"
    done_msgs+=("motd-news/update-motd ads отключены")
  else
    ok "Скрипты update-motd (help/news) отключены при наличии"
    done_msgs+=("update-motd help/news отключены")
  fi

  # ---- Hostname (ask, default No) ----
  step "Hostname"
  local cur_host
  cur_host="$(hostname -s 2>/dev/null || hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo unknown)"
  if _fp_hostname_suspicious "$cur_host"; then
    warn "Hostname «${cur_host}» похож на шаблон провайдера/VPN"
    if _fp_ask_yn "Переименовать в нейтральный web-<random>? (по умолчанию нет)" 1; then
      local hex newhost
      hex="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 6)"
      newhost="web-${hex}"
      backup_file /etc/hostname
      backup_file /etc/hosts
      backup_file /etc/cloud/cloud.cfg
      hostnamectl set-hostname "$newhost" 2>/dev/null || echo "$newhost" >/etc/hostname
      if grep -qE '^127\.0\.1\.1' /etc/hosts; then
        sed -i -E "s/^127\\.0\\.1\\.1.*/127.0.1.1\t${newhost}/" /etc/hosts
      else
        echo -e "127.0.1.1\t${newhost}" >>/etc/hosts
      fi
      if [[ -f /etc/cloud/cloud.cfg ]]; then
        if grep -q '^preserve_hostname:' /etc/cloud/cloud.cfg; then
          sed -i 's/^preserve_hostname:.*/preserve_hostname: true/' /etc/cloud/cloud.cfg
        else
          echo 'preserve_hostname: true' >>/etc/cloud/cloud.cfg
        fi
      fi
      mkdir -p /etc/cloud/cloud.cfg.d
      backup_file /etc/cloud/cloud.cfg.d/99-gorecshit-hostname.cfg
      echo 'preserve_hostname: true' >/etc/cloud/cloud.cfg.d/99-gorecshit-hostname.cfg
      ok "Hostname: ${cur_host} → ${newhost}"
      done_msgs+=("hostname ${cur_host} → ${newhost}")
    else
      log "Hostname оставлен: ${cur_host}"
    fi
  else
    ok "Hostname «${cur_host}» выглядит нейтрально — не меняем"
  fi

  # ---- TCP/IP fingerprint sysctl (no tcp_timestamps change) ----
  step "TCP/IP / ICMP fingerprint (без tcp_timestamps)"
  backup_file /etc/sysctl.d/99-gorecshit-fingerprint.conf
  local cur_ttl
  cur_ttl="$(sysctl -n net.ipv4.ip_default_ttl 2>/dev/null || echo 64)"
  local ttl_line="net.ipv4.ip_default_ttl = 64"
  if [[ "$cur_ttl" == "64" ]]; then
    log "ip_default_ttl уже 64"
  fi
  write_content /etc/sysctl.d/99-gorecshit-fingerprint.conf \
"# Managed by ${SCRIPT_NAME} ${VERSION} — OS fingerprint soften (speed-safe)
# Do NOT set tcp_timestamps=0 here (скорость/PAWS).
${ttl_line}
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.icmp_ignore_bogus_error_responses = 1
"
  sysctl -p /etc/sysctl.d/99-gorecshit-fingerprint.conf >/dev/null 2>&1 || true
  ok "sysctl: ttl=64, ignore broadcasts, no send/accept redirects"
  done_msgs+=("sysctl fingerprint (TTL/ICMP redirects/broadcasts)")
  # v2.9.0: tcp_timestamps=0 от старого --tcp-timestamps-off сам выделяет сервер — предлагаем вернуть как у Linux
  if [[ -f /etc/sysctl.d/99-gorecshit-tcp-timestamps.conf ]] || [[ "$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || echo 1)" == "0" ]]; then
    warn "tcp_timestamps=0 — почти все Linux-серверы шлют timestamps; отключённые выделяют сервер в пассивном отпечатке (JA4T)"
    if _fp_ask_yn "Вернуть tcp_timestamps=1 (как у обычного Linux; на скорость не влияет)?" 0; then
      backup_file /etc/sysctl.d/99-gorecshit-tcp-timestamps.conf
      rm -f /etc/sysctl.d/99-gorecshit-tcp-timestamps.conf
      sysctl -w net.ipv4.tcp_timestamps=1 >/dev/null 2>&1 || true
      ok "tcp_timestamps=1"
      done_msgs+=("tcp_timestamps=1 (как у обычного Linux)")
    fi
  fi

  # ICMP timestamp (13/14) and address-mask (17/18) DROP — dedicated chain, does not touch echo policy beyond existing
  if command -v iptables >/dev/null 2>&1; then
    iptables -N GORECSHIT-FP 2>/dev/null || iptables -F GORECSHIT-FP 2>/dev/null || true
    iptables -C GORECSHIT-FP -p icmp --icmp-type timestamp-request -j DROP 2>/dev/null || \
      iptables -A GORECSHIT-FP -p icmp --icmp-type timestamp-request -j DROP 2>/dev/null || true
    iptables -C GORECSHIT-FP -p icmp --icmp-type timestamp-reply -j DROP 2>/dev/null || \
      iptables -A GORECSHIT-FP -p icmp --icmp-type timestamp-reply -j DROP 2>/dev/null || true
    iptables -C GORECSHIT-FP -p icmp --icmp-type address-mask-request -j DROP 2>/dev/null || \
      iptables -A GORECSHIT-FP -p icmp --icmp-type address-mask-request -j DROP 2>/dev/null || true
    iptables -C GORECSHIT-FP -p icmp --icmp-type address-mask-reply -j DROP 2>/dev/null || \
      iptables -A GORECSHIT-FP -p icmp --icmp-type address-mask-reply -j DROP 2>/dev/null || true
    # Hook once at top of INPUT for icmp only
    iptables -C INPUT -p icmp -j GORECSHIT-FP 2>/dev/null || \
      iptables -I INPUT 1 -p icmp -j GORECSHIT-FP 2>/dev/null || true
    ok "iptables: DROP ICMP timestamp/address-mask (echo не трогаем здесь)"
    done_msgs+=("ICMP timestamp/address-mask DROP")

    # Persist via simple oneshot (no UFW client-port changes)
    local fp_script="/usr/local/sbin/gorecshit-fingerprint-net.sh"
    local fp_unit="/etc/systemd/system/gorecshit-fingerprint-net.service"
    backup_file "$fp_script"
    backup_file "$fp_unit"
    write_content "$fp_script" \
'#!/usr/bin/env bash
# Managed by gorecshit — restore ICMP fingerprint DROP chain (idempotent)
set -euo pipefail
command -v iptables >/dev/null 2>&1 || exit 0
iptables -N GORECSHIT-FP 2>/dev/null || true
iptables -F GORECSHIT-FP 2>/dev/null || true
iptables -A GORECSHIT-FP -p icmp --icmp-type timestamp-request -j DROP
iptables -A GORECSHIT-FP -p icmp --icmp-type timestamp-reply -j DROP
iptables -A GORECSHIT-FP -p icmp --icmp-type address-mask-request -j DROP
iptables -A GORECSHIT-FP -p icmp --icmp-type address-mask-reply -j DROP
iptables -C INPUT -p icmp -j GORECSHIT-FP 2>/dev/null || iptables -I INPUT 1 -p icmp -j GORECSHIT-FP
'
    chmod 755 "$fp_script"
    write_content "$fp_unit" \
"[Unit]
Description=gorecshit fingerprint ICMP hide (timestamp/address-mask DROP)
After=network-pre.target ufw.service
Before=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/gorecshit-fingerprint-net.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
"
    systemctl daemon-reload
    systemctl enable --now gorecshit-fingerprint-net.service >/dev/null 2>&1 || true
  fi

  # Closed TCP ports: silent DROP if UFW present (no RST). Do not rewrite client allows.
  step "Закрытые TCP-порты (DROP без RST)"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiE 'Status:\s*active'; then
    backup_file /etc/default/ufw
    if grep -q '^DEFAULT_INPUT_POLICY=' /etc/default/ufw 2>/dev/null; then
      sed -i 's/^DEFAULT_INPUT_POLICY=.*/DEFAULT_INPUT_POLICY="DROP"/' /etc/default/ufw || true
    fi
    if iptables -L ufw-reject-input -n >/dev/null 2>&1; then
      iptables -C ufw-reject-input -j DROP 2>/dev/null || iptables -I ufw-reject-input 1 -j DROP 2>/dev/null || true
    fi
    ok "UFW INPUT policy DROP; ufw-reject-input → DROP (ESTABLISHED/клиентские правила не трогали)"
    done_msgs+=("закрытые порты: DROP вместо RST (через UFW)")
  else
    warn "UFW неактивен — полную тишину закрытых портов без риска для SSH даёт пункт меню 1; пропускаем смену INPUT policy"
  fi

  # ---- Noisy services (ask) ----
  step "Сервисы, светящие ОС (только если установлены)"
  local svc unit_state
  for svc in rpcbind avahi-daemon cups cups-browsed snmpd exim4 postfix; do
    if systemctl list-unit-files "${svc}.service" 2>/dev/null | grep -q "${svc}.service"; then
      unit_state="$(systemctl is-enabled "${svc}.service" 2>/dev/null || true)"
      if systemctl is-active --quiet "${svc}.service" 2>/dev/null || [[ "$unit_state" == "enabled" ]]; then
        # skip postfix/exim if clearly only localhost — still ask
        warn "Обнаружен сервис ${svc} (enabled/active)"
        if _fp_ask_yn "Остановить и mask ${svc}? (может убрать лишний отпечаток; по умолчанию нет)" 1; then
          backup_file "/etc/systemd/system/${svc}.service"
          systemctl stop "${svc}.service" 2>/dev/null || true
          systemctl disable "${svc}.service" 2>/dev/null || true
          systemctl mask "${svc}.service" 2>/dev/null || true
          _fp_note_masked_service "${svc}.service"
          ok "Сервис ${svc}: stop+mask"
          done_msgs+=("mask ${svc}")
        else
          log "Сервис ${svc} оставлен"
        fi
      fi
    fi
  done

  # ---- Docker report only ----
  step "Docker: отчёт (без правок compose)"
  if command -v docker >/dev/null 2>&1; then
    local dhost pub
    dhost="$(docker info --format '{{.ListenerSecurity}}' 2>/dev/null || true)"
    # Check dockerd listening on 2375/2376
    if ss -lntp 2>/dev/null | grep -qE '[:.]2375\s|[:.]2376\s'; then
      warn "Docker API слушает 2375/2376 публично — закройте (не меняем daemon.json здесь)"
      done_msgs+=("WARN: docker 2375/2376 открыт (только отчёт)")
    else
      ok "Docker API 2375/2376 не слушает публично"
    fi
    # Published ports report
    pub="$(docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E '0\.0\.0\.0:|:::' || true)"
    if [[ -n "$pub" ]]; then
      log "Публикации контейнеров (только отчёт, compose не трогаем):"
      printf '%s\n' "$pub" | head -20 | while IFS= read -r line; do
        _audit_info 2>/dev/null || log "  $line"
        # _audit_info may not exist if called outside audit context — use log
      done
      # re-print with log for reliability
      printf '%s\n' "$pub" | head -20 | while IFS= read -r line; do log "  publish: $line"; done
    else
      ok "Лишних publish 0.0.0.0 у контейнеров не видно (или docker ps пуст)"
    fi
  else
    log "Docker не установлен — пропуск"
  fi

  # ---- nginx/apache server_tokens ----
  step "Web: server_tokens / ServerTokens"
  if [[ -d /etc/nginx ]]; then
    local ng
    while IFS= read -r ng; do
      [[ -f "$ng" ]] || continue
      backup_file "$ng"
      if grep -qE '^\s*server_tokens\s+' "$ng" 2>/dev/null; then
        sed -i -E 's/^\s*server_tokens\s+.*/    server_tokens off;/' "$ng" || true
      else
        # inject into http {} if this is nginx.conf
        if [[ "$ng" == */nginx.conf ]] && grep -qE '^\s*http\s*\{' "$ng"; then
          sed -i '/^\s*http\s*{/a\    server_tokens off;' "$ng" || true
        fi
      fi
    done < <(find /etc/nginx -type f \( -name 'nginx.conf' -o -name '*.conf' \) 2>/dev/null | head -40)
    if command -v nginx >/dev/null 2>&1 && nginx -t 2>/dev/null; then
      systemctl reload nginx 2>/dev/null || true
      ok "nginx: server_tokens off"
      done_msgs+=("nginx server_tokens off")
    else
      warn "nginx -t не прошёл или nginx нет в PATH — правки conf оставлены, reload пропущен"
    fi
  fi
  if [[ -d /etc/apache2 ]] || [[ -d /etc/httpd ]]; then
    local ac
    for ac in /etc/apache2/conf-available/security.conf /etc/apache2/conf-enabled/security.conf \
              /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/security.conf; do
      [[ -f "$ac" ]] || continue
      backup_file "$ac"
      if grep -qE '^\s*ServerTokens\s+' "$ac"; then
        sed -i -E 's/^\s*ServerTokens\s+.*/ServerTokens Prod/' "$ac" || true
      else
        echo 'ServerTokens Prod' >>"$ac"
      fi
      if grep -qE '^\s*ServerSignature\s+' "$ac"; then
        sed -i -E 's/^\s*ServerSignature\s+.*/ServerSignature Off/' "$ac" || true
      else
        echo 'ServerSignature Off' >>"$ac"
      fi
    done
    systemctl reload apache2 2>/dev/null || systemctl reload httpd 2>/dev/null || true
    ok "Apache: ServerTokens Prod / ServerSignature Off (если был)"
    done_msgs+=("apache ServerTokens Prod")
  fi

  # Marker
  echo "version=${VERSION}" >"${MARKER_DIR}/fingerprint.done"
  echo "ts=$(date -Iseconds)" >>"${MARKER_DIR}/fingerprint.done"
  backup_file "${MARKER_DIR}/fingerprint.done"
  _fp_ensure_rollback_extras

  echo
  menu_sep
  ok "Скрытие отпечатков завершено (read/write локально, панель не трогали)."
  local m
  printf '%bСделано:%b\n' "${C_BOLD}" "${C_RESET}"
  for m in "${done_msgs[@]}"; do
    printf '  • %s\n' "$m"
  done
  [[ ${#done_msgs[@]} -eq 0 ]] && echo "  • (существенных изменений не потребовалось / всё уже было)"
  echo "Откат: $(rollback_hint_cmd)  или  ${BACKUP_DIR}/rollback.sh"
}

run_fingerprint_only() {
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then
    err "Нужен root для --stealth / «Скрыть отпечатки»"
    exit 1
  fi
  preflight
  write_rollback_script
  configure_fingerprint_hiding
  install_cli_command
}

configure_stealth() {
  if [[ "$DO_STEALTH" -eq 0 ]]; then
    log "Stealth-модуль пропущен"
    return 0
  fi
  step "Стелс: не выглядеть как VPN-нода"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b hide banners; disable default nginx/caddy pages; warn extra listeners; tcp_timestamps optional\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi

  # Extended fingerprint hiding (banners/MOTD/TTL/ICMP FP/services/…)
  configure_fingerprint_hiding

  # Disable nginx default site if present (do not restart docker)
  if [[ -d /etc/nginx ]]; then
    backup_file /etc/nginx/sites-enabled/default
    if [[ -L /etc/nginx/sites-enabled/default || -f /etc/nginx/sites-enabled/default ]]; then
      rm -f /etc/nginx/sites-enabled/default
      if command -v nginx >/dev/null 2>&1 && nginx -t 2>/dev/null; then
        systemctl reload nginx 2>/dev/null || true
      fi
      ok "nginx default site disabled"
    fi
  fi
  # Caddy: if a trivial respond-only default exists on host, leave config but warn — do not break reverse proxy
  if [[ -f /etc/caddy/Caddyfile ]]; then
    if grep -qE '^\s*:80\s*\{' /etc/caddy/Caddyfile 2>/dev/null && grep -qiE 'respond|hello|welcome' /etc/caddy/Caddyfile 2>/dev/null; then
      warn "Обнаружен простой Caddy default/respond — проверьте вручную (не трогаем live proxy)"
    fi
  fi

  # Extra public listeners warning (not client/node/ssh)
  local allow_ports=("22" "$NODE_PORT")
  [[ -n "$SSH_PORT_NEW" ]] && allow_ports+=("$SSH_PORT_NEW")
  local p
  while IFS= read -r p; do [[ -n "$p" ]] && allow_ports+=("$p"); done < <(foreach_csv "$CLIENT_PORTS")
  while IFS= read -r p; do [[ -n "$p" ]] && allow_ports+=("$p"); done < <(foreach_csv "$CLIENT_UDP_PORTS")
  if [[ "$MODE" == "cdn" || "$CADDY_PRESENT" -eq 1 ]]; then
    allow_ports+=("80" "443")
  fi
  if command -v ss >/dev/null 2>&1; then
    local line addr port
    while IFS= read -r line; do
      addr="$(ss_local_addr "$line")"
      port="${addr##*:}"; port="${port%%]*}"
      [[ "$port" =~ ^[0-9]+$ ]] || continue
      ss_is_loopback_addr "$addr" && continue
      local okp=0 ap
      for ap in "${allow_ports[@]}"; do
        [[ "$port" == "$ap" ]] && okp=1 && break
      done
      if [[ "$okp" -eq 0 ]]; then
        warn "Лишний слушатель :${port} — ${line}"
      fi
    done < <(ss -lntup 2>/dev/null | awk 'NR>1' || true)
  fi

  # NODE_PORT already panel-only via UFW/DOCKER-USER — reaffirm
  ok "Stealth checks done (banners/default pages/extra ports). NODE_PORT остаётся panel-only."
}

configure_hostname_tz() {
  step "Hostname / timezone"
  if [[ "$DO_HOSTNAME" -eq 1 ]]; then
    local hex newhost
    hex="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 6)"
    newhost="web-${hex}"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '%b[DRY]%b hostnamectl set-hostname %s\n' "${C_YEL}" "${C_RESET}" "$newhost"
    else
      backup_file /etc/hostname
      backup_file /etc/hosts
      backup_file /etc/cloud/cloud.cfg
      hostnamectl set-hostname "$newhost" 2>/dev/null || echo "$newhost" >/etc/hostname
      if grep -qE '^127\.0\.1\.1' /etc/hosts; then
        sed -i -E "s/^127\\.0\\.1\\.1.*/127.0.1.1\t${newhost}/" /etc/hosts
      else
        echo -e "127.0.1.1\t${newhost}" >>/etc/hosts
      fi
      if [[ -f /etc/cloud/cloud.cfg ]]; then
        if grep -q '^preserve_hostname:' /etc/cloud/cloud.cfg; then
          sed -i 's/^preserve_hostname:.*/preserve_hostname: true/' /etc/cloud/cloud.cfg
        else
          echo 'preserve_hostname: true' >>/etc/cloud/cloud.cfg
        fi
      fi
      mkdir -p /etc/cloud/cloud.cfg.d
      echo 'preserve_hostname: true' >/etc/cloud/cloud.cfg.d/99-gorecshit-hostname.cfg
      ok "Hostname set to ${newhost}"
    fi
  else
    log "Hostname unchanged (--no-hostname)"
  fi

  if [[ -n "$TZ_OPT" ]]; then
    local tz="$TZ_OPT"
    if [[ "$tz" == "auto" ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '%b[DRY]%b timedatectl set-timezone (auto via IP)\n' "${C_YEL}" "${C_RESET}"
      else
        tz="$(curl -fsSL --connect-timeout 5 --max-time 10 https://ipapi.co/timezone 2>/dev/null || true)"
        if [[ -z "$tz" ]]; then
          tz="$(curl -fsSL --connect-timeout 5 --max-time 10 https://worldtimeapi.org/api/ip 2>/dev/null | sed -n 's/.*"timezone":"\([^"]*\)".*/\1/p' || true)"
        fi
        [[ -z "$tz" ]] && tz="UTC"
        timedatectl set-timezone "$tz" 2>/dev/null || ln -sf "/usr/share/zoneinfo/$tz" /etc/localtime
        ok "Timezone set to $tz (auto)"
      fi
    else
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '%b[DRY]%b timedatectl set-timezone %s\n' "${C_YEL}" "${C_RESET}" "$tz"
      else
        timedatectl set-timezone "$tz" 2>/dev/null || ln -sf "/usr/share/zoneinfo/$tz" /etc/localtime
        ok "Timezone set to $tz"
      fi
    fi
  else
    log "Timezone left as-is (pass --tz ZONE|auto to change)"
  fi
}

validate_docker_daemon_json() {
  local f="$1"
  [[ -f "$f" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool "$f" >/dev/null 2>&1 || return 1
  elif command -v jq >/dev/null 2>&1; then
    jq -e . "$f" >/dev/null 2>&1 || return 1
  else
    # minimal brace check
    grep -q '{' "$f" || return 1
  fi
  if command -v dockerd >/dev/null 2>&1; then
    # dockerd --validate exists on newer docker; ignore if unsupported
    if dockerd --help 2>&1 | grep -q -- '--validate'; then
      dockerd --validate --config-file="$f" >/dev/null 2>&1 || return 1
    fi
  fi
  return 0
}

xray_listening() {
  ss -lntup 2>/dev/null | grep -qiE 'xray|rw-core|sing-box|hysteria' && return 0
  # fallback: any non-loopback listen by remnanode processes
  ss -lntup 2>/dev/null | grep -qiE 'remnanode' && return 0
  return 1
}

reapply_firewall_after_docker() {
  log "Переприменяю iptables/UFW/DOCKER-USER после рестарта Docker"
  _ensure_scanner_ipset
  if command -v ufw >/dev/null 2>&1; then
    ufw --force reload 2>/dev/null || true
  fi
  if [[ -x /usr/local/sbin/gorecshit-anti-probe.sh ]]; then
    /usr/local/sbin/gorecshit-anti-probe.sh 2>/dev/null || warn "anti-probe re-apply failed"
  elif systemctl list-unit-files gorecshit-anti-probe.service >/dev/null 2>&1; then
    systemctl start gorecshit-anti-probe.service 2>/dev/null || true
  fi
  if [[ -n "${NODE_PORT:-}" && -x "/usr/local/sbin/docker-user-${NODE_PORT}.sh" ]]; then
    "/usr/local/sbin/docker-user-${NODE_PORT}.sh" 2>/dev/null || warn "DOCKER-USER re-apply failed"
  fi
  if [[ -x /usr/local/sbin/gorecshit-hotpath.sh ]]; then
    /usr/local/sbin/gorecshit-hotpath.sh 2>/dev/null || true
  fi
  if [[ -x /usr/local/sbin/gorecshit-nic-tune.sh ]]; then
    /usr/local/sbin/gorecshit-nic-tune.sh 2>/dev/null || true
  fi
}

wait_remnanode_after_docker() {
  local i name
  # Prefer known container name; also accept remnanode_running
  for i in $(seq 1 60); do
    if docker info >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  if ! docker info >/dev/null 2>&1; then
    warn "Docker не ответил за 60с после restart"
    return 1
  fi
  # Try start remnanode if present but stopped
  if command -v docker >/dev/null 2>&1; then
    name="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -iE '^remnanode$|remnanode' | head -1 || true)"
    if [[ -n "$name" ]]; then
      docker start "$name" >/dev/null 2>&1 || true
    fi
  fi
  for i in $(seq 1 60); do
    if remnanode_running && xray_listening; then
      ok "remnanode/xray снова живы (через ${i}с)"
      return 0
    fi
    if remnanode_running && [[ "$i" -ge 15 ]]; then
      # container up; xray may still be binding
      if xray_listening; then
        ok "remnanode/xray снова живы (через ${i}с)"
        return 0
      fi
    fi
    sleep 1
  done
  if remnanode_running; then
    warn "remnanode контейнер up, но xray listen не подтверждён за 60с"
    return 1
  fi
  warn "remnanode не поднялся за 60с после restart Docker"
  return 1
}

maybe_apply_docker_daemon_restart() {
  # Called after hardening writes daemon.json (CHANGED_DOCKER=1)
  if [[ "$CHANGED_DOCKER" -ne 1 ]]; then
    return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b maybe systemctl restart docker (daemon.json changed)\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi
  if [[ "$NO_DOCKER_RESTART" -eq 1 ]]; then
    SKIPPED_DOCKER_RESTART=1
    warn "daemon.json изменён; Docker НЕ перезапущен (--no-docker-restart). Примените позже: systemctl restart docker"
    return 0
  fi

  local do_it=0
  if [[ "$FORCE_DOCKER_RESTART" -eq 1 ]]; then
    do_it=1
    log "Перезапуск Docker (--docker-restart)"
  elif [[ -r /dev/tty ]]; then
    # ALWAYS prompt when a real TTY exists — including menu install (FROM_MENU + ASSUME_YES=1).
    # Menu sets ASSUME_YES only to skip "Продолжить?"; docker restart must still ask.
    local ans=""
    prompt_user $'Перезапустить Docker сейчас? Нода отключится на ~10-30 сек [y/N]: ' ans
    if [[ "$ans" =~ ^[Yy]$ ]]; then
      do_it=1
    else
      SKIPPED_DOCKER_RESTART=1
      warn "daemon.json изменён; перезапуск Docker пропущен (ответ пользователя). Позже: systemctl restart docker или gorecshit --docker-restart"
      return 0
    fi
  elif [[ "$CLI_ASSUME_YES" -eq 1 ]]; then
    # CLI --yes without /dev/tty: do not restart unless --docker-restart
    SKIPPED_DOCKER_RESTART=1
    warn "daemon.json изменён; Docker НЕ перезапущен (--yes без TTY). Добавьте --docker-restart."
    return 0
  else
    SKIPPED_DOCKER_RESTART=1
    warn "daemon.json изменён; Docker НЕ перезапущен (нет /dev/tty). Запустите интерактивно или с --docker-restart."
    return 0
  fi

  if [[ "$do_it" -ne 1 ]]; then
    return 0
  fi

  step "Перезапуск Docker для применения daemon.json"
  if ! systemctl restart docker; then
    warn "systemctl restart docker не удался"
    SKIPPED_DOCKER_RESTART=1
    return 1
  fi
  ok "Docker перезапущен"
  wait_remnanode_after_docker || true
  reapply_firewall_after_docker
  if remnanode_running && xray_listening; then
    ok "daemon.json применён; remnanode/xray OK; firewall rules re-applied"
  elif remnanode_running; then
    warn "daemon.json применён; remnanode up, проверьте listen порты xray вручную"
  else
    warn "daemon.json применён (docker restart OK), но remnanode/xray не подтверждены — проверьте docker ps / ss"
  fi
}

configure_docker_journal() {
  if [[ "$DO_DOCKER_JOURNAL" -eq 0 ]]; then
    log "Docker/journald пропущен"
    return 0
  fi
  step "Docker logs / journald / remnanode perms"
  backup_file /etc/docker/daemon.json
  backup_file /etc/systemd/journald.conf
  mkdir -p /etc/systemd/journald.conf.d 2>/dev/null || true
  backup_file /etc/systemd/journald.conf.d/99-gorecshit.conf

  local desired='{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"}}'
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b merge docker daemon.json log rotation\n' "${C_YEL}" "${C_RESET}"
    printf '%b[DRY]%b journald SystemMaxUse=200M\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi

  write_content /etc/systemd/journald.conf.d/99-gorecshit.conf $'[Journal]\nSystemMaxUse=200M\n'
  systemctl restart systemd-journald 2>/dev/null || true

  if command -v docker >/dev/null 2>&1 || [[ -d /etc/docker ]]; then
    mkdir -p /etc/docker
    local newjson
    if [[ -f /etc/docker/daemon.json ]]; then
      newjson="$(python3 - "$desired" <<'PY'
import json,sys
desired=json.loads(sys.argv[1])
try:
  cur=json.load(open("/etc/docker/daemon.json"))
except Exception:
  cur={}
if "log-driver" not in cur:
  cur["log-driver"]=desired["log-driver"]
opts=cur.get("log-opts") or {}
if not isinstance(opts, dict):
  opts={}
for k,v in desired["log-opts"].items():
  opts.setdefault(k,v)
cur["log-opts"]=opts
if cur.get("log-driver") in (None,""):
  cur["log-driver"]=desired["log-driver"]
print(json.dumps(cur, indent=2))
PY
)" || newjson="$desired"
    else
      newjson="$(printf '%s\n' "$desired" | python3 -m json.tool)"
    fi
    local old=""
    if [[ -f /etc/docker/daemon.json ]]; then old="$(cat /etc/docker/daemon.json)"; fi
    printf '%s\n' "$newjson" >/etc/docker/daemon.json
    # Validate JSON; restore backup on failure
    if ! validate_docker_daemon_json /etc/docker/daemon.json; then
      warn "daemon.json невалиден после записи — восстанавливаю бэкап"
      if [[ -f "${BACKUP_DIR}/etc/docker/daemon.json" ]]; then
        cp -a "${BACKUP_DIR}/etc/docker/daemon.json" /etc/docker/daemon.json
        ok "Восстановлен ${BACKUP_DIR}/etc/docker/daemon.json"
      elif [[ -n "$old" ]]; then
        printf '%s\n' "$old" >/etc/docker/daemon.json
        ok "Восстановлен предыдущий daemon.json из памяти"
      else
        rm -f /etc/docker/daemon.json
        warn "Бэкапа не было — daemon.json удалён"
      fi
      CHANGED_DOCKER=0
    elif [[ "$old" != "$(cat /etc/docker/daemon.json)" ]]; then
      CHANGED_DOCKER=1
      ok "daemon.json обновлён (ожидает применения через restart Docker)"
    else
      ok "Docker daemon.json already OK"
    fi
  else
    log "Docker not installed; wrote nothing under /etc/docker"
  fi

  if [[ -d /opt/remnanode ]]; then
    chmod 600 /opt/remnanode/.env 2>/dev/null || true
    chmod 600 /opt/remnanode/docker-compose.yml 2>/dev/null || true
    chmod 600 /opt/remnanode/compose.yml 2>/dev/null || true
    ok "Locked down /opt/remnanode env/compose permissions (600)"
  fi
}

configure_nofile() {
  if [[ "$DO_NOFILE" -eq 0 ]]; then
    log "nofile limits skipped (--no-nofile)"
    return 0
  fi
  step "nofile 1048576 (limits + systemd)"
  backup_file /etc/security/limits.d/99-gorecshit-nofile.conf
  backup_file /etc/systemd/system.conf.d/99-gorecshit-nofile.conf

  local limits="# Managed by ${SCRIPT_NAME} ${VERSION}
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
"
  local sysd="# Managed by ${SCRIPT_NAME} ${VERSION}
[Manager]
DefaultLimitNOFILE=1048576:1048576
"
  write_content /etc/security/limits.d/99-gorecshit-nofile.conf "$limits"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b write systemd DefaultLimitNOFILE=1048576\n' "${C_YEL}" "${C_RESET}"
  else
    mkdir -p /etc/systemd/system.conf.d
    write_content /etc/systemd/system.conf.d/99-gorecshit-nofile.conf "$sysd"
    systemctl daemon-reload 2>/dev/null || true
    ok "nofile soft/hard 1048576 written (applies to new sessions/services)"
  fi
}

configure_resolv_v4() {
  if [[ "$IPV6_OFF" -eq 0 || "$DO_RESOLV_V4" -eq 0 ]]; then
    log "resolv.conf IPv4-only skipped"
    return 0
  fi
  step "resolv.conf IPv4-only (IPv6 disabled)"
  backup_file /etc/resolv.conf
  backup_file /etc/systemd/resolved.conf
  backup_file /etc/systemd/resolved.conf.d/99-gorecshit-dns.conf

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b force IPv4 DNS (1.1.1.1/1.0.0.1)\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi

  mkdir -p /etc/systemd/resolved.conf.d
  write_content /etc/systemd/resolved.conf.d/99-gorecshit-dns.conf \
"# Managed by ${SCRIPT_NAME} ${VERSION}
[Resolve]
DNS=1.1.1.1 1.0.0.1
FallbackDNS=8.8.8.8 8.8.4.4
DNSOverTLS=no
DNSStubListener=yes
"

  if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    systemctl restart systemd-resolved 2>/dev/null || true
    if [[ -f /etc/resolv.conf ]] && ! [[ -L /etc/resolv.conf ]]; then
      {
        grep -E '^\s*(search|domain|options)\b' /etc/resolv.conf 2>/dev/null || true
        grep -E '^\s*nameserver\s+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' /etc/resolv.conf 2>/dev/null || true
        if ! grep -qE '^\s*nameserver\s+1\.1\.1\.1' /etc/resolv.conf 2>/dev/null; then
          echo 'nameserver 1.1.1.1'
          echo 'nameserver 1.0.0.1'
        fi
      } >/etc/resolv.conf.tmp
      awk 'NF && !seen[$0]++' /etc/resolv.conf.tmp >/etc/resolv.conf
      rm -f /etc/resolv.conf.tmp
    fi
    ok "systemd-resolved DNS set to IPv4-only upstreams"
  else
    write_content /etc/resolv.conf \
"nameserver 1.1.1.1
nameserver 1.0.0.1
nameserver 8.8.8.8
options timeout:2 attempts:2
"
    ok "Wrote IPv4-only /etc/resolv.conf"
  fi
}

configure_docker_user() {
  if [[ "$DO_DOCKER_USER" -eq 0 ]]; then
    log "DOCKER-USER NODE_PORT rule skipped (--no-docker-user)"
    return 0
  fi
  if ! command -v docker >/dev/null 2>&1 && [[ ! -d /etc/docker ]]; then
    log "Docker not present — skip DOCKER-USER rule"
    return 0
  fi
  # host-network remnanode does not need DOCKER-USER for NODE_PORT; still harmless
  step "DOCKER-USER: NODE_PORT ${NODE_PORT} only from panel (ctdir REPLY RETURN first)"

  local script="/usr/local/sbin/docker-user-${NODE_PORT}.sh"
  local unit="/etc/systemd/system/docker-user-${NODE_PORT}.service"
  backup_file "$script"
  backup_file "$unit"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b install %s + %s\n' "${C_YEL}" "${C_RESET}" "$script" "$unit"
    return 0
  fi

  cat >"$script" <<EOF
#!/bin/sh
# Managed by ${SCRIPT_NAME} ${VERSION} — DOCKER-USER guard for NODE_PORT=${NODE_PORT}
PANEL_IP="${PANEL_IP}"
NODE_PORT="${NODE_PORT}"
iptables -C DOCKER-USER -m conntrack --ctdir REPLY -j RETURN 2>/dev/null \\
  || iptables -I DOCKER-USER 1 -m conntrack --ctdir REPLY -j RETURN
iptables -C DOCKER-USER ! -s "\${PANEL_IP}/32" -p tcp -m conntrack --ctorigdstport "\$NODE_PORT" -j DROP 2>/dev/null \\
  || iptables -A DOCKER-USER ! -s "\${PANEL_IP}/32" -p tcp -m conntrack --ctorigdstport "\$NODE_PORT" -j DROP
# IPv6 (v2.6.0): panel is IPv4 → no IPv6 source may reach a docker-published NODE_PORT
if command -v ip6tables >/dev/null 2>&1 && ip6tables -S DOCKER-USER >/dev/null 2>&1; then
  ip6tables -C DOCKER-USER -m conntrack --ctdir REPLY -j RETURN 2>/dev/null \\
    || ip6tables -I DOCKER-USER 1 -m conntrack --ctdir REPLY -j RETURN
  ip6tables -C DOCKER-USER -p tcp -m conntrack --ctorigdstport "\$NODE_PORT" -j DROP 2>/dev/null \\
    || ip6tables -A DOCKER-USER -p tcp -m conntrack --ctorigdstport "\$NODE_PORT" -j DROP
fi
exit 0
EOF
  chmod 755 "$script"

  cat >"$unit" <<EOF
[Unit]
Description=Restrict docker-published NODE_PORT ${NODE_PORT} to panel ${PANEL_IP}
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=${script}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable "docker-user-${NODE_PORT}.service" >/dev/null 2>&1 || true
  if systemctl is-active --quiet docker 2>/dev/null || iptables -L DOCKER-USER -n >/dev/null 2>&1; then
    "$script" || warn "DOCKER-USER apply returned non-zero (chain may appear after first container publish)"
  else
    log "DOCKER-USER chain not ready yet; unit will apply after docker starts"
  fi
  ok "DOCKER-USER rule persisted (panel=${PANEL_IP} port=${NODE_PORT}; no docker restart)"
}

configure_certbot_hooks() {
  if [[ "$DO_CERTBOT_HOOKS" -eq 0 ]]; then
    log "certbot hooks skipped"
    return 0
  fi
  if ! command -v certbot >/dev/null 2>&1 && [[ ! -d /etc/letsencrypt ]]; then
    log "certbot/letsencrypt not present — skip renew hooks"
    return 0
  fi
  if [[ "$CADDY_PRESENT" -eq 0 && "$NGINX_PRESENT" -eq 0 ]]; then
    log "No caddy/nginx detected — skip certbot renew hooks"
    return 0
  fi
  step "certbot renew hooks (reload caddy/nginx)"
  local hook="/etc/letsencrypt/renewal-hooks/deploy/99-gorecshit-reload.sh"
  backup_file "$hook"
  local body
  body="#!/bin/bash
# Managed by ${SCRIPT_NAME} ${VERSION}
set -euo pipefail
if systemctl is-active --quiet caddy 2>/dev/null; then
  systemctl reload caddy || systemctl restart caddy || true
fi
if systemctl is-active --quiet nginx 2>/dev/null; then
  nginx -t 2>/dev/null && systemctl reload nginx || true
fi
if command -v docker >/dev/null 2>&1; then
  for c in \$(docker ps --format '{{.Names}}' 2>/dev/null | grep -iE 'caddy|nginx' || true); do
    docker exec \"\$c\" caddy reload --config /etc/caddy/Caddyfile 2>/dev/null \\
      || docker exec \"\$c\" nginx -s reload 2>/dev/null \\
      || docker restart \"\$c\" 2>/dev/null \\
      || true
  done
fi
"
  write_content "$hook" "$body"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    mkdir -p "$(dirname "$hook")"
    chmod 755 "$hook"
    ok "Installed $hook"
  fi
}

final_verify() {
  step "Итог / verification"
  echo "==== gorecshit ${VERSION} summary ===="
  echo "panel=${PANEL_IP} node_port=${NODE_PORT}"
  echo "clients_tcp=${CLIENT_PORTS:-none} clients_udp=${CLIENT_UDP_PORTS:-none} mode=${MODE}"
  echo "modules: ufw=$DO_UFW blocklist=$DO_BLOCKLIST hide=$DO_HIDE_PORTS probe=$DO_ANTI_PROBE ssh=$DO_SSH stealth=$DO_STEALTH f2b=$DO_FAIL2BAN sysctl=$DO_SYSCTL host=$DO_HOSTNAME docker=$DO_DOCKER_JOURNAL egress=$DO_EGRESS_GUARD decoy=$DO_DECOY_WEB site=$DO_SITE"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "(dry-run / --check: live checks skipped)"
    return 0
  fi
  echo "---- ufw ----"
  ufw status verbose 2>/dev/null | head -40 || true
  echo "---- tcp cc / qdisc ----"
  sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc 2>/dev/null || true
  echo "---- listeners (ss -lntup) ----"
  ss -lntup 2>/dev/null | head -40 || true
  echo "---- fail2ban ----"
  fail2ban-client status 2>/dev/null || true
  echo "---- ipset scanner-block ----"
  if ipset list scanner-block >/dev/null 2>&1; then
    echo "entries: $(ipset list scanner-block 2>/dev/null | grep -cE '^[0-9]' || echo 0)"
  else
    echo "not loaded"
  fi
  echo "---- remnanode ----"
  if remnanode_running; then ok "remnanode/xray жив"; else warn "remnanode не виден в docker ps"; fi
  hostname; timedatectl 2>/dev/null | head -6 || true
  if [[ "$CHANGED_DOCKER" -eq 1 && "$SKIPPED_DOCKER_RESTART" -eq 1 ]]; then
    warn "daemon.json изменён без restart Docker — логи rotation не активны до: systemctl restart docker (или перезапуск с --docker-restart)"
  elif [[ "$CHANGED_DOCKER" -eq 1 ]]; then
    ok "daemon.json изменён и Docker был перезапущен для применения"
  fi
  ok "Hardening complete. Backups: ${BACKUP_DIR}"
  ok "Откат: $(rollback_hint_cmd)   OR   ${BACKUP_DIR}/rollback.sh"
}

# ---------- v2.6.0: helpers for rollback extras + tty y/N ----------
_tty_usable() {
  [[ -r /dev/tty && -w /dev/tty ]] || return 1
  { : </dev/tty; } 2>/dev/null
}

_tty_ask_yn() {
  # Ask y/N via /dev/tty even from menu (menu sets ASSUME_YES=1). Never under CLI --yes.
  local q="$1" ans=""
  [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] || return 1
  _tty_usable || return 1
  prompt_user "${q} [y/N] " ans
  [[ "$ans" =~ ^[YyДд]$ ]]
}

_rb_append_block() {
  # _rb_append_block TAG BODY — append once to this run's rollback.sh
  [[ "$DRY_RUN" -eq 0 ]] || return 0
  local tag="$1" body="$2" rb="${BACKUP_DIR}/rollback.sh"
  [[ -f "$rb" ]] || return 0
  grep -q "# ${tag}" "$rb" 2>/dev/null && return 0
  printf '\n# %s\n%s\n' "$tag" "$body" >>"$rb"
  return 0
}

configure_egress_guard() {
  # Outbound abuse/leak guard: SMTP 25 REJECT (host + docker FORWARD), ICMP unreachable/ttl leaks DROP.
  if [[ "$DO_EGRESS_GUARD" -eq 0 && "$DO_HIDE_PORTS" -eq 0 ]]; then
    log "egress_guard пропущен (--no-egress-guard)"
    return 0
  fi
  step "Egress guard: исходящий SMTP закрыт (egress=${DO_EGRESS_GUARD}), ICMP-утечки скрыты (hide=${DO_HIDE_PORTS})"
  local script="/usr/local/sbin/gorecshit-egress-guard.sh"
  local unit="/etc/systemd/system/gorecshit-egress-guard.service"
  local smtp_ports="" p
  if [[ "$DO_EGRESS_GUARD" -eq 1 ]]; then
    while IFS= read -r p; do
      is_port "$p" && smtp_ports+="${p} "
    done < <(foreach_csv "$EGRESS_BLOCK_PORTS")
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b install %s + %s (REJECT out tcp/%s; ICMP leak drop=%s; v4+v6; lo/docker bridges excluded for ICMP)\n' \
      "${C_YEL}" "${C_RESET}" "$script" "$unit" "${smtp_ports% }" "$DO_HIDE_PORTS"
    return 0
  fi
  local created=0
  [[ -e "$script" ]] || created=1
  backup_file "$script"
  backup_file "$unit"
  {
    echo '#!/bin/bash'
    echo "# Managed by ${SCRIPT_NAME} ${VERSION} — egress guard (idempotent; never touches client/panel inbound)"
    echo 'set -u'
    echo "SMTP_PORTS=\"${smtp_ports% }\""
    echo "ICMP_LEAK=${DO_HIDE_PORTS}"
    cat <<'GUARD'
for IPT in iptables ip6tables; do
  command -v "$IPT" >/dev/null 2>&1 || continue
  "$IPT" -S OUTPUT >/dev/null 2>&1 || continue
  "$IPT" -N GORECSHIT-EGRESS 2>/dev/null || "$IPT" -F GORECSHIT-EGRESS
  "$IPT" -A GORECSHIT-EGRESS -o lo -j RETURN
  for p in $SMTP_PORTS; do
    "$IPT" -A GORECSHIT-EGRESS -p tcp --dport "$p" -j REJECT --reject-with tcp-reset
  done
  if [ "$ICMP_LEAK" = "1" ]; then
    "$IPT" -A GORECSHIT-EGRESS -o docker+ -j RETURN
    "$IPT" -A GORECSHIT-EGRESS -o br-+ -j RETURN
    if [ "$IPT" = iptables ]; then
      # never touch fragmentation-needed (PMTU) — only port/proto unreachable + ttl exceeded
      "$IPT" -A GORECSHIT-EGRESS -p icmp --icmp-type port-unreachable -j DROP
      "$IPT" -A GORECSHIT-EGRESS -p icmp --icmp-type protocol-unreachable -j DROP
      "$IPT" -A GORECSHIT-EGRESS -p icmp --icmp-type time-exceeded -j DROP
    else
      # never touch packet-too-big / NDP
      "$IPT" -A GORECSHIT-EGRESS -p ipv6-icmp --icmpv6-type port-unreachable -j DROP
      "$IPT" -A GORECSHIT-EGRESS -p ipv6-icmp --icmpv6-type time-exceeded -j DROP
    fi
  fi
  "$IPT" -A GORECSHIT-EGRESS -j RETURN
  "$IPT" -C OUTPUT -j GORECSHIT-EGRESS 2>/dev/null || "$IPT" -I OUTPUT 1 -j GORECSHIT-EGRESS
  # docker bridge containers (remnanode itself is usually network_mode: host → OUTPUT)
  if [ -n "$SMTP_PORTS" ]; then
    "$IPT" -N GORECSHIT-EGRESS-FWD 2>/dev/null || "$IPT" -F GORECSHIT-EGRESS-FWD
    for p in $SMTP_PORTS; do
      "$IPT" -A GORECSHIT-EGRESS-FWD -p tcp --dport "$p" -j REJECT --reject-with tcp-reset
    done
    "$IPT" -A GORECSHIT-EGRESS-FWD -j RETURN
    if "$IPT" -S DOCKER-USER >/dev/null 2>&1; then
      "$IPT" -C DOCKER-USER -j GORECSHIT-EGRESS-FWD 2>/dev/null || "$IPT" -I DOCKER-USER 1 -j GORECSHIT-EGRESS-FWD
    else
      "$IPT" -C FORWARD -j GORECSHIT-EGRESS-FWD 2>/dev/null || "$IPT" -I FORWARD 1 -j GORECSHIT-EGRESS-FWD
    fi
  fi
done
exit 0
GUARD
  } >"$script"
  chmod 755 "$script"
  cat >"$unit" <<UNITEOF
[Unit]
Description=gorecshit egress guard (outbound SMTP block + ICMP leak hide)
After=network-pre.target ufw.service docker.service
Wants=network-pre.target

[Service]
Type=oneshot
ExecStart=${script}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNITEOF
  systemctl daemon-reload 2>/dev/null || true
  systemctl enable gorecshit-egress-guard.service >/dev/null 2>&1 || true
  "$script" || warn "egress guard apply returned non-zero"
  if [[ "$created" -eq 1 ]]; then
    : >"${BACKUP_DIR}/egress-guard.created"
  fi
  # shellcheck disable=SC2016  # body is literal rollback.sh code
  _rb_append_block "gorecshit-egress-restore" '
if [[ -f "$BACKUP_DIR/egress-guard.created" ]]; then
  systemctl disable gorecshit-egress-guard.service 2>/dev/null || true
  rm -f /etc/systemd/system/gorecshit-egress-guard.service /usr/local/sbin/gorecshit-egress-guard.sh
  systemctl daemon-reload 2>/dev/null || true
  for IPT in iptables ip6tables; do
    command -v "$IPT" >/dev/null 2>&1 || continue
    while "$IPT" -D OUTPUT -j GORECSHIT-EGRESS 2>/dev/null; do :; done
    while "$IPT" -D DOCKER-USER -j GORECSHIT-EGRESS-FWD 2>/dev/null; do :; done
    while "$IPT" -D FORWARD -j GORECSHIT-EGRESS-FWD 2>/dev/null; do :; done
    "$IPT" -F GORECSHIT-EGRESS 2>/dev/null || true
    "$IPT" -X GORECSHIT-EGRESS 2>/dev/null || true
    "$IPT" -F GORECSHIT-EGRESS-FWD 2>/dev/null || true
    "$IPT" -X GORECSHIT-EGRESS-FWD 2>/dev/null || true
  done
  echo "egress guard removed"
elif [[ -x /usr/local/sbin/gorecshit-egress-guard.sh ]]; then
  /usr/local/sbin/gorecshit-egress-guard.sh || true
fi'
  ok "Egress guard: out tcp/${smtp_ports% } → REJECT (хост + docker); ICMP unreachable/ttl-exceeded leak drop=${DO_HIDE_PORTS}; PMTU не тронут"
  log "Рекомендация (в панели, не трогаем): routing-правило protocol bittorrent → blackhole/block — меньше DMCA-жалоб хостеру"
}

configure_decoy_web() {
  # Optional: port 80 → 301 https (как у любого HTTPS-сайта). Only via existing nginx; otherwise recommendation.
  step "Декой :80 (опционально)"
  local reason=""
  if [[ "$DO_SITE" -eq 1 || -f "$SITE_NGINX_CONF" ]]; then
    reason="порт 80 обслуживает сайт-маскировка (v2.7.2: ACME + 301 → https://домен)"
  elif [[ "$MODE" == "cdn" || "$CADDY_PRESENT" -eq 1 ]]; then
    reason="Caddy/CDN-режим — порт 80 уже ваш"
  elif ss -Hltn '( sport = :80 )' 2>/dev/null | grep -q .; then
    reason="порт 80 уже кем-то слушается"
  elif [[ ",${CLIENT_PORTS}," == *",80,"* ]]; then
    reason="80 — клиентский порт"
  elif [[ ",${CLIENT_PORTS}," != *",443,"* ]]; then
    reason="REALITY не на 443 — редирект на https://IP:443 вёл бы в никуда"
  elif ! command -v nginx >/dev/null 2>&1 || ! systemctl is-active --quiet nginx 2>/dev/null; then
    reason="nginx не установлен/не запущен — ставить веб-сервер ради декоя не будем (закрытый 80 — тоже нормально)"
  elif [[ ! -d /etc/nginx/conf.d ]] || ! grep -RqsE 'include[[:space:]]+/etc/nginx/conf\.d/\*\.conf' /etc/nginx/nginx.conf; then
    reason="nginx без include conf.d/*.conf — не трогаем конфиг"
  fi
  if [[ -n "$reason" ]]; then
    [[ "$DO_DECOY_WEB" -eq 1 ]] && warn "--decoy-web: пропуск — ${reason}"
    log "Декой :80 не ставим: ${reason}"
    return 0
  fi
  if [[ "$DO_DECOY_WEB" -eq 0 ]]; then
    if ! _tty_ask_yn "Включить декой на :80 (nginx: 301 → https, как у обычного сайта)? По умолчанию нет"; then
      log "Декой :80 не включён (по умолчанию нет; флаг --decoy-web)"
      return 0
    fi
  fi
  local conf="/etc/nginx/conf.d/gorecshit-decoy.conf"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b write %s (listen 80 → 301 https), nginx -t, reload, ufw allow 80/tcp\n' "${C_YEL}" "${C_RESET}" "$conf"
    return 0
  fi
  local created=0 v6listen=""
  [[ -e "$conf" ]] || created=1
  backup_file "$conf"
  if [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)" == "0" ]]; then
    v6listen="    listen [::]:80 default_server;"
  fi
  write_content "$conf" "# Managed by ${SCRIPT_NAME} ${VERSION} — decoy: behave like any HTTPS site on :80
server {
    listen 80 default_server;
${v6listen}
    server_name _;
    server_tokens off;
    access_log off;
    return 301 https://\$host\$request_uri;
}
"
  if ! nginx -t >/dev/null 2>&1; then
    warn "nginx -t не прошёл с декоем — убираю"
    rm -f "$conf"
    [[ -f "${BACKUP_DIR}${conf}" ]] && cp -a "${BACKUP_DIR}${conf}" "$conf"
    return 0
  fi
  systemctl reload nginx 2>/dev/null || true
  local ufw_added=0
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiE 'Status:\s*active'; then
    if ! ufw status 2>/dev/null | grep -qE '^80(/tcp)?[[:space:]]+ALLOW[[:space:]]+Anywhere'; then
      ufw allow 80/tcp comment 'gorecshit-decoy-80' >/dev/null 2>&1 || true
      ufw_added=1
    fi
  fi
  [[ "$created" -eq 1 ]] && : >"${BACKUP_DIR}/decoy-web.created"
  [[ "$ufw_added" -eq 1 ]] && : >"${BACKUP_DIR}/decoy-web.ufw80"
  # shellcheck disable=SC2016  # body is literal rollback.sh code
  _rb_append_block "gorecshit-decoy-restore" '
if [[ -f "$BACKUP_DIR/decoy-web.created" ]]; then
  rm -f /etc/nginx/conf.d/gorecshit-decoy.conf
  nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null || true
fi
if [[ -f "$BACKUP_DIR/decoy-web.ufw80" ]] && command -v ufw >/dev/null; then
  ufw --force delete allow 80/tcp >/dev/null 2>&1 || true
fi'
  ok "Декой :80 включён (301 → https, server_tokens off)"
}

# ---------- v2.7.2: «Сайт-маскировка» — домен ноды + Let's Encrypt + многостраничный сайт ----------
# Схема self-steal: nginx отдаёт настоящий сайт с настоящим сертификатом на 127.0.0.1:SITE_PORT,
# REALITY на 443 использует target=127.0.0.1:SITE_PORT и serverNames=[домен].
# Скрипт НЕ трогает конфиг панели/инбаунды — печатает значения, которые вставляются вручную.

# Слова, которых не должно быть на сайте (проверка генератора и аудита). Кириллица — тремя
# регистрами явно: grep -i в C-локали не понимает кириллицу.
SITE_FORBIDDEN_RE='vpn|proxy|xray|v2ray|vless|reality|remnawave|gorec|tunnel|прокси|Прокси|ПРОКСИ|впн|Впн|ВПН|обход|Обход|ОБХОД'
# Слова в домене — только предупреждение (домен выбирает владелец нод, напр. gorecvpn.top)
SITE_DOMAIN_FORBIDDEN_RE='vpn|proxy|xray|v2ray|vless|reality|remnawave|tunnel'
SITE_STATE_FILE="/var/lib/gorecshit/site.env"
SITE_NGINX_CONF="/etc/nginx/conf.d/gorecshit-site.conf"
SITE_FIX_BACKUP_ROOT="/var/lib/gorecshit/backups"   # бэкапы --site-fix-443 (site-fix-443-<время>/)
SITE_ACME_ROOT="/var/www/letsencrypt"
SITE_THEMES="it photo translate coffee architect bakery bike accounting lingua florist furniture travel"

site_forbidden_scan() {
  # site_forbidden_scan [-d DOMAIN]... FILE... — печатает «файл:строка:слово»; rc 0 если что-то найдено
  # Домен ноды (FQDN и базовый домен в e-mail/ссылках/robots/sitemap) не считаем — его выбирает владелец.
  # Иначе подстрока вроде «gorec» в turk2.gorecmaster.top / studio@gorecmaster.top даёт ложное срабатывание.
  # Домен берётся из -d, затем SITE_GEN_DOMAIN (ставится site_generate) и SITE_DOMAIN.
  local domains=() args=() d base sed_script="" line f rest ln txt m out="" p
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -d|--domain)
        [[ -n "${2:-}" ]] && domains+=("$2")
        shift 2 ;;
      *) args+=("$1"); shift ;;
    esac
  done
  [[ ${#args[@]} -gt 0 ]] || return 1
  [[ -n "${SITE_GEN_DOMAIN:-}" ]] && domains+=("$SITE_GEN_DOMAIN")
  [[ -n "${SITE_DOMAIN:-}" ]] && domains+=("$SITE_DOMAIN")
  if [[ ${#domains[@]} -gt 0 ]]; then
    while IFS= read -r p; do
      [[ -n "$p" ]] || continue
      sed_script+="s/${p//./\\.}//Ig;"
    done < <(
      for d in "${domains[@]}"; do
        [[ -n "$d" ]] || continue
        printf '%s\n' "$d"
        base="${d#*.}"
        if [[ "$base" == *.* ]]; then printf '%s\n' "$base"; fi
      done | awk 'NF && !seen[tolower($0)]++ { print length($0), $0 }' | sort -nr | awk '{ print $2 }'
    )
  fi
  while IFS= read -r line; do
    f="${line%%:*}"; rest="${line#*:}"; ln="${rest%%:*}"; txt="${rest#*:}"
    [[ -n "$sed_script" ]] && txt="$(sed -E "$sed_script" <<<"$txt")"
    m="$(LC_ALL=C grep -oiE "$SITE_FORBIDDEN_RE" <<<"$txt" | sort -u | paste -sd, - || true)"
    [[ -n "$m" ]] && out+="${f}:${ln}:${m}"$'\n'
  done < <(LC_ALL=C grep -I -HniE "$SITE_FORBIDDEN_RE" "${args[@]}" 2>/dev/null)
  [[ -n "$out" ]] || return 1
  printf '%s' "$out"
}

_site_reject_if_forbidden() {
  # _site_reject_if_forbidden ROOT [DOMAIN] [сообщение] — rc 1 и печать «слово + файл», если сканер нашёл совпадение
  local root="$1" domain="${2:-}" prefix="${3:-Генератор выдал запрещённое слово}" hits first rel word
  if [[ -n "$domain" ]]; then
    hits="$(site_forbidden_scan -d "$domain" -r "$root" || true)"
  else
    hits="$(site_forbidden_scan -r "$root" || true)"
  fi
  [[ -n "$hits" ]] || return 0
  first="$(printf '%s\n' "$hits" | head -1)"
  rel="${first%%:*}"
  rel="${rel#"${root%/}"/}"
  word="${first##*:}"
  word="${word%%,*}"
  err "${prefix} «${word}» в ${rel} — не публикую:"
  printf '%s\n' "$hits" | head -10 >&2
  return 1
}

_site_seed_from() {
  local s
  s="$(printf '%s' "$1" | cksum | awk '{print $1}')"
  SITE_RNG=$(( s % 2147483647 ))
  [[ "$SITE_RNG" -gt 0 ]] || SITE_RNG=1
}

_site_next() {
  SITE_RNG=$(( (SITE_RNG * 1103515245 + 12345) % 2147483648 ))
}

_site_pick() {
  # _site_pick VAR item1 item2 ... — детерминированно от сида (без сабшелла: сид обновляется)
  local __v="$1"; shift
  _site_next
  local __i=$(( (SITE_RNG / 7) % $# + 1 ))
  printf -v "$__v" '%s' "${!__i}"
}

_site_rint() {
  # _site_rint VAR MIN MAX
  _site_next
  printf -v "$1" '%d' $(( $2 + (SITE_RNG / 7) % ($3 - $2 + 1) ))
}

_site_shuffle() {
  # _site_shuffle ARRNAME — Fisher–Yates на месте
  local -n __a="$1"
  local i j t
  for (( i=${#__a[@]}-1; i>0; i-- )); do
    _site_next
    j=$(( (SITE_RNG / 7) % (i + 1) ))
    t="${__a[i]}"; __a[i]="${__a[j]}"; __a[j]="$t"
  done
}

_site_html_esc() {
  local s="$1"
  s="${s//&/&amp;}"; s="${s//</&lt;}"; s="${s//>/&gt;}"; s="${s//\"/&quot;}"
  printf '%s' "$s"
}

_site_ru_date() {
  # _site_ru_date EPOCH → «12 марта 2026»
  local d m y
  local -a months=(января февраля марта апреля мая июня июля августа сентября октября ноября декабря)
  d="$(date -d "@$1" +%-d)"; m="$(date -d "@$1" +%-m)"; y="$(date -d "@$1" +%Y)"
  printf '%s %s %s' "$d" "${months[m-1]}" "$y"
}

_site_write_ico() {
  # 16x16 32bpp ICO: цветной квадрат со светлой рамкой (чтобы /favicon.ico не был 404)
  local out="$1" r="$2" g="$3" b="$4" x y px
  local bg fg
  printf -v bg '\\x%02x\\x%02x\\x%02x\\xff' "$b" "$g" "$r"
  fg='\xf5\xf5\xf5\xff'
  {
    printf '\x00\x00\x01\x00\x01\x00'
    printf '\x10\x10\x00\x00\x01\x00\x20\x00\x68\x04\x00\x00\x16\x00\x00\x00'
    printf '\x28\x00\x00\x00\x10\x00\x00\x00\x20\x00\x00\x00\x01\x00\x20\x00'
    printf '\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
    for (( y=0; y<16; y++ )); do
      for (( x=0; x<16; x++ )); do
        px="$bg"
        if (( (x>=4 && x<=11) && (y>=4 && y<=11) && (x==4 || x==11 || y==4 || y==11) )); then px="$fg"; fi
        printf '%b' "$px"
      done
    done
    for (( y=0; y<64; y++ )); do printf '\x00'; done
  } >"$out"
}

# --- Тексты тем. Формат: "Заголовок|Описание" для услуг; "slug|Заголовок|Анонс|Абзац1|Абзац2|Абзац3" для статей.
_site_theme_data() {
  local theme="$1"
  SITE_T_NAMES=(); SITE_T_TAGS=(); SITE_T_SERV=(); SITE_T_POSTS=(); SITE_T_ABOUT=(); SITE_T_KIND=""; SITE_T_SERV_TITLE=""
  SITE_T_SKIN="classic"; SITE_T_ABOUT_LABELS=("О нас"); SITE_T_BLOG_LABELS=("Блог"); SITE_T_CTA=("Связаться")
  SITE_T_HOURS=("Пн–Пт 10:00–19:00"); SITE_T_HOURS_LABEL=""; SITE_T_MAIL=(info hello)
  SITE_T_SERV_INTRO=""; SITE_T_CONTACT_NOTE=""
  case "$theme" in
    it)
      SITE_T_KIND="Студия веб-разработки"
      SITE_T_SERV_TITLE="Услуги"
      SITE_T_NAMES=("Северный код" "Ясный пиксель" "Линия сборки" "Тихая гавань" "Два бита" "Кодовая мастерская" "Светлый стек" "Квадрат и точка")
      SITE_T_TAGS=("Делаем сайты и внутренние сервисы, которыми удобно пользоваться"
                   "Небольшая команда, аккуратный код и честные сроки"
                   "Проектируем, разрабатываем и сопровождаем веб-проекты")
      SITE_T_ABOUT=("Мы начинали как два разработчика, которые делали сайты для знакомых. Сегодня в команде дизайнер, фронтенд- и бэкенд-разработчики и менеджер проектов, но подход остался прежним: сначала разобраться в задаче, потом писать код."
                    "Работаем с малым и средним бизнесом, образовательными проектами и некоммерческими организациями. Не беремся за всё подряд: если задача не наша, честно скажем и посоветуем, к кому обратиться."
                    "Каждый проект сопровождаем после запуска: обновления, резервные копии, мониторинг доступности и понятные отчеты раз в месяц.")
      SITE_T_SERV=("Сайты-визитки|Лёгкие быстрые сайты на статике: открываются мгновенно и почти не требуют обслуживания."
                   "Интернет-каталоги|Каталог товаров или услуг с поиском, фильтрами и удобной админкой."
                   "Внутренние сервисы|Учёт заявок, графики смен, личные кабинеты для сотрудников и клиентов."
                   "Аудит и ускорение|Находим, почему сайт медленный, и исправляем: от картинок до запросов к базе."
                   "Сопровождение|Обновления, резервные копии, мониторинг и мелкие доработки по подписке."
                   "Дизайн интерфейсов|Прототипы и макеты, которые проверяем на реальных пользователях до разработки.")
      SITE_T_POSTS=("static-sites|Почему статический сайт — хороший выбор для малого бизнеса|Разбираем, когда сложная CMS не нужна и как статика экономит деньги.|Большинству небольших компаний сайт нужен, чтобы рассказать о себе, показать услуги и дать контакты. Для этого не требуется база данных, панель администратора и десяток плагинов.|Статический сайт собирается один раз и отдаётся веб-сервером как набор файлов. Он быстро открывается даже на слабом мобильном интернете, его сложно сломать, а хостинг стоит копейки.|Если контент меняется раз в месяц, правки удобно вносить через простой редактор или поручить нам. Когда появятся новые задачи, статический сайт легко дополнить нужными функциями."
                    "image-optimization|Как ускорить сайт за один вечер: картинки|Простые шаги, которые уменьшают вес страниц в несколько раз.|Чаще всего сайт тормозит не из-за кода, а из-за фотографий в исходном размере. Снимок с телефона весит 4–6 мегабайт, а на странице он показывается шириной 600 пикселей.|Достаточно подготовить несколько размеров изображения и отдавать современный формат вроде WebP или AVIF. Атрибуты width и height помогают браузеру не прыгать при загрузке.|Ленивая загрузка для картинок ниже первого экрана — ещё одна бесплатная оптимизация: браузер не тратит трафик на то, что пользователь может и не увидеть."
                    "backups|Резервные копии: правило 3-2-1 на практике|Как мы храним копии проектов клиентов и почему это не паранойя.|Правило простое: три копии данных, на двух разных носителях, одна из них — в другом месте. Звучит избыточно, пока не случится первая авария.|Мы делаем ежедневные снимки баз данных и еженедельные полные копии файлов. Раз в квартал проверяем, что из копии действительно можно восстановиться.|Самая частая ошибка — копия, которую никто никогда не пробовал развернуть. Восстановление нужно репетировать так же, как пожарную эвакуацию."
                    "accessibility|Доступность сайта: с чего начать|Пять проверок, которые можно сделать без специальных инструментов.|Попробуйте пройти по сайту только с клавиатуры: доходит ли фокус до всех ссылок и кнопок, видно ли, где он находится.|Проверьте контраст текста: светло-серый на белом выглядит стильно, но читается плохо. У всех картинок, которые несут смысл, должен быть альтернативный текст.|Заголовки должны идти по порядку, а формы — иметь подписи к полям. Эти простые правила помогают не только людям с особыми потребностями, но и всем остальным."
                    "estimates|Как мы оцениваем сроки проекта|Почему мы называем диапазон, а не одну дату, и как его сузить.|Точная дата в начале проекта — почти всегда обещание, которое придётся нарушить. Поэтому мы называем диапазон и объясняем, от чего он зависит.|Первая неделя уходит на уточнение требований и прототип. После неё неопределённость сильно уменьшается, и мы фиксируем план по этапам.|Каждые две недели показываем работающую версию. Так заказчик видит прогресс и может вовремя поменять приоритеты.")
      ;;
    photo)
      SITE_T_KIND="Фотостудия"
      SITE_T_SERV_TITLE="Съёмки"
      SITE_T_NAMES=("Светотень" "Мягкий свет" "Кадр за кадром" "Полдень" "Серебряная зернистость" "Северное окно" "Тёплый тон" "Длинная выдержка")
      SITE_T_TAGS=("Портреты, семейные истории и предметная съёмка при естественном свете"
                   "Спокойные живые фотографии без лишней постановки"
                   "Снимаем людей, вещи и места такими, какие они есть")
      SITE_T_ABOUT=("Студия выросла из любви к естественному свету. Мы снимаем у большого окна, на улице и дома у клиентов, стараясь, чтобы человек на фото узнавал себя."
                    "Перед съёмкой обязательно созваниваемся: обсуждаем идею, одежду, место и время. Это занимает пятнадцать минут, но экономит часы на площадке."
                    "Готовые фотографии передаём через закрытую галерею в течение двух недель. Ретушь деликатная: убираем случайное, но не меняем лицо.")
      SITE_T_SERV=("Портрет|Индивидуальная съёмка в студии или на улице, 1 час, 30 обработанных кадров."
                   "Семейная съёмка|Дома или на прогулке, с детьми и бабушками, без утомительных поз."
                   "Предметная съёмка|Фото товаров для каталога и маркетплейсов на белом фоне и в интерьере."
                   "Деловой портрет|Фото для сайта компании и профиля: быстро, аккуратно, в едином стиле."
                   "Репортаж|Конференции, семинары, открытия — снимаем незаметно и отдаём лучшие кадры."
                   "Печать и альбомы|Помогаем отобрать снимки и печатаем на хорошей бумаге.")
      SITE_T_POSTS=("window-light|Как снимать у окна: свет, который всегда с вами|Простые приёмы для портретов при дневном свете.|Большое окно — лучший софтбокс, и он бесплатный. Главное — не ставить человека прямо против света и не снимать в полдень под прямыми лучами.|Если свет слишком контрастный, повесьте на окно тонкую белую ткань. Отражатель можно заменить листом пенокартона или даже белой простынёй.|Попробуйте повернуть модель на три четверти к окну: появится объём, а глаза получат красивый блик."
                    "what-to-wear|Что надеть на фотосессию|Подсказки, которые мы даём всем клиентам перед съёмкой.|Однотонная одежда спокойных цветов почти всегда выглядит лучше ярких принтов и крупных логотипов. Она не отвлекает от лица.|Если снимаемся семьёй, договоритесь о палитре из двух-трёх оттенков, но не одевайтесь одинаково. Важно, чтобы всем было удобно двигаться.|Возьмите с собой запасной вариант одежды. Иногда на месте становится понятно, что другой цвет лучше подходит к фону."
                    "product-basics|Предметная съёмка для каталога: базовые правила|Как получить ровные одинаковые фото товаров.|Для каталога важнее всего единообразие: одинаковый фон, ракурс и свет на всех снимках. Покупатель сравнивает товары, и разный свет мешает.|Мы снимаем на штативе с фиксированными настройками и отмечаем положение предмета на столе. Так серия из сотни фото выглядит цельной.|Отдельно делаем несколько кадров в интерьере: они помогают понять размер и настроение вещи."
                    "film-look|Зачем мы иногда снимаем на плёнку|О медленной фотографии в цифровую эпоху.|Плёнка заставляет думать перед каждым кадром. В катушке всего тридцать шесть снимков, и это меняет темп съёмки.|Цвета и зерно плёнки сложно точно повторить фильтрами. Мы предлагаем добавить несколько плёночных кадров к любой съёмке.|Проявку и сканирование делаем в небольшой лаборатории, с которой работаем много лет."
                    "photo-archive|Как сохранить семейный фотоархив|Сканирование, подписи и хранение старых снимков.|Старые фотографии выцветают и теряются при переездах. Отсканируйте их с разрешением не меньше 600 dpi и сохраните в нескольких местах.|Самое ценное — подписи: кто изображён, где и когда. Через двадцать лет спросить будет не у кого, поэтому запишите это сейчас.|Оригиналы храните в бескислотных конвертах вдали от батарей и солнца.")
      ;;
    translate)
      SITE_T_KIND="Бюро переводов"
      SITE_T_SERV_TITLE="Услуги"
      SITE_T_NAMES=("Слово в слово" "Точный смысл" "Лингва Плюс" "Две строки" "Мост слов" "Ясный текст" "Полиглот" "Верный перевод")
      SITE_T_TAGS=("Письменные переводы документов, договоров и технических текстов"
                   "Переводим смысл, а не только слова"
                   "Технический, юридический и деловой перевод с редактурой")
      SITE_T_ABOUT=("Бюро объединяет переводчиков и редакторов, которые много лет работают в своих отраслях: машиностроение, медицина, право, IT."
                    "Каждый текст проходит два этапа: перевод и независимую редактуру. Для крупных проектов ведём глоссарий, чтобы термины не расходились между документами."
                    "Соблюдаем конфиденциальность: документы хранятся в зашифрованном архиве и удаляются по запросу после завершения работы.")
      SITE_T_SERV=("Личные документы|Паспорта, дипломы, справки и свидетельства с нотариальным заверением."
                   "Договоры|Юридический перевод контрактов и уставов с сохранением структуры."
                   "Технические тексты|Инструкции, спецификации, чертежи и руководства пользователя."
                   "Локализация|Сайты, приложения и интерфейсы с учётом местных особенностей."
                   "Медицинский перевод|Выписки, заключения и результаты анализов."
                   "Редактура|Проверка и вычитка готового перевода носителем языка.")
      SITE_T_POSTS=("glossary|Зачем нужен глоссарий в переводческом проекте|Как единые термины экономят время и нервы.|Когда документацию переводят несколько человек, один и тот же термин легко получает три разных варианта. Читатель путается, а заказчик тратит время на исправления.|Глоссарий — это таблица терминов и их утверждённых переводов. Мы составляем её на старте и согласуем со специалистами заказчика.|С каждым новым документом глоссарий пополняется, и следующие переводы получаются быстрее и единообразнее."
                    "notary|Нотариальный перевод: как это устроено|Что нужно знать, если документ требуется для госоргана.|Нотариус заверяет не сам перевод, а подпись переводчика, который его выполнил. Поэтому переводчик должен иметь подтверждённую квалификацию.|Перевод подшивается к копии или оригиналу документа. Перед подачей уточните требования конкретной организации: иногда нужен апостиль.|Обычно вся процедура занимает один-два рабочих дня, срочные заказы возможны за несколько часов."
                    "machine-translation|Машинный перевод: помощник, но не замена|Где автоматический перевод уместен, а где опасен.|Современные системы машинного перевода хорошо справляются с простыми текстами и помогают быстро понять общий смысл письма.|В договорах, медицинских и технических документах цена ошибки слишком высока. Одно неверно понятое отрицание меняет смысл пункта.|Мы используем инструменты автоматизации для черновиков и терминологии, но каждое предложение проверяет человек."
                    "localization|Локализация сайта: больше чем перевод|Почему текст на кнопке иногда сложнее договора.|Локализация учитывает формат дат, валюты, длину строк и даже цвета, которые в разных странах воспринимаются по-разному.|Немецкий текст в среднем на треть длиннее английского, и кнопки в интерфейсе могут просто не вместить перевод. Это нужно предусмотреть на этапе дизайна.|Мы просим доступ к тестовой версии, чтобы увидеть перевод в контексте, а не в таблице строк."
                    "deadlines|Как рассчитать срок перевода|Сколько страниц в день — реальная норма.|Профессиональный переводчик качественно переводит около восьми-десяти страниц в день. Ещё время нужно на редактуру и вёрстку.|Сложный технический текст идёт медленнее: приходится сверяться со стандартами и уточнять термины.|Если срок жёсткий, делим текст между несколькими переводчиками и обязательно проводим финальную сквозную редактуру.")
      ;;
    coffee)
      SITE_T_KIND="Кофейня и обжарка"
      SITE_T_SERV_TITLE="Меню"
      SITE_T_NAMES=("Медленное утро" "Зерно и чашка" "Тёплый угол" "Утренний рейс" "Кофейный двор" "Пенка" "Добрый помол" "Шесть утра")
      SITE_T_TAGS=("Свежая обжарка, домашняя выпечка и спокойная атмосфера"
                   "Обжариваем зерно сами и варим так, как любим"
                   "Небольшая кофейня для тех, кто никуда не спешит")
      SITE_T_ABOUT=("Мы открылись как маленький кофейный уголок на шесть мест. Сейчас у нас своя обжарка, но гостей по-прежнему встречают по имени."
                    "Зерно покупаем у проверенных импортёров и обжариваем небольшими партиями каждую неделю, поэтому кофе всегда свежий."
                    "Выпечку готовим сами каждое утро: круассаны, сырники, печенье по семейному рецепту.")
      SITE_T_SERV=("Эспрессо и молочные напитки|Капучино, флэт уайт, латте на зерне свежей обжарки."
                   "Фильтр-кофе|Воронка, аэропресс и кемекс — расскажем о каждом сорте."
                   "Чай и какао|Листовой чай, травяные сборы и густое какао."
                   "Завтраки|Сырники, каши и тосты до полудня."
                   "Зерно домой|Свежая обжарка в пачках по 250 г и 1 кг, помол под вашу кофеварку."
                   "Выпечка|Круассаны, печенье и пироги собственного приготовления.")
      SITE_T_POSTS=("grind-size|Как выбрать помол для домашнего кофе|Почему одна и та же пачка может дать совсем разный вкус.|Чем дольше вода контактирует с кофе, тем крупнее должен быть помол. Для френч-пресса — как крупная соль, для эспрессо — почти пудра.|Слишком мелкий помол даёт горечь, слишком крупный — кислинку и пустоту. Начните со среднего и меняйте понемногу.|Лучше всего молоть зерно прямо перед завариванием: аромат молотого кофе уходит за несколько минут."
                    "storage|Как хранить кофейное зерно|Простые правила, чтобы кофе оставался вкусным дольше.|Главные враги кофе — кислород, влага, свет и тепло. Храните зерно в непрозрачной банке с плотной крышкой при комнатной температуре.|Холодильник не лучший вариант: при доставании на зёрнах конденсируется влага, а сами зёрна впитывают чужие запахи.|Покупайте столько, сколько выпьете за две-три недели. Свежесть важнее любой хитрой упаковки."
                    "pour-over|Воронка за пять минут|Пошаговый рецепт фильтр-кофе для начинающих.|Возьмите 15 граммов кофе среднего помола и 250 граммов воды температурой около 93 градусов. Промойте бумажный фильтр горячей водой.|Сначала налейте немного воды, чтобы смочить весь кофе, и подождите тридцать секунд. Затем доливайте остальное медленными кругами.|Вся заварка должна занять около трёх минут. Если кофе горчит — помол крупнее, если кислит — мельче."
                    "roast-levels|Светлая, средняя, тёмная: что значит степень обжарки|Как обжарка влияет на вкус в чашке.|Светлая обжарка сохраняет фруктовые и цветочные ноты сорта, но требует аккуратного заваривания.|Средняя — баланс сладости и кислотности, её любят для молочных напитков. Тёмная даёт насыщенный горьковато-шоколадный вкус.|Мы обжариваем разные сорта по-разному и всегда подскажем, что лучше подойдёт под ваш способ приготовления."
                    "seasonal-menu|Сезонное меню: что мы готовим этой осенью|Новые напитки и выпечка на холодные дни.|С наступлением холодов добавили в меню пряный раф с корицей и кардамоном и облепиховый чай с мёдом.|На витрине появились тыквенный пирог и яблочный штрудель по рецепту нашего пекаря.|Заходите попробовать — первые гости каждое утро получают печенье в подарок.")
      ;;
    architect)
      SITE_T_SKIN="magazine"
      SITE_T_KIND="Архитектурное бюро"
      SITE_T_SERV_TITLE="Услуги"
      SITE_T_NAMES=("Контур" "Белая линия" "Мастерская пространства" "Осевая" "Пропорция" "Тихий модуль" "Свет и камень" "Чертёжная №7")
      SITE_T_TAGS=("Проектируем дома и интерьеры, в которых спокойно жить"
                   "Архитектура частных домов, квартир и небольших общественных пространств"
                   "От обмера до авторского надзора — одна команда")
      SITE_T_ABOUT=("Бюро основали два архитектора после десяти лет работы в крупных мастерских. Нам хотелось делать меньше проектов, но доводить каждый до конца лично."
                    "В команде архитекторы, дизайнеры интерьера и инженер-конструктор. Каждый проект ведёт один главный архитектор — у клиента всегда есть человек, который отвечает за результат."
                    "Мы любим натуральные материалы, дневной свет и простые планировки. Хороший интерьер, по нашему мнению, должен стареть красиво и не надоедать через пару лет.")
      SITE_T_SERV=("Дизайн-проект квартиры|Планировка, развёртки стен, подбор материалов и мебели, спецификации для строителей.|от 2 500 ₽/м²"
                   "Частный дом|Эскиз, архитектурные решения и рабочая документация для дома до 300 м².|по смете"
                   "Обмерный план|Выезд на объект, точные обмеры и чертёж в электронном виде за три дня.|от 6 000 ₽"
                   "Авторский надзор|Регулярные выезды на объект, ответы строителям и контроль соответствия проекту.|от 30 000 ₽/мес"
                   "Планировочное решение|Два-три варианта расстановки мебели и зонирования с пояснениями.|от 900 ₽/м²"
                   "Консультация архитектора|Час на объекте или в бюро: разбираем идеи, бюджет и порядок работ.|5 000 ₽")
      SITE_T_POSTS=("small-kitchen|Маленькая кухня: семь решений, которые действительно работают|Что делать, если на кухне шесть квадратных метров.|Начните с рабочего треугольника: мойка, плита и холодильник должны стоять так, чтобы между ними было два-три шага. Это важнее любых модных фасадов.|Верхние шкафы до потолка добавляют почти треть места для хранения. Светлые матовые фасады визуально расширяют пространство и не показывают отпечатков.|Откажитесь от громоздкого обеденного стола в пользу откидной столешницы или узкой барной стойки — кухня сразу станет свободнее."
                    "daylight|Дневной свет в доме: как спланировать окна|Почему ориентация по сторонам света важнее размера окон.|Спальни удобно располагать на восток: утреннее солнце будит мягко, а вечером комнаты не перегреваются. Гостиной подходит юг или запад.|Слишком большие окна на южной стороне летом превращают комнату в теплицу. Выручают свесы кровли, наружные жалюзи и деревья у дома.|В глубоких комнатах помогают световые фонари, внутренние окна и светлая отделка потолка — так свет проходит дальше."
                    "materials|Натуральные материалы без лишних затрат|Где стоит потратиться, а где можно сэкономить.|Деньги разумно вкладывать в то, к чему прикасаешься каждый день: напольное покрытие, дверные ручки, столешницу. Эти вещи определяют ощущение от дома.|Стены можно отделать простой качественной краской: её легко обновить, а фактура дерева или камня в нескольких акцентах смотрится выразительнее, чем везде.|Перед покупкой обязательно смотрите образцы при дневном и вечернем освещении — цвет может отличаться до неузнаваемости."
                    "renovation-order|В каком порядке делать ремонт|Последовательность работ, которая экономит время и нервы.|Сначала — проект и смета. Затем демонтаж, перепланировка, инженерные системы: электрика, вентиляция, водоснабжение. Только после этого черновая отделка.|Окна лучше менять до штукатурки, а кухню заказывать после выравнивания стен: замерщику нужны точные размеры.|Чистовые работы идут сверху вниз: потолок, стены, пол. Мебель и свет — в самом конце, когда закончена вся пыльная работа."
                    "storage-planning|Хранение в квартире: считать, а не угадывать|Как понять, сколько шкафов нужно именно вам.|Прежде чем рисовать гардеробную, мы просим клиентов посчитать вещи: сколько пальто, обуви, коробок с сезонными предметами. Это занимает вечер, но экономит метры.|Встроенное хранение вдоль одной стены почти всегда выгоднее отдельных шкафов: нет пыльных зазоров, а фасады сливаются со стеной.|Не забывайте о местах, которые обычно пустуют: антресоли над входом, ниши под подоконниками, пространство под кроватью.")
      SITE_T_ABOUT_LABELS=("О бюро" "О нас")
      SITE_T_BLOG_LABELS=("Журнал" "Статьи" "Блог")
      SITE_T_CTA=("Обсудить проект" "Записаться на консультацию")
      SITE_T_HOURS=("Пн–Пт 10:00–19:00" "Пн–Пт 9:30–18:30")
      SITE_T_MAIL=(studio hello info project)
      SITE_T_SERV_INTRO="Стоимость зависит от площади и состава проекта. Точную цену назовём после первой встречи."
      SITE_T_CONTACT_NOTE="Встречи в бюро — по предварительной записи. На объект выезжаем в пределах города и области."
      ;;
    bakery)
      SITE_T_SKIN="soft"
      SITE_T_KIND="Пекарня"
      SITE_T_SERV_TITLE="Ассортимент"
      SITE_T_NAMES=("Тёплый каравай" "Хлебный дом" "Корочка" "Мука и соль" "Булочная на углу" "Ржаное поле" "Сдобный двор" "Утренний хлеб")
      SITE_T_TAGS=("Печём хлеб на закваске каждое утро"
                   "Ремесленная пекарня: хлеб, выпечка и торты на заказ"
                   "Свежий хлеб к завтраку — из печи в шесть утра")
      SITE_T_ABOUT=("Пекарня началась с одной печи и рецепта ржаного хлеба, который пекла бабушка основательницы. Сегодня у нас небольшой цех и магазин при нём, но хлеб по-прежнему формуем руками."
                    "Работаем на живой закваске, без улучшителей и консервантов. Муку берём у небольших мельниц, а тесто для багетов и чиабатты зреет не меньше двенадцати часов."
                    "Каждое утро к открытию на полках свежий хлеб, к обеду — пироги и сдоба. Всё, что не продали за день, вечером передаём в благотворительную столовую.")
      SITE_T_SERV=("Хлеб на закваске|Ржаной, пшеничный, цельнозерновой и с семечками — пять-шесть видов каждый день.|от 120 ₽"
                   "Сдоба и выпечка|Булочки с корицей, слойки, круассаны и пирожки с разными начинками.|от 70 ₽"
                   "Торты на заказ|Медовик, наполеон, морковный торт — к празднику за два-три дня.|от 1 600 ₽/кг"
                   "Пироги для компании|Большие осетинские и открытые пироги для офиса или семейного обеда.|от 900 ₽"
                   "Хлеб для кафе|Ежедневные поставки хлеба и выпечки для кафе и столовых по городу.|по договору"
                   "Мастер-классы|Учим печь хлеб на закваске дома: два часа, тесто забираете с собой.|2 500 ₽")
      SITE_T_POSTS=("starter|Как завести закваску дома|Неделя терпения — и у вас свой хлеб без дрожжей.|Смешайте 50 граммов ржаной муки и 50 граммов тёплой воды в банке, накройте и оставьте в тёплом месте. Каждый день выбрасывайте половину и подкармливайте той же смесью.|Через пять-семь дней закваска начнёт подниматься в два раза за несколько часов и приобретёт приятный кисломолочный запах. Значит, она готова.|Храните её в холодильнике и подкармливайте раз в неделю. Перед выпечкой достаньте заранее и дайте ей проснуться."
                    "crust|Почему у домашнего хлеба бледная корка|Три причины и простые способы это исправить.|Чаще всего духовке не хватает жара. Разогревайте её минимум сорок минут вместе с противнем или чугунной сковородой.|Корке нужен пар в первые пятнадцать минут выпечки. Поставьте на дно духовки форму с кипятком, а потом уберите её.|И не торопитесь доставать хлеб: тёмная, почти каштановая корка — это вкус, а не ошибка."
                    "bread-storage|Как хранить хлеб, чтобы он не черствел|Холодильник — не лучший друг батона.|При температуре холодильника хлеб черствеет быстрее, чем на столе. Лучше всего хранить его в льняном мешочке или деревянной хлебнице.|Хлеб на закваске сам по себе живёт дольше дрожжевого: три-четыре дня он остаётся мягким внутри.|Если хлеба много, нарежьте его и заморозьте в пакете. Ломтики можно подсушивать в тостере прямо из морозилки."
                    "rye|Ржаной хлеб: немного истории|Почему ржаной хлеб так любят в средней полосе.|Рожь неприхотлива и хорошо растёт там, где пшенице холодно. Поэтому веками именно ржаной хлеб был основой стола в наших краях.|Ржаное тесто ведёт себя иначе, чем пшеничное: оно липкое, почти не держит форму и требует закваски, чтобы хлеб получился пышным.|Мы печём классический заварной ржаной с солодом и кориандром и простой подовый — попробуйте оба и сравните."
                    "holiday-cake|Как заказать торт к празднику|Что важно обсудить с кондитером заранее.|Назовите количество гостей: в среднем на человека уходит 150–200 граммов торта. Это поможет сразу понять нужный вес.|Расскажите, кто будет есть: если среди гостей дети или люди с аллергией, подберём начинку без орехов или с меньшим количеством сахара.|Заказ лучше оформить за два-три дня, а в праздничные недели — ещё раньше. Забрать торт можно в пекарне или заказать доставку по городу.")
      SITE_T_ABOUT_LABELS=("О пекарне" "О нас")
      SITE_T_BLOG_LABELS=("Блог" "Рецепты и заметки" "Заметки")
      SITE_T_CTA=("Заказать торт" "Сделать заказ")
      SITE_T_HOURS=("Ежедневно 7:00–21:00" "Пн–Сб 7:30–20:00" "Ежедневно 8:00–20:00")
      SITE_T_MAIL=(zakaz hello info bakery)
      SITE_T_SERV_INTRO="Ассортимент меняется в течение дня. Торты и большие пироги лучше заказывать заранее."
      SITE_T_CONTACT_NOTE="Заказы принимаем по почте и в пекарне. Торты — минимум за два дня."
      ;;
    bike)
      SITE_T_SKIN="dark"
      SITE_T_KIND="Веломастерская"
      SITE_T_SERV_TITLE="Ремонт и цены"
      SITE_T_NAMES=("Две педали" "Цепь и спица" "Вело-гараж" "Звёздочка" "Крутим колёса" "Обод" "Ниппель" "Ветер в спицах")
      SITE_T_TAGS=("Ремонт и обслуживание велосипедов любой сложности"
                   "Настроим ваш велосипед так, чтобы ехать было легко"
                   "Мастерская для тех, кто ездит каждый день")
      SITE_T_ABOUT=("Мастерская выросла из гаража, где мы чинили велосипеды друзьям. Теперь у нас нормальный стенд, запас запчастей и очередь из постоянных клиентов весной."
                    "Работаем с городскими, горными, шоссейными и детскими велосипедами, а также с электровелосипедами. Перед ремонтом всегда называем цену и согласуем замену деталей."
                    "Нам важно, чтобы клиент понимал, что сделано и почему. Старые детали возвращаем, а простые вещи, например подкачку и смазку цепи, охотно показываем.")
      SITE_T_SERV=("Сезонное ТО|Чистка и смазка цепи, настройка переключателей и тормозов, проверка всех болтов.|2 500 ₽"
                   "Полное ТО|Разборка, мойка, обслуживание втулок, каретки и рулевой колонки.|5 500 ₽"
                   "Ремонт колёс|Замена камеры и покрышки, правка восьмёрки, переспицовка.|от 300 ₽"
                   "Тормоза|Настройка механики, прокачка гидравлики, замена колодок и тросов.|от 500 ₽"
                   "Подбор велосипеда|Поможем выбрать размер рамы и модель под ваши поездки и бюджет.|бесплатно"
                   "Хранение зимой|Обслужим перед хранением и сохраним до весны в сухом тёплом помещении.|900 ₽/мес")
      SITE_T_POSTS=("chain-care|Как ухаживать за цепью|Пять минут в неделю — и трансмиссия прослужит вдвое дольше.|Протрите цепь сухой тряпкой, прокручивая педали назад. Если грязи много, используйте специальный очиститель, а не бензин.|Наносите смазку по капле на каждое звено, затем дайте ей впитаться и снимите излишки. Лишняя смазка собирает пыль и песок.|Раз в месяц проверяйте растяжение цепи калибром. Вовремя заменённая цепь бережёт кассету и звёзды."
                    "tire-pressure|Давление в шинах: сколько качать|Почему цифра на боковине — это ещё не ответ.|На покрышке указан допустимый диапазон. Ближе к верхней границе — для гладкого асфальта, ближе к нижней — для грунта и плохих дорог.|Чем тяжелее велосипедист и груз, тем выше нужно давление. Слишком мягкие колёса легко ловят прокол при ударе о бордюр.|Проверяйте давление раз в неделю: камеры теряют воздух даже без проколов. Насос с манометром окупается за сезон."
                    "spring-check|Весенняя проверка велосипеда|Что посмотреть перед первой поездкой сезона.|Начните с тормозов: рычаги не должны проваливаться до руля, а колодки — касаться обода или ротора без нажатия.|Покрутите колёса и посмотрите, нет ли восьмёрки. Проверьте покрышки на трещины: резина стареет даже в тёплой кладовке.|Затяните болты руля, выноса и седла. Если что-то скрипит или люфтит, лучше заглянуть в мастерскую до поездки, а не после."
                    "frame-size|Как подобрать размер рамы|Почему удобство важнее красивой картинки в каталоге.|Размер рамы подбирают по росту и длине ног, но таблицы производителей дают лишь ориентир. Обязательно сядьте на велосипед перед покупкой.|Встаньте над рамой: между верхней трубой и телом должно оставаться несколько сантиметров. В седле нога в нижней точке педали почти выпрямлена.|Если тянет плечи или затекают руки, дело часто в выносе и руле. Их можно заменить — это дешевле, чем менять велосипед."
                    "winter-riding|Можно ли ездить зимой|Что подготовить, если не хочется прятать велосипед до весны.|Зимой пригодятся шипованные покрышки и крылья — они спасают от грязи и реагентов. Давление лучше немного снизить для лучшего сцепления.|Реагенты быстро съедают цепь и тросы. После каждой поездки протирайте трансмиссию и раз в неделю обновляйте смазку.|Не оставляйте велосипед на морозе после тёплого помещения: конденсат попадает в механизмы. Лучше храните его в прохладном тамбуре.")
      SITE_T_ABOUT_LABELS=("О мастерской" "О нас")
      SITE_T_BLOG_LABELS=("Блог" "Советы")
      SITE_T_CTA=("Записаться на ремонт" "Записаться")
      SITE_T_HOURS=("Вт–Вс 11:00–20:00" "Ежедневно 10:00–20:00" "Пн–Сб 10:00–19:00")
      SITE_T_MAIL=(master service hello info)
      SITE_T_SERV_INTRO="Цены ориентировочные: точную сумму назовём после осмотра. Запчасти считаются отдельно."
      SITE_T_CONTACT_NOTE="Без записи принимаем мелкий ремонт. На ТО лучше записаться заранее: весной очередь до недели."
      ;;
    accounting)
      SITE_T_SKIN="sidebar"
      SITE_T_KIND="Бухгалтерская компания"
      SITE_T_SERV_TITLE="Услуги"
      SITE_T_NAMES=("Баланс" "Точный учёт" "Ясные цифры" "Первичка" "Сальдо" "Главная книга" "Ровный счёт" "Опора учёта")
      SITE_T_TAGS=("Ведём бухгалтерию малого бизнеса аккуратно и в срок"
                   "Бухгалтерия, налоги и кадры для ИП и небольших компаний"
                   "Спокойная отчётность без штрафов и авралов")
      SITE_T_ABOUT=("Компанию создали бухгалтеры, которые много лет работали в штате у разных предприятий. Мы знаем, как выглядит учёт изнутри, и понимаем, что важно владельцу бизнеса."
                    "Каждого клиента ведёт закреплённый бухгалтер, а сложные вопросы разбирает главный бухгалтер с большим опытом. Все работы проверяются вторым специалистом перед сдачей."
                    "Мы отвечаем за свою работу: если из-за нашей ошибки возникнет штраф, мы его компенсируем. Документы храним в защищённом облаке с резервными копиями.")
      SITE_T_SERV=("Бухгалтерское сопровождение|Полный учёт: первичные документы, банк, зарплата, отчётность во все органы.|от 7 000 ₽/мес"
                   "Отчётность для ИП|Декларации, книга учёта доходов и расходов, расчёт взносов.|от 2 500 ₽/мес"
                   "Кадровый учёт|Трудовые договоры, приказы, графики отпусков, кадровая отчётность.|от 3 000 ₽/мес"
                   "Восстановление учёта|Наводим порядок в запущенной бухгалтерии и сдаём уточнённую отчётность.|по объёму"
                   "Регистрация бизнеса|Подготовка документов для регистрации ИП и ООО, выбор системы налогообложения.|от 3 500 ₽"
                   "Консультации|Отвечаем на вопросы по налогам, документам и проверкам письменно или на встрече.|2 000 ₽/час")
      SITE_T_POSTS=("tax-system|Как выбрать систему налогообложения|Коротко о том, что учесть до регистрации бизнеса.|Выбор зависит от вида деятельности, ожидаемой выручки, доли расходов и наличия сотрудников. Ошибка может стоить заметной части прибыли.|Если расходов немного, обычно удобна упрощённая система с налогом с доходов. Если расходы велики и подтверждены документами — с разницы между доходами и расходами.|Перед регистрацией посчитайте несколько вариантов на цифрах прошлого года или бизнес-плана. Мы делаем такой расчёт бесплатно для новых клиентов."
                    "documents|Первичные документы: что хранить и сколько|Простой список для владельца небольшой компании.|Договоры, счета, акты, накладные и кассовые документы нужно хранить не меньше пяти лет, а кадровые — значительно дольше.|Удобнее всего сразу сканировать документы и складывать в общую папку по месяцам. Так бухгалтер видит всё вовремя, а оригиналы не теряются.|Если документы приходят через электронный документооборот, проверьте, что они подписаны обеими сторонами — иначе их могут не принять."
                    "deadlines|Календарь отчётности: как не пропустить срок|Почему лучше сдавать отчёты не в последний день.|В последние дни перед сроком сервисы приёма отчётности перегружены, а любая ошибка в файле оставляет мало времени на исправление.|Мы сдаём отчёты минимум за неделю до срока и отправляем клиенту короткое уведомление о том, что сдано и сколько налогов нужно уплатить.|Заведите общий календарь с бухгалтером: в нём видно сроки уплаты налогов и взносов, и о них никто не забудет."
                    "first-employee|Первый сотрудник: что оформить|Пошаговый список для предпринимателя.|До выхода сотрудника подготовьте трудовой договор, приказ о приёме и ознакомьте его с внутренними правилами под подпись.|В течение установленного срока нужно сообщить о приёме в фонд и начать вести учёт рабочего времени. Зарплату выплачивают не реже двух раз в месяц.|Не забудьте о взносах и удержании налога с зарплаты. Если всё это кажется сложным, кадровый учёт можно передать нам."
                    "tax-request|Если пришло требование из налоговой|Спокойно и по порядку: как отвечать.|Первое — не паниковать и проверить срок ответа. Обычно на требование о пояснениях дают пять рабочих дней, а на документы — десять.|Внимательно прочитайте, что именно просят. Отвечайте по существу, прикладывайте только запрошенные документы и сохраняйте подтверждение отправки.|Если требование непонятно или касается крупной суммы, лучше сразу показать его бухгалтеру: правильно составленный ответ часто закрывает вопрос.")
      SITE_T_ABOUT_LABELS=("О компании" "О нас")
      SITE_T_BLOG_LABELS=("Статьи" "Полезное" "Блог")
      SITE_T_CTA=("Получить консультацию" "Оставить заявку")
      SITE_T_HOURS=("Пн–Пт 9:00–18:00" "Пн–Пт 9:30–18:30")
      SITE_T_MAIL=(info buh office hello)
      SITE_T_SERV_INTRO="Стоимость зависит от числа операций и сотрудников. Первая консультация и расчёт — бесплатно."
      SITE_T_CONTACT_NOTE="Работаем с клиентами по всей России удалённо, встречи в офисе — по записи."
      ;;
    lingua)
      SITE_T_SKIN="landing"
      SITE_T_KIND="Языковая школа"
      SITE_T_SERV_TITLE="Курсы"
      SITE_T_NAMES=("Слово за слово" "Полиглот-клуб" "Открытый урок" "Лингва" "Говорим свободно" "Новая грамматика" "Разговорный клуб" "Буква и звук")
      SITE_T_TAGS=("Учим говорить на иностранных языках без страха ошибок"
                   "Английский, немецкий и испанский для взрослых и подростков"
                   "Небольшие группы, живая практика и понятная грамматика")
      SITE_T_ABOUT=("Школа открылась как разговорный клуб для взрослых, которые учили язык в школе, но так и не заговорили. Сейчас у нас курсы для разных уровней, но разговорная практика осталась в центре каждого занятия."
                    "Преподаватели — выпускники лингвистических вузов с опытом жизни и работы за границей. Каждый год они проходят курсы повышения квалификации и обмениваются методиками."
                    "Группы до шести человек, занятия очно и онлайн. Перед началом бесплатно определяем уровень и помогаем подобрать удобное расписание.")
      SITE_T_SERV=("Английский для взрослых|Общий курс от начального до продвинутого уровня, два занятия в неделю.|от 6 400 ₽/мес"
                   "Разговорный клуб|Свободное общение на заданную тему с преподавателем, без домашних заданий.|800 ₽ за встречу"
                   "Подготовка к экзаменам|Международные и школьные экзамены: стратегия, пробные тесты, разбор ошибок.|от 8 000 ₽/мес"
                   "Немецкий и испанский|Группы начального и среднего уровня, учебники и материалы включены.|от 6 000 ₽/мес"
                   "Индивидуальные занятия|Программа под ваши цели: работа, переезд, путешествия или собеседование.|от 1 500 ₽/урок"
                   "Языки для подростков|Курсы для школьников 12–16 лет: грамматика через игры и проекты.|от 5 600 ₽/мес")
      SITE_T_POSTS=("start-speaking|Как начать говорить, если страшно ошибиться|Почему ошибки — нормальная часть обучения.|Страх ошибки мешает говорить сильнее, чем нехватка слов. Носители языка тоже ошибаются, и собеседник почти всегда понимает смысл.|Начните с коротких фраз о том, что хорошо знаете: о себе, работе, увлечениях. Подготовьте пять-шесть таких фраз и повторяйте их вслух.|На занятиях мы исправляем ошибки после того, как вы закончили мысль, а не перебиваем. Так говорить спокойнее, а исправления лучше запоминаются."
                    "vocabulary|Как запоминать слова и не забывать их|Интервальные повторения и немного системы.|Слова лучше учить в словосочетаниях и примерах, а не списками. «Принять решение» запоминается легче, чем отдельно «принять» и «решение».|Повторяйте новые слова через день, через три дня, через неделю и через месяц. Удобно пользоваться карточками или приложением с таким расписанием.|И главное — используйте слова в речи. Пока слово не произнесено вслух в живом разговоре, оно остаётся в пассивном запасе."
                    "listening|Аудирование: как понимать быструю речь|Простые упражнения на каждый день.|Начните с материалов чуть сложнее вашего уровня: подкастов для изучающих язык, коротких видео с субтитрами на том же языке.|Слушайте один и тот же отрывок несколько раз: сначала для общего смысла, потом с текстом, затем снова без него.|Повторяйте за диктором вслух — это упражнение называют шэдоуингом. Оно тренирует и понимание, и произношение одновременно."
                    "levels|Что значат уровни A1, B2 и C1|Короткая шпаргалка по общеевропейской шкале.|Уровни A1 и A2 — базовые: вы можете представиться, спросить дорогу и поговорить о простых бытовых вещах.|B1 и B2 — самостоятельные: можно работать на языке, смотреть фильмы и спорить на знакомые темы, иногда подбирая слова.|C1 и C2 — свободное владение. Для большинства рабочих задач достаточно уверенного B2, и именно к нему ведёт наш основной курс."
                    "daily-habit|Язык за пятнадцать минут в день|Почему регулярность важнее длинных занятий.|Пятнадцать минут каждый день дают больше, чем три часа раз в неделю: мозгу нужно время, чтобы закрепить материал.|Привяжите занятия к привычному делу: слушайте подкаст по дороге на работу, повторяйте карточки за утренним чаем.|Отмечайте занятые дни в календаре. Цепочка отметок, которую не хочется прерывать, отлично мотивирует.")
      SITE_T_ABOUT_LABELS=("О школе" "О нас")
      SITE_T_BLOG_LABELS=("Блог" "Статьи")
      SITE_T_CTA=("Записаться на пробный урок" "Пройти тест уровня")
      SITE_T_HOURS=("Пн–Пт 9:00–21:00, Сб 10:00–16:00" "Пн–Сб 10:00–21:00")
      SITE_T_MAIL=(hello school info study)
      SITE_T_SERV_INTRO="Первое занятие — пробное и бесплатное. Оплата помесячно, без предоплаты за весь курс."
      SITE_T_CONTACT_NOTE="Напишите нам, и администратор подберёт группу и время пробного урока."
      ;;
    florist)
      SITE_T_SKIN="botanic"
      SITE_T_KIND="Цветочная мастерская"
      SITE_T_SERV_TITLE="Букеты и услуги"
      SITE_T_NAMES=("Полевой букет" "Пион и мята" "Зелёная комната" "Садовый цвет" "Ветка сирени" "Ромашковое поле" "Флора" "Лаванда")
      SITE_T_TAGS=("Букеты из сезонных цветов и живые композиции"
                   "Собираем букеты так, будто их только что срезали в саду"
                   "Цветы к празднику, на каждый день и просто так")
      SITE_T_ABOUT=("Мастерскую открыли две подруги-флористки, которым хотелось собирать букеты из сезонных цветов, а не одинаковых роз в плёнке."
                    "Цветы получаем несколько раз в неделю от местных теплиц и проверенных поставщиков. Летом много работаем с фермерскими цветами: пионами, ромашками, садовыми розами."
                    "Упаковываем в крафтовую бумагу и ткань, без лишнего пластика. Букет всегда можно заказать в своей вазе или в коробке с водой.")
      SITE_T_SERV=("Букет дня|Композиция из самых свежих цветов недели на усмотрение флориста.|от 2 200 ₽"
                   "Авторские букеты|Соберём под настроение, цветовую гамму и повод.|от 3 500 ₽"
                   "Цветы в коробке|Композиции на флористической губке: стоят долго и не требуют вазы.|от 2 800 ₽"
                   "Оформление праздников|Цветы для свадеб, юбилеев и семейных торжеств: столы, арки, бутоньерки.|по смете"
                   "Цветочная подписка|Свежий букет домой или в офис раз в неделю или раз в две недели.|от 8 000 ₽/мес"
                   "Комнатные растения|Подберём растения под ваш свет и пересадим в красивые кашпо.|от 900 ₽")
      SITE_T_POSTS=("fresh-longer|Как продлить жизнь букету|Простые правила, которые работают лучше аспирина в воде.|Подрежьте стебли острым ножом наискосок и сразу поставьте в чистую прохладную воду. Листья, которые оказываются в воде, лучше удалить.|Меняйте воду каждый день или хотя бы через день и подрезайте стебли на сантиметр. Так они продолжают пить.|Держите букет подальше от батарей, прямого солнца и вазы с фруктами: спелые фрукты выделяют газ, от которого цветы быстрее вянут."
                    "autumn-flowers|Сезонные цветы: что выбрать осенью|Не только хризантемы.|Осенью особенно хороши георгины, астры, гортензии и сухоцветы. Они дают тёплую палитру от кремового до бордового.|Добавьте в букет ветки с ягодами, злаки и декоративную зелень — композиция станет объёмной и живой.|Осенние букеты часто хорошо сохнут. Если повесить их бутонами вниз в сухом тёмном месте, получится интерьерная композиция на всю зиму."
                    "colors|Как подобрать цвета для букета|Немного теории, чтобы букет выглядел гармонично.|Самый беспроигрышный вариант — оттенки одного цвета: от светло-розового до малинового. Такой букет выглядит дорого и спокойно.|Контраст добавляет энергии: синий с жёлтым, фиолетовый с персиковым. Но одного яркого акцента обычно достаточно.|Зелень и белые цветы связывают всё вместе. Если сомневаетесь, расскажите о поводе и человеке — мы подберём сочетание сами."
                    "peonies|Пионы: короткий сезон и долгие ожидания|Когда их ждать и как выбрать.|Местные пионы появляются в конце мая и цветут всего несколько недель. В остальное время года их привозят издалека, и стоят они заметно дороже.|Покупайте пионы в бутонах, мягких на ощупь, как зефир. Твёрдые бутоны могут так и не раскрыться.|Чтобы бутоны раскрылись быстрее, поставьте их в тёплую воду. Чтобы, наоборот, растянуть удовольствие, держите вазу в прохладе."
                    "houseplants|Комнатные растения для тёмной квартиры|Что выживет у северного окна.|Замиокулькас, сансевиерия и аспидистра спокойно переносят недостаток света и редкий полив. Они подходят даже для коридора.|Главная ошибка — избыточный полив. В тени растения пьют меньше, поэтому поливайте только когда земля просохла на несколько сантиметров.|Если хочется цветения, посмотрите на спатифиллум: он цветёт и при умеренном свете, а поникшими листьями сам подскажет, что пора полить.")
      SITE_T_ABOUT_LABELS=("О мастерской" "О нас")
      SITE_T_BLOG_LABELS=("Блог" "Заметки флориста")
      SITE_T_CTA=("Заказать букет" "Собрать букет")
      SITE_T_HOURS=("Ежедневно 9:00–21:00" "Ежедневно 8:00–22:00")
      SITE_T_MAIL=(flowers hello zakaz info)
      SITE_T_SERV_INTRO="Цена зависит от сезона и состава. Покажите пример или опишите идею — подберём вариант под бюджет."
      SITE_T_CONTACT_NOTE="Доставляем по городу в течение дня. Заказы к празднику лучше оформить за сутки."
      ;;
    furniture)
      SITE_T_SKIN="ledger"
      SITE_T_KIND="Столярная мастерская"
      SITE_T_SERV_TITLE="Работы и цены"
      SITE_T_NAMES=("Дуб и ясень" "Столярный двор" "Ровный шип" "Рубанок" "Древо" "Мебельный цех №3" "Струганая доска" "Тёплое дерево")
      SITE_T_TAGS=("Мебель из массива по индивидуальным размерам"
                   "Делаем столы, шкафы и кухни из настоящего дерева"
                   "Небольшая мастерская, большая любовь к дереву")
      SITE_T_ABOUT=("Мастерская началась с одного верстака и стола, который основатель сделал для своей семьи. Друзья попросили такие же — так появилась очередь, а потом и цех."
                    "Работаем с дубом, ясенем, буком и орехом. Древесину сушим сами и выдерживаем, чтобы мебель не повело через год в квартире с отоплением."
                    "Каждое изделие делает один мастер от начала до конца. Покрываем маслом и воском, поэтому царапины легко поправить дома без шлифовки всей поверхности.")
      SITE_T_SERV=("Обеденные столы|Столы из массива любого размера: на металлическом подстолье или деревянных ногах.|от 45 000 ₽"
                   "Шкафы и стеллажи|Встроенные и отдельно стоящие, под ваши ниши и потолки.|от 60 000 ₽"
                   "Кухни из массива|Фасады и столешницы из дерева, корпуса из влагостойких материалов.|по проекту"
                   "Кровати|Простые и прочные кровати без скрипа, с ящиками для хранения или без.|от 55 000 ₽"
                   "Реставрация|Возвращаем к жизни старые стулья, комоды и буфеты.|от 8 000 ₽"
                   "Подоконники и ступени|Изготовление и монтаж деревянных подоконников, ступеней и полок.|от 6 000 ₽")
      SITE_T_POSTS=("wood-species|Дуб, ясень или бук: какое дерево выбрать|Короткое сравнение пород для мебели.|Дуб — прочный и выразительный, с красивой текстурой. Он тяжёлый и стоит дороже, зато служит десятилетиями.|Ясень почти не уступает дубу по прочности, светлее и с более графичным рисунком. Отличный выбор для столов и стульев.|Бук ровный и однородный, хорошо держит форму в гнутых деталях, но боится влаги. Для кухни мы его не рекомендуем."
                    "oil-care|Как ухаживать за мебелью под маслом|Всё, что нужно знать после покупки.|Протирайте поверхность слегка влажной мягкой тряпкой без агрессивной химии. Пролитое лучше вытирать сразу, особенно кофе и ягодный сок.|Раз в полгода-год обновляйте покрытие: нанесите тонкий слой масла, через пятнадцать минут снимите излишки и дайте высохнуть сутки.|Небольшие царапины можно зашкурить мелкой шкуркой по волокнам и подправить маслом. Это главное преимущество масла перед лаком."
                    "table-size|Какой размер стола нужен|Считаем места, проходы и ножки.|На одного человека за столом нужно около 60 сантиметров по ширине. Значит, для шести гостей подойдёт стол длиной 180 сантиметров.|Оставьте вокруг стола хотя бы 80–90 сантиметров до стены или мебели, чтобы стулья свободно отодвигались.|Обратите внимание на ножки: подстолье по центру или ноги, отодвинутые от углов, позволяют посадить больше людей."
                    "wood-drying|Почему важна сушка древесины|И что бывает, если её пропустить.|Свежая древесина содержит много влаги. Высыхая уже в изделии, она сжимается неравномерно: появляются щели, трещины, ящики перестают закрываться.|Мы сушим доски в камере до влажности 8–10 процентов и затем выдерживаем их в цехе, чтобы они привыкли к комнатным условиям.|Это добавляет пару недель к сроку, но мебель потом не меняется в зависимости от сезона и работы отопления."
                    "restoration|Реставрировать или купить новое|Когда старая мебель стоит того, чтобы её спасти.|Если корпус из массива, а шипы и соединения целы, реставрация почти всегда оправдана: такая мебель переживёт ещё одно поколение.|Шпон на ДСП восстановить сложнее, а разбухшие от влаги детали обычно проще заменить. Мы честно скажем, если ремонт не имеет смысла.|Стоимость реставрации зависит от состояния: иногда достаточно подклеить стулья и обновить покрытие, иногда нужна полная разборка.")
      SITE_T_ABOUT_LABELS=("О мастерской" "О нас")
      SITE_T_BLOG_LABELS=("Блог" "Заметки из цеха")
      SITE_T_CTA=("Рассчитать заказ" "Обсудить заказ")
      SITE_T_HOURS=("Пн–Пт 9:00–18:00, Сб 10:00–15:00" "Пн–Сб 9:00–19:00")
      SITE_T_MAIL=(masterskaya zakaz info hello)
      SITE_T_SERV_INTRO="Цены указаны за типовые размеры. Точную стоимость считаем по эскизу после обсуждения."
      SITE_T_CONTACT_NOTE="Приезжайте в мастерскую посмотреть образцы древесины — заранее напишите, чтобы мастер был на месте."
      ;;
    travel)
      SITE_T_SKIN="journal"
      SITE_T_KIND="Блог о путешествиях"
      SITE_T_SERV_TITLE="Путеводители"
      SITE_T_NAMES=("Дальняя дорога" "Северный маршрут" "Путевые заметки" "Рюкзак и карта" "Медленные поездки" "Вокзал в семь" "Карта выходных" "Тропа")
      SITE_T_TAGS=("Путешествия по России без спешки: маршруты, заметки и советы"
                   "Медленные путешествия, маленькие города и длинные дороги"
                   "Пишем о поездках, из которых не хочется возвращаться")
      SITE_T_ABOUT=("Этот блог ведут двое путешественников, которые однажды решили проводить выходные не на диване, а в дороге. За несколько лет набралось больше сотни маршрутов по стране."
                    "Мы пишем только о местах, где побывали сами: что посмотреть, где поесть, как добраться и сколько это стоит. Ни одна заметка не написана по чужим отзывам."
                    "Предпочитаем поезда, маленькие города и пешие прогулки. Если вы тоже любите путешествовать неспешно — вам сюда.")
      SITE_T_SERV=("Маршрут выходного дня|Готовый план на два-три дня: транспорт, прогулки, кафе и запасные варианты на случай дождя.|бесплатно"
                   "Подбор поездки|Составим маршрут под ваши даты, интересы и бюджет.|от 3 000 ₽"
                   "Печатные путеводители|Небольшие карманные путеводители по малым городам с картами.|от 450 ₽"
                   "Пешие маршруты|Треки и описания однодневных прогулок по природным паркам.|бесплатно"
                   "Консультация перед поездкой|Час разговора: что взять, как добраться, где остановиться.|1 500 ₽"
                   "Фотоальбомы поездок|Поможем собрать и напечатать альбом из ваших снимков.|от 2 500 ₽")
      SITE_T_POSTS=("train-trip|Почему мы любим поезда|Медленная дорога как часть путешествия.|В поезде не нужно приезжать за два часа и проходить досмотр. Садишься в центре одного города и выходишь в центре другого.|За окном меняются пейзажи, можно читать, спать или просто смотреть. Ночной поезд к тому же экономит одну ночь в гостинице.|Берите с собой тапочки, кружку и немного еды: вагон-ресторан есть не везде, а на станциях стоянка бывает всего пару минут."
                    "small-towns|Малые города на выходные|Тихие места, куда легко доехать.|Малые города хороши тем, что их можно пройти пешком за день и при этом увидеть много интересного: старые улицы, местные музеи, рынок.|Выбирайте города с хорошим транспортным сообщением: если дорога занимает больше пяти часов, на выходные это утомительно.|Заранее посмотрите часы работы музеев: в маленьких городах они часто закрыты по понедельникам и вторникам, а иногда и в воскресенье после обеда."
                    "packing|Что взять в короткую поездку|Наш список вещей на два-три дня.|Мы путешествуем с одним рюкзаком на 30 литров. Этого хватает на три дня, если выбирать вещи, которые сочетаются между собой.|Обязательные пункты: удобная обувь, ветровка, внешний аккумулятор, бутылка для воды и копии документов в телефоне.|Всё остальное можно купить на месте. Чем легче рюкзак, тем больше хочется гулять и тем меньше устаёшь."
                    "budget-travel|Путешествовать недорого: наши правила|Как ездить чаще, не тратя лишнего.|Билеты на поезд дешевле всего за 45–60 дней до поездки. Мы ставим напоминание в календаре и покупаем сразу, как только открываются продажи.|Вместо гостиниц часто выбираем небольшие гостевые дома: там дешевле, а хозяева подскажут места, которых нет в путеводителях.|Едим там, где обедают местные: столовые и кафе у рынка обычно вкуснее и дешевле ресторанов на главной улице."
                    "autumn-walks|Осенние прогулки по лесу|Как подготовиться к пешему маршруту в межсезонье.|Осенью темнеет рано, поэтому выходите утром и рассчитывайте маршрут так, чтобы вернуться засветло. Налобный фонарик лучше взять в любом случае.|Тропы становятся скользкими от листьев и дождя. Нужны ботинки с хорошим протектором, а в рюкзаке — запасные носки.|Загрузите карту в телефон заранее: в лесу связь пропадает. И обязательно скажите кому-нибудь, куда и на сколько вы идёте.")
      SITE_T_ABOUT_LABELS=("Об авторах" "О блоге")
      SITE_T_BLOG_LABELS=("Заметки" "Дневник" "Блог")
      SITE_T_CTA=("Написать нам" "Спросить о маршруте")
      SITE_T_HOURS=("в течение двух дней" "обычно в течение суток")
      SITE_T_HOURS_LABEL="Отвечаем на письма"
      SITE_T_MAIL=(hello letters mail info)
      SITE_T_SERV_INTRO="Большинство маршрутов публикуем бесплатно. Индивидуальные поездки и печатные путеводители — по запросу."
      SITE_T_CONTACT_NOTE="Пишите, если хотите поделиться своим маршрутом или задать вопрос о поездке."
      ;;
    *)
      _site_theme_data coffee
      ;;
  esac
}

_site_page() {
  # _site_page FILE TITLE DESCRIPTION ACTIVE BODY_HTML
  local file="$1" title="$2" desc="$3" active="$4" body="$5"
  local nav="" item href label cls
  for item in "/|Главная|home" "/about/|О нас|about" "/services/|${SITE_G_SERV_TITLE}|services" "/blog/|Блог|blog" "/contacts/|Контакты|contacts"; do
    IFS='|' read -r href label cls <<<"$item"
    if [[ "$cls" == "$active" ]]; then
      nav+="<a href=\"${href}\" class=\"active\" aria-current=\"page\">${label}</a>"
    else
      nav+="<a href=\"${href}\">${label}</a>"
    fi
  done
  local full_title
  if [[ "$active" == "home" ]]; then full_title="${SITE_G_BRAND} — ${title}"; else full_title="${title} — ${SITE_G_BRAND}"; fi
  mkdir -p "$(dirname "$file")"
  cat >"$file" <<HTML
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(_site_html_esc "$full_title")</title>
<meta name="description" content="$(_site_html_esc "$desc")">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon.ico" sizes="16x16">
<link rel="stylesheet" href="/assets/${SITE_G_CSS}">
<meta property="og:title" content="$(_site_html_esc "$full_title")">
<meta property="og:type" content="website">
<meta property="og:site_name" content="$(_site_html_esc "$SITE_G_BRAND")">
</head>
<body class="${SITE_G_LAYOUT}">
<header class="site-header">
<div class="wrap">
<a class="brand" href="/"><span class="logo">${SITE_G_LETTER}</span>$(_site_html_esc "$SITE_G_BRAND")</a>
<nav>${nav}</nav>
</div>
</header>
<main class="wrap">
${body}
</main>
<footer class="site-footer">
<div class="wrap">
<p>© ${SITE_G_SINCE}–${SITE_G_YEAR} $(_site_html_esc "$SITE_G_BRAND"). ${SITE_G_KIND}, ${SITE_G_CITY}.</p>
<p><a href="/contacts/">Контакты</a> · <a href="/blog/">Блог</a> · <a href="mailto:${SITE_G_EMAIL}">${SITE_G_EMAIL}</a></p>
</div>
</footer>
</body>
</html>
HTML
}

# --- v2.8.0: шаблоны (скины) для новых тем. У каждой темы своя разметка и CSS, внутри темы —
#     случайные палитра, шрифты, вариант вёрстки, порядок блоков, подписи меню, набор услуг и статей.
_site_theme_title() {
  case "$1" in
    it) echo "IT-студия (классика: шапка, герой, карточки)" ;;
    photo) echo "фотостудия (классика)" ;;
    translate) echo "бюро переводов (классика)" ;;
    coffee) echo "кофейня (классика)" ;;
    architect) echo "архитектурное бюро (журнальная вёрстка, крупная шапка-логотип)" ;;
    bakery) echo "пекарня (мягкий стиль, кнопки-«таблетки», плитки)" ;;
    bike) echo "веломастерская (тёмная тема, моноширинные заголовки, прайс)" ;;
    accounting) echo "бухгалтерия (боковое меню, таблица цен)" ;;
    lingua) echo "языковая школа (лендинг: крупная типографика, полосы-секции)" ;;
    florist) echo "цветочная мастерская (две колонки, декоративный блок)" ;;
    furniture) echo "столярная мастерская (сетка с колонкой дат, прайс-строки)" ;;
    travel) echo "блог о путешествиях (минимализм: одна колонка, засечки)" ;;
    *) echo "$1" ;;
  esac
}

_site_nav_html() {
  # _site_nav_html ACTIVE [SEP] → SITE_R
  local active="$1" sep="${2:-}" item href label cls first=1
  SITE_R=""
  for item in "/|Главная|home" "/about/|${SITE_G_NAV_ABOUT}|about" "/services/|${SITE_G_SERV_TITLE}|services" "/blog/|${SITE_G_NAV_BLOG}|blog" "/contacts/|Контакты|contacts"; do
    IFS='|' read -r href label cls <<<"$item"
    [[ "$first" -eq 1 ]] || SITE_R+="$sep"
    first=0
    if [[ "$cls" == "$active" ]]; then
      SITE_R+="<a href=\"${href}\" class=\"active\" aria-current=\"page\">${label}</a>"
    else
      SITE_R+="<a href=\"${href}\">${label}</a>"
    fi
  done
}

_site_page_skin() {
  # _site_page_skin FILE TITLE DESCRIPTION ACTIVE BODY_HTML — обёртка страницы для скинов v2.8.0
  local file="$1" title="$2" desc="$3" active="$4" body="$5"
  local full_title nav brand_e head="" foot="" mainopen="<main class=\"wrap\">" mainclose="</main>" pre="" post=""
  if [[ "$active" == "home" ]]; then full_title="${SITE_G_BRAND} — ${title}"; else full_title="${title} — ${SITE_G_BRAND}"; fi
  brand_e="$(_site_html_esc "$SITE_G_BRAND")"
  local copy="© ${SITE_G_SINCE}–${SITE_G_YEAR} ${brand_e}"
  local mail="<a href=\"mailto:${SITE_G_EMAIL}\">${SITE_G_EMAIL}</a>"
  case "$SITE_G_SKIN" in
    magazine)
      _site_nav_html "$active"; nav="$SITE_R"
      head="<div class=\"topbar\"><div class=\"wrap\"><span>${SITE_G_CITY}</span><span>${SITE_G_KIND}</span>${mail}</div></div>
<header class=\"mast\"><div class=\"wrap\"><a class=\"brand\" href=\"/\">${brand_e}</a><p class=\"kicker\">$(_site_html_esc "$SITE_G_TAGLINE")</p></div></header>
<nav class=\"mainnav\"><div class=\"wrap\">${nav}</div></nav>"
      foot="<footer class=\"foot\"><div class=\"wrap cols\"><div><p class=\"foot-brand\">${brand_e}</p><p>${SITE_G_KIND}, ${SITE_G_CITY}</p></div><div><p><a href=\"/services/\">${SITE_G_SERV_TITLE}</a><br><a href=\"/blog/\">${SITE_G_NAV_BLOG}</a><br><a href=\"/contacts/\">Контакты</a></p></div><div><p>${mail}<br>${SITE_G_HOURS}</p></div></div><div class=\"wrap copy\">${copy}</div></footer>"
      ;;
    soft)
      _site_nav_html "$active"; nav="$SITE_R"
      head="<header class=\"soft-head\"><a class=\"brand\" href=\"/\"><span class=\"logo\">${SITE_G_LETTER}</span><span>${brand_e}</span></a><nav class=\"pills\">${nav}</nav></header>"
      foot="<footer class=\"soft-foot\"><div class=\"wrap\"><p class=\"brand-sm\">${brand_e}</p><p>${SITE_G_CITY} · ${SITE_G_HOURS}</p><p>${mail}</p><p class=\"copy\">${copy}</p></div></footer>"
      ;;
    dark)
      _site_nav_html "$active"; nav="$SITE_R"
      head="<header class=\"dk-head\"><div class=\"wrap\"><a class=\"brand\" href=\"/\">${brand_e}<span class=\"dot\">_</span></a><nav>${nav}</nav><a class=\"btn btn-sm\" href=\"/contacts/\">${SITE_G_CTA}</a></div></header>"
      foot="<footer class=\"dk-foot\"><div class=\"wrap grid3\"><div><p class=\"mono\">${brand_e}</p><p>${SITE_G_KIND}, ${SITE_G_CITY}</p></div><div><p class=\"mono\">${SITE_G_HOURS_LABEL}</p><p>${SITE_G_HOURS}</p></div><div><p class=\"mono\">Почта</p><p>${mail}</p></div></div><div class=\"wrap copy\">${copy}</div></footer>"
      ;;
    sidebar)
      _site_nav_html "$active"; nav="$SITE_R"
      head="<div class=\"shell\"><aside class=\"side\"><a class=\"brand\" href=\"/\"><span class=\"logo\">${SITE_G_LETTER}</span>${brand_e}</a><p class=\"side-kind\">${SITE_G_KIND}</p><nav class=\"vnav\">${nav}</nav><div class=\"side-contacts\"><p>${SITE_G_CITY}</p><p>${SITE_G_HOURS}</p><p>${mail}</p></div></aside><div class=\"content\">"
      mainopen="<main>"
      foot="<footer class=\"side-foot\"><p>${copy}. ${SITE_G_KIND}, ${SITE_G_CITY}.</p></footer></div></div>"
      ;;
    landing)
      _site_nav_html "$active"; nav="$SITE_R"
      head="<header class=\"ld-head\"><div class=\"wrap\"><a class=\"brand\" href=\"/\"><span class=\"logo\">${SITE_G_LETTER}</span>${brand_e}</a><nav>${nav}</nav><a class=\"btn\" href=\"/contacts/\">${SITE_G_CTA}</a></div></header>"
      mainopen="<main>"
      if [[ "$active" != "home" ]]; then pre="<section class=\"band band-page\"><div class=\"wrap narrow\">"; post="</div></section>"; fi
      foot="<footer class=\"ld-foot\"><div class=\"wrap\"><p class=\"big\">${brand_e}</p><p>${SITE_G_KIND} · ${SITE_G_CITY} · ${SITE_G_HOURS}</p><p>${mail} · <a href=\"/blog/\">${SITE_G_NAV_BLOG}</a> · <a href=\"/contacts/\">Контакты</a></p><p class=\"copy\">${copy}</p></div></footer>"
      ;;
    botanic)
      _site_nav_html "$active"; nav="$SITE_R"
      head="<header class=\"bt-head\"><div class=\"wrap\"><a class=\"brand\" href=\"/\">${brand_e}</a><nav>${nav}</nav></div></header>"
      foot="<footer class=\"bt-foot\"><div class=\"wrap\"><p class=\"big\">${brand_e}</p><div class=\"row\"><p>${SITE_G_KIND}<br>${SITE_G_CITY}</p><p>${SITE_G_HOURS_LABEL}<br>${SITE_G_HOURS}</p><p>Почта<br>${mail}</p></div><p class=\"copy\">${copy}</p></div></footer>"
      ;;
    ledger)
      _site_nav_html "$active"; nav="$SITE_R"
      head="<header class=\"lg-head\"><div class=\"wrap\"><div class=\"lg-top\"><a class=\"brand\" href=\"/\">${brand_e}</a><span class=\"lg-meta\">${SITE_G_KIND} · ${SITE_G_CITY} · с ${SITE_G_SINCE} года</span></div><nav>${nav}</nav></div></header>"
      foot="<footer class=\"lg-foot\"><div class=\"wrap\"><dl><dt>Мастерская</dt><dd>${brand_e}, ${SITE_G_CITY}</dd><dt>${SITE_G_HOURS_LABEL}</dt><dd>${SITE_G_HOURS}</dd><dt>Почта</dt><dd>${mail}</dd></dl><p class=\"copy\">${copy}</p></div></footer>"
      ;;
    journal|*)
      _site_nav_html "$active" " · "; nav="$SITE_R"
      head="<header class=\"jr-head\"><a class=\"brand\" href=\"/\">${brand_e}</a><p class=\"jr-tag\">$(_site_html_esc "$SITE_G_TAGLINE")</p><nav>${nav}</nav></header>"
      mainopen="<main class=\"col\">"
      foot="<footer class=\"jr-foot\"><p>${copy} · ${mail}</p></footer>"
      ;;
  esac
  mkdir -p "$(dirname "$file")"
  cat >"$file" <<HTML
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(_site_html_esc "$full_title")</title>
<meta name="description" content="$(_site_html_esc "$desc")">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon.ico" sizes="16x16">
<link rel="stylesheet" href="/assets/${SITE_G_CSS}">
<meta property="og:title" content="$(_site_html_esc "$full_title")">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${brand_e}">
</head>
<body class="skin-${SITE_G_SKIN} ${SITE_G_VARIANT} page-${active}">
${head}
${mainopen}
${pre}${body}${post}
${mainclose}
${foot}
</body>
</html>
HTML
}

_site_r_serv() {
  # _site_r_serv STYLE N → SITE_R (услуги из массивов s_t/s_d/s_p вызывающей функции)
  local style="$1" n="$2" i num
  SITE_R=""
  case "$style" in
    numbered)
      SITE_R="<ol class=\"num\">"
      for (( i=0; i<n; i++ )); do printf -v num '%02d' $(( i + 1 )); SITE_R+="<li><span class=\"n\">${num}</span><div><h3>${s_t[i]}</h3><p>${s_d[i]}</p><p class=\"price\">${s_p[i]}</p></div></li>"; done
      SITE_R+="</ol>" ;;
    table)
      SITE_R="<table class=\"price-table\"><thead><tr><th>${SITE_G_SERV_TITLE}</th><th>Что входит</th><th>Стоимость</th></tr></thead><tbody>"
      for (( i=0; i<n; i++ )); do SITE_R+="<tr><td><strong>${s_t[i]}</strong></td><td>${s_d[i]}</td><td class=\"price\">${s_p[i]}</td></tr>"; done
      SITE_R+="</tbody></table>" ;;
    list)
      SITE_R="<ul class=\"plain\">"
      for (( i=0; i<n; i++ )); do SITE_R+="<li><strong>${s_t[i]}</strong> — ${s_d[i]} <span class=\"price\">${s_p[i]}</span></li>"; done
      SITE_R+="</ul>" ;;
    tiles)
      SITE_R="<div class=\"tiles\">"
      for (( i=0; i<n; i++ )); do SITE_R+="<div class=\"tile t$(( i % 3 ))\"><h3>${s_t[i]}</h3><p>${s_d[i]}</p><span class=\"price\">${s_p[i]}</span></div>"; done
      SITE_R+="</div>" ;;
    rows)
      SITE_R="<div class=\"rows\">"
      for (( i=0; i<n; i++ )); do SITE_R+="<div class=\"row\"><h3>${s_t[i]}</h3><p>${s_d[i]}</p><span class=\"price\">${s_p[i]}</span></div>"; done
      SITE_R+="</div>" ;;
    *)
      SITE_R="<div class=\"grid\">"
      for (( i=0; i<n; i++ )); do SITE_R+="<div class=\"card\"><h3>${s_t[i]}</h3><p>${s_d[i]}</p><p class=\"price\">${s_p[i]}</p></div>"; done
      SITE_R+="</div>" ;;
  esac
}

_site_r_posts() {
  # _site_r_posts STYLE N → SITE_R (статьи из p_slug/p_title/p_lead/p_date)
  local style="$1" n="$2" i
  SITE_R=""
  case "$style" in
    list)
      SITE_R="<ul class=\"postlist\">"
      for (( i=0; i<n; i++ )); do SITE_R+="<li><time>${p_date[i]}</time><a href=\"/blog/${p_slug[i]}/\">${p_title[i]}</a><p>${p_lead[i]}</p></li>"; done
      SITE_R+="</ul>" ;;
    feature)
      SITE_R="<div class=\"feature\">"
      for (( i=0; i<n; i++ )); do
        if (( i == 0 )); then
          SITE_R+="<article class=\"feat-main\"><p class=\"post-meta\">${p_date[i]}</p><h3><a href=\"/blog/${p_slug[i]}/\">${p_title[i]}</a></h3><p>${p_lead[i]}</p><p>${p_a1[i]}</p></article><div class=\"feat-rest\">"
        else
          SITE_R+="<article><p class=\"post-meta\">${p_date[i]}</p><h3><a href=\"/blog/${p_slug[i]}/\">${p_title[i]}</a></h3><p>${p_lead[i]}</p></article>"
        fi
      done
      (( n > 0 )) && SITE_R+="</div>"
      SITE_R+="</div>" ;;
    index)
      SITE_R="<div class=\"index\">"
      for (( i=0; i<n; i++ )); do SITE_R+="<div class=\"ix\"><div class=\"ix-date\">${p_date[i]}</div><div><h3><a href=\"/blog/${p_slug[i]}/\">${p_title[i]}</a></h3><p>${p_lead[i]}</p></div></div>"; done
      SITE_R+="</div>" ;;
    *)
      SITE_R="<div class=\"grid\">"
      for (( i=0; i<n; i++ )); do SITE_R+="<div class=\"card\"><p class=\"post-meta\">${p_date[i]}</p><h3><a href=\"/blog/${p_slug[i]}/\">${p_title[i]}</a></h3><p>${p_lead[i]}</p></div>"; done
      SITE_R+="</div>" ;;
  esac
}

_site_sec() {
  # _site_sec ID TITLE INNER → дописывает секцию в home_html
  local id="$1" title="$2" inner="$3"
  if [[ "$SITE_G_SKIN" == "landing" ]]; then
    band_n=$(( band_n + 1 ))
    home_html+="<section class=\"band band-$(( band_n % 2 )) sec-${id}\"><div class=\"wrap\"><h2>${title}</h2>${inner}</div></section>"$'\n'
  else
    home_html+="<section class=\"sec sec-${id}\"><h2>${title}</h2>${inner}</section>"$'\n'
  fi
}

_site_css_skin() {
  # _site_css_skin → CSS для SITE_G_SKIN (переменные задаются в :root)
  cat <<'CSS'
*{box-sizing:border-box}
html{font-size:17px}
body{margin:0;background:var(--bg);color:var(--fg);font-family:var(--font);line-height:1.65}
h1,h2,h3{font-family:var(--hfont);line-height:1.25}
a{color:var(--accent)}a:hover{color:var(--accent2)}
.wrap{max-width:var(--width);margin:0 auto;padding:0 22px}
main{padding:28px 0 56px}
.btn{display:inline-block;background:var(--accent);color:var(--on-accent);padding:11px 22px;border-radius:var(--radius);text-decoration:none;font-weight:600}
.btn:hover{background:var(--accent2);color:var(--on-accent)}
.btn-ghost{background:transparent;border:1px solid var(--accent);color:var(--accent)}
.price{font-weight:600;color:var(--accent)}
.post-meta,time{font-size:.85rem;opacity:.65}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:20px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:20px}
.card h3{margin-top:0}
.num{list-style:none;padding:0;margin:0;counter-reset:n}
.num li{display:flex;gap:22px;padding:18px 0;border-top:1px solid var(--line)}
.num .n{font-family:var(--hfont);font-size:2rem;line-height:1;color:var(--accent);min-width:2.4em}
.num h3{margin:0 0 6px}.num p{margin:0 0 4px}
.price-table{width:100%;border-collapse:collapse;background:var(--surface)}
.price-table th,.price-table td{text-align:left;padding:12px 14px;border-bottom:1px solid var(--line);vertical-align:top}
.price-table th{font-size:.85rem;text-transform:uppercase;letter-spacing:.04em;opacity:.7}
.price-table td.price{white-space:nowrap}
.plain{padding-left:1.1em}.plain li{margin:0 0 10px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px}
.tile{border-radius:calc(var(--radius) * 2);padding:22px;background:var(--tint)}
.tile.t1{background:var(--surface);border:1px dashed var(--accent)}
.tile h3{margin-top:0}
.rows .row{display:grid;grid-template-columns:1.2fr 2fr auto;gap:18px;align-items:baseline;padding:14px 0;border-bottom:1px solid var(--line)}
.rows h3{margin:0;font-size:1.05rem}.rows p{margin:0}
.postlist{list-style:none;padding:0}
.postlist li{padding:14px 0;border-bottom:1px solid var(--line)}
.postlist time{display:block}.postlist a{font-weight:600;font-size:1.1rem}.postlist p{margin:6px 0 0}
.feature{display:grid;grid-template-columns:3fr 2fr;gap:30px}
.feat-main h3{font-size:1.6rem;margin:.2em 0}
.feat-rest article{padding-bottom:14px;margin-bottom:14px;border-bottom:1px solid var(--line)}
.feat-rest h3{margin:.2em 0;font-size:1.1rem}
.index .ix{display:grid;grid-template-columns:160px 1fr;gap:24px;padding:16px 0;border-top:1px solid var(--line)}
.index .ix-date{font-size:.85rem;opacity:.7;padding-top:4px}
.index h3{margin:0 0 6px}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin:0}
.facts div{border-left:3px solid var(--accent);padding:4px 12px}
.facts dt{font-size:.8rem;opacity:.65;text-transform:uppercase;letter-spacing:.04em}
.facts dd{margin:0;font-weight:600}
.contacts dt{font-weight:600;margin-top:12px}.contacts dd{margin:2px 0 0}
article.page,article.post{max-width:720px}
.post .lead{font-size:1.15rem}
.related{margin-top:30px;padding-top:16px;border-top:1px solid var(--line)}
.copy{opacity:.7;font-size:.85rem}
@media (max-width:760px){.feature{grid-template-columns:1fr}.rows .row{grid-template-columns:1fr}.index .ix{grid-template-columns:1fr;gap:4px}}
CSS
  case "$SITE_G_SKIN" in
    magazine) cat <<'CSS'
.topbar{font-size:.8rem;border-bottom:1px solid var(--line)}
.topbar .wrap{display:flex;justify-content:space-between;gap:12px;padding-top:6px;padding-bottom:6px;flex-wrap:wrap}
.mast{text-align:center;padding:34px 0 18px}
.mast .brand{font-family:var(--hfont);font-size:3rem;text-transform:uppercase;letter-spacing:.08em;color:var(--fg);text-decoration:none}
.kicker{margin:6px 0 0;font-style:italic;opacity:.75}
.mainnav{border-top:3px double var(--fg);border-bottom:1px solid var(--fg)}
.mainnav .wrap{display:flex;justify-content:center;flex-wrap:wrap;gap:4px 26px;padding-top:10px;padding-bottom:10px}
.mainnav a{color:var(--fg);text-decoration:none;text-transform:uppercase;font-size:.85rem;letter-spacing:.06em}
.mainnav a.active,.mainnav a:hover{color:var(--accent)}
.lead-story{display:grid;grid-template-columns:2fr 1fr;gap:34px;padding:26px 0;border-bottom:1px solid var(--line)}
.v2 .lead-story{grid-template-columns:1fr;text-align:center}
.v3 .lead-story{grid-template-columns:3fr 2fr}
.lead-story h1{font-size:2.6rem;margin:.2em 0}
.lead-story .dek{font-size:1.2rem}
.lead-story aside{border-left:1px solid var(--line);padding-left:22px;font-size:.95rem}
.v2 .lead-story aside{border:0;padding:0}
.kick{text-transform:uppercase;letter-spacing:.1em;font-size:.75rem;color:var(--accent)}
.sec{padding:26px 0;border-bottom:1px solid var(--line)}
.sec h2{text-transform:uppercase;letter-spacing:.08em;font-size:1rem;border-bottom:2px solid var(--fg);display:inline-block;padding-bottom:4px}
.foot{background:var(--fg);color:var(--bg);padding:30px 0 16px;margin-top:20px}
.foot a{color:var(--bg)}
.foot .cols{display:grid;grid-template-columns:repeat(3,1fr);gap:20px}
.foot-brand{font-family:var(--hfont);font-size:1.4rem;text-transform:uppercase;letter-spacing:.06em}
@media (max-width:760px){.lead-story,.v3 .lead-story{grid-template-columns:1fr}.foot .cols{grid-template-columns:1fr}.mast .brand{font-size:2rem}}
CSS
    ;;
    soft) cat <<'CSS'
.soft-head{text-align:center;padding:30px 16px 10px}
.soft-head .brand{display:inline-flex;flex-direction:column;align-items:center;gap:8px;text-decoration:none;color:var(--fg);font-family:var(--hfont);font-size:1.8rem;font-style:italic}
.soft-head .logo{width:58px;height:58px;border-radius:50%;background:var(--accent);color:var(--on-accent);display:inline-flex;align-items:center;justify-content:center;font-style:normal}
.pills{display:flex;justify-content:center;flex-wrap:wrap;gap:8px;margin-top:16px}
.pills a{padding:7px 16px;border-radius:999px;background:var(--surface);border:1px solid var(--line);text-decoration:none;color:var(--fg)}
.pills a.active,.pills a:hover{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
.hero-soft{text-align:center;padding:40px 22px 50px;background:var(--tint);border-radius:calc(var(--radius) * 3);margin:10px 0 30px}
.v2 .hero-soft{text-align:left}
.v3 .hero-soft{background:var(--surface);border:2px dashed var(--accent)}
.hero-soft h1{font-size:2.4rem;font-style:italic;margin:0 0 14px}
.hero-soft p{max-width:620px;margin:0 auto 14px}
.v2 .hero-soft p{margin-left:0}
.sec{padding:20px 0}
.sec h2{text-align:center;font-style:italic;font-size:1.7rem}
.sec h2::after{content:"";display:block;width:60px;height:3px;border-radius:3px;background:var(--accent);margin:10px auto 0}
.card{border-radius:calc(var(--radius) * 2)}
.soft-foot{text-align:center;padding:30px 0;background:var(--tint);margin-top:30px}
.brand-sm{font-family:var(--hfont);font-style:italic;font-size:1.3rem;margin:0}
CSS
    ;;
    dark) cat <<'CSS'
.dk-head{border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg);z-index:2}
.dk-head .wrap{display:flex;align-items:center;gap:20px;padding-top:14px;padding-bottom:14px;flex-wrap:wrap}
.dk-head .brand{font-family:var(--hfont);font-weight:700;font-size:1.2rem;text-decoration:none;color:var(--fg);margin-right:auto}
.dot{color:var(--accent)}
.dk-head nav a{margin-left:16px;text-decoration:none;color:var(--fg);opacity:.75;text-transform:uppercase;font-size:.8rem;letter-spacing:.08em}
.dk-head nav a.active,.dk-head nav a:hover{opacity:1;color:var(--accent)}
.btn-sm{padding:7px 14px;font-size:.85rem}
.mono{font-family:var(--hfont);font-size:.85rem;color:var(--accent);text-transform:uppercase;letter-spacing:.06em}
.hero-dk{padding:70px 0 50px;border-bottom:1px solid var(--line)}
.v2 .hero-dk{border:1px solid var(--line);border-radius:var(--radius);padding:50px 34px;margin-top:20px}
.v3 .hero-dk{text-align:center}
.hero-dk h1{font-size:3rem;margin:.2em 0;letter-spacing:-.02em}
.hero-dk p{max-width:640px;opacity:.85}
.v3 .hero-dk p{margin-left:auto;margin-right:auto}
.hero-actions{display:flex;gap:12px;flex-wrap:wrap;margin-top:20px}
.v3 .hero-actions{justify-content:center}
.sec{padding:34px 0}
.sec h2{font-size:.95rem;text-transform:uppercase;letter-spacing:.12em;color:var(--accent)}
.sec h2::before{content:"// "}
.card{border-color:var(--line)}
.price-table{background:transparent}
.dk-foot{border-top:1px solid var(--line);padding:30px 0 16px;margin-top:30px}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:20px}
@media (max-width:760px){.grid3{grid-template-columns:1fr}.hero-dk h1{font-size:2.1rem}}
CSS
    ;;
    sidebar) cat <<'CSS'
.shell{display:flex;min-height:100vh}
.v2 .shell{flex-direction:row-reverse}
.side{width:270px;flex:0 0 270px;background:var(--accent);color:var(--on-accent);padding:30px 24px;position:sticky;top:0;height:100vh;overflow:auto}
.v3 .side{background:var(--surface);color:var(--fg);border-right:1px solid var(--line)}
.side a{color:inherit}
.side .brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:1.15rem;text-decoration:none}
.side .logo{width:36px;height:36px;display:inline-flex;align-items:center;justify-content:center;border:2px solid currentColor;border-radius:var(--radius)}
.side-kind{font-size:.85rem;opacity:.8;margin:8px 0 26px}
.vnav a{display:block;padding:8px 10px;margin:0 -10px;text-decoration:none;border-radius:var(--radius);opacity:.85}
.vnav a.active,.vnav a:hover{opacity:1;background:rgba(255,255,255,.15)}
.v3 .vnav a.active,.v3 .vnav a:hover{background:var(--tint);color:var(--accent)}
.side-contacts{margin-top:30px;font-size:.85rem;opacity:.85}
.side-contacts p{margin:4px 0}
.content{flex:1;min-width:0;padding:0 40px}
.content main{max-width:var(--width)}
.intro{padding:30px 0 10px}
.intro h1{font-size:2.2rem;margin:0 0 12px}
.sec{padding:18px 0}
.sec h2{font-size:1.3rem;padding-bottom:8px;border-bottom:1px solid var(--line)}
.side-foot{border-top:1px solid var(--line);padding:16px 0;font-size:.85rem;opacity:.75}
@media (max-width:860px){.shell,.v2 .shell{flex-direction:column}.side{width:auto;flex:none;height:auto;position:static}.content{padding:0 20px}}
CSS
    ;;
    landing) cat <<'CSS'
.ld-head{position:sticky;top:0;z-index:2;background:var(--surface);box-shadow:0 1px 0 var(--line)}
.ld-head .wrap{display:flex;align-items:center;gap:22px;padding-top:12px;padding-bottom:12px;flex-wrap:wrap}
.ld-head .brand{display:flex;align-items:center;gap:10px;font-weight:800;text-decoration:none;color:var(--fg);margin-right:auto}
.ld-head .logo{width:34px;height:34px;border-radius:50%;background:var(--accent);color:var(--on-accent);display:inline-flex;align-items:center;justify-content:center}
.ld-head nav a{margin-left:14px;text-decoration:none;color:var(--fg);font-weight:500}
.ld-head nav a.active{color:var(--accent)}
main{padding:0}
.band{padding:64px 0}
.band-0{background:var(--bg)}
.band-1{background:var(--surface)}
.band-page{padding:46px 0 70px}
.narrow{max-width:780px}
.hero-ld{background:var(--accent);color:var(--on-accent);padding:96px 0 84px}
.v2 .hero-ld{background:var(--fg);color:var(--bg)}
.v3 .hero-ld{text-align:center}
.hero-ld .huge{font-size:3.6rem;line-height:1.05;margin:0 0 22px;letter-spacing:-.03em;max-width:900px}
.v3 .hero-ld .huge,.v3 .hero-ld .sub{margin-left:auto;margin-right:auto}
.hero-ld .sub{font-size:1.25rem;max-width:640px;opacity:.9}
.hero-ld .btn{background:var(--on-accent);color:var(--accent);font-size:1.05rem;padding:14px 28px}
.v2 .hero-ld .btn{background:var(--accent);color:var(--on-accent)}
.band h2{font-size:2.2rem;margin:0 0 26px;letter-spacing:-.02em}
.num .n{font-size:2.6rem}
.ld-foot{background:var(--fg);color:var(--bg);padding:40px 0}
.ld-foot a{color:var(--bg)}
.ld-foot .big{font-size:1.8rem;font-weight:800;margin:0 0 8px}
@media (max-width:760px){.hero-ld .huge{font-size:2.3rem}.band{padding:44px 0}}
CSS
    ;;
    botanic) cat <<'CSS'
.bt-head .wrap{display:flex;align-items:flex-end;justify-content:space-between;flex-wrap:wrap;gap:14px;padding-top:26px;padding-bottom:16px;border-bottom:1px solid var(--line)}
.bt-head .brand{font-family:var(--hfont);font-size:1.9rem;text-decoration:none;color:var(--fg)}
.bt-head nav a{margin-left:20px;text-decoration:none;color:var(--fg);padding-bottom:3px;border-bottom:2px solid transparent}
.bt-head nav a.active,.bt-head nav a:hover{border-color:var(--accent);color:var(--fg)}
.hero-bt{display:grid;grid-template-columns:1fr 1fr;gap:40px;align-items:center;padding:40px 0}
.v2 .hero-bt .hero-art{order:-1}
.hero-bt h1{font-size:2.5rem;margin:0 0 16px}
.hero-art{position:relative;min-height:320px;border-radius:calc(var(--radius) * 4) calc(var(--radius) * 4) 0 calc(var(--radius) * 4);background:var(--tint);overflow:hidden}
.v3 .hero-art{border-radius:50% 50% var(--radius) var(--radius)}
.hero-art span{position:absolute;border-radius:50%;background:var(--accent);opacity:.55}
.hero-art span:nth-child(1){width:44%;height:44%;left:12%;top:16%}
.hero-art span:nth-child(2){width:30%;height:30%;right:14%;top:40%;background:var(--accent2);opacity:.45}
.hero-art span:nth-child(3){width:22%;height:22%;left:40%;bottom:10%;opacity:.35}
.sec{padding:26px 0}
.sec h2{font-size:1.9rem;font-weight:400}
.card{border:0;background:var(--tint)}
.card .price{display:inline-block;margin-top:6px}
.bt-foot{margin-top:40px;padding:40px 0 20px;border-top:1px solid var(--line)}
.bt-foot .big{font-family:var(--hfont);font-size:2.6rem;margin:0 0 20px;color:var(--accent)}
.bt-foot .row{display:grid;grid-template-columns:repeat(3,1fr);gap:20px}
@media (max-width:760px){.hero-bt{grid-template-columns:1fr}.hero-art{min-height:200px}.bt-foot .row{grid-template-columns:1fr}}
CSS
    ;;
    ledger) cat <<'CSS'
.lg-head{border-bottom:4px solid var(--fg)}
.lg-top{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:10px;padding:22px 0 10px}
.lg-head .brand{font-family:var(--hfont);font-size:2rem;font-weight:700;text-decoration:none;color:var(--fg)}
.lg-meta{font-size:.85rem;opacity:.7}
.lg-head nav{display:flex;gap:0;flex-wrap:wrap;border-top:1px solid var(--line)}
.lg-head nav a{padding:10px 18px 10px 0;margin-right:18px;text-decoration:none;color:var(--fg);font-size:.9rem}
.lg-head nav a.active{font-weight:700;color:var(--accent)}
.hero-lg{display:grid;grid-template-columns:160px 1fr;gap:24px;padding:36px 0;border-bottom:1px solid var(--line)}
.v2 .hero-lg{grid-template-columns:1fr}
.v2 .hero-lg .meta-col{display:flex;gap:24px}
.meta-col p{margin:0 0 6px;font-size:.85rem;opacity:.75}
.hero-lg h1{font-size:2.4rem;margin:0 0 12px}
.sec{display:grid;grid-template-columns:160px 1fr;gap:24px;padding:26px 0;border-bottom:1px solid var(--line)}
.v3 .sec{grid-template-columns:1fr}
.sec h2{font-size:.9rem;text-transform:uppercase;letter-spacing:.08em;margin:4px 0 0}
.lg-foot{margin-top:30px;background:var(--surface);border-top:1px solid var(--line);padding:24px 0}
.lg-foot dl{display:grid;grid-template-columns:160px 1fr;gap:6px 24px;margin:0 0 12px}
.lg-foot dt{opacity:.7}.lg-foot dd{margin:0}
@media (max-width:760px){.hero-lg,.sec{grid-template-columns:1fr}.lg-foot dl{grid-template-columns:1fr}}
CSS
    ;;
    journal|*) cat <<'CSS'
.jr-head{max-width:680px;margin:0 auto;padding:46px 22px 10px;text-align:left}
.v2 .jr-head{text-align:center}
.jr-head .brand{font-family:var(--hfont);font-size:1.7rem;color:var(--fg);text-decoration:none;font-weight:700}
.jr-tag{margin:6px 0 14px;opacity:.7;font-style:italic}
.jr-head nav{font-size:.95rem}
.jr-head nav a{color:var(--fg);text-decoration:none}
.jr-head nav a.active{color:var(--accent);text-decoration:underline}
main.col{max-width:680px;margin:0 auto;padding:20px 22px 60px}
.v3 main.col{max-width:760px}
.hero-jr{font-size:1.15rem;padding:10px 0 20px;border-bottom:1px solid var(--line)}
.hero-jr h1{font-size:2rem}
.sec h2{font-size:1.2rem;font-style:italic;font-weight:400}
.postlist li{border:0;padding:10px 0}
.jr-foot{max-width:680px;margin:0 auto;padding:20px 22px 40px;font-size:.85rem;opacity:.7;border-top:1px solid var(--line)}
CSS
    ;;
  esac
}

_site_generate_skin() {
  # _site_generate_skin OUTDIR DOMAIN EXTRA — сайт по скину SITE_T_SKIN (RNG уже засеян, тема выбрана)
  local out="$1" domain="$2" extra="$3"
  local base="${domain#*.}"
  [[ "$base" == *.* ]] || base="$domain"
  SITE_G_SKIN="$SITE_T_SKIN"
  SITE_G_KIND="$SITE_T_KIND"
  SITE_G_SERV_TITLE="$SITE_T_SERV_TITLE"
  SITE_G_HOURS_LABEL="${SITE_T_HOURS_LABEL:-Режим работы}"
  _site_pick SITE_G_BRAND "${SITE_T_NAMES[@]}"
  SITE_G_LETTER="${SITE_G_BRAND:0:1}"
  _site_pick SITE_G_CITY "Казань" "Екатеринбург" "Новосибирск" "Нижний Новгород" "Самара" "Пермь" "Воронеж" "Краснодар" "Тюмень" "Томск" "Ярославль" "Калининград" "Владимир" "Псков" "Иркутск" "Уфа" "Чебоксары" "Тверь" "Рязань" "Вологда"
  _site_pick SITE_G_TAGLINE "${SITE_T_TAGS[@]}"
  local email_user; _site_pick email_user "${SITE_T_MAIL[@]}"
  SITE_G_EMAIL="${email_user}@${base}"
  SITE_G_YEAR="$(date +%Y)"
  local age; _site_rint age 2 12
  SITE_G_SINCE=$(( SITE_G_YEAR - age ))
  _site_pick SITE_G_NAV_ABOUT "${SITE_T_ABOUT_LABELS[@]}"
  _site_pick SITE_G_NAV_BLOG "${SITE_T_BLOG_LABELS[@]}"
  _site_pick SITE_G_CTA "${SITE_T_CTA[@]}"
  _site_pick SITE_G_HOURS "${SITE_T_HOURS[@]}"
  _site_pick SITE_G_VARIANT v1 v2 v3

  # --- палитра: "accent|accent2|bg|fg|r,g,b|surface|on-accent" ---
  local -a pals
  case "$SITE_G_SKIN" in
    dark) pals=("#f5a524|#ffbf47|#121417|#e8e6e3|245,165,36|#1b1e22|#121417"
                "#4fd1c5|#81e6d9|#0f1419|#e2e8f0|79,209,197|#18202a|#0f1419"
                "#ff6b4a|#ff8f75|#141213|#ece7e4|255,107,74|#1e1a1b|#141213"
                "#a3e635|#bef264|#111311|#e5e7e2|163,230,53|#1a1d1a|#111311"
                "#7aa2f7|#9ab8ff|#101218|#e4e6ee|122,162,247|#191c25|#101218") ;;
    soft|botanic) pals=("#c2185b|#8e1245|#fff7f2|#3a2a2a|194,24,91|#ffffff|#ffffff"
                "#b5651d|#8a4b14|#fdf6ec|#3b2c1e|181,101,29|#fffdf8|#ffffff"
                "#6d8b3a|#4f6629|#f7f8f0|#283020|109,139,58|#ffffff|#ffffff"
                "#9c4f96|#723a6e|#fbf5fb|#2e2330|156,79,150|#ffffff|#ffffff"
                "#d9534f|#a63c39|#fff8f5|#332524|217,83,79|#ffffff|#ffffff"
                "#2f7d6d|#1f5a4e|#f3f8f5|#1f2a27|47,125,109|#ffffff|#ffffff") ;;
    magazine|journal|ledger) pals=("#b3261e|#7f1b15|#fafaf7|#151515|179,38,30|#ffffff|#ffffff"
                "#8b2e1f|#5e1f15|#f9f6f1|#1e1a17|139,46,31|#fffdf9|#ffffff"
                "#1d3557|#14243b|#f5f6f4|#16191d|29,53,87|#ffffff|#ffffff"
                "#5b4636|#3e3025|#f6f1ea|#231c16|91,70,54|#fffaf3|#ffffff"
                "#2d6a4f|#1e4a37|#f4f7f4|#17201b|45,106,79|#ffffff|#ffffff"
                "#9a6b16|#6e4c0f|#fbf8f0|#221d14|154,107,22|#fffdf7|#ffffff") ;;
    *) pals=("#2f6f5e|#1f4d41|#f7f5f0|#1d2321|47,111,94|#ffffff|#ffffff"
             "#3456a3|#233b73|#f6f7fb|#1a1f2b|52,86,163|#ffffff|#ffffff"
             "#a4532d|#733a1f|#fbf7f2|#2a1f1a|164,83,45|#ffffff|#ffffff"
             "#6b4fa0|#4a3570|#f8f6fb|#211c2a|107,79,160|#ffffff|#ffffff"
             "#b03a48|#7d2833|#fcf7f7|#2a1c1e|176,58,72|#ffffff|#ffffff"
             "#1f7a8c|#155563|#f4f9fa|#17262a|31,122,140|#ffffff|#ffffff"
             "#e0601f|#b04a14|#fbfaf8|#1f1c1a|224,96,31|#ffffff|#ffffff") ;;
  esac
  local palette accent accent2 bg fg rgb surface onacc
  _site_pick palette "${pals[@]}"
  IFS='|' read -r accent accent2 bg fg rgb surface onacc <<<"$palette"

  # --- шрифты (только системные стеки, без внешних запросов) ---
  local -a bodyf headf
  local f_sans1="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"
  local f_sans2="'PT Sans', 'Trebuchet MS', Verdana, sans-serif"
  local f_sans3="'Noto Sans', 'Segoe UI', Tahoma, sans-serif"
  local f_sans4="'IBM Plex Sans', 'Helvetica Neue', Arial, sans-serif"
  local f_sans5="Verdana, Geneva, sans-serif"
  local f_ser1="Georgia, 'Times New Roman', serif"
  local f_ser2="'PT Serif', Georgia, serif"
  local f_ser3="Cambria, 'Noto Serif', Georgia, serif"
  local f_mono1="'JetBrains Mono', 'Fira Code', Consolas, 'Courier New', monospace"
  local f_mono2="'IBM Plex Mono', Menlo, Consolas, monospace"
  case "$SITE_G_SKIN" in
    magazine) bodyf=("$f_ser1" "$f_ser2" "$f_sans4"); headf=("$f_ser1" "$f_ser3" "$f_ser2") ;;
    journal)  bodyf=("$f_ser1" "$f_ser2" "$f_ser3"); headf=("$f_ser1" "$f_sans1" "$f_ser2") ;;
    dark)     bodyf=("$f_sans1" "$f_sans3" "$f_sans4"); headf=("$f_mono1" "$f_mono2") ;;
    soft)     bodyf=("$f_sans2" "$f_sans3" "$f_sans1"); headf=("$f_ser1" "$f_ser3" "$f_ser2") ;;
    botanic)  bodyf=("$f_sans1" "$f_sans2" "$f_ser2"); headf=("$f_ser2" "$f_ser1" "$f_ser3") ;;
    ledger)   bodyf=("$f_sans4" "$f_sans1" "$f_sans5"); headf=("$f_ser3" "$f_ser1" "$f_mono2") ;;
    *)        bodyf=("$f_sans1" "$f_sans2" "$f_sans3" "$f_sans4" "$f_sans5"); headf=("$f_sans1" "$f_sans4" "$f_sans2") ;;
  esac
  local font hfont radius width
  _site_pick font "${bodyf[@]}"
  _site_pick hfont "${headf[@]}"
  _site_pick radius 0 3px 6px 10px 16px
  _site_pick width 920px 1000px 1080px 1160px
  [[ "$SITE_G_SKIN" == "journal" ]] && width=680px
  local cssn hash
  _site_pick cssn style main site app theme bundle
  hash="$(printf '%s' "${domain}|${extra}|${SITE_GEN_THEME}" | cksum | awk '{printf "%08x", $1}')"
  SITE_G_CSS="${cssn}.${hash:0:8}.css"

  rm -rf "$out"
  mkdir -p "$out/assets" "$out/blog"
  {
    printf ':root{--accent:%s;--accent2:%s;--bg:%s;--fg:%s;--surface:%s;--on-accent:%s;--line:rgba(%s,.18);--tint:rgba(%s,.09);--radius:%s;--width:%s;--font:%s;--hfont:%s}\n' \
      "$accent" "$accent2" "$bg" "$fg" "$surface" "$onacc" "$rgb" "$rgb" "$radius" "$width" "$font" "$hfont"
    _site_css_skin
  } >"$out/assets/${SITE_G_CSS}"

  # --- favicon: форма зависит от скина ---
  local r g b shape
  IFS=, read -r r g b <<<"$rgb"
  case "$SITE_G_SKIN" in
    soft|landing|botanic) shape="<circle cx=\"32\" cy=\"32\" r=\"32\" fill=\"${accent}\"/>" ;;
    magazine|ledger|journal) shape="<rect width=\"64\" height=\"64\" fill=\"${fg}\"/>" ;;
    *) shape="<rect width=\"64\" height=\"64\" rx=\"12\" fill=\"${accent}\"/>" ;;
  esac
  printf '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">%s<text x="32" y="44" font-size="34" text-anchor="middle" fill="#fff" font-family="Georgia, serif">%s</text></svg>\n' "$shape" "$SITE_G_LETTER" >"$out/favicon.svg"
  _site_write_ico "$out/favicon.ico" "$r" "$g" "$b"

  # --- услуги: 4–6 из 6, порядок случайный ---
  local -a serv=("${SITE_T_SERV[@]}") s_t=() s_d=() s_p=()
  _site_shuffle serv
  local n_serv i st sd sp
  _site_rint n_serv 4 6
  for (( i=0; i<n_serv; i++ )); do
    IFS='|' read -r st sd sp <<<"${serv[i]}"
    s_t+=("$st"); s_d+=("$sd"); s_p+=("$sp")
  done

  # --- стили списков: у каждого скина два допустимых варианта ---
  local sstyle pstyle
  case "$SITE_G_SKIN" in
    magazine) _site_pick sstyle numbered list; _site_pick pstyle feature index ;;
    soft)     _site_pick sstyle tiles cards;   _site_pick pstyle cards list ;;
    dark)     _site_pick sstyle rows table;    _site_pick pstyle list cards ;;
    sidebar)  _site_pick sstyle table rows;    _site_pick pstyle list index ;;
    landing)  _site_pick sstyle numbered tiles; _site_pick pstyle cards feature ;;
    botanic)  _site_pick sstyle cards tiles;   _site_pick pstyle feature cards ;;
    ledger)   _site_pick sstyle rows table;    _site_pick pstyle index list ;;
    *)        _site_pick sstyle list rows;     _site_pick pstyle list index ;;
  esac

  # --- статьи: 3–5, даты в прошлом ---
  local -a posts=("${SITE_T_POSTS[@]}")
  _site_shuffle posts
  local n_posts now_e
  _site_rint n_posts 3 5
  now_e="$(date +%s)"
  local -a p_slug=() p_title=() p_lead=() p_epoch=() p_date=() p_a1=() p_a2=() p_a3=()
  local off=0 dd slug title lead a1 a2 a3
  for (( i=0; i<n_posts; i++ )); do
    _site_rint dd 7 60
    off=$(( off + dd ))
    IFS='|' read -r slug title lead a1 a2 a3 <<<"${posts[i]}"
    p_slug+=("$slug"); p_title+=("$title"); p_lead+=("$lead"); p_a1+=("$a1"); p_a2+=("$a2"); p_a3+=("$a3")
    p_epoch+=($(( now_e - off * 86400 - (SITE_RNG % 36000) )))
    p_date+=("$(_site_ru_date "${p_epoch[i]}")")
  done
  local rmin j k rel
  for (( i=0; i<n_posts; i++ )); do
    _site_rint rmin 2 6
    rel=""
    for (( k=1; k<=2 && k<n_posts; k++ )); do
      j=$(( (i + k) % n_posts ))
      rel+="<li><a href=\"/blog/${p_slug[j]}/\">${p_title[j]}</a></li>"
    done
    _site_page_skin "$out/blog/${p_slug[i]}/index.html" "${p_title[i]}" "${p_lead[i]}" "blog" \
"<article class=\"post\">
<p class=\"post-meta\"><a href=\"/blog/\">${SITE_G_NAV_BLOG}</a> · ${p_date[i]} · ${rmin} мин чтения</p>
<h1>${p_title[i]}</h1>
<p class=\"lead\"><strong>${p_lead[i]}</strong></p>
<p>${p_a1[i]}</p>
<p>${p_a2[i]}</p>
<p>${p_a3[i]}</p>
<div class=\"related\"><p><strong>Ещё по теме</strong></p><ul>${rel}</ul></div>
<p><a href=\"/blog/\">← Все записи</a></p>
</article>"
  done

  # --- главная: герой + блоки в случайном порядке ---
  local home_html="" band_n=0 home_serv home_posts n_hp
  local hero=""
  local te; te="$(_site_html_esc "$SITE_G_TAGLINE")"
  case "$SITE_G_SKIN" in
    magazine) hero="<section class=\"lead-story\"><div><p class=\"kick\">${SITE_G_KIND} · ${SITE_G_CITY}</p><h1>${te}</h1><p class=\"dek\">${SITE_T_ABOUT[0]}</p><p><a href=\"/services/\">${SITE_G_SERV_TITLE} →</a></p></div><aside><p><strong>${SITE_G_HOURS_LABEL}</strong><br>${SITE_G_HOURS}</p><p><strong>Почта</strong><br><a href=\"mailto:${SITE_G_EMAIL}\">${SITE_G_EMAIL}</a></p><p><a class=\"btn\" href=\"/contacts/\">${SITE_G_CTA}</a></p></aside></section>" ;;
    soft) hero="<section class=\"hero-soft\"><h1>${te}</h1><p>${SITE_T_ABOUT[0]}</p><p><a class=\"btn\" href=\"/contacts/\">${SITE_G_CTA}</a></p></section>" ;;
    dark) hero="<section class=\"hero-dk\"><p class=\"mono\">${SITE_G_KIND}, ${SITE_G_CITY}</p><h1>${te}</h1><p>${SITE_T_ABOUT[0]}</p><div class=\"hero-actions\"><a class=\"btn\" href=\"/services/\">${SITE_G_SERV_TITLE}</a><a class=\"btn btn-ghost\" href=\"/contacts/\">${SITE_G_CTA}</a></div></section>" ;;
    sidebar) hero="<section class=\"intro\"><h1>${te}</h1><p>${SITE_T_ABOUT[0]}</p><p><a class=\"btn\" href=\"/contacts/\">${SITE_G_CTA}</a></p></section>" ;;
    landing) hero="<section class=\"band hero-ld\"><div class=\"wrap\"><h1 class=\"huge\">${te}</h1><p class=\"sub\">${SITE_T_ABOUT[2]}</p><p><a class=\"btn\" href=\"/contacts/\">${SITE_G_CTA}</a></p></div></section>" ;;
    botanic) hero="<section class=\"hero-bt\"><div><h1>${te}</h1><p>${SITE_T_ABOUT[0]}</p><p><a class=\"btn\" href=\"/contacts/\">${SITE_G_CTA}</a></p></div><div class=\"hero-art\" aria-hidden=\"true\"><span></span><span></span><span></span></div></section>" ;;
    ledger) hero="<section class=\"hero-lg\"><div class=\"meta-col\"><p>с ${SITE_G_SINCE} года</p><p>${SITE_G_CITY}</p><p>${SITE_G_HOURS}</p></div><div><h1>${te}</h1><p>${SITE_T_ABOUT[0]}</p><p><a class=\"btn\" href=\"/contacts/\">${SITE_G_CTA}</a></p></div></section>" ;;
    *) hero="<section class=\"hero-jr\"><p>${SITE_T_ABOUT[0]}</p><p>${SITE_T_ABOUT[2]}</p></section>" ;;
  esac
  home_html="${hero}"$'\n'
  local n_hs=$(( n_serv < 4 ? n_serv : 4 ))
  _site_r_serv "$sstyle" "$n_hs"; home_serv="$SITE_R"
  _site_rint n_hp 2 3; (( n_hp > n_posts )) && n_hp=$n_posts
  _site_r_posts "$pstyle" "$n_hp"; home_posts="$SITE_R"
  local facts="<dl class=\"facts\"><div><dt>Работаем с</dt><dd>${SITE_G_SINCE} года</dd></div><div><dt>Город</dt><dd>${SITE_G_CITY}</dd></div><div><dt>${SITE_G_HOURS_LABEL}</dt><dd>${SITE_G_HOURS}</dd></div><div><dt>Почта</dt><dd><a href=\"mailto:${SITE_G_EMAIL}\">${SITE_G_EMAIL}</a></dd></div></dl>"
  local -a secs=(serv blog about facts)
  [[ "$SITE_G_SKIN" == "journal" ]] && secs=(blog serv about)
  _site_shuffle secs
  local sname
  for sname in "${secs[@]}"; do
    case "$sname" in
      serv)  _site_sec serv "$SITE_G_SERV_TITLE" "${home_serv}<p><a href=\"/services/\">Все направления →</a></p>" ;;
      blog)  _site_sec blog "$SITE_G_NAV_BLOG" "${home_posts}<p><a href=\"/blog/\">Все записи →</a></p>" ;;
      about) _site_sec about "$SITE_G_NAV_ABOUT" "<p>${SITE_T_ABOUT[1]}</p><p><a href=\"/about/\">Подробнее →</a></p>" ;;
      facts) _site_sec facts "Коротко" "$facts" ;;
    esac
  done
  _site_page_skin "$out/index.html" "$SITE_G_TAGLINE" "${SITE_G_KIND} «${SITE_G_BRAND}», ${SITE_G_CITY}. ${SITE_G_TAGLINE}." "home" "$home_html"

  # --- о нас ---
  local -a ab=("${SITE_T_ABOUT[1]}" "${SITE_T_ABOUT[2]}")
  _site_shuffle ab
  _site_page_skin "$out/about/index.html" "$SITE_G_NAV_ABOUT" "${SITE_G_NAV_ABOUT} — ${SITE_G_BRAND}, ${SITE_G_CITY}." "about" \
"<article class=\"page\">
<h1>${SITE_G_NAV_ABOUT}</h1>
<p>${SITE_T_ABOUT[0]}</p>
<p>${ab[0]}</p>
<p>${ab[1]}</p>
${facts}
</article>"

  # --- услуги ---
  local all_serv; _site_r_serv "$sstyle" "$n_serv"; all_serv="$SITE_R"
  _site_page_skin "$out/services/index.html" "$SITE_G_SERV_TITLE" "${SITE_G_SERV_TITLE} — ${SITE_G_BRAND}, ${SITE_G_CITY}." "services" \
"<h1>${SITE_G_SERV_TITLE}</h1>
<p>${SITE_T_SERV_INTRO}</p>
${all_serv}
<p><a class=\"btn\" href=\"/contacts/\">${SITE_G_CTA}</a></p>"

  # --- блог ---
  local all_posts; _site_r_posts "$pstyle" "$n_posts"; all_posts="$SITE_R"
  _site_page_skin "$out/blog/index.html" "$SITE_G_NAV_BLOG" "${SITE_G_NAV_BLOG} — ${SITE_G_BRAND}." "blog" \
"<h1>${SITE_G_NAV_BLOG}</h1>
${all_posts}"

  # --- контакты ---
  _site_page_skin "$out/contacts/index.html" "Контакты" "Как связаться — ${SITE_G_BRAND}, ${SITE_G_CITY}." "contacts" \
"<article class=\"page\">
<h1>Контакты</h1>
<dl class=\"contacts\">
<dt>Почта</dt><dd><a href=\"mailto:${SITE_G_EMAIL}\">${SITE_G_EMAIL}</a></dd>
<dt>Город</dt><dd>${SITE_G_CITY}</dd>
<dt>${SITE_G_HOURS_LABEL}</dt><dd>${SITE_G_HOURS}</dd>
</dl>
<p>${SITE_T_CONTACT_NOTE}</p>
</article>"

  # --- 404 ---
  _site_page_skin "$out/404.html" "Страница не найдена" "Страница не найдена." "none" \
"<article class=\"page\">
<h1>Страница не найдена</h1>
<p>Возможно, ссылка устарела или в адресе опечатка.</p>
<p><a href=\"/\">На главную</a> · <a href=\"/blog/\">${SITE_G_NAV_BLOG}</a></p>
</article>"

  _site_finish "$out" "$domain"
}

_site_finish() {
  # robots, sitemap, правдоподобные даты файлов (n_posts/p_slug/p_epoch/now_e — из вызывающей функции)
  local out="$1" domain="$2" i u f fe
  _site_write_cover "$out"   # v2.9.0: «тяжёлая» обложка > 64 КБ (обычный ресурс сайта; нужен тесту 16 КБ)
  printf 'User-agent: *\nAllow: /\n\nSitemap: https://%s/sitemap.xml\n' "$domain" >"$out/robots.txt"
  {
    echo '<?xml version="1.0" encoding="UTF-8"?>'
    echo '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
    for u in "" "about/" "services/" "blog/" "contacts/"; do
      printf '  <url><loc>https://%s/%s</loc><lastmod>%s</lastmod></url>\n' "$domain" "$u" "$(date -d "@${p_epoch[0]}" +%Y-%m-%d)"
    done
    for (( i=0; i<n_posts; i++ )); do
      printf '  <url><loc>https://%s/blog/%s/</loc><lastmod>%s</lastmod></url>\n' "$domain" "${p_slug[i]}" "$(date -d "@${p_epoch[i]}" +%Y-%m-%d)"
    done
    echo '</urlset>'
  } >"$out/sitemap.xml"
  for (( i=0; i<n_posts; i++ )); do
    touch -d "@${p_epoch[i]}" "$out/blog/${p_slug[i]}/index.html" 2>/dev/null || true
  done
  while IFS= read -r -d '' f; do
    [[ "$f" == "$out/blog/"*/index.html && "$f" != "$out/blog/index.html" ]] && continue
    _site_rint fe 40 300
    touch -d "@$(( now_e - fe * 86400 - (SITE_RNG % 40000) ))" "$f" 2>/dev/null || true
  done < <(find "$out" -type f -print0)
  touch -d "@${p_epoch[0]}" "$out/blog/index.html" "$out/index.html" "$out/sitemap.xml" 2>/dev/null || true
  chmod -R a+rX "$out" 2>/dev/null || true
}

site_generate() {
  # site_generate OUTDIR DOMAIN THEME(random|<тема из SITE_THEMES>) [SEED] — детерминированно от домена+сида
  local out="$1" domain="$2" theme="${3:-auto}" extra="${4:-}"
  SITE_GEN_DOMAIN="$domain"
  _site_seed_from "${domain}|${extra}"
  if [[ "$theme" == "auto" || "$theme" == "random" || -z "$theme" ]]; then
    # shellcheck disable=SC2086
    _site_pick theme $SITE_THEMES
  fi
  SITE_GEN_THEME="$theme"
  _site_theme_data "$theme"
  SITE_G_SKIN="classic"
  if [[ "$SITE_T_SKIN" != "classic" ]]; then
    _site_generate_skin "$out" "$domain" "$extra"
    return 0
  fi

  local base="${domain#*.}"
  [[ "$base" == *.* ]] || base="$domain"
  SITE_G_KIND="$SITE_T_KIND"
  SITE_G_SERV_TITLE="$SITE_T_SERV_TITLE"
  _site_pick SITE_G_BRAND "${SITE_T_NAMES[@]}"
  SITE_G_LETTER="${SITE_G_BRAND:0:1}"
  _site_pick SITE_G_CITY "Казань" "Екатеринбург" "Новосибирск" "Нижний Новгород" "Самара" "Пермь" "Воронеж" "Краснодар" "Тюмень" "Томск" "Ярославль" "Калининград"
  local tagline; _site_pick tagline "${SITE_T_TAGS[@]}"
  local email_user; _site_pick email_user info hello mail studio contact
  SITE_G_EMAIL="${email_user}@${base}"
  SITE_G_YEAR="$(date +%Y)"
  local age; _site_rint age 2 9
  SITE_G_SINCE=$(( SITE_G_YEAR - age ))
  _site_pick SITE_G_LAYOUT "layout-left" "layout-center" "layout-split"
  local palette accent accent2 bg fg rgb
  _site_pick palette \
    "#2f6f5e|#1f4d41|#f7f5f0|#1d2321|47,111,94" \
    "#3456a3|#233b73|#f6f7fb|#1a1f2b|52,86,163" \
    "#a4532d|#733a1f|#fbf7f2|#2a1f1a|164,83,45" \
    "#6b4fa0|#4a3570|#f8f6fb|#211c2a|107,79,160" \
    "#8a6d1f|#5f4b15|#fbfaf4|#26231a|138,109,31" \
    "#b03a48|#7d2833|#fcf7f7|#2a1c1e|176,58,72" \
    "#1f7a8c|#155563|#f4f9fa|#17262a|31,122,140"
  IFS='|' read -r accent accent2 bg fg rgb <<<"$palette"
  local font radius width
  _site_pick font \
    "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif" \
    "Georgia, 'Times New Roman', serif" \
    "'PT Sans', 'Trebuchet MS', Verdana, sans-serif" \
    "'Noto Sans', 'Segoe UI', Tahoma, sans-serif" \
    "'IBM Plex Sans', 'Helvetica Neue', Arial, sans-serif"
  _site_pick radius 0 4px 8px 14px
  _site_pick width 960px 1040px 1120px
  local hash
  hash="$(printf '%s' "${domain}${extra}" | cksum | awk '{printf "%08x", $1}')"
  SITE_G_CSS="style.${hash:0:8}.css"

  rm -rf "$out"
  mkdir -p "$out/assets" "$out/blog"

  # --- CSS ---
  cat >"$out/assets/${SITE_G_CSS}" <<CSS
:root{--accent:${accent};--accent-dark:${accent2};--bg:${bg};--fg:${fg};--muted:rgba(${rgb},.08);--radius:${radius};--width:${width}}
*{box-sizing:border-box}
html{font-size:17px}
body{margin:0;background:var(--bg);color:var(--fg);font-family:${font};line-height:1.6}
a{color:var(--accent)}a:hover{color:var(--accent-dark)}
.wrap{max-width:var(--width);margin:0 auto;padding:0 20px}
.site-header{border-bottom:1px solid var(--muted);background:#fff}
.site-header .wrap{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;padding-top:14px;padding-bottom:14px}
.layout-center .site-header .wrap{flex-direction:column}
.brand{font-weight:700;font-size:1.15rem;text-decoration:none;color:var(--fg);display:flex;align-items:center;gap:10px}
.logo{display:inline-flex;width:34px;height:34px;align-items:center;justify-content:center;background:var(--accent);color:#fff;border-radius:var(--radius)}
nav a{margin-left:18px;text-decoration:none;color:var(--fg);opacity:.8}
nav a.active,nav a:hover{opacity:1;color:var(--accent)}
.layout-center nav a{margin:0 9px}
main{padding:32px 20px 56px}
.hero{padding:56px 0 40px}
.layout-split .hero{display:grid;grid-template-columns:3fr 2fr;gap:32px;align-items:center}
.hero h1{font-size:2.3rem;line-height:1.2;margin:0 0 16px}
.hero p{font-size:1.15rem;opacity:.85}
.hero .panel{background:var(--muted);border-radius:var(--radius);padding:24px}
.btn{display:inline-block;background:var(--accent);color:#fff;padding:10px 20px;border-radius:var(--radius);text-decoration:none}
.btn:hover{background:var(--accent-dark);color:#fff}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:20px}
.card{background:#fff;border:1px solid var(--muted);border-radius:var(--radius);padding:20px}
.card h3{margin-top:0}
.post-meta{font-size:.85rem;opacity:.65}
article{max-width:720px}
article h1{line-height:1.25}
.site-footer{border-top:1px solid var(--muted);font-size:.9rem;opacity:.85;padding:18px 0}
@media (max-width:700px){.layout-split .hero{grid-template-columns:1fr}.hero h1{font-size:1.8rem}nav a{margin-left:10px}}
CSS

  # --- favicon ---
  local r g b
  IFS=, read -r r g b <<<"$rgb"
  cat >"$out/favicon.svg" <<SVG
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="12" fill="${accent}"/><text x="32" y="44" font-size="36" text-anchor="middle" fill="#fff" font-family="Arial, sans-serif">${SITE_G_LETTER}</text></svg>
SVG
  _site_write_ico "$out/favicon.ico" "$r" "$g" "$b"

  # --- services (выбираем 4 из 6, порядок случайный) ---
  local -a serv=("${SITE_T_SERV[@]}")
  _site_shuffle serv
  local serv_html="" s st sd n_serv
  _site_rint n_serv 4 6
  local i
  for (( i=0; i<n_serv; i++ )); do
    IFS='|' read -r st sd <<<"${serv[i]}"
    serv_html+="<div class=\"card\"><h3>${st}</h3><p>${sd}</p></div>"$'\n'
  done

  # --- blog posts (3–5 шт., даты в прошлом) ---
  local -a posts=("${SITE_T_POSTS[@]}")
  _site_shuffle posts
  local n_posts now_e
  _site_rint n_posts 3 5
  now_e="$(date +%s)"
  local -a p_slug=() p_title=() p_lead=() p_epoch=()
  local off=0 dd slug title lead a1 a2 a3
  for (( i=0; i<n_posts; i++ )); do
    _site_rint dd 9 55
    off=$(( off + dd ))
    IFS='|' read -r slug title lead a1 a2 a3 <<<"${posts[i]}"
    p_slug+=("$slug"); p_title+=("$title"); p_lead+=("$lead")
    p_epoch+=($(( now_e - off * 86400 - (SITE_RNG % 36000) )))
    _site_page "$out/blog/${slug}/index.html" "$title" "$lead" "blog" \
"<article>
<p class=\"post-meta\"><a href=\"/blog/\">Блог</a> · $(_site_ru_date "${p_epoch[i]}")</p>
<h1>${title}</h1>
<p><strong>${lead}</strong></p>
<p>${a1}</p>
<p>${a2}</p>
<p>${a3}</p>
<p><a href=\"/blog/\">← Все записи</a></p>
</article>"
  done

  local posts_html="" latest_html=""
  for (( i=0; i<n_posts; i++ )); do
    posts_html+="<div class=\"card\"><p class=\"post-meta\">$(_site_ru_date "${p_epoch[i]}")</p><h3><a href=\"/blog/${p_slug[i]}/\">${p_title[i]}</a></h3><p>${p_lead[i]}</p></div>"$'\n'
    if (( i < 2 )); then
      latest_html+="<div class=\"card\"><p class=\"post-meta\">$(_site_ru_date "${p_epoch[i]}")</p><h3><a href=\"/blog/${p_slug[i]}/\">${p_title[i]}</a></h3><p>${p_lead[i]}</p></div>"$'\n'
    fi
  done

  local hours; _site_pick hours "Пн–Пт 10:00–19:00" "Пн–Сб 9:00–18:00" "Вт–Вс 11:00–20:00" "Ежедневно 8:00–21:00"

  # --- index ---
  _site_page "$out/index.html" "$tagline" "${SITE_G_KIND} «${SITE_G_BRAND}», ${SITE_G_CITY}. ${tagline}." "home" \
"<section class=\"hero\">
<div>
<h1>$(_site_html_esc "$tagline")</h1>
<p>${SITE_T_ABOUT[0]}</p>
<p><a class=\"btn\" href=\"/services/\">${SITE_G_SERV_TITLE}</a></p>
</div>
<div class=\"panel\"><p><strong>${SITE_G_KIND}</strong><br>${SITE_G_CITY}<br>${hours}</p><p><a href=\"/contacts/\">Как с нами связаться →</a></p></div>
</section>
<h2>${SITE_G_SERV_TITLE}</h2>
<div class=\"grid\">
${serv_html}</div>
<h2>Из блога</h2>
<div class=\"grid\">
${latest_html}</div>"

  _site_page "$out/about/index.html" "О нас" "Кто мы и как работаем — ${SITE_G_BRAND}." "about" \
"<article>
<h1>О нас</h1>
<p>${SITE_T_ABOUT[0]}</p>
<p>${SITE_T_ABOUT[1]}</p>
<p>${SITE_T_ABOUT[2]}</p>
<p>Работаем с ${SITE_G_SINCE} года, город — ${SITE_G_CITY}.</p>
</article>"

  _site_page "$out/services/index.html" "$SITE_G_SERV_TITLE" "${SITE_G_SERV_TITLE} — ${SITE_G_BRAND}, ${SITE_G_CITY}." "services" \
"<h1>${SITE_G_SERV_TITLE}</h1>
<p>Стоимость и сроки зависят от задачи — напишите нам, и мы ответим в течение рабочего дня.</p>
<div class=\"grid\">
${serv_html}</div>"

  _site_page "$out/blog/index.html" "Блог" "Заметки и полезные статьи — ${SITE_G_BRAND}." "blog" \
"<h1>Блог</h1>
<div class=\"grid\">
${posts_html}</div>"

  _site_page "$out/contacts/index.html" "Контакты" "Как связаться — ${SITE_G_BRAND}, ${SITE_G_CITY}." "contacts" \
"<article>
<h1>Контакты</h1>
<p>Электронная почта: <a href=\"mailto:${SITE_G_EMAIL}\">${SITE_G_EMAIL}</a></p>
<p>Город: ${SITE_G_CITY}</p>
<p>Режим работы: ${hours}</p>
<p>Отвечаем на письма в течение рабочего дня. Встречи — по предварительной договорённости.</p>
</article>"

  _site_page "$out/404.html" "Страница не найдена" "Страница не найдена." "none" \
"<article>
<h1>Страница не найдена</h1>
<p>Возможно, ссылка устарела или в адресе опечатка.</p>
<p><a href=\"/\">На главную</a> · <a href=\"/blog/\">Блог</a></p>
</article>"

  _site_finish "$out" "$domain"
}

_site_ip2int() {
  local IFS=. a b c d
  read -r a b c d <<<"$1"
  printf '%d' $(( (a << 24) | (b << 16) | (c << 8) | d ))
}

_site_ip_is_cloudflare() {
  # Публичные IPv4-диапазоны Cloudflare (оранжевое облако = прокси, сертификат по HTTP-01 не выпустить на ноду)
  local ip="$1" n net bits base mask
  is_ipv4 "$ip" || return 1
  n="$(_site_ip2int "$ip")"
  for net in 173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 \
             190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 \
             104.24.0.0/14 172.64.0.0/13 131.0.72.0/22; do
    base="$(_site_ip2int "${net%/*}")"; bits="${net#*/}"
    mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
    (( (n & mask) == (base & mask) )) && return 0
  done
  return 1
}

_site_resolve() {
  # _site_resolve A|AAAA DOMAIN — IP-адреса по одному на строку (DoH 1.1.1.1 → 8.8.8.8 → системный резолвер)
  local type="$1" d="$2" out="" url
  for url in "https://1.1.1.1/dns-query?name=${d}&type=${type}" "https://dns.google/resolve?name=${d}&type=${type}"; do
    out="$(curl -fsS --connect-timeout 4 --max-time 8 -H 'accept: application/dns-json' "$url" 2>/dev/null || true)"
    if [[ "$out" == *'"Status":0'* || "$out" == *'"Status": 0'* ]]; then
      if [[ "$type" == "A" ]]; then
        grep -oE '"data": ?"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"' <<<"$out" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || true
      else
        grep -oE '"type": ?28,[^}]*"data": ?"[0-9a-fA-F:]+"' <<<"$out" | grep -oE '"data": ?"[0-9a-fA-F:]+"' | sed -E 's/.*"([0-9a-fA-F:]+)"$/\1/' || true
      fi
      return 0
    fi
    [[ "$out" == *'"Status":3'* || "$out" == *'"Status": 3'* ]] && return 0   # NXDOMAIN
  done
  if [[ "$type" == "A" ]]; then
    getent ahostsv4 "$d" 2>/dev/null | awk '{print $1}' | sort -u || true
  else
    getent ahostsv6 "$d" 2>/dev/null | awk '{print $1}' | grep ':' | sort -u || true
  fi
}

_site_valid_domain() {
  local d="$1"
  _site_input_is_ip "$d" && return 1
  [[ ${#d} -le 253 ]] || return 1
  [[ "$d" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$ ]] || return 1
  [[ "$d" == *.* ]]
}

_site_random_u32() {
  # случайное 32-битное число: /dev/urandom, запасной вариант — $RANDOM + наносекунды
  local n=""
  n="$(od -An -N4 -tu4 /dev/urandom 2>/dev/null | tr -dc '0-9' || true)"
  [[ -n "$n" ]] || n=$(( (RANDOM << 16 ^ RANDOM ^ $(date +%N 2>/dev/null | sed 's/^0*//;s/^$/0/')) & 0xffffffff ))
  printf '%s' "$n"
}

_site_random_seed() {
  printf '%s' "$(_site_random_u32)"
}

_site_random_theme() {
  # _site_random_theme [ИСКЛЮЧИТЬ] — равновероятно из SITE_THEMES (через /dev/urandom), прежнюю тему не повторяем
  local skip="${1:-}" t
  local -a pool=()
  for t in $SITE_THEMES; do [[ "$t" == "$skip" ]] || pool+=("$t"); done
  [[ "${#pool[@]}" -gt 0 ]] || read -r -a pool <<<"$SITE_THEMES"
  local r; r="$(_site_random_u32)"
  printf '%s' "${pool[$(( r % ${#pool[@]} ))]}"
}

_site_menu_choose_theme() {
  # меню 10: оставить текущий сайт / новый случайный шаблон / выбрать конкретный
  # $1=reask — короткий повторный вопрос после смены домена (без вступления про remnanode)
  _tty_usable || return 0
  local brief="${1:-}"
  local cur="" cur_brand="" ans t n=0
  local -a list=()
  if [[ -n "${SITE_THEME:-}" ]]; then
    cur="$SITE_THEME"
    cur_brand="${SITE_BRAND:-}"
  elif [[ -f "$SITE_STATE_FILE" ]]; then
    cur="$(sed -n 's/^SITE_THEME=//p' "$SITE_STATE_FILE" | head -1)"
    cur_brand="$(sed -n 's/^SITE_BRAND=//p' "$SITE_STATE_FILE" | head -1 | tr -d '"')"
  fi
  if [[ "$brief" != "reask" ]]; then
    echo
    if _site_remnanode_present; then
      echo "На этой ноде есть remnanode → режим selfsteal: nginx слушает только ${SITE_LISTEN}:${SITE_PORT} (+80 для сертификата),"
      echo "публичный 443 остаётся Xray. В панели: REALITY target = ${SITE_LISTEN}:${SITE_PORT}, serverNames = поддомен ноды."
    else
      echo "Сайт для REALITY: nginx на ${SITE_LISTEN}:${SITE_PORT} (+80 для сертификата); 443 nginx займёт, только если он свободен и remnanode нет."
    fi
  fi
  echo "Шаблон сайта:"
  if [[ -n "$cur" ]]; then
    echo "  Enter) оставить текущий: ${cur}${cur_brand:+ «${cur_brand}»} (обновить сертификат/настройки)"
    echo "  0) новый случайный шаблон"
  else
    echo "  Enter или 0) случайный шаблон (рекомендуется)"
  fi
  for t in $SITE_THEMES; do
    n=$(( n + 1 )); list+=("$t")
    printf '  %d) %-10s — %s\n' "$n" "$t" "$(_site_theme_title "$t")"
  done
  prompt_user "Выбор [Enter]: " ans
  ans="$(tr -d ' \r' <<<"$ans")"
  if [[ -z "$ans" ]]; then
    [[ -n "$cur" ]] || { SITE_THEME="random"; SITE_THEME_SET=1; SITE_REGEN=1; }
  elif [[ "$ans" == "0" || "$ans" == "random" ]]; then
    SITE_THEME="random"; SITE_THEME_SET=1; SITE_REGEN=1
  elif [[ "$ans" =~ ^[0-9]+$ ]] && (( ans >= 1 && ans <= n )); then
    SITE_THEME="${list[ans-1]}"; SITE_THEME_SET=1; SITE_REGEN=1
  elif [[ " ${SITE_THEMES} " == *" ${ans} "* ]]; then
    SITE_THEME="$ans"; SITE_THEME_SET=1; SITE_REGEN=1
  else
    if [[ -n "$cur" ]]; then
      warn "Неизвестный выбор «${ans}» — оставляю текущий шаблон ${cur}"
    else
      warn "Неизвестный выбор «${ans}» — беру случайный шаблон"
      SITE_THEME="random"; SITE_THEME_SET=1; SITE_REGEN=1
    fi
  fi
  return 0
}

_site_load_state() {
  # подгружает SITE_* из state-файла, не перетирая заданные флагами значения
  [[ -f "$SITE_STATE_FILE" ]] || return 1
  local k v
  while IFS='=' read -r k v; do
    v="${v%\"}"; v="${v#\"}"
    case "$k" in
      SITE_DOMAIN) SITE_STATE_DOMAIN="$v"; [[ -n "$SITE_DOMAIN" ]] || SITE_DOMAIN="$v" ;;
      SITE_EMAIL) [[ -n "$SITE_EMAIL" ]] || SITE_EMAIL="$v" ;;
      SITE_THEME) SITE_PREV_THEME="$v"; [[ -n "$SITE_THEME_SET" || "$SITE_REGEN" -eq 1 ]] || SITE_THEME="$v" ;;
      SITE_MODE_ACTIVE) SITE_MODE_ACTIVE="$v" ;;
      SITE_PORT) [[ -n "$SITE_PORT_SET" ]] || SITE_PORT="$v" ;;
      SITE_REALITY_PORT) [[ -n "$SITE_REALITY_PORT_SET" || ! "$v" =~ ^[0-9]+$ ]] || SITE_REALITY_PORT="$v" ;;
      SITE_UFW_REALITY) [[ "$v" =~ ^[0-9]+$ ]] && SITE_UFW_REALITY="$v" ;;
      SITE_CERT_CA) SITE_CERT_CA="$v" ;;
      SITE_LISTEN) [[ -n "$SITE_LISTEN_SET" ]] || SITE_LISTEN="$v" ;;
      SITE_PP) [[ -n "$SITE_PP_SET" ]] || SITE_PP="$v" ;;
      SITE_ROOT) SITE_ROOT="$v" ;;
      SITE_SEED) [[ -n "$SITE_SEED_SET" || "$SITE_REGEN" -eq 1 ]] || SITE_SEED="$v" ;;
      SITE_CLOSE80) [[ "$SITE_CLOSE80" -eq 1 ]] || SITE_CLOSE80="$v" ;;
      SITE_BRAND) SITE_BRAND="$v" ;;
      SITE_CITY) SITE_CITY="$v" ;;
      SITE_EPOCH) SITE_EPOCH="$v" ;;
      SITE_TRAP) SITE_TRAP="$v" ;;
      SITE_HTTP_PAGE) [[ -n "$SITE_HTTP_PAGE_SET" ]] || SITE_HTTP_PAGE="$v" ;;
      SITE_REPLACED_BY) SITE_REPLACED_BY="$v" ;;
    esac
  done <"$SITE_STATE_FILE"
  return 0
}

_site_port_owner() {
  # _site_port_owner PORT — имя процесса, слушающего TCP-порт (пусто — свободен)
  ss -Hltnp "( sport = :$1 )" 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -1
}

_site_port_listening() {
  ss -Hltn "( sport = :$1 )" 2>/dev/null | grep -q .
}

_site_remnanode_net_host() {
  # 0 = host network (127.0.0.1 контейнера = хост), 1 = bridge, 2 = не нашли compose
  local f
  for f in /opt/remnanode/docker-compose.yml /opt/remnanode/docker-compose.yaml /opt/remnanode/compose.yml /opt/remnanode/compose.yaml; do
    [[ -f "$f" ]] || continue
    if grep -qE '^[[:space:]]*network_mode:[[:space:]]*["'"'"']?host' "$f"; then return 0; fi
    return 1
  done
  return 2
}

_site_remnanode_present() {
  # rc 0 — на хосте есть remnanode: compose/.env в /opt/remnanode*, контейнер (запущен или нет)
  # или процесс xray/rw-core. Xray может быть не на 443 прямо сейчас (профиль 8443, контейнер
  # перезапускается), а панель позже переключит ноду на профиль с 443 — поэтому смотрим не на ss.
  local d f
  for d in /opt/remnanode /opt/remnanode-*; do
    [[ -d "$d" ]] || continue
    for f in docker-compose.yml docker-compose.yaml compose.yml compose.yaml .env; do
      [[ -f "${d}/${f}" ]] && return 0
    done
  done
  if command -v docker >/dev/null 2>&1 \
     && docker ps -a --format '{{.Names}} {{.Image}}' 2>/dev/null | grep -qiE 'remnanode|remnawave/node'; then
    return 0
  fi
  if command -v pgrep >/dev/null 2>&1 && pgrep -x 'xray|Xray|rw-core|remnanode|rw-node' >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

_site_conf_has_public443() {
  # rc 0 — наш nginx-конфиг сайта слушает публичный 443 (режим public)
  [[ -f "$SITE_NGINX_CONF" ]] || return 1
  grep -qE '^[[:space:]]*listen[[:space:]]+(\[::\]:|0\.0\.0\.0:|\*:)?443([[:space:]]|;)' "$SITE_NGINX_CONF"
}

_site_xray_proc() {
  # rc 0 — имя процесса из ss относится к Xray/remnanode (или docker-proxy для bridge-сети)
  case "$1" in
    xray|Xray|rw-core|remnanode|rw-node|docker-proxy|sing-box|singbox|hysteria|hysteria2|hy2) return 0 ;;
  esac
  return 1
}

_site_nginx_ge_1251() {
  local v
  v="$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
  [[ -n "$v" ]] || return 1
  [[ "$(printf '%s\n1.25.1\n' "$v" | sort -V | head -1)" == "1.25.1" ]]
}

_site_ufw_active() {
  command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiE 'Status:\s*active'
}

_site_ufw_has_public() {
  # _site_ufw_has_public PORT — уже есть «PORT ALLOW Anywhere»
  ufw status 2>/dev/null | grep -qE "^$1(/tcp)?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+(IN[[:space:]]+)?Anywhere"
}

_site_prompt_domain() {
  if [[ -n "$SITE_DOMAIN" ]]; then
    SITE_DOMAIN="$(_site_normalize_domain_input "$SITE_DOMAIN")"
    if _site_input_is_ip "$SITE_DOMAIN"; then
      _site_ip_hint
      SITE_DOMAIN=""
      if [[ "${CLI_ASSUME_YES:-0}" -eq 1 ]] || ! _tty_usable; then
        return 1
      fi
    else
      return 0
    fi
  fi
  _site_load_state || true
  if [[ -n "$SITE_DOMAIN" ]]; then
    SITE_DOMAIN="$(_site_normalize_domain_input "$SITE_DOMAIN")"
    if _site_input_is_ip "$SITE_DOMAIN"; then
      _site_ip_hint
      SITE_DOMAIN=""
    else
      return 0
    fi
  fi
  if [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable; then
    echo "Нужен поддомен, который смотрит на IP этой ноды (A-запись, в Cloudflare — серое облако «DNS only»)."
    while true; do
      prompt_user 'Поддомен ноды (например, cdn.example.ru): ' SITE_DOMAIN
      SITE_DOMAIN="$(_site_normalize_domain_input "$SITE_DOMAIN")"
      if [[ -z "$SITE_DOMAIN" ]]; then
        return 1
      fi
      if _site_input_is_ip "$SITE_DOMAIN"; then
        _site_ip_hint
        SITE_DOMAIN=""
        continue
      fi
      break
    done
    if [[ -z "$SITE_EMAIL" ]]; then
      prompt_user 'E-mail для Let'"'"'s Encrypt (Enter — без почты): ' SITE_EMAIL
      SITE_EMAIL="$(tr -d ' \r' <<<"$SITE_EMAIL")"
    fi
  fi
  [[ -n "$SITE_DOMAIN" ]] && ! _site_input_is_ip "$SITE_DOMAIN"
}

_site_check_dns() {
  # rc 0 — ок; иначе печатает понятную ошибку
  local d="$1" pub4="$2" pub6="$3" a aaaa ip ok4=0 bad=0
  a="$(_site_resolve A "$d")"
  aaaa="$(_site_resolve AAAA "$d")"
  if [[ -z "$a" && -z "$aaaa" ]]; then
    err "Домен ${d} не резолвится (нет A/AAAA). Создайте A-запись ${d} → ${pub4:-<IP ноды>} и подождите 1–5 минут."
    return 1
  fi
  while IFS= read -r ip; do
    [[ -n "$ip" ]] || continue
    if [[ "$ip" == "$pub4" ]]; then ok4=1; continue; fi
    if _site_ip_is_cloudflare "$ip"; then
      err "A-запись ${d} → ${ip} — это Cloudflare (оранжевое облако). Переключите запись на «DNS only» (серое облако): REALITY и выпуск сертификата требуют прямого IP ноды."
    else
      err "A-запись ${d} → ${ip}, а IP этой ноды ${pub4:-не определён}. Исправьте A-запись."
    fi
    bad=1
  done <<<"$a"
  if [[ -n "$aaaa" ]]; then
    while IFS= read -r ip; do
      [[ -n "$ip" ]] || continue
      if [[ -n "$pub6" && "${ip,,}" == "${pub6,,}" ]]; then continue; fi
      err "AAAA-запись ${d} → ${ip} не совпадает с IPv6 ноды (${pub6:-нет IPv6}). Let's Encrypt проверяет IPv6 первым — удалите AAAA или исправьте."
      bad=1
    done <<<"$aaaa"
  fi
  if [[ "$ok4" -eq 0 && "$bad" -eq 0 && -n "$pub4" ]]; then
    err "Домен ${d} не указывает на ${pub4}"
    bad=1
  fi
  [[ "$bad" -eq 0 ]] || return 1
  ok "DNS: ${d} → ${pub4}${aaaa:+ / ${aaaa//$'\n'/ }}"
}

_site_doh_query() {
  # _site_doh_query URL — JSON DoH-ответ; rc 1 — резолвер недоступен / ответ не JSON DNS
  local out
  out="$(curl -fsS --connect-timeout 4 --max-time 8 -H 'accept: application/dns-json' "$1" 2>/dev/null || true)"
  [[ "$out" == *'"Status"'* ]] || return 1
  printf '%s' "$out"
}

_site_doh_answers() {
  # _site_doh_answers JSON 1|28 — адреса A (1) или AAAA (28) из Answer, по одному на строку
  grep -oE "\"type\": ?$2,[^}]*\"data\": ?\"[0-9a-fA-F:.]+\"" <<<"$1" \
    | sed -E 's/.*"data": ?"([^"]+)"$/\1/' || true
}

_site_check_dns_public() {
  # _site_check_dns_public DOMAIN PUB4 PUB6 — A/AAAA через публичные DoH Cloudflare и Google (оба), дополнительно к _site_check_dns.
  # rc 0 — ок или проверка пропущена (DoH недоступен → WARN); rc 1 — домен не указывает на ноду
  local d="$1" pub4="$2" pub6="$3" name url json st a aaaa ip cname bad=0 checked=0 unreachable=""
  for url in "https://cloudflare-dns.com/dns-query?name=${d}&type=A" "https://dns.google/resolve?name=${d}&type=A"; do
    if [[ "$url" == *dns.google* ]]; then name="Google (dns.google)"; else name="Cloudflare (cloudflare-dns.com)"; fi
    if ! json="$(_site_doh_query "$url")"; then
      unreachable+="${unreachable:+, }${name%% *}"
      continue
    fi
    st="$(grep -oE '"Status": ?[0-9]+' <<<"$json" | grep -oE '[0-9]+$' | head -1 || true)"
    if [[ "$st" == 3 ]]; then
      err "${name}: домен ${d} не существует (NXDOMAIN). Проверьте имя и зону DNS."
      bad=1; checked=$((checked + 1)); continue
    elif [[ "$st" != 0 ]]; then
      unreachable+="${unreachable:+, }${name%% *}"
      continue
    fi
    checked=$((checked + 1))
    a="$(_site_doh_answers "$json" 1)"
    # CNAME без A в ответе — спрашиваем A у цели
    if [[ -z "$a" ]]; then
      cname="$(grep -oE '"type": ?5,[^}]*"data": ?"[^"]+"' <<<"$json" | sed -E 's/.*"data": ?"([^"]+)"$/\1/; s/\.$//' | tail -1 || true)"
      if [[ -n "$cname" ]]; then
        if [[ "$url" == *dns.google* ]]; then
          json="$(_site_doh_query "https://dns.google/resolve?name=${cname}&type=A" || true)"
        else
          json="$(_site_doh_query "https://cloudflare-dns.com/dns-query?name=${cname}&type=A" || true)"
        fi
        a="$(_site_doh_answers "$json" 1)"
      fi
    fi
    if [[ "$url" == *dns.google* ]]; then
      json="$(_site_doh_query "https://dns.google/resolve?name=${d}&type=AAAA" || true)"
    else
      json="$(_site_doh_query "https://cloudflare-dns.com/dns-query?name=${d}&type=AAAA" || true)"
    fi
    aaaa="$(_site_doh_answers "$json" 28)"
    if [[ -z "$a" && -z "$aaaa" ]]; then
      err "${name}: у ${d} нет A/AAAA. Создайте A-запись ${d} → ${pub4:-<IP ноды>}."
      bad=1; continue
    fi
    while IFS= read -r ip; do
      [[ -n "$ip" ]] || continue
      [[ -n "$pub4" && "$ip" == "$pub4" ]] && continue
      if _site_ip_is_cloudflare "$ip"; then
        err "${name}: ${d} → ${ip} — это адрес прокси Cloudflare (оранжевое облако). Переключите запись на «DNS only» (серое облако): домен должен указывать напрямую на IP ноды ${pub4:-}."
      elif [[ -z "$pub4" ]]; then
        warn "${name}: ${d} → ${ip}, а внешний IPv4 ноды определить не удалось — сверьте вручную"
        continue
      else
        err "${name}: A-запись ${d} → ${ip}, а IP этой ноды ${pub4}. Исправьте A-запись (если только что меняли — подождите TTL)."
      fi
      bad=1
    done <<<"$a"
    while IFS= read -r ip; do
      [[ -n "$ip" ]] || continue
      [[ -n "$pub6" && "${ip,,}" == "${pub6,,}" ]] && continue
      if [[ "${ip,,}" =~ ^(2400:cb00|2405:8100|2405:b500|2606:4700|2803:f800|2c0f:f248|2a06:98c) ]]; then
        err "${name}: AAAA ${d} → ${ip} — прокси Cloudflare (оранжевое облако). Переключите запись на «DNS only» (серое облако) или удалите AAAA."
      else
        err "${name}: AAAA-запись ${d} → ${ip} не совпадает с IPv6 ноды (${pub6:-нет IPv6}). Удалите AAAA или исправьте."
      fi
      bad=1
    done <<<"$aaaa"
  done
  if [[ -n "$unreachable" ]]; then
    warn "Публичный DNS ${unreachable} недоступен — проверяю только доступными резолверами и обычной проверкой DNS"
  fi
  [[ "$bad" -eq 0 ]] || return 1
  [[ "$checked" -gt 0 ]] && ok "Публичный DNS (Cloudflare/Google DoH, проверено: ${checked}): ${d} указывает на IP ноды"
  return 0
}

_site_access_log_line() {
  # access_log off по умолчанию; с --probe-alert — лог ловушки (формат в conf.d, иначе nginx -t упадёт)
  if [[ "${SITE_TRAP:-0}" -eq 1 && -f "${GS_TRAP_FMT_CONF:-/nonexistent}" ]]; then
    echo "access_log ${GS_TRAP_LOG} gs_trap;"
  else
    echo "access_log off;"
  fi
}

_site_write_nginx_conf() {
  # _site_write_nginx_conf PHASE(acme|full)
  local phase="$1" d="$SITE_DOMAIN" v6=0 dflt=" default_server" h2listen="" h2line="" pp=""
  [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)" == "0" ]] && v6=1
  [[ "$SITE_DEFAULT80" -eq 1 ]] || dflt=""
  if _site_nginx_ge_1251; then h2line="    http2 on;"; else h2listen=" http2"; fi
  [[ "$SITE_PP" -eq 1 ]] && pp=" proxy_protocol"
  local live="/etc/letsencrypt/live/${d}"
  {
    echo "# Managed by ${SCRIPT_NAME} ${VERSION} — site ${d} (mode=${SITE_MODE_ACTIVE}, phase=${phase})"
    echo "server {"
    echo "    listen 80${dflt};"
    [[ "$v6" -eq 1 ]] && echo "    listen [::]:80${dflt};"
    if [[ -n "$dflt" ]]; then echo "    server_name ${d} _;"; else echo "    server_name ${d};"; fi
    echo "    server_tokens off;"
    echo "    $(_site_access_log_line)"
    echo "    location ^~ /.well-known/acme-challenge/ {"
    echo "        root ${SITE_ACME_ROOT};"
    echo "        default_type text/plain;"
    echo "    }"
    if [[ "$phase" == "full" && "${SITE_HTTP_PAGE:-0}" -eq 1 ]]; then
      # v2.9.0 --site-http-page: на :80 тот же сайт (как у части обычных сайтов), без редиректа
      echo "    root ${SITE_ROOT};"
      echo "    index index.html;"
      echo "    charset utf-8;"
      echo "    error_page 404 /404.html;"
      echo "    location = /404.html { internal; }"
      echo "    location / {"
      echo "        try_files \$uri \$uri/ =404;"
      echo "    }"
    else
      echo "    location / {"
      echo "        return 301 https://${d}\$request_uri;"
      echo "    }"
    fi
    echo "}"
    if [[ "$phase" == "full" ]]; then
      echo
      echo "server {"
      echo "    listen ${SITE_LISTEN}:${SITE_PORT} ssl${h2listen}${pp};"
      if [[ "$SITE_MODE_ACTIVE" == "public" ]]; then
        echo "    listen 443 ssl${h2listen};"
        [[ "$v6" -eq 1 ]] && echo "    listen [::]:443 ssl${h2listen};"
      fi
      [[ -n "$h2line" ]] && echo "$h2line"
      echo "    server_name ${d};"
      echo "    server_tokens off;"
      echo "    ssl_certificate ${live}/fullchain.pem;"
      echo "    ssl_certificate_key ${live}/privkey.pem;"
      echo "    ssl_protocols TLSv1.2 TLSv1.3;"
      echo "    ssl_ecdh_curve X25519:prime256v1:secp384r1;"
      echo "    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;"
      echo "    ssl_prefer_server_ciphers off;"
      echo "    ssl_session_cache shared:SITETLS:10m;"
      echo "    ssl_session_timeout 1d;"
      echo "    ssl_session_tickets off;"
      echo "    root ${SITE_ROOT};"
      echo "    index index.html;"
      echo "    charset utf-8;"
      echo "    $(_site_access_log_line)"
      echo "    gzip on;"
      echo "    gzip_vary on;"
      echo "    gzip_comp_level 5;"
      echo "    gzip_min_length 512;"
      echo "    gzip_types text/css image/svg+xml application/xml text/plain application/javascript application/json image/x-icon;"
      echo "    etag on;"
      echo "    # HTTP без TLS на этот порт (зонд «HTTP на 443») → обычный редирект, как у живого сайта"
      echo "    error_page 497 =301 https://${d}\$request_uri;"
      echo "    add_header Strict-Transport-Security \"max-age=31536000\" always;"
      echo "    add_header X-Content-Type-Options \"nosniff\" always;"
      echo "    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;"
      echo "    add_header X-Frame-Options \"SAMEORIGIN\" always;"
      echo "    error_page 404 /404.html;"
      echo "    location = /404.html { internal; }"
      echo "    location / {"
      echo "        try_files \$uri \$uri/ =404;"
      echo "        expires 1h;"
      echo "    }"
      echo "    location /assets/ {"
      echo "        expires 30d;"
      echo "    }"
      echo "    location = /favicon.ico {"
      echo "        expires 7d;"
      echo "        log_not_found off;"
      echo "    }"
      echo "}"
    fi
  } >"$SITE_NGINX_CONF"
}

_site_norm_port() {
  # _site_norm_port VALUE — печатает порт без ведущих нулей; rc 1 — не целое 1–65535
  local p="${1//[[:space:]]/}"
  [[ "$p" =~ ^[0-9]{1,5}$ ]] || return 1
  p=$((10#$p))
  (( p >= 1 && p <= 65535 )) || return 1
  printf '%s' "$p"
}

_site_port_listeners() {
  # _site_port_listeners PORT — строки ss по TCP-слушателям порта: «адрес процесс»
  local line addr proc
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    addr="$(ss_local_addr "$line")"
    proc="$(sed -n 's/.*users:(("\([^"]*\)".*/\1/p' <<<"$line" | head -1 || true)"
    printf '%s %s\n' "${addr:-?}" "${proc:-?}"
  done < <(ss -Hltnp "( sport = :$1 )" 2>/dev/null || true)
}

_site_xhttp_local_ports() {
  # локальные порты Xray из установок XHTTP (меню 13): xhttp-*.env и nginx-конфиги этих доменов
  local d p f
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    p="$(_xh_state_get "$(_xh_state_file "$d")" XH_PORT)"
    [[ "$p" =~ ^[0-9]+$ ]] && printf '%s\n' "$p"
    f="$(_xh_conf_file "$d")"
    [[ -f "$f" ]] || continue
    sed -nE 's/^[[:space:]]*server[[:space:]]+127\.0\.0\.1:([0-9]+)[[:space:]]*;.*/\1/p' "$f"
  done < <(_xh_state_domains) | sort -u
}

_site_reality_port_check() {
  # _site_reality_port_check — предупреждения (не отказ) о занятости публичного порта REALITY
  local rp="$SITE_REALITY_PORT" addr proc lb_proc="" pub_proc="" xp
  while read -r addr proc; do
    [[ -n "$addr" ]] || continue
    if ss_is_loopback_addr "$addr"; then
      [[ -n "$lb_proc" ]] || lb_proc="$proc"
    else
      [[ -n "$pub_proc" ]] || pub_proc="$proc"
    fi
  done < <(_site_port_listeners "$rp")
  xp="$(_site_xhttp_local_ports | grep -x "$rp" | head -1 || true)"
  # любой слушатель только на 127.0.0.1/::1 мешает Xray занять 0.0.0.0:PORT («address already in use»)
  if [[ -n "$xp" ]] || [[ -n "$lb_proc" && -z "$pub_proc" ]]; then
    if [[ -n "$xp" ]]; then
      warn "Порт ${rp}: на 127.0.0.1:${rp} Xray принимает XHTTP от nginx (меню 13). Если поставить REALITY на публичный ${rp}, Xray не сможет занять 0.0.0.0:${rp} («address already in use»). Выберите другой порт REALITY или уберите/перенесите XHTTP из меню 13."
    else
      if _site_xray_proc "$lb_proc"; then
        warn "Порт ${rp} слушается только локально (127.0.0.1:${rp}, «${lb_proc}») — похоже на XHTTP из меню 13 за nginx. Публичный REALITY на ${rp} с ним столкнётся («address already in use»). Выберите другой порт."
      else
        warn "Порт ${rp} слушается только локально (127.0.0.1:${rp}, «${lb_proc}»). Публичный REALITY на ${rp} с ним столкнётся («address already in use»). Выберите другой порт или освободите ${rp}."
      fi
    fi
    return 0
  fi
  if [[ -n "$pub_proc" ]]; then
    if _site_xray_proc "$pub_proc"; then
      log "Порт REALITY ${rp} уже слушает «${pub_proc}» — это Xray, всё в порядке"
    elif [[ "$pub_proc" == nginx* ]] && [[ "$rp" == 443 ]]; then
      warn "Порт 443 держит nginx — REALITY на 443 не запустится, пока nginx на нём (режим public сайта или XHTTP меню 13)"
    else
      warn "Порт REALITY ${rp} сейчас держит «${pub_proc}» (не Xray) — Xray не сможет открыть на нём inbound. Выберите другой порт или освободите ${rp}."
    fi
  fi
  return 0
}

_site_validate_reality_port() {
  # нормализует SITE_REALITY_PORT; rc 1 — недопустимое значение (сообщение уже напечатано)
  local p
  if ! p="$(_site_norm_port "$SITE_REALITY_PORT")"; then
    err "Некорректный порт REALITY «${SITE_REALITY_PORT}» (нужно целое 1–65535; по умолчанию 443)"
    return 1
  fi
  SITE_REALITY_PORT="$p"
  if [[ "$p" == 80 ]]; then
    err "Порт REALITY 80 нельзя: 80 держит nginx для выпуска сертификата (HTTP-01) и редиректа на https"
    return 1
  fi
  if [[ "$p" == "$SITE_PORT" ]]; then
    err "Порт REALITY ${p} совпадает с локальным портом сайта (--site-port ${SITE_PORT}) — выберите другой, например 443 или 10000"
    return 1
  fi
  return 0
}

_site_prompt_reality_port() {
  # интерактив: публичный порт REALITY для клиентов; Enter — сохранённый/443.
  # Не спрашиваем при --reality-port, --yes и без терминала.
  [[ -z "$SITE_REALITY_PORT_SET" ]] || return 0
  [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable || return 0
  local ans p
  while true; do
    ans=""
    prompt_user "Порт REALITY для клиентов (Enter = ${SITE_REALITY_PORT}): " ans
    ans="$(tr -d ' \r' <<<"$ans")"
    if [[ -z "$ans" ]]; then
      p="$SITE_REALITY_PORT"
    else
      p="$ans"
    fi
    if ! p="$(_site_norm_port "$p")"; then
      warn "Порт — целое число 1–65535 (например 443 или 10000)"
      continue
    fi
    if [[ "$p" == 80 ]]; then
      warn "Порт 80 нельзя: его использует nginx для сертификата и редиректа"
      continue
    fi
    if [[ "$p" == "$SITE_PORT" ]]; then
      warn "Порт ${p} — локальный порт сайта (--site-port), для REALITY нужен другой"
      continue
    fi
    SITE_REALITY_PORT="$p"
    break
  done
  _site_reality_port_check
  return 0
}

_site_le_should_fallback() {
  # _site_le_should_fallback LOGFILE — rc 0, если Let's Encrypt упёрся в лимит или недоступен
  # (а не ошибка проверки домена: DNS, закрытый 80, неверный ответ на challenge)
  local f="$1"
  grep -qiE 'invalid response|fetching http://|unauthorized|timeout during connect|connection refused|dns problem|no valid ip|incorrect txt' "$f" && return 1
  grep -qiE 'rate ?limit|too many (certificates|failed|requests|registrations)|error:ratelimited|retry after|\b429\b|could not get nonce|cannot init api|service unavailable|bad gateway|\b50[0-4]\b|internal server error|failed to connect to acme|could not resolve host|letsencrypt\.org.*(max retries exceeded|connectionerror|connection timed out|temporary failure in name resolution)|network is unreachable' "$f"
}

_site_acme_install() {
  # pinned acme.sh (как в selfsni.sh): версия 3.1.7 + sha256; rc 1 — не удалось
  local sha="35bf6b947478666be137f938f77c5089954f120798220e6fff390949c5ea5692"
  local url="https://raw.githubusercontent.com/acmesh-official/acme.sh/3.1.7/acme.sh" t got
  if [[ -x "${SITE_ACME_HOME}/acme.sh" && "$(cat "${SITE_ACME_HOME}/.gorecshit-sha256" 2>/dev/null)" == "$sha" ]]; then
    return 0
  fi
  command -v sha256sum >/dev/null 2>&1 || { warn "нет sha256sum — acme.sh не проверяю и не ставлю"; return 1; }
  t="$(mktemp -d)"
  if ! curl -fsSL -m 90 --retry 2 -o "$t/acme.sh" "$url" 2>/dev/null; then
    rm -rf "$t"; warn "Не удалось скачать acme.sh 3.1.7 с raw.githubusercontent.com"; return 1
  fi
  got="$(sha256sum "$t/acme.sh" | awk '{print $1}')"
  if [[ "$got" != "$sha" ]]; then
    rm -rf "$t"; warn "sha256 acme.sh не совпал (получено ${got:0:16}…, ожидалось ${sha:0:16}…) — файл НЕ запущен"; return 1
  fi
  mkdir -p "$SITE_ACME_HOME"
  if ! ( cd "$t" && sh ./acme.sh --install --home "$SITE_ACME_HOME" --nocron --noprofile --auto-upgrade 0 --no-color </dev/null ) >>/var/log/gorecshit-acme.log 2>&1; then
    rm -rf "$t"; warn "Установка acme.sh не удалась (см. /var/log/gorecshit-acme.log)"; return 1
  fi
  rm -rf "$t"
  [[ -x "${SITE_ACME_HOME}/acme.sh" ]] || return 1
  printf '%s' "$sha" >"${SITE_ACME_HOME}/.gorecshit-sha256"
  ok "acme.sh 3.1.7 установлен в ${SITE_ACME_HOME} (sha256 совпал)"
}

_site_acme() { "${SITE_ACME_HOME}/acme.sh" --home "$SITE_ACME_HOME" --config-home "$SITE_ACME_HOME" --no-color "$@" </dev/null; }

_site_acme_renew_timer() {
  # ежедневное продление acme.sh (свой cron не ставится: --nocron) + reload nginx из --reloadcmd
  cat >/etc/systemd/system/gorecshit-acme-renew.service <<EOF
[Unit]
Description=gorecshit: renew ZeroSSL site certificate (acme.sh)
After=network-online.target

[Service]
Type=oneshot
ExecStart=${SITE_ACME_HOME}/acme.sh --cron --home ${SITE_ACME_HOME} --config-home ${SITE_ACME_HOME} --no-color
EOF
  cat >/etc/systemd/system/gorecshit-acme-renew.timer <<'EOF'
[Unit]
Description=gorecshit: daily ZeroSSL renewal check (acme.sh)

[Timer]
OnCalendar=*-*-* 04:23:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now gorecshit-acme-renew.timer >/dev/null 2>&1 \
    && ok "Автопродление ZeroSSL: gorecshit-acme-renew.timer (ежедневно, после продления reload nginx)" \
    || warn "Не удалось включить gorecshit-acme-renew.timer — продление вручную: ${SITE_ACME_HOME}/acme.sh --cron --home ${SITE_ACME_HOME}"
}

_site_issue_zerossl() {
  # выпуск через ZeroSSL (acme.sh сам получает EAB по почте — аккаунт ZeroSSL не нужен), ECDSA;
  # сертификат кладётся в /etc/letsencrypt/live/DOMAIN/ (обычные файлы), nginx его читает как раньше
  local d="$SITE_DOMAIN" live="/etc/letsencrypt/live/${SITE_DOMAIN}" email="${SITE_EMAIL:-}" rc=0
  _site_acme_install || return 1
  [[ -n "$email" ]] || email="gorecshit-$(od -An -N5 -tx1 /dev/urandom | tr -d ' \n')@${d}"
  log "Выпуск сертификата ZeroSSL для ${d} через acme.sh (HTTP-01, ECDSA)…"
  _site_acme --register-account -m "$email" --server zerossl >>/var/log/gorecshit-acme.log 2>&1 \
    || { warn "ZeroSSL не зарегистрировал аккаунт (см. /var/log/gorecshit-acme.log)"; return 1; }
  _site_acme --issue -d "$d" -w "$SITE_ACME_ROOT" --server zerossl --keylength ec-256 >>/var/log/gorecshit-acme.log 2>&1 || rc=$?
  [[ "$rc" -eq 2 ]] && rc=0   # 2 = сертификат уже есть и срок не подошёл
  if [[ "$rc" -ne 0 ]]; then
    warn "ZeroSSL не выпустил сертификат (см. /var/log/gorecshit-acme.log)"; return 1
  fi
  # certbot хранит live/ как симлинки в archive/: симлинки убираем (их копия — в бэкапе запуска),
  # иначе acme.sh записал бы ZeroSSL поверх архива certbot
  if [[ -L "${live}/fullchain.pem" || -L "${live}/privkey.pem" ]]; then
    backup_file "$live"
    rm -f "${live}/fullchain.pem" "${live}/privkey.pem" "${live}/cert.pem" "${live}/chain.pem"
  fi
  mkdir -p "$live"
  _site_acme --install-cert -d "$d" --ecc \
    --fullchain-file "${live}/fullchain.pem" --key-file "${live}/privkey.pem" \
    --reloadcmd 'nginx -t >/dev/null 2>&1 && systemctl reload nginx' >>/var/log/gorecshit-acme.log 2>&1 \
    || { warn "acme.sh --install-cert не удался (см. /var/log/gorecshit-acme.log)"; return 1; }
  chmod 600 "${live}/privkey.pem" 2>/dev/null || true
  _site_acme_renew_timer
  SITE_CERT_CA="zerossl"
  return 0
}

_site_print_panel_values() {
  local d="$SITE_DOMAIN" target xver=0 rp="${SITE_REALITY_PORT:-443}" sid
  target="${SITE_LISTEN}:${SITE_PORT}"
  [[ "$SITE_PP" -eq 1 ]] && xver=1
  sid="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  echo
  menu_sep
  printf '%b📋 Что вставить в панель Remnawave (сам скрипт панель НЕ меняет):%b\n' "${C_BOLD}" "${C_RESET}"
  echo "  Порт REALITY для клиентов: ${rp}"
  echo "  Config Profiles → профиль ноды → inbound VLESS REALITY (порт ${rp}) → streamSettings.realitySettings:"
  echo
  echo "    \"target\": \"${target}\",          ← в старых xray это поле называется \"dest\""
  echo "    \"serverNames\": [\"${d}\"],"
  echo "    \"xver\": ${xver}"
  echo
  echo "  privateKey / shortIds НЕ меняйте. Рекомендуется: \"flow\": \"xtls-rprx-vision\" у клиентов."
  echo
  echo "  Готовый inbound VLESS REALITY (порт ${rp}) — добавить в \"inbounds\" профиля (весь профиль не заменяйте):"
  cat <<JSON
  {
    "tag": "VLESS-REALITY-${rp}",
    "listen": "0.0.0.0",
    "port": ${rp},
    "protocol": "vless",
    "settings": { "clients": [], "decryption": "none" },
    "sniffing": { "enabled": true, "routeOnly": true, "destOverride": ["http", "tls", "quic"] },
    "streamSettings": {
      "network": "raw",
      "security": "reality",
      "realitySettings": {
        "show": false,
        "xver": ${xver},
        "target": "${target}",
        "serverNames": ["${d}"],
        "privateKey": "<privateKey из панели>",
        "shortIds": ["${sid}"]
      }
    }
  }
JSON
  echo "  Если inbound REALITY уже есть — поменяйте в нём только \"port\": ${rp} и поля выше, privateKey оставьте свой."
  echo
  echo "  Hosts → хост этой ноды: адрес ${d}, порт ${rp}, SNI ${d}, flow xtls-rprx-vision, fingerprint chrome."
  echo "  ⚠ Домен из serverNames (${d}) должен указывать напрямую на IP этой ноды (в Cloudflare — серое облако, без проксирования), иначе фильтры SNI у хостера режут REALITY."
  echo "  Плавный переход: на время добавьте ${d} в serverNames рядом со старыми именами, смените SNI"
  echo "  в Hosts, дождитесь обновления подписок (сутки), затем уберите старые имена."
  if [[ "$SITE_PP" -eq 1 ]]; then
    echo "  xver=1 обязателен: nginx на ${target} ждёт PROXY protocol — без него сайт через REALITY не откроется."
  fi
  if [[ "$SITE_MODE_ACTIVE" == "public" ]]; then
    if [[ "${SITE_REALITY_PORT:-443}" == 443 ]]; then
      echo "  Режим public: nginx сам слушает 443. Если REALITY на другом порту — target тот же (${target})."
    else
      echo "  Режим public: nginx сам слушает 443 — с REALITY на порту ${SITE_REALITY_PORT} он не конфликтует; target тот же (${target})."
    fi
    echo "  На ноде с remnanode public ломает профили с 443 — вернуть selfsteal: sudo gorecshit --site-fix-443"
  fi
  case "$SITE_NET_HOST" in
    0) echo "  remnanode: network_mode: host — 127.0.0.1 внутри контейнера = хост, target ${target} подходит." ;;
    1) echo "  remnanode НЕ в host-сети: target ${target} (адрес docker-моста хоста); правило UFW для 172.16.0.0/12 → ${SITE_PORT} добавлено." ;;
    *) echo "  /opt/remnanode/docker-compose.yml не найден — проверьте, что remnanode в network_mode: host (иначе target = IP docker0, флаг --site-listen)." ;;
  esac
  echo "  Проверка: gorecshit --audit (раздел «Сайт-маскировка»)."
  menu_sep
}

_site_restore_after_fail() {
  # вернуть nginx к состоянию до запуска (наш конфиг убрать/восстановить, декой/дефолт вернуть)
  rm -f "$SITE_NGINX_CONF"
  local f
  for f in "$SITE_NGINX_CONF" /etc/nginx/conf.d/gorecshit-decoy.conf /etc/nginx/sites-enabled/default; do
    [[ -e "${BACKUP_DIR}${f}" || -L "${BACKUP_DIR}${f}" ]] && cp -a "${BACKUP_DIR}${f}" "$f"
  done
  nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null || true
}

_site_strict_tls_check() {
  # _site_strict_tls_check [audit] — локальный сайт: TLS 1.3 (openssl s_client -tls1_3, SNI) и HTTP/2 с валидным сертификатом
  # (curl --http2 --resolve). rc 0 — ок; rc 1 — ошибка (сообщения уже напечатаны)
  local mode="${1:-install}" d="$SITE_DOMAIN" addr so out bad=0
  local -a pp=()
  addr="${SITE_LISTEN}:${SITE_PORT}"
  [[ "$SITE_LISTEN" == *:* ]] && addr="[${SITE_LISTEN}]:${SITE_PORT}"
  if [[ "${SITE_PP:-0}" -eq 1 ]]; then
    # nginx ждёт PROXY protocol — обычный TLS-клиент не подойдёт; проверяем curl с --haproxy-protocol
    if ! curl --help all 2>/dev/null | grep -q -- '--haproxy-protocol'; then
      if [[ "$mode" == audit ]]; then _audit_warn "proxy_protocol: curl без --haproxy-protocol — проверку TLS 1.3 пропускаю"; else warn "proxy_protocol: curl без --haproxy-protocol — проверку TLS 1.3 пропускаю"; fi
      return 0
    fi
    pp=(--haproxy-protocol)
    out="$(curl -sS -v -o /dev/null --connect-timeout 4 --max-time 10 --haproxy-protocol --tlsv1.3 --tls-max 1.3 \
          --resolve "${d}:${SITE_PORT}:${SITE_LISTEN}" "https://${d}:${SITE_PORT}/" 2>&1 || true)"
    if grep -qE 'SSL connection using TLSv1\.3' <<<"$out"; then
      if [[ "$mode" == audit ]]; then _audit_ok "TLS 1.3 на ${addr} (через PROXY protocol)"; else ok "TLS 1.3 на ${addr} (через PROXY protocol)"; fi
    else
      if [[ "$mode" == audit ]]; then _audit_err "Сайт на ${addr} не отвечает по TLS 1.3 (через PROXY protocol) — REALITY требует TLS 1.3. Проверьте: nginx -t; grep ssl_protocols ${SITE_NGINX_CONF}; journalctl -u nginx -n 30"; else err "Сайт на ${addr} не отвечает по TLS 1.3 (через PROXY protocol) — REALITY требует TLS 1.3. Проверьте: nginx -t; grep ssl_protocols ${SITE_NGINX_CONF}; journalctl -u nginx -n 30"; fi
      bad=1
    fi
  else
    so="$(timeout 8 openssl s_client -connect "$addr" -servername "$d" -tls1_3 </dev/null 2>/dev/null | tr -d '\0' || true)"
    if grep -qE 'Protocol *: *TLSv1\.3|New, TLSv1\.3|TLSv1\.3,' <<<"$so" && grep -q 'BEGIN CERTIFICATE' <<<"$so"; then
      if [[ "$mode" == audit ]]; then _audit_ok "TLS 1.3 на ${addr} (SNI ${d}) работает"; else ok "TLS 1.3 на ${addr} (SNI ${d}) работает"; fi
    else
      if [[ "$mode" == audit ]]; then _audit_err "Сайт на ${addr} (SNI ${d}) не отвечает по TLS 1.3 — REALITY требует TLS 1.3. Проверьте: nginx -t; grep -n 'ssl_protocols' ${SITE_NGINX_CONF}; ss -ltnp | grep ':${SITE_PORT} '; journalctl -u nginx -n 30"; else err "Сайт на ${addr} (SNI ${d}) не отвечает по TLS 1.3 — REALITY требует TLS 1.3. Проверьте: nginx -t; grep -n 'ssl_protocols' ${SITE_NGINX_CONF}; ss -ltnp | grep ':${SITE_PORT} '; journalctl -u nginx -n 30"; fi
      bad=1
    fi
  fi
  out="$(curl -sS --connect-timeout 4 --max-time 10 --http2 "${pp[@]}" --resolve "${d}:${SITE_PORT}:${SITE_LISTEN}" \
        -o /dev/null -w '%{http_code} %{http_version} %{ssl_verify_result}' "https://${d}:${SITE_PORT}/" 2>&1 || true)"
  case "$out" in
    "200 2 0")
      if [[ "$mode" == audit ]]; then _audit_ok "HTTP/2 на ${addr}: 200, сертификат валиден и подходит к ${d}"; else ok "HTTP/2 на ${addr}: 200, сертификат валиден и подходит к ${d}"; fi ;;
    "200 2 "*)
      if [[ "$mode" == audit ]]; then _audit_err "HTTP/2 отвечает, но сертификат не прошёл проверку (код ${out##* }): не тот домен, истёк или нет цепочки. Проверьте: openssl x509 -in /etc/letsencrypt/live/${d}/fullchain.pem -noout -subject -enddate; date"; else err "HTTP/2 отвечает, но сертификат не прошёл проверку (код ${out##* }): не тот домен, истёк или нет цепочки. Проверьте: openssl x509 -in /etc/letsencrypt/live/${d}/fullchain.pem -noout -subject -enddate; date"; fi
      bad=1 ;;
    "200 1.1 "*)
      if [[ "$mode" == audit ]]; then _audit_err "Сайт отвечает по HTTP/1.1, а не HTTP/2 — включите http2 в ${SITE_NGINX_CONF} (listen … ssl http2 или http2 on;)"; else err "Сайт отвечает по HTTP/1.1, а не HTTP/2 — включите http2 в ${SITE_NGINX_CONF} (listen … ssl http2 или http2 on;)"; fi
      bad=1 ;;
    *)
      if [[ "$mode" == audit ]]; then _audit_err "HTTP/2-проверка https://${d}:${SITE_PORT}/ через ${addr} не прошла: ${out:-нет ответа}. Проверьте: nginx -t; systemctl status nginx"; else err "HTTP/2-проверка https://${d}:${SITE_PORT}/ через ${addr} не прошла: ${out:-нет ответа}. Проверьте: nginx -t; systemctl status nginx"; fi
      bad=1 ;;
  esac
  return "$bad"
}

_site_local_get() {
  # _site_local_get PATH [-o FILE] — GET через локальный listener (как его видит REALITY)
  local path="$1"; shift
  local -a pp=()
  [[ "${SITE_PP:-0}" -eq 1 ]] && pp=(--haproxy-protocol)
  curl -sS --connect-timeout 4 --max-time 10 "${pp[@]}" \
    --resolve "${SITE_DOMAIN}:${SITE_PORT}:${SITE_LISTEN}" "$@" "https://${SITE_DOMAIN}:${SITE_PORT}${path}"
}

_site_warn_domain_words() {
  # предупреждение, если в домене есть vpn/proxy/… (один раз на текущее имя)
  local w
  LC_ALL=C grep -qiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"$SITE_DOMAIN" || return 0
  [[ "${SITE_DOMAIN_WORDS_WARNED:-}" == "$SITE_DOMAIN" ]] && return 0
  SITE_DOMAIN_WORDS_WARNED="$SITE_DOMAIN"
  w="$(LC_ALL=C grep -oiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"$SITE_DOMAIN" | head -1)"
  if [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable && [[ "${DRY_RUN:-0}" -eq 0 ]]; then
    warn "В домене ${SITE_DOMAIN} есть слово «${w}» — SNI виден DPI открытым текстом, нейтральное имя заметно надёжнее. Чтобы сменить домен, нажмите n."
  else
    warn "В домене ${SITE_DOMAIN} есть слово «${w}» — SNI виден DPI открытым текстом, нейтральное имя заметно надёжнее. Продолжаю по вашему выбору."
  fi
}

_site_preview_dns() {
  # предварительная проверка A/AAAA → IP ноды (тот же _site_check_dns, что после подтверждения)
  [[ "${SITE_SKIP_DNS:-0}" -eq 1 ]] && return 0
  local p4 p6
  p4="$(_audit_detect_public_ipv4 2>/dev/null || true)"
  p6="$(_audit_detect_public_ipv6 2>/dev/null || true)"
  if _site_check_dns "$SITE_DOMAIN" "$p4" "$p6" && _site_check_dns_public "$SITE_DOMAIN" "$p4" "$p6"; then
    return 0
  fi
  warn "Домен ${SITE_DOMAIN} сейчас не указывает на эту ноду. Можно указать другой (n) или отменить (0)."
  return 1
}

_site_change_domain_interactive() {
  # спрашивает новый домен; пустой ввод — назад к подтверждению (домен не меняется)
  local d=""
  while true; do
    prompt_user 'Новый поддомен ноды (например, www.example.ru; Enter — назад): ' d
    d="$(_site_normalize_domain_input "$d")"
    [[ -n "$d" ]] || return 1
    if _site_input_is_ip "$d"; then
      _site_ip_hint
      continue
    fi
    if ! _site_valid_domain "$d"; then
      err "Некорректный домен: ${d} (нужно вида node.example.ru; кириллицу — в punycode xn--…)"
      continue
    fi
    SITE_DOMAIN="$d"
    break
  done
  _site_warn_domain_words
  echo "Можно сменить шаблон сайта (Enter — оставить текущий${SITE_THEME:+: ${SITE_THEME}})."
  _site_menu_choose_theme reask
  if [[ "$SITE_REGEN" -eq 1 && -z "${SITE_SEED_SET:-}" ]]; then
    SITE_SEED=""
  fi
  if [[ "$SITE_THEME" == "random" && -z "${SITE_SEED_SET:-}" ]]; then
    SITE_THEME="$(_site_random_theme "$SITE_PREV_THEME")"
  fi
  return 0
}

_site_confirm_setup() {
  # Y/Enter — продолжить; n — изменить домен (цикл); 0 — отмена.
  # Без TTY / с --yes / --dry-run — сразу продолжить (поведение как раньше).
  [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable && [[ "${DRY_RUN:-0}" -eq 0 ]] || return 0
  local ans pub=""
  while true; do
    _site_warn_domain_words
    _site_preview_dns || true
    pub=""
    [[ "$SITE_MODE_ACTIVE" == public ]] && pub=' + публичный 443'
    ans=""
    prompt_user "Домен ${SITE_DOMAIN}, режим ${SITE_MODE_ACTIVE}, сайт на ${SITE_LISTEN}:${SITE_PORT}${pub}, порт REALITY ${SITE_REALITY_PORT}. [Y] продолжить / [n] изменить домен / [0] отмена: " ans
    ans="$(tr -d ' \r' <<<"$ans")"
    if [[ -z "$ans" || "$ans" =~ ^[YyДд]$ || "$ans" =~ ^([Yy][Ee][Ss]|[Дд][Аа])$ ]]; then
      if _site_domain_blocked; then
        _site_domain_block_msg
        warn "С таким доменом не продолжаю: n — другой домен, 0 — отмена (или флаг --site-allow-vpn-word)"
        continue
      fi
      return 0
    elif [[ "$ans" == "0" ]]; then
      warn "Сайт-маскировка отменена"
      return 1
    elif [[ "$ans" =~ ^[NnНн]$ || "$ans" =~ ^([Nn][Oo]|[Нн][Ее][Тт])$ ]]; then
      _site_change_domain_interactive || true
    else
      warn "Нажмите Y (продолжить), n (изменить домен) или 0 (отмена)"
    fi
  done
}

configure_site() {
  # Сайт-маскировка: поддомен ноды + Let's Encrypt + nginx-сайт для REALITY self-steal
  if [[ "$DO_SITE" -eq 0 ]]; then return 0; fi
  step "Сайт-маскировка: поддомен + сертификат + сайт (REALITY self-steal)"
  _site_load_state || true   # повторный запуск: прежние порт/режим/сид (флаги имеют приоритет)
  if ! _site_prompt_domain; then
    if [[ "$SITE_STANDALONE" -eq 1 ]]; then
      err "Не указан поддомен ноды: gorecshit --site-domain node.example.ru [--site-email you@example.ru]"
      return 1
    fi
    warn "Сайт-маскировка пропущена — не указан --site-domain"
    return 0
  fi
  SITE_DOMAIN="${SITE_DOMAIN%.}"; SITE_DOMAIN="${SITE_DOMAIN,,}"
  if _site_input_is_ip "$SITE_DOMAIN"; then
    _site_ip_hint
    if [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable && [[ "${DRY_RUN:-0}" -eq 0 ]]; then
      if ! _site_change_domain_interactive; then
        return 1
      fi
      SITE_DOMAIN="${SITE_DOMAIN%.}"; SITE_DOMAIN="${SITE_DOMAIN,,}"
    else
      return 1
    fi
  fi
  if ! _site_valid_domain "$SITE_DOMAIN"; then
    err "Некорректный домен: ${SITE_DOMAIN} (нужно вида node.example.ru; кириллицу — в punycode xn--…)"
    return 1
  fi
  # v2.9.0: vpn/proxy/… в домене — блок (обход: --site-allow-vpn-word)
  while _site_domain_blocked; do
    _site_domain_block_msg
    if [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable && [[ "${DRY_RUN:-0}" -eq 0 ]]; then
      if ! _site_change_domain_interactive; then
        warn "Сайт-маскировка отменена: нужен нейтральный домен"
        return 1
      fi
    else
      return 1
    fi
  done
  _site_warn_domain_words
  [[ -z "$SITE_THEME" || "$SITE_THEME" == "auto" ]] && SITE_THEME="random"
  if [[ " random ${SITE_THEMES} " != *" ${SITE_THEME} "* ]]; then
    err "Неизвестная тема --site-theme ${SITE_THEME} (random ${SITE_THEMES// /|})"; return 1
  fi
  # Случайный шаблон: без --site-seed тему тянем из /dev/urandom (не из домена), сид тоже случайный.
  # С --site-seed всё детерминированно: тема и вёрстка выводятся из домена+сида.
  if [[ "$SITE_THEME" == "random" && -z "$SITE_SEED_SET" ]]; then
    SITE_THEME="$(_site_random_theme "$SITE_PREV_THEME")"
  fi
  case "$SITE_MODE" in auto|selfsteal|public) ;; *) err "--site-mode: auto|selfsteal|public"; return 1 ;; esac
  if ! is_port "$SITE_PORT" || [[ "$SITE_PORT" == 80 || "$SITE_PORT" == 443 ]]; then
    err "Некорректный --site-port ${SITE_PORT} (локальный порт, не 80/443; по умолчанию 9443)"; return 1
  fi
  if [[ -n "$SITE_EMAIL" && ! "$SITE_EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]]; then
    err "Некорректный --site-email: ${SITE_EMAIL}"; return 1
  fi
  # --- публичный порт REALITY (v2.11.0) ---
  _site_prompt_reality_port
  if ! _site_validate_reality_port; then
    [[ -n "$SITE_REALITY_PORT_SET" ]] && err "Исправьте --reality-port"
    return 1
  fi
  [[ -n "$SITE_REALITY_PORT_SET" || "${CLI_ASSUME_YES:-0}" -eq 1 ]] && _site_reality_port_check

  # --- режим ---
  # v2.8.3: на хосте с remnanode auto = ВСЕГДА selfsteal. Свободный сейчас 443 ничего не значит:
  # Xray может быть на 8443 / в перезапуске, а панель позже переведёт ноду на профиль с 443 —
  # если nginx займёт 0.0.0.0:443, Xray упадёт с «bind: address already in use».
  local owner443 prev_mode="${SITE_MODE_ACTIVE:-}" rn=0
  _site_remnanode_present && rn=1
  owner443="$(_site_port_owner 443)"
  if [[ -z "$owner443" ]] && _site_port_listening 443; then owner443="?"; fi
  SITE_MODE_ACTIVE="$SITE_MODE"
  if [[ "$SITE_MODE" == "auto" ]]; then
    if [[ "$rn" -eq 1 ]]; then
      SITE_MODE_ACTIVE="selfsteal"
      if [[ "$prev_mode" == "public" ]] || _site_conf_has_public443; then
        warn "Сайт стоял в режиме public (nginx на 443) — на ноде это ломает Xray-профили с портом 443. Перевожу в selfsteal: nginx уходит с 443"
      fi
    elif [[ -z "$owner443" ]]; then
      SITE_MODE_ACTIVE="public"
    elif [[ "$owner443" == nginx* && "$prev_mode" == "public" && -f "$SITE_NGINX_CONF" ]]; then
      SITE_MODE_ACTIVE="public"
    elif [[ "$owner443" == nginx* ]]; then
      err "443 уже слушает nginx (другой сайт). Освободите 443 или запустите с --site-mode selfsteal (сайт только на ${SITE_LISTEN}:${SITE_PORT})."
      return 1
    else
      SITE_MODE_ACTIVE="selfsteal"
    fi
  elif [[ "$SITE_MODE" == "public" && -n "$owner443" && "$owner443" != nginx* ]]; then
    err "--site-mode public: 443 занят процессом «${owner443}» (REALITY?). Используйте selfsteal."
    return 1
  elif [[ "$SITE_MODE" == "public" && "$rn" -eq 1 ]]; then
    printf '%b' "${C_RED}${C_BOLD}" >&2
    echo "  ⛔ ВНИМАНИЕ: на этом хосте есть remnanode, а выбран --site-mode public." >&2
    echo "  ⛔ nginx займёт публичный 443 (0.0.0.0:443 и [::]:443). Любой профиль ноды с портом 443" >&2
    echo "  ⛔ (например VLESS REALITY 443) НЕ запустится: «failed to listen TCP on 443: address already in use»." >&2
    echo "  ⛔ Для ноды нужен selfsteal (по умолчанию): сайт на ${SITE_LISTEN}:${SITE_PORT}, REALITY отдаёт его зондам." >&2
    printf '%b' "${C_RESET}" >&2
    if [[ "${CLI_ASSUME_YES:-0}" -eq 1 ]]; then
      warn "--yes: ставлю public по вашему явному выбору"
    elif [[ "$DRY_RUN" -eq 1 ]]; then
      warn "[DRY] на реальном запуске потребуется подтверждение (или --yes)"
    elif _tty_ask_yn "Всё равно занять 443 nginx-ом (Xray на 443 сломается)?"; then
      warn "Ставлю public по вашему подтверждению"
    else
      err "public на ноде не подтверждён. Запустите без --site-mode (будет selfsteal) или добавьте --yes, если понимаете последствия."
      return 1
    fi
  fi

  # --- сеть remnanode ---
  SITE_NET_HOST=2
  _site_remnanode_net_host && SITE_NET_HOST=0 || SITE_NET_HOST=$?
  if [[ "$SITE_NET_HOST" -eq 1 && -z "$SITE_LISTEN_SET" ]]; then
    local d0
    d0="$(ip -4 -o addr show docker0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)"
    if [[ -n "$d0" ]]; then
      SITE_LISTEN="$d0"
      warn "remnanode не в host-сети — 127.0.0.1 контейнера ≠ хост. Сайт слушает ${SITE_LISTEN}:${SITE_PORT} (docker0)"
    else
      warn "remnanode не в host-сети, docker0 не найден — укажите адрес вручную: --site-listen <IP моста>"
    fi
  elif [[ "$SITE_NET_HOST" -eq 2 ]]; then
    warn "/opt/remnanode/docker-compose.yml не найден — считаем, что remnanode в network_mode: host"
  fi

  if [[ "$SITE_MODE_ACTIVE" == "selfsteal" ]]; then
    if [[ "$rn" -eq 1 ]]; then
      log "Режим selfsteal (на хосте remnanode): nginx НЕ слушает 443, сайт только на ${SITE_LISTEN}:${SITE_PORT} (+80 для сертификата). 443 держит «${owner443:-пока никто}» — он остаётся Xray"
    else
      log "Режим selfsteal: 443 держит «${owner443:-никто}», сайт будет на ${SITE_LISTEN}:${SITE_PORT}, REALITY отдаёт его чужим"
    fi
  else
    log "Режим public: nginx откроет сайт на 443 + локально на ${SITE_LISTEN}:${SITE_PORT} (для REALITY на другом порту)"
  fi
  if ! _site_confirm_setup; then
    return 0
  fi
  if _site_domain_blocked; then
    _site_domain_block_msg
    return 1
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b DNS %s → IP ноды; apt nginx certbot; сайт (тема %s) → /var/www/%s; %s (80 ACME/301, %s:%s ssl h2%s%s); certbot --webroot; UFW 80%s; state %s\n' \
      "${C_YEL}" "${C_RESET}" "$SITE_DOMAIN" "$SITE_THEME" "$SITE_DOMAIN" "$SITE_NGINX_CONF" "$SITE_LISTEN" "$SITE_PORT" \
      "$([[ "$SITE_PP" -eq 1 ]] && echo ' proxy_protocol')" "$([[ "$SITE_MODE_ACTIVE" == public ]] && echo ' + public 443')" \
      "$([[ "$SITE_CLOSE80" -eq 1 ]] && echo ' (закрыть после выпуска)')" "$SITE_STATE_FILE"
    printf '%b[DRY]%b порт REALITY для клиентов: %s; UFW (если активен): ufw allow %s/tcp comment gorecshit-reality%s; state: SITE_REALITY_PORT=%s\n' \
      "${C_YEL}" "${C_RESET}" "$SITE_REALITY_PORT" "$SITE_REALITY_PORT" \
      "$([[ -n "$SITE_UFW_REALITY" && "$SITE_UFW_REALITY" != "$SITE_REALITY_PORT" ]] && echo "; убрать прежнее правило gorecshit-reality для ${SITE_UFW_REALITY}")" \
      "$SITE_REALITY_PORT"
    SITE_ROOT="/var/www/${SITE_DOMAIN}"
    _site_print_panel_values
    return 0
  fi
  if [[ "$(id -u)" -ne 0 ]]; then err "Нужен root"; return 1; fi

  # --- DNS ---
  local pub4="" pub6=""
  pub4="$(_audit_detect_public_ipv4 2>/dev/null || true)"
  pub6="$(_audit_detect_public_ipv6 2>/dev/null || true)"
  if [[ "$SITE_SKIP_DNS" -eq 1 ]]; then
    warn "Проверка DNS пропущена (--site-skip-dns-check)"
  elif ! _site_check_dns "$SITE_DOMAIN" "$pub4" "$pub6" || ! _site_check_dns_public "$SITE_DOMAIN" "$pub4" "$pub6"; then
    err "Исправьте DNS и повторите: gorecshit --site-domain ${SITE_DOMAIN}"
    return 1
  fi

  # --- порты 80 / SITE_PORT ---
  local o
  o="$(_site_port_owner 80)"
  if [[ -n "$o" && "$o" != nginx* ]]; then
    err "Порт 80 занят «${o}» — он нужен nginx для выпуска сертификата (HTTP-01) и редиректа на https"
    return 1
  fi
  o="$(_site_port_owner "$SITE_PORT")"
  if [[ -n "$o" && "$o" != nginx* ]]; then
    err "Порт ${SITE_PORT} занят «${o}» — выберите другой: --site-port 9444"
    return 1
  fi

  # --- пакеты ---
  local nginx_installed=0
  if ! command -v nginx >/dev/null 2>&1 || ! command -v certbot >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    command -v nginx >/dev/null 2>&1 || nginx_installed=1
    apt_get_retry update -qq || warn "apt-get update failed (продолжаем)"
    if ! apt_get_retry install -y -qq nginx certbot; then
      err "Не удалось установить nginx/certbot"; return 1
    fi
  fi
  NGINX_PRESENT=1
  if [[ ! -d /etc/nginx/conf.d ]] || ! grep -RqsE 'include[[:space:]]+/etc/nginx/conf\.d/\*\.conf' /etc/nginx/nginx.conf; then
    err "nginx.conf не подключает /etc/nginx/conf.d/*.conf — нестандартный nginx, не трогаем"
    return 1
  fi

  # --- бэкапы и расчистка 80 ---
  local conf_created=0 state_created=0 root_created=0
  [[ -e "$SITE_NGINX_CONF" ]] || conf_created=1
  [[ -e "$SITE_STATE_FILE" ]] || state_created=1
  SITE_ROOT="/var/www/${SITE_DOMAIN}"
  [[ -e "$SITE_ROOT" ]] || root_created=1
  backup_file "$SITE_NGINX_CONF"
  backup_file "$SITE_STATE_FILE"
  if [[ -e /etc/nginx/conf.d/gorecshit-decoy.conf ]]; then
    backup_file /etc/nginx/conf.d/gorecshit-decoy.conf
    rm -f /etc/nginx/conf.d/gorecshit-decoy.conf
    log "Декой :80 из v2.6.0 заменён сайтом (80 теперь: ACME + 301 → https://${SITE_DOMAIN})"
  fi
  if [[ -e /etc/nginx/sites-enabled/default || -L /etc/nginx/sites-enabled/default ]] \
     && grep -qs 'default_server' /etc/nginx/sites-enabled/default; then
    if grep -qs 'Default server configuration' /etc/nginx/sites-enabled/default; then
      backup_file /etc/nginx/sites-enabled/default
      rm -f /etc/nginx/sites-enabled/default
      log "Убран стандартный «Welcome to nginx» (sites-enabled/default) — он выдавал бы голый nginx"
    fi
  fi
  SITE_DEFAULT80=1
  if grep -RlsE 'listen[^;]*\b80\b[^;]*default_server' /etc/nginx/conf.d /etc/nginx/sites-enabled 2>/dev/null \
       | grep -vqE "^${SITE_NGINX_CONF}$"; then
    SITE_DEFAULT80=0
    warn "В nginx уже есть другой default_server на :80 — наш сервер на 80 только для ${SITE_DOMAIN}"
  fi

  # --- сайт ---
  [[ -n "$SITE_SEED" ]] || SITE_SEED="$(_site_random_seed)"
  # якорь времени для новостей (--site-refresh): новый сайт/--site-regen — сейчас, иначе прежний
  if [[ "$SITE_REGEN" -eq 1 || ! "${SITE_EPOCH:-}" =~ ^[0-9]+$ ]]; then SITE_EPOCH="$(date +%s)"; fi
  local newroot="${SITE_ROOT}.new.$$"
  site_generate "$newroot" "$SITE_DOMAIN" "$SITE_THEME" "$SITE_SEED"
  if ! _site_reject_if_forbidden "$newroot" "$SITE_DOMAIN"; then
    rm -rf "$newroot"; return 1
  fi
  rm -rf "$SITE_ROOT"; mv "$newroot" "$SITE_ROOT"
  ok "Сайт сгенерирован: шаблон ${SITE_GEN_THEME} ($(_site_theme_title "$SITE_GEN_THEME")), «${SITE_G_BRAND}», ${SITE_G_CITY}, сид ${SITE_SEED} → ${SITE_ROOT}"
  log "Другой случайный шаблон: gorecshit --site-regen   |   конкретный: gorecshit --site-theme <имя>"
  mkdir -p "${SITE_ACME_ROOT}/.well-known/acme-challenge"

  # --- UFW 80 (нужен для HTTP-01; у обычного сайта 80 открыт) ---
  local ufw80=0 ufw443=0 ufwbr=0 ufwreality=0 ufwreality_removed=""
  if _site_ufw_active && ! _site_ufw_has_public 80; then
    ufw allow 80/tcp comment 'gorecshit-site-80' >/dev/null 2>&1 || true
    ufw80=1
  fi

  # --- сертификат ---
  local live="/etc/letsencrypt/live/${SITE_DOMAIN}" cert_new=0
  if [[ ! -s "${live}/fullchain.pem" ]] || ! openssl x509 -checkend $(( 30 * 86400 )) -noout -in "${live}/fullchain.pem" >/dev/null 2>&1; then
    _site_write_nginx_conf acme
    if ! nginx -t >/dev/null 2>&1; then
      err "nginx -t не прошёл (фаза ACME):"; nginx -t 2>&1 | tail -5 >&2
      _site_restore_after_fail; return 1
    fi
    systemctl enable nginx >/dev/null 2>&1 || true
    systemctl reload nginx 2>/dev/null || systemctl restart nginx
    [[ -s "${live}/fullchain.pem" ]] || cert_new=1
    local -a mail=(--register-unsafely-without-email)
    [[ -n "$SITE_EMAIL" ]] && mail=(--email "$SITE_EMAIL")
    local cb_log kt=()
    cb_log="$(mktemp)"
    # ECDSA для новых сертификатов; существующий ключ certbot сохраняет (renewal conf хранит key_type)
    if [[ ! -e "/etc/letsencrypt/renewal/${SITE_DOMAIN}.conf" ]] && certbot --help 2>/dev/null | grep -q -- '--key-type'; then
      kt=(--key-type ecdsa)
    fi
    if [[ "$SITE_CA" != "zerossl" ]]; then
      log "Выпуск сертификата Let's Encrypt для ${SITE_DOMAIN} (HTTP-01 через :80)…"
      certbot certonly --webroot -w "$SITE_ACME_ROOT" -d "$SITE_DOMAIN" --cert-name "$SITE_DOMAIN" \
           --non-interactive --agree-tos "${mail[@]}" --keep-until-expiring "${kt[@]}" \
           --deploy-hook 'nginx -t && systemctl reload nginx' >"$cb_log" 2>&1 || true
      tail -15 "$cb_log"
      if [[ -s "${live}/fullchain.pem" ]] && openssl x509 -checkend $(( 30 * 86400 )) -noout -in "${live}/fullchain.pem" >/dev/null 2>&1; then
        SITE_CERT_CA="letsencrypt"
      fi
    fi
    # запасной вариант: ZeroSSL через закреплённый acme.sh (EAB acme.sh получает сам по почте — без аккаунта)
    # нужен новый сертификат, если файла нет или он истекает < 30 дней (старый файл при неудаче остаётся)
    if { [[ ! -s "${live}/fullchain.pem" ]] || ! openssl x509 -checkend $(( 30 * 86400 )) -noout -in "${live}/fullchain.pem" >/dev/null 2>&1; } \
         && { [[ "$SITE_CA" == "zerossl" ]] \
         || { [[ "$SITE_CA" == "auto" ]] && _site_le_should_fallback "$cb_log"; }; }; then
      if [[ "$SITE_CA" == "auto" ]]; then
        warn "Let's Encrypt сейчас не выдаёт сертификат (лимит или сервис недоступен) — пробую ZeroSSL"
      fi
      _site_issue_zerossl || true
    fi
    rm -f "$cb_log"
    if [[ ! -s "${live}/fullchain.pem" ]]; then
      err "Сертификат не выпущен. Частые причины: A-запись не на этот IP / оранжевое облако Cloudflare; 80/tcp закрыт у хостера; лимит Let's Encrypt (5 в неделю на домен)."
      [[ "$SITE_CA" == "letsencrypt" ]] && err "Запасной ZeroSSL выключен (--site-ca letsencrypt). Разрешить: --site-ca auto"
      err "Лог: /var/log/letsencrypt/letsencrypt.log"
      _site_restore_after_fail
      [[ "$ufw80" -eq 1 ]] && ufw --force delete allow 80/tcp >/dev/null 2>&1 || true
      return 1
    fi
    ok "Сертификат: ${live}/fullchain.pem (до $(openssl x509 -enddate -noout -in "${live}/fullchain.pem" | cut -d= -f2))"
  else
    ok "Сертификат для ${SITE_DOMAIN} уже есть и действует > 30 дней — используем его"
  fi

  # --- полный конфиг ---
  _site_write_nginx_conf full
  if ! nginx -t >/dev/null 2>&1; then
    err "nginx -t не прошёл:"; nginx -t 2>&1 | tail -5 >&2
    _site_restore_after_fail; return 1
  fi
  systemctl enable nginx >/dev/null 2>&1 || true
  systemctl reload nginx 2>/dev/null || systemctl restart nginx

  if _site_ufw_active; then
    if [[ "$SITE_MODE_ACTIVE" == "public" ]] && ! _site_ufw_has_public 443; then
      ufw allow 443/tcp comment 'gorecshit-site-443' >/dev/null 2>&1 || true
      ufw443=1
    fi
    if [[ "$SITE_NET_HOST" -eq 1 && "$SITE_LISTEN" != 127.* ]]; then
      ufw allow from 172.16.0.0/12 to any port "$SITE_PORT" proto tcp comment 'gorecshit-site-bridge' >/dev/null 2>&1 || true
      ufwbr=1
    fi
    # v2.11.0: публичный порт REALITY для клиентов (по умолчанию 443)
    if [[ -n "$SITE_UFW_REALITY" && "$SITE_UFW_REALITY" != "$SITE_REALITY_PORT" ]]; then
      # порт сменили при повторном запуске — убираем правило, которое добавили для прежнего порта
      if ufw status 2>/dev/null | grep -qE "^${SITE_UFW_REALITY}/tcp[[:space:]]+ALLOW[[:space:]]+(IN[[:space:]]+)?Anywhere.*# gorecshit-reality"; then
        ufw --force delete allow "${SITE_UFW_REALITY}/tcp" >/dev/null 2>&1 && ufwreality_removed="$SITE_UFW_REALITY" \
          && log "UFW: убрано прежнее правило ${SITE_UFW_REALITY}/tcp (gorecshit-reality)"
      fi
      SITE_UFW_REALITY=""
    fi
    if ! _site_ufw_has_public "$SITE_REALITY_PORT"; then
      if ufw allow "${SITE_REALITY_PORT}/tcp" comment 'gorecshit-reality' >/dev/null 2>&1; then
        ufwreality=1
        SITE_UFW_REALITY="$SITE_REALITY_PORT"
        ok "UFW: ${SITE_REALITY_PORT}/tcp открыт для REALITY (gorecshit-reality)"
      else
        warn "UFW: не удалось открыть ${SITE_REALITY_PORT}/tcp — откройте вручную: ufw allow ${SITE_REALITY_PORT}/tcp"
      fi
    else
      log "UFW: ${SITE_REALITY_PORT}/tcp уже открыт"
    fi
  fi

  # --- автопродление ---
  local hookdir=/etc/letsencrypt/renewal-hooks
  mkdir -p "$hookdir/deploy" "$hookdir/pre" "$hookdir/post"
  backup_file "$hookdir/deploy/50-gorecshit-site.sh"
  printf '#!/bin/bash\n# Managed by %s %s — reload nginx after renewal\nnginx -t >/dev/null 2>&1 && systemctl reload nginx || true\n' "$SCRIPT_NAME" "$VERSION" \
    >"$hookdir/deploy/50-gorecshit-site.sh"
  chmod 755 "$hookdir/deploy/50-gorecshit-site.sh"
  if [[ "$SITE_CLOSE80" -eq 1 ]]; then
    cat >"$hookdir/pre/10-gorecshit-open80.sh" <<'HOOK'
#!/bin/bash
# Managed by gorecshit — open 80/tcp only for the renewal (HTTP-01)
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiE 'Status:\s*active'; then
  if ! ufw status 2>/dev/null | grep -qE '^80(/tcp)?[[:space:]]+ALLOW[[:space:]]+(IN[[:space:]]+)?Anywhere'; then
    ufw allow 80/tcp comment 'gorecshit-acme-tmp' >/dev/null 2>&1 && : >/run/gorecshit-acme-80
  fi
fi
HOOK
    cat >"$hookdir/post/90-gorecshit-close80.sh" <<'HOOK'
#!/bin/bash
# Managed by gorecshit — close 80/tcp again after renewal
if [ -f /run/gorecshit-acme-80 ]; then
  ufw --force delete allow 80/tcp >/dev/null 2>&1 || true
  rm -f /run/gorecshit-acme-80
fi
HOOK
    chmod 755 "$hookdir/pre/10-gorecshit-open80.sh" "$hookdir/post/90-gorecshit-close80.sh"
    if [[ "$ufw80" -eq 1 ]]; then
      ufw --force delete allow 80/tcp >/dev/null 2>&1 || true
      ufw80=0
    fi
    ok "80/tcp закрыт; при продлении certbot откроет его на минуту и закроет обратно"
  else
    rm -f "$hookdir/pre/10-gorecshit-open80.sh" "$hookdir/post/90-gorecshit-close80.sh"
  fi
  if systemctl list-unit-files certbot.timer >/dev/null 2>&1 && systemctl list-unit-files certbot.timer 2>/dev/null | grep -q certbot.timer; then
    systemctl enable --now certbot.timer >/dev/null 2>&1 || true
    ok "Автопродление: systemd certbot.timer (2 раза в сутки) + reload nginx"
  elif [[ -f /etc/cron.d/certbot ]]; then
    ok "Автопродление: /etc/cron.d/certbot + reload nginx"
  else
    printf '# Managed by %s\n17 3,15 * * * root certbot renew -q\n' "$SCRIPT_NAME" >/etc/cron.d/gorecshit-certbot
    ok "Автопродление: /etc/cron.d/gorecshit-certbot + reload nginx"
  fi

  # --- состояние ---
  mkdir -p "$(dirname "$SITE_STATE_FILE")"
  {
    echo "SITE_DOMAIN=${SITE_DOMAIN}"
    echo "SITE_EMAIL=${SITE_EMAIL}"
    echo "SITE_THEME=${SITE_GEN_THEME}"
    echo "SITE_MODE_ACTIVE=${SITE_MODE_ACTIVE}"
    echo "SITE_PORT=${SITE_PORT}"
    echo "SITE_LISTEN=${SITE_LISTEN}"
    echo "SITE_PP=${SITE_PP}"
    echo "SITE_ROOT=${SITE_ROOT}"
    echo "SITE_SEED=${SITE_SEED}"
    echo "SITE_SKIN=${SITE_G_SKIN:-classic}"
    echo "SITE_BRAND=\"${SITE_G_BRAND}\""
    echo "SITE_CITY=\"${SITE_G_CITY}\""
    echo "SITE_CLOSE80=${SITE_CLOSE80}"
    echo "SITE_HTTP_PAGE=${SITE_HTTP_PAGE}"
    echo "SITE_EPOCH=${SITE_EPOCH}"
    echo "SITE_TRAP=${SITE_TRAP:-0}"
    echo "SITE_REALITY_PORT=${SITE_REALITY_PORT}"
    [[ -n "$SITE_CERT_CA" ]] && echo "SITE_CERT_CA=${SITE_CERT_CA}"
    [[ -n "$SITE_UFW_REALITY" ]] && echo "SITE_UFW_REALITY=${SITE_UFW_REALITY}"
    echo "SITE_VERSION=${VERSION}"
  } >"$SITE_STATE_FILE"

  # --- откат ---
  local rb_body
  rb_body="$(printf 'SITE_RB_DOMAIN=%q\nSITE_RB_ROOT=%q\nSITE_RB_PORT=%q\n' "$SITE_DOMAIN" "$SITE_ROOT" "$SITE_PORT")"
  [[ "$conf_created" -eq 1 ]] && rb_body+=$'\n'"rm -f $(printf '%q' "$SITE_NGINX_CONF")"
  [[ "$state_created" -eq 1 ]] && rb_body+=$'\n'"rm -f $(printf '%q' "$SITE_STATE_FILE")"
  [[ "$root_created" -eq 1 ]] && rb_body+=$'\n''rm -rf "$SITE_RB_ROOT"'
  [[ "$state_created" -eq 1 ]] && rb_body+=$'\n''rm -f /etc/letsencrypt/renewal-hooks/deploy/50-gorecshit-site.sh'
  [[ "$cert_new" -eq 1 ]] && rb_body+=$'\n''certbot delete --cert-name "$SITE_RB_DOMAIN" --non-interactive >/dev/null 2>&1 || true'
  rb_body+=$'\n''rm -f /etc/letsencrypt/renewal-hooks/pre/10-gorecshit-open80.sh /etc/letsencrypt/renewal-hooks/post/90-gorecshit-close80.sh /etc/cron.d/gorecshit-certbot'
  [[ "$ufw80" -eq 1 ]] && rb_body+=$'\n''command -v ufw >/dev/null && ufw --force delete allow 80/tcp >/dev/null 2>&1 || true'
  [[ "$ufw443" -eq 1 ]] && rb_body+=$'\n''command -v ufw >/dev/null && ufw --force delete allow 443/tcp >/dev/null 2>&1 || true'
  [[ "$ufwbr" -eq 1 ]] && rb_body+=$'\n''command -v ufw >/dev/null && ufw --force delete allow from 172.16.0.0/12 to any port "$SITE_RB_PORT" proto tcp >/dev/null 2>&1 || true'
  [[ "$ufwreality" -eq 1 ]] && rb_body+=$'\n'"command -v ufw >/dev/null && ufw --force delete allow ${SITE_REALITY_PORT}/tcp >/dev/null 2>&1 || true"
  [[ -n "$ufwreality_removed" ]] && rb_body+=$'\n'"command -v ufw >/dev/null && ufw allow ${ufwreality_removed}/tcp comment 'gorecshit-reality' >/dev/null 2>&1 || true"
  if [[ "$nginx_installed" -eq 1 ]]; then
    rb_body+=$'\n''if ls /etc/nginx/conf.d/*.conf >/dev/null 2>&1; then nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null || true; else systemctl disable --now nginx >/dev/null 2>&1 || true; fi'
  else
    rb_body+=$'\n''nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null || true'
  fi
  _rb_append_block "gorecshit-site-restore" "$rb_body"

  # --- самопроверка ---
  local code
  code="$(_site_local_get / -o /dev/null -w '%{http_code}' 2>/dev/null || true)"
  if [[ "$code" == "200" ]]; then
    ok "Самопроверка: https://${SITE_DOMAIN} через ${SITE_LISTEN}:${SITE_PORT} → 200, сертификат валиден"
  else
    warn "Самопроверка: ${SITE_LISTEN}:${SITE_PORT} ответил «${code:-нет ответа}» — проверьте: nginx -t; journalctl -u nginx"
  fi
  SITE_STRICT_FAIL=0
  if ! _site_strict_tls_check; then
    SITE_STRICT_FAIL=1
    err "Строгая самопроверка не пройдена: REALITY отдаёт зондам этот локальный сайт, ему нужны TLS 1.3 и HTTP/2. Сайт установлен, но исправьте nginx и повторите: gorecshit --site-domain ${SITE_DOMAIN}; проверка: gorecshit --audit"
  fi
  if [[ "$SITE_MODE_ACTIVE" == "public" ]]; then
    ok "Сайт открыт: https://${SITE_DOMAIN}/"
  fi
  _site_print_panel_values
}

run_site_only() {
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then
    err "Нужен root для сайта-маскировки"
    exit 1
  fi
  DO_SITE=1
  SITE_STANDALONE=1
  preflight
  write_rollback_script
  if ! configure_site; then
    err "Сайт-маскировка не установлена — см. ошибку выше (при сбое nginx возвращается как был). Откат запуска: $(rollback_hint_cmd)"
    install_cli_command
    exit 1
  fi
  if [[ "${SITE_STRICT_FAIL:-0}" -eq 1 ]]; then
    err "Сайт-маскировка установлена, но строгая самопроверка TLS 1.3 / HTTP/2 не пройдена (см. выше)"
    exit 1
  fi
  install_cli_command
  ok "Откат сайта: $(rollback_hint_cmd)   (или ${BACKUP_DIR}/rollback.sh)"
}

_audit_site() {
  step "Сайт-маскировка (домен ноды + сертификат)"
  SITE_DOMAIN=""; SITE_MODE_ACTIVE=""
  if ! _site_load_state || [[ -z "$SITE_DOMAIN" ]]; then
    _audit_info "Не установлена. С ней REALITY отдаёт зондам ваш собственный сайт с настоящим сертификатом (self-steal):"
    _audit_info "gorecshit --site-domain node.example.ru   |   меню → 10"
    return 0
  fi
  if _site_replaced_by_xhttp; then
    _audit_info "Домен ${SITE_DOMAIN} переведён с сайта-маскировки REALITY на VLESS XHTTP через nginx (меню 13)."
    _audit_info "Локальный ${SITE_LISTEN:-127.0.0.1}:${SITE_PORT:-9443} больше не слушается; 443 держит nginx. JSON: gorecshit --xhttp-json --xhttp-domain ${SITE_DOMAIN}"
    return 0
  fi
  local d="$SITE_DOMAIN" live="/etc/letsencrypt/live/${SITE_DOMAIN}/fullchain.pem" end
  _audit_info "Домен: ${d}  режим: ${SITE_MODE_ACTIVE}  локально: ${SITE_LISTEN}:${SITE_PORT}$([[ "$SITE_PP" -eq 1 ]] && echo ' (proxy_protocol, xver=1)')"
  _audit_info "Шаблон: ${SITE_THEME:-?} ($(_site_theme_title "${SITE_THEME:-?}"))${SITE_BRAND:+ «${SITE_BRAND}»}${SITE_CITY:+, ${SITE_CITY}}  сид: ${SITE_SEED:-?}  · новый случайный: gorecshit --site-regen"

  # 1) сертификат
  if [[ ! -s "$live" ]]; then
    _audit_err "Нет сертификата ${live} — повторите: gorecshit --site-domain ${d}"
  else
    end="$(openssl x509 -enddate -noout -in "$live" 2>/dev/null | cut -d= -f2)"
    if ! openssl x509 -checkend 0 -noout -in "$live" >/dev/null 2>&1; then
      _audit_err "Сертификат ИСТЁК (${end}) — certbot renew --force-renewal; проверьте 80/tcp и DNS"
    elif ! openssl x509 -checkend $(( 14 * 86400 )) -noout -in "$live" >/dev/null 2>&1; then
      _audit_warn "Сертификат истекает < 14 дней (${end}) — автопродление не сработало? certbot renew --dry-run"
    else
      _audit_ok "Сертификат Let's Encrypt действует до ${end}"
    fi
  fi
  if systemctl is-enabled --quiet certbot.timer 2>/dev/null || [[ -f /etc/cron.d/certbot || -f /etc/cron.d/gorecshit-certbot ]]; then
    _audit_ok "Автопродление настроено (certbot.timer / cron)"
  else
    _audit_warn "Автопродление не найдено — systemctl enable --now certbot.timer"
  fi

  # 2) DNS
  local a pub="${AUDIT_PUB_IP:-}"
  a="$(_site_resolve A "$d" | paste -sd' ' -)"
  if [[ -z "$a" ]]; then
    _audit_err "${d} не резолвится (нет A-записи)"
  elif [[ -n "$pub" && " $a " == *" $pub "* ]]; then
    _audit_ok "DNS: ${d} → ${a}"
  else
    local ip cf=0
    for ip in $a; do _site_ip_is_cloudflare "$ip" && cf=1; done
    if [[ "$cf" -eq 1 ]]; then
      _audit_err "DNS: ${d} → ${a} — оранжевое облако Cloudflare; нужно «DNS only» (серое)"
    else
      _audit_warn "DNS: ${d} → ${a}, а IP ноды ${pub:-не определён}"
    fi
  fi

  # 3) сайт через локальный порт (так его видит REALITY)
  if [[ "$SITE_PP" -eq 1 ]] && ! curl --help all 2>/dev/null | grep -q -- '--haproxy-protocol'; then
    _audit_warn "curl без --haproxy-protocol — локальную проверку сайта с proxy_protocol пропускаем"
  else
    local tmp code hdr srv
    tmp="$(mktemp -d)"
    code="$(_site_local_get / -o "$tmp/index" -D "$tmp/hdr" -w '%{http_code}' 2>/dev/null || true)"
    if [[ "$code" != "200" ]]; then
      _audit_err "Сайт на ${SITE_LISTEN}:${SITE_PORT} ответил «${code:-нет ответа}» — REALITY-зонды увидят ошибку (nginx -t; systemctl status nginx)"
    else
      _audit_ok "Сайт отдаётся через ${SITE_LISTEN}:${SITE_PORT} (HTTPS 200, сертификат проверен curl)"
      srv="$(grep -i '^server:' "$tmp/hdr" | tr -d '\r' | cut -d' ' -f2-)"
      if [[ -n "$srv" && "$srv" != "nginx" ]]; then
        _audit_warn "Заголовок Server: ${srv} — версия видна (server_tokens off)"
      fi
      grep -qi '^strict-transport-security:' "$tmp/hdr" || _audit_warn "Нет HSTS-заголовка"
      # все страницы из sitemap + служебные
      local -a paths=(/ /robots.txt /sitemap.xml)
      local p n=0 bad=0 hits
      _site_local_get /sitemap.xml -o "$tmp/sitemap" 2>/dev/null || true
      while IFS= read -r p; do
        [[ -n "$p" ]] && paths+=("$p")
      done < <(grep -oE "<loc>https://${d//./\\.}(/[^<]*)</loc>" "$tmp/sitemap" 2>/dev/null | sed -E 's#<loc>https://[^/]+(/[^<]*)</loc>#\1#' | sort -u)
      paths+=("/$(od -An -N4 -tx4 /dev/urandom 2>/dev/null | tr -d ' ')-missing")
      for p in "${paths[@]}"; do
        n=$((n + 1))
        _site_local_get "$p" -o "$tmp/page" 2>/dev/null || true
        # сам домен ноды (и его базовый домен в e-mail/ссылках) не считаем — его выбирает владелец
        local dbase="${d#*.}"; [[ "$dbase" == *.* ]] || dbase="$d"
        hits="$(sed -E "s/${dbase//./\\.}//Ig" "$tmp/page" 2>/dev/null | LC_ALL=C grep -oiE "$SITE_FORBIDDEN_RE" 2>/dev/null | sort -u | paste -sd, - || true)"
        if [[ -n "$hits" ]]; then
          _audit_warn "Страница ${p}: найдены слова «${hits}» (текст/title/meta/комментарии) — уберите их с сайта"
          bad=1
        fi
      done
      if [[ "$bad" -eq 0 ]]; then
        _audit_ok "Проверено ${n} адресов (страницы из sitemap, robots, sitemap, 404): слов vpn/proxy/xray/reality/gorec/обход… нет"
      fi
    fi
    rm -rf "$tmp"
  fi

  # 3b) TLS 1.3 + HTTP/2 локального сайта (нужны REALITY)
  if [[ "$SITE_PP" -eq 1 ]] || _site_port_listening "$SITE_PORT"; then
    _site_strict_tls_check audit || true
  fi

  # 4) снаружи: порт REALITY (site.env SITE_REALITY_PORT, по умолчанию 443) с SNI домена должен отдавать НАШ сертификат
  local rp="${SITE_REALITY_PORT:-443}"
  [[ "$rp" =~ ^[0-9]+$ ]] || rp=443
  _audit_info "Порт REALITY для клиентов: ${rp} (из ${SITE_STATE_FILE}; сменить: меню 10 или --reality-port N)"
  if [[ -n "$pub" && -s "$live" ]] && command -v openssl >/dev/null 2>&1; then
    local ext loc
    ext="$(timeout 8 openssl s_client -connect "${pub}:${rp}" -servername "$d" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)"
    loc="$(openssl x509 -noout -fingerprint -sha256 -in "$live" 2>/dev/null | cut -d= -f2 || true)"
    if [[ -z "$ext" ]]; then
      _audit_warn "${pub}:${rp} с SNI ${d} не отдал сертификат — REALITY на ${rp} не настроен на этот домен?"
    elif [[ "$ext" == "$loc" ]]; then
      _audit_ok "Снаружи ${pub}:${rp} (SNI ${d}) отдаёт ваш сертификат — маскировка работает"
    else
      _audit_warn "Снаружи ${pub}:${rp} (SNI ${d}) отдаёт ЧУЖОЙ сертификат — в панели ещё старый target/dest"
    fi
  fi
  _audit_info "Сверьте в панели: inbound REALITY port = ${rp}, target/dest = ${SITE_LISTEN}:${SITE_PORT}, serverNames содержит ${d}, xver = $([[ "$SITE_PP" -eq 1 ]] && echo 1 || echo 0), SNI в Hosts = ${d}"
}

site_fix_443() {
  # v2.8.3: сайт public (nginx на 0.0.0.0:443) на хосте с remnanode → selfsteal.
  # $1=1 — явный --site-fix-443 (подробно; переводит даже без remnanode).
  # $1=0 — авто-хук (--fix-boot / после --update / любой запуск от root): только public + remnanode.
  local explicit="${1:-0}"
  if _site_replaced_by_xhttp; then
    [[ "$explicit" -eq 1 ]] && log "Сайт-маскировка REALITY для этого домена уже переведена в XHTTP (меню 13) — 443 держит nginx, --site-fix-443 не нужен"
    return 0
  fi
  if [[ ! -f "$SITE_STATE_FILE" && ! -f "$SITE_NGINX_CONF" ]]; then
    [[ "$explicit" -eq 1 ]] && log "Сайт-маскировка не установлена — освобождать 443 не нужно"
    return 0
  fi
  local SITE_DOMAIN="" SITE_MODE_ACTIVE="" SITE_ROOT="" SITE_PORT="$SITE_PORT" SITE_LISTEN="$SITE_LISTEN" \
        SITE_PP="$SITE_PP" SITE_DEFAULT80=0 SITE_NET_HOST=2 SITE_EMAIL="$SITE_EMAIL" \
        SITE_THEME="$SITE_THEME" SITE_PREV_THEME="$SITE_PREV_THEME" SITE_SEED="$SITE_SEED" \
        SITE_CLOSE80="$SITE_CLOSE80" SITE_BRAND="$SITE_BRAND" SITE_CITY="$SITE_CITY"
  _site_load_state || true
  local conf443=0 rn=0
  _site_conf_has_public443 && conf443=1
  if [[ "$SITE_MODE_ACTIVE" != "public" && "$conf443" -eq 0 ]]; then
    [[ "$explicit" -eq 1 ]] && ok "Сайт уже в режиме selfsteal: nginx не слушает 443 (сайт на ${SITE_LISTEN}:${SITE_PORT})"
    return 0
  fi
  _site_remnanode_present && rn=1
  if [[ "$rn" -eq 0 && "$explicit" -eq 0 ]]; then
    return 0
  fi
  step "Сайт-маскировка: освобождаем 443 для Xray (public → selfsteal)"
  [[ "$rn" -eq 0 ]] && warn "remnanode на хосте не найден — перевожу в selfsteal по явному --site-fix-443"
  if [[ -z "$SITE_DOMAIN" && -f "$SITE_NGINX_CONF" ]]; then
    SITE_DOMAIN="$(sed -n 's/^[[:space:]]*server_name[[:space:]]\+\([^ ;_][^ ;]*\).*/\1/p' "$SITE_NGINX_CONF" | head -1)"
  fi
  if [[ -z "$SITE_DOMAIN" ]]; then
    err "Не удалось определить домен сайта (${SITE_STATE_FILE}) — запустите меню 10 / gorecshit --site-domain <домен>"
    return 1
  fi
  [[ -n "$SITE_ROOT" ]] || SITE_ROOT="/var/www/${SITE_DOMAIN}"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b backup %s → %s/site-fix-443-%s/; nginx conf без listen 443 (только %s:%s + 80); nginx -t; reload; %s: SITE_MODE_ACTIVE=selfsteal\n' \
      "${C_YEL}" "${C_RESET}" "$SITE_NGINX_CONF" "$SITE_FIX_BACKUP_ROOT" "$TS" "$SITE_LISTEN" "$SITE_PORT" "$SITE_STATE_FILE"
    return 0
  fi
  if [[ "$(id -u)" -ne 0 ]]; then err "Нужен root: sudo gorecshit --site-fix-443"; return 1; fi
  local bdir="${SITE_FIX_BACKUP_ROOT}/site-fix-443-${TS}"
  mkdir -p "$bdir"
  [[ -f "$SITE_NGINX_CONF" ]] && cp -a "$SITE_NGINX_CONF" "$bdir/"
  [[ -f "$SITE_STATE_FILE" ]] && cp -a "$SITE_STATE_FILE" "$bdir/"
  local bconf
  bconf="${bdir}/$(basename "$SITE_NGINX_CONF")"
  _site_remnanode_net_host && SITE_NET_HOST=0 || SITE_NET_HOST=$?
  SITE_MODE_ACTIVE="selfsteal"
  if [[ -f "$SITE_NGINX_CONF" ]]; then
    grep -qE 'listen[^;]*\b80\b[^;]*default_server' "$SITE_NGINX_CONF" && SITE_DEFAULT80=1
    _site_write_nginx_conf full
    if ! nginx -t >/dev/null 2>&1; then
      err "nginx -t не прошёл с новым конфигом — возвращаю прежний (${bconf}):"
      nginx -t 2>&1 | tail -5 >&2
      cp -a "$bconf" "$SITE_NGINX_CONF"
      nginx -t >/dev/null 2>&1 && { systemctl reload nginx 2>/dev/null || true; }
      return 1
    fi
    if ! systemctl reload nginx 2>/dev/null && ! systemctl restart nginx 2>/dev/null; then
      err "nginx не перезагрузился — возвращаю прежний конфиг (${bconf})"
      cp -a "$bconf" "$SITE_NGINX_CONF"
      nginx -t >/dev/null 2>&1 && { systemctl restart nginx 2>/dev/null || true; }
      return 1
    fi
  fi
  if [[ -f "$SITE_STATE_FILE" ]]; then
    if grep -q '^SITE_MODE_ACTIVE=' "$SITE_STATE_FILE"; then
      sed -i 's/^SITE_MODE_ACTIVE=.*/SITE_MODE_ACTIVE=selfsteal/' "$SITE_STATE_FILE"
    else
      echo "SITE_MODE_ACTIVE=selfsteal" >>"$SITE_STATE_FILE"
    fi
    if grep -q '^SITE_VERSION=' "$SITE_STATE_FILE"; then
      sed -i "s/^SITE_VERSION=.*/SITE_VERSION=${VERSION}/" "$SITE_STATE_FILE"
    fi
  fi
  ok "nginx ушёл с 443: сайт ${SITE_DOMAIN} теперь только на ${SITE_LISTEN}:${SITE_PORT} (+80). Бэкап: ${bdir}"
  local o
  o="$(_site_port_owner 443)"
  if [[ -n "$o" ]] && ! _site_xray_proc "$o"; then
    warn "443 всё ещё слушает «${o}» — это не наш конфиг: grep -Rn 'listen.*443' /etc/nginx /etc/caddy 2>/dev/null"
  fi
  echo "  Если Xray уже упал с «address already in use» — перезапустите ноду: в панели Nodes → Restart"
  echo "  (или: cd /opt/remnanode && docker compose restart). Правило UFW для 443 оставлено — оно нужно Xray."
  _site_print_panel_values
}

_audit_site_port443() {
  step "Порт 443: Xray против сайта / веб-сервера"
  if ! _site_remnanode_present; then
    _audit_info "remnanode на хосте не найден — проверку конфликта 443 с Xray пропускаем"
    return 0
  fi
  local fix="sudo gorecshit --site-fix-443" bad=0 line addr proc p o have443=0
  # 1) кто слушает публичный 443
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    addr="$(ss_local_addr "$line")"
    ss_is_loopback_addr "$addr" && continue
    have443=1
    proc="$(sed -n 's/.*users:(("\([^"]*\).*/\1/p' <<<"$line" | head -1 || true)"
    [[ -z "$proc" ]] && continue
    _site_xray_proc "$proc" && continue
    if [[ "$proc" == nginx* ]] && ! _site_conf_has_public443 && _xh_conf_is_ours_443; then
      _audit_ok "443 (${addr}) держит nginx режима XHTTP (меню 13) — так и задумано: Xray на 127.0.0.1, без REALITY на 443"
      continue
    fi
    if [[ "$proc" == nginx* ]] && _site_conf_has_public443; then
      _audit_err "443 (${addr}) слушает nginx сайта-маскировки (режим public) — профиль ноды с 443 не запустится («address already in use»). Исправить: ${fix}"
    else
      _audit_err "443 (${addr}) слушает «${proc}», а не Xray — профиль ноды с 443 не запустится. Перенесите веб-сервер на 127.0.0.1:9443$(_site_conf_has_public443 && echo "; сайт gorecshit: ${fix}")"
    fi
    bad=1
  done < <(ss -Hltnp '( sport = :443 )' 2>/dev/null || true)
  # 2) порты из профиля (inbounds) держит кто-то кроме Xray
  for p in "${DETECTED_CLIENT_PORTS[@]:-}"; do
    [[ "$p" =~ ^[0-9]+$ ]] || continue
    o="$(_site_port_owner "$p")"
    if [[ -n "$o" ]] && ! _site_xray_proc "$o"; then
      [[ "$p" == 443 && "$bad" -eq 1 ]] && continue
      _audit_err "Профиль ноды использует ${p}/tcp, но его держит «${o}» — Xray не поднимет этот inbound$([[ "$o" == nginx* ]] && _site_conf_has_public443 && echo ". Исправить: ${fix}")"
      bad=1
    elif [[ "$p" == 443 && -z "$o" && "$have443" -eq 0 ]]; then
      _audit_warn "В профиле ноды есть 443, но 443 никто не слушает — Xray не стартовал? docker logs remnanode 2>&1 | grep -i 'address already in use'"
    fi
  done
  # 3) сайт в режиме public на ноде
  local st_mode="" st_rp=""
  [[ -f "$SITE_STATE_FILE" ]] && st_mode="$(sed -n 's/^SITE_MODE_ACTIVE=//p' "$SITE_STATE_FILE" | head -1)"
  [[ -f "$SITE_STATE_FILE" ]] && st_rp="$(sed -n 's/^SITE_REALITY_PORT=//p' "$SITE_STATE_FILE" | head -1)"
  [[ "$st_rp" =~ ^[0-9]+$ ]] || st_rp=443
  if [[ "$st_mode" == "public" ]] || _site_conf_has_public443; then
    if [[ "$st_rp" != 443 ]] && ! _audit_in_list 443 "${DETECTED_CLIENT_PORTS[@]:-}"; then
      _audit_info "Сайт-маскировка в режиме public (nginx на 443); порт REALITY по ${SITE_STATE_FILE} — ${st_rp}, nginx на 443 с ним не конфликтует"
    else
      _audit_warn "Сайт-маскировка в режиме public на ноде: nginx займёт 443, как только он освободится, и Xray-профиль на 443 сломается. Исправить: ${fix}"
      bad=1
    fi
  fi
  [[ "$bad" -eq 0 ]] && _audit_ok "443 не занят сторонним веб-сервером; сайт (если есть) только на локальном порту для REALITY"
  return 0
}

ufw_remove_public_node_port() {
  # Delete "NODE_PORT ALLOW Anywhere" (v4/v6) — only for a family where no non-panel
  # established peer exists on NODE_PORT (never cut the panel↔node link).
  command -v ufw >/dev/null 2>&1 || return 0
  local np="$NODE_PORT"
  is_port "$np" || return 0
  local peers v4_other=0 v6_other=0 pa
  peers="$(ss -Htn state established "( sport = :${np} )" 2>/dev/null | awk '{print $4}' || true)"
  while IFS= read -r pa; do
    [[ -n "$pa" ]] || continue
    pa="${pa%:*}"; pa="${pa#[}"; pa="${pa%]}"; pa="${pa#::ffff:}"
    if [[ "$pa" == *:* ]]; then v6_other=1
    elif [[ "$pa" != "$PANEL_IP" ]]; then v4_other=1
    fi
  done <<<"$peers"
  local -a del=()
  local line num is6
  while IFS= read -r line; do
    [[ "$line" =~ ^\[\ *([0-9]+)\]\ +${np}(/tcp)?(\ \(v6\))?\ +ALLOW(\ IN)?\ +Anywhere ]] || continue
    num="${BASH_REMATCH[1]}"
    is6=0; [[ -n "${BASH_REMATCH[3]}" ]] && is6=1
    if [[ "$is6" -eq 1 && "$v6_other" -eq 1 ]]; then
      warn "NODE_PORT ${np} открыт всем по IPv6, но есть живое IPv6-соединение к нему — правило оставлено (панель по IPv6?)"
      continue
    fi
    if [[ "$is6" -eq 0 && "$v4_other" -eq 1 ]]; then
      warn "NODE_PORT ${np} открыт всем по IPv4 и есть соединение не с IP панели — правило оставлено, проверьте вручную"
      continue
    fi
    del+=("$num")
  done < <(ufw status numbered 2>/dev/null || true)
  [[ ${#del[@]} -gt 0 ]] || return 0
  backup_file /etc/ufw/user.rules
  backup_file /etc/ufw/user6.rules
  local n
  for n in $(printf '%s\n' "${del[@]}" | sort -rn); do
    ufw --force delete "$n" >/dev/null 2>&1 || true
  done
  ok "Удалены публичные ALLOW для NODE_PORT ${np} (${#del[@]} шт.) — остался доступ только с панели ${PANEL_IP}"
}

# ======================================================================================
# v2.9.0 — защита от обнаружения ноды: аудит SNI/Reality, TSPU-зонды, отпечатки, CDN-цепочка,
# --find-sni, обновление сайта, профиль «обычный сайт», помощники транспортов, самопроверка.
# Всё, что меняет поведение живой ноды, — только по флагу/пункту меню (opt-in).
# ======================================================================================

# Крупные зарубежные бренды: их SNI на IP хостера = расхождение «имя ≠ сеть» (ТСПУ с 02.2026)
GS_BRAND_SNI_RE='(^|\.)(google|gstatic|googleapis|googlevideo|googleusercontent|gvt1|youtube|ytimg|microsoft|microsoftonline|msftconnecttest|windows|windowsupdate|office|office365|live|bing|msn|azure|azureedge|apple|icloud|mzstatic|cdn-apple|itunes|amazon|amazonaws|cloudfront|cloudflare|cloudflare-dns|facebook|fbcdn|instagram|whatsapp|meta|yahoo|yimg|akamai|akamaized|akamaihd|github|githubusercontent|discord|discordapp|telegram|samsung|nvidia|intel|adobe|oracle|speedtest|tesla|spotify|netflix|twitch|zoom|dropbox|mozilla|firefox|wikipedia|wikimedia|cisco|ibm|hp|dell|lenovo|asus|xiaomi|huawei|tiktok|tiktokcdn|bytedance|steampowered|steamcommunity|epicgames|playstation|xbox|nintendo|booking|airbnb|paypal|visa|mastercard|vercel|fastly|jsdelivr|unpkg|digicert|letsencrypt|sectigo)\.[a-z.]+$'
# «Белые» российские домены: работают как SNI только на РФ-входе в разрешённой сети
GS_RU_WHITE_SNI_RE='(^|\.)(x5\.ru|max\.ru|vk\.com|vk\.ru|vkvideo\.ru|vk-portal\.net|userapi\.com|mail\.ru|ok\.ru|yandex\.[a-z]+|ya\.ru|yastatic\.net|yandex\.net|dzen\.ru|kinopoisk\.ru|gosuslugi\.ru|sberbank\.ru|sber\.ru|sberdevices\.ru|ozon\.ru|ozone\.ru|wildberries\.ru|wb\.ru|wbstatic\.net|avito\.ru|avito\.st|2gis\.ru|2gis\.com|mts\.ru|megafon\.ru|beeline\.ru|tele2\.ru|t2\.ru|rt\.ru|rostelecom\.ru|rutube\.ru|tbank\.ru|tinkoff\.ru|alfabank\.ru|vtb\.ru|mos\.ru|nalog\.ru|hh\.ru|kaspersky\.ru|1c\.ru)$'
GS_SUSPECT_PATH_RE='vpn|vless|vmess|xray|v2ray|reality|xhttp|proxy|tunnel|trojan|remna|marzban|hysteria|example|gorec|obhod'
GS_STATE_DIR="/var/lib/gorecshit"
GS_REGISTRY_FILE="/var/lib/gorecshit/node.env"
GS_SELFCHECK_ENV="/etc/gorecshit/selfcheck.env"
AUDIT_PUB_CC=""
AUDIT_REG_SNI=""
AUDIT_REG_DEST=""
AUDIT_REG_PORTS=""
AUDIT_IB_PORTS=""
AUDIT_FP_ADVICE_SHOWN=0
AUDIT_SELFSTEAL_FIX_SHOWN=0
AUDIT_SNI_BAD=0

_gs_host_of() {
  # "https://Host:443/path" → host (lowercase, без порта)
  local s="${1,,}"
  s="${s#*://}"; s="${s%%/*}"
  if [[ "$s" == \[*\]* ]]; then s="${s#[}"; s="${s%%]*}"; else s="${s%%:*}"; fi
  printf '%s' "$s"
}

_gs_is_private_ip() {
  local ip="$1"
  [[ "$ip" =~ ^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|0\.0\.0\.0$) ]] && return 0
  [[ "$ip" == "::1" || "$ip" == "localhost" ]] && return 0
  return 1
}

_gs_same24() {
  # _gs_same24 IP1 IP2 → rc 0, если в одной /24
  [[ -n "$1" && -n "$2" ]] || return 1
  [[ "${1%.*}" == "${2%.*}" ]]
}

_audit_node_country() {
  # AUDIT_PUB_CC — страна IP ноды (best-effort, без ключей)
  local ip="${1:-${AUDIT_PUB_IP:-}}" cc=""
  [[ -n "$ip" ]] || return 0
  cc="$(curl -fsS --connect-timeout 4 --max-time 6 -A 'gorecshit-audit' "https://ipinfo.io/${ip}/country" 2>/dev/null | tr -dc 'A-Za-z' | head -c 2 || true)"
  if [[ ! "$cc" =~ ^[A-Za-z]{2}$ ]]; then
    cc="$(curl -fsS --connect-timeout 4 --max-time 6 "http://ip-api.com/line/${ip}?fields=countryCode" 2>/dev/null | tr -dc 'A-Za-z' | head -c 2 || true)"
  fi
  [[ "$cc" =~ ^[A-Za-z]{2}$ ]] && AUDIT_PUB_CC="${cc^^}"
  return 0
}

_audit_sni_classify() {
  # _audit_sni_classify HOST → own|local|ip|brand|ruwhite|words|match|near|foreign|nodns
  local h
  case "$1" in /*|@*|unix:*) echo local; return 0 ;; esac
  h="$(_gs_host_of "$1")"
  [[ -n "$h" && "$h" != "-" ]] || { echo nodns; return 0; }
  if [[ "$h" == "localhost" || "$h" =~ ^[0-9.]+$ || "$h" == *:* || "$h" == /* || "$h" == @* ]]; then
    if [[ "$h" == "localhost" || "$h" == /* || "$h" == @* ]] || _gs_is_private_ip "$h"; then echo local; else echo ip; fi
    return 0
  fi
  if _audit_is_own_site "$h"; then echo own; return 0; fi
  if LC_ALL=C grep -qiE "$GS_BRAND_SNI_RE" <<<"$h"; then echo brand; return 0; fi
  if LC_ALL=C grep -qiE "$GS_RU_WHITE_SNI_RE" <<<"$h"; then echo ruwhite; return 0; fi
  if LC_ALL=C grep -qiE "${SITE_DOMAIN_FORBIDDEN_RE}" <<<"$h"; then echo words; return 0; fi
  local a pub="${AUDIT_PUB_IP:-}" ip near=0
  a="$(_site_resolve A "$h" 2>/dev/null | paste -sd' ' - || true)"
  [[ -n "$a" ]] || { echo nodns; return 0; }
  if [[ -n "$pub" && " $a " == *" $pub "* ]]; then echo match; return 0; fi
  for ip in $a; do _gs_same24 "$ip" "$pub" && near=1; done
  if [[ "$near" -eq 1 ]]; then echo near; else echo foreign; fi
}

_audit_print_selfsteal_fix() {
  [[ "$AUDIT_SELFSTEAL_FIX_SHOWN" -eq 0 ]] || return 0
  AUDIT_SELFSTEAL_FIX_SHOWN=1
  local d="" l="127.0.0.1" p="9443"
  if [[ -f "$SITE_STATE_FILE" ]]; then
    d="$(sed -n 's/^SITE_DOMAIN=//p' "$SITE_STATE_FILE" | head -1)"
    l="$(sed -n 's/^SITE_LISTEN=//p' "$SITE_STATE_FILE" | head -1)"; l="${l:-127.0.0.1}"
    p="$(sed -n 's/^SITE_PORT=//p' "$SITE_STATE_FILE" | head -1)"; p="${p:-9443}"
  fi
  echo
  printf '  %b🔧 Как исправить (self-steal на свой домен):%b\n' "${C_BOLD}" "${C_RESET}"
  if [[ -z "$d" ]]; then
    echo "     1) Купите нейтральный домен (без vpn/proxy в имени), A-запись поддомена → IP ноды, «DNS only»."
    echo "     2) На ноде: sudo gorecshit --site-domain www.<ваш-домен>   (меню → 10)"
    echo "     3) В панели (профиль ноды → REALITY): \"target\": \"${l}:${p}\", \"serverNames\": [\"www.<ваш-домен>\"]"
  else
    echo "     Сайт уже есть: ${d}. В панели (профиль ноды → REALITY):"
    echo "       \"target\": \"${l}:${p}\",  \"serverNames\": [\"${d}\"],  Hosts → SNI = ${d}"
  fi
  echo "     privateKey/shortIds не меняются. Нет своего домена — сосед по /24: sudo gorecshit --find-sni"
}

_audit_reality_sni_report() {
  # _audit_reality_sni_report DEST SNI_CSV — вердикт по target/serverNames (v2.9.0)
  local dest="$1" sni_csv="$2" dk sk s n=0 any_bad=0 any_good=0 a
  [[ "$dest" == "-" ]] && dest=""
  [[ "$sni_csv" == "-" ]] && sni_csv=""
  [[ -n "$dest" && ";${AUDIT_REG_DEST};" != *";${dest};"* ]] && AUDIT_REG_DEST="${AUDIT_REG_DEST:+${AUDIT_REG_DEST};}${dest}"
  [[ -n "$sni_csv" && ";${AUDIT_REG_SNI};" != *";${sni_csv};"* ]] && AUDIT_REG_SNI="${AUDIT_REG_SNI:+${AUDIT_REG_SNI};}${sni_csv}"
  if [[ -n "$dest" ]]; then
    dk="$(_audit_sni_classify "$dest")"
    case "$dk" in
      local|own) _audit_ok "target ${dest} — локальный сайт (self-steal): зонд без ключа видит сайт этого же сервера" ;;
      match) _audit_ok "target ${dest} указывает на этот же IP" ;;
      brand) _audit_err "target ${dest} — чужой крупный сайт. Зонд ТСПУ получит сертификат $(_gs_host_of "$dest") с IP хостера — это и есть признак ноды"; any_bad=1 ;;
      ruwhite)
        if [[ "${AUDIT_PUB_CC:-}" == "RU" ]]; then
          _audit_info "target ${dest} — российский сервис на российском IP (схема входа для белых списков)"
        else
          _audit_warn "target ${dest} — российский сервис: на зарубежном IP это расхождение «имя ≠ сеть»"; any_bad=1
        fi ;;
      near) _audit_ok "target ${dest} — сосед по /24 (тот же ДЦ)" ;;
      ip) _audit_warn "target ${dest} — внешний IP: убедитесь, что это ваш сайт" ;;
      nodns) _audit_warn "target ${dest} не резолвится" ;;
      *) _audit_warn "target ${dest} — чужой сайт в другой сети (расхождение имени и IP ноды)"; any_bad=1 ;;
    esac
  fi
  local -a sarr=()
  IFS=',' read -r -a sarr <<<"$sni_csv"
  for s in "${sarr[@]}"; do
    s="$(_gs_host_of "$s")"
    [[ -n "$s" ]] || continue
    n=$((n + 1))
    [[ "$n" -le 6 ]] || break
    sk="$(_audit_sni_classify "$s")"
    case "$sk" in
      own) _audit_ok "SNI ${s} — ваш сайт-маскировка на этом IP (self-steal): имя, DNS и сертификат совпадают"; any_good=1 ;;
      match) _audit_ok "SNI ${s} → этот IP (свой домен)"; any_good=1 ;;
      near) _audit_ok "SNI ${s} — сосед по /24 (тот же ДЦ/ASN) — допустимо, свой домен надёжнее"; any_good=1 ;;
      brand)
        _audit_err "SNI ${s} — чужой крупный бренд на IP хостера. С 02.2026 ТСПУ сверяют SNI с сетью сервера и блокируют IP, затем подсеть"
        any_bad=1 ;;
      ruwhite)
        if [[ "${AUDIT_PUB_CC:-}" == "RU" ]]; then
          _audit_info "SNI ${s} — «белый» российский домен на российском IP: схема входа для белых списков; живёт, пока IP в разрешённой сети"
        else
          _audit_err "SNI ${s} — российский сервис на зарубежном IP (${AUDIT_PUB_CC:-?}). Такой SNI имеет смысл только на РФ-входе (relay в разрешённой сети), здесь это расхождение"
          any_bad=1
        fi ;;
      words) _audit_err "SNI ${s} содержит vpn/proxy/… — DPI видит имя открытым текстом"; any_bad=1 ;;
      nodns) _audit_warn "SNI ${s} не резолвится в DNS — DPI видит имя, которого нет"; any_bad=1 ;;
      local|ip) _audit_warn "SNI ${s} — IP/локальное имя вместо домена" ; any_bad=1 ;;
      *)
        a="$(_site_resolve A "$s" 2>/dev/null | head -2 | paste -sd' ' - || true)"
        _audit_warn "SNI ${s} → ${a:-?}, а нода ${AUDIT_PUB_IP:-?}: чужой сайт в другой сети — расхождение «имя ≠ IP»"
        any_bad=1 ;;
    esac
  done
  if [[ "$n" -gt 1 ]]; then
    _audit_info "В serverNames ${n} имён — на время перехода нормально, потом оставьте одно своё"
  fi
  if [[ "$any_bad" -eq 1 ]]; then
    AUDIT_SNI_BAD=1
    _audit_print_selfsteal_fix
  elif [[ "$any_good" -eq 1 ]]; then
    :
  fi
  return 0
}

_audit_reality_extra_fields() {
  # _audit_reality_extra_fields SID_COUNT MAXTD LFU LFD XVER NET PATH DEST
  local sidc="$1" maxtd="$2" lfu="$3" lfd="$4" xver="$5" net="$6" path="$7" dest="$8" dk=""
  [[ "$sidc" =~ ^[0-9]+$ ]] || sidc=0
  if [[ "$sidc" -eq 1 ]]; then
    _audit_info "shortIds: 1 — можно 3–5 разных (у разных хостов) — сложнее перебирать"
  elif [[ "$sidc" -gt 1 ]]; then
    _audit_ok "shortIds: ${sidc}"
  fi
  if [[ -z "$maxtd" || "$maxtd" == "0" || "$maxtd" == "-" ]]; then
    _audit_info "maxTimeDiff не задан (0) — старый перехваченный ClientHello не отсекается по времени; можно 60000–90000 (мс) в профиле"
  else
    _audit_ok "maxTimeDiff=${maxtd}"
  fi
  [[ -n "$dest" && "$dest" != "-" ]] && dk="$(_audit_sni_classify "$dest")"
  if [[ "$lfu" == "yes" || "$lfd" == "yes" ]]; then
    _audit_ok "limitFallbackUpload/Download заданы — нода не служит бесплатным проксированием к target"
  elif [[ -n "$dk" && "$dk" != "local" && "$dk" != "own" ]]; then
    _audit_warn "Нет limitFallbackUpload/Download при внешнем target — сканеры могут гонять трафик к ${dest} через ноду (порт-форвард, жалобы). С self-steal не нужно"
  fi
  if [[ "$xver" =~ ^[12]$ ]]; then
    _audit_info "xver=${xver} — target должен ждать PROXY protocol (gorecshit --site-proxy-protocol)"
  fi
  if [[ "$net" == "xhttp" || "$net" == "splithttp" ]]; then
    if [[ -n "$path" && "$path" != "-" ]] && LC_ALL=C grep -qiE "$GS_SUSPECT_PATH_RE" <<<"$path"; then
      _audit_warn "xhttp path «${path}» содержит говорящие слова — переименуйте в нейтральный (например /api/v2/$(od -An -N3 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')) и в inbound, и в Hosts"
    elif [[ -n "$path" && "$path" != "-" ]]; then
      _audit_ok "xhttp path «${path}» нейтральный"
    fi
  fi
  return 0
}

_audit_client_fp_advice() {
  [[ "$AUDIT_FP_ADVICE_SHOWN" -eq 0 ]] || return 0
  AUDIT_FP_ADVICE_SHOWN=1
  echo
  printf '  %b👤 Клиентская часть (панель → Hosts; сервер это не видит):%b\n' "${C_BOLD}" "${C_RESET}"
  echo "     • fingerprint: chrome или firefox (не random/randomized/ios/360/qq — редкие отпечатки выделяются)"
  echo "     • SNI = домен из serverNames этой ноды; spiderX — обычный путь сайта (например /blog/)"
  echo "     • Если у провайдера рвёт Vision на 443 (политика TLS-сессий): запасной хост без flow + mux,"
  echo "       или xhttp (sudo gorecshit --helper-xhttp), или Hysteria2 по UDP (sudo gorecshit --helper-hy2)"
  echo "     • Белые списки/блок IP сервер не обойдёт: нужен РФ-вход (relay) или CDN"
}

_audit_cert_names_report() {
  # _audit_cert_names_report PEMFILE LABEL — сколько имён в сертификате
  local f="$1" label="$2" sans n
  [[ -s "$f" ]] || return 0
  sans="$(openssl x509 -noout -ext subjectAltName -in "$f" 2>/dev/null | grep -oE 'DNS:[^, ]+' | sed 's/DNS://' | paste -sd' ' - || true)"
  [[ -n "$sans" ]] || sans="$(openssl x509 -noout -text -in "$f" 2>/dev/null | grep -oE 'DNS:[^, ]+' | sed 's/DNS://' | paste -sd' ' - || true)"
  n="$(wc -w <<<"$sans" | tr -d ' ')"
  if [[ "${n:-0}" -le 2 ]]; then
    _audit_ok "${label}: в сертификате ${n} имя(ён): ${sans}"
  else
    _audit_warn "${label}: в сертификате ${n} имён (${sans}) — лишние/старые имена выдают историю сервера; выпустите сертификат только на текущее имя"
  fi
  if LC_ALL=C grep -qiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"$sans"; then
    _audit_err "${label}: в сертификате есть имена со словами vpn/proxy/… — они видны любому зонду и в CT-логах (crt.sh)"
  fi
}

_audit_tspu_probe() {
  # Набор зондов «как ТСПУ» на публичный IP:443 — ответ должен быть ВАШИМ сайтом во всех случаях
  step "Зонды «как ТСПУ» на ${AUDIT_PUB_IP:-?}:443 (read-only)"
  local pub="${AUDIT_PUB_IP:-}"
  SITE_DOMAIN=""
  _site_load_state >/dev/null 2>&1 || true
  local d="${SITE_DOMAIN:-}" live=""
  if [[ -z "$pub" ]] || ! command -v openssl >/dev/null 2>&1; then
    _audit_info "Нет публичного IP/openssl — пропуск"
    return 0
  fi
  if ! ss -Hltn '( sport = :443 )' 2>/dev/null | grep -q .; then
    _audit_info "На 443 никто не слушает — пропуск"
    return 0
  fi
  [[ -n "$d" ]] && live="/etc/letsencrypt/live/${d}/fullchain.pem"
  local ref="" ref_label=""
  if [[ -n "$live" && -s "$live" ]]; then
    ref="$(openssl x509 -noout -fingerprint -sha256 -in "$live" 2>/dev/null | cut -d= -f2 | tr -d ':' | cut -c1-16 || true)"
    ref_label="сертификат вашего сайта ${d}"
    _audit_cert_names_report "$live" "Сайт ${d}"
  elif [[ -n "$d" ]]; then
    _audit_info "Сертификат сайта ${d} не найден — сравниваем зонды между собой (эталон: первый ответ)"
  else
    _audit_info "Сайта-маскировки нет — сравниваем зонды между собой (эталон: первый ответ)"
  fi
  local rnd
  rnd="www.$(od -An -N5 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n').com"
  local -a labels=() res=()
  local r
  if [[ -n "$d" ]]; then labels+=("SNI = ${d}"); res+=("$(_audit_tls_fp "$pub" 443 "$d")"); fi
  labels+=("без SNI"); res+=("$(_audit_tls_fp "$pub" 443 "")")
  labels+=("случайный SNI ${rnd}"); res+=("$(_audit_tls_fp "$pub" 443 "$rnd")")
  labels+=("чужой SNI www.google.com"); res+=("$(_audit_tls_fp "$pub" 443 "www.google.com")")
  labels+=("только TLS 1.2"); res+=("$(_audit_tls_fp "$pub" 443 "${d:-$rnd}" -tls1_2)")
  local i fp first="" same=0 diff=0 inconcl=0
  for i in "${!labels[@]}"; do
    r="${res[i]}"
    if [[ "$r" == OK\|* ]]; then
      fp="$(cut -d'|' -f2 <<<"$r")"
      [[ -z "$first" ]] && first="$fp"
      local want_fp="${ref:-$first}"
      if [[ "$fp" == "$want_fp" ]]; then
        same=$((same + 1))
        _audit_ok "${labels[i]}: тот же сертификат (${fp}) · ALPN $(cut -d'|' -f5 <<<"$r") · $(cut -d'|' -f6 <<<"$r")"
      else
        diff=$((diff + 1))
        _audit_warn "${labels[i]}: ДРУГОЙ сертификат (${fp}, $(cut -d'|' -f3 <<<"$r" | cut -c1-60)) — зонд видит не ${ref_label:-тот же сайт}"
      fi
    else
      case "${r#ERR|}" in
        timeout) inconcl=$((inconcl + 1)); _audit_info "${labels[i]}: таймаут (hairpin на свой IP у части хостеров не работает — не вывод)" ;;
        *) diff=$((diff + 1)); _audit_warn "${labels[i]}: ошибка «${r#ERR|}» — у обычного сайта handshake проходит" ;;
      esac
    fi
  done
  # HTTP без TLS на 443
  local h
  h="$(_audit_http_status "http://${pub}:443/")"
  case "$h" in
    ERR\ timeout) _audit_info "HTTP без TLS на :443 — таймаут (не вывод)" ;;
    ERR*) _audit_warn "HTTP без TLS на :443 → ${h} — nginx на этот случай отвечает 400/301; обрыв выделяется" ;;
    *) _audit_ok "HTTP без TLS на :443 → ${h} (как у обычного nginx)" ;;
  esac
  # >16 КБ через тот же путь (реальный размер ответа)
  if [[ -n "$d" ]]; then
    local big="" sz got
    big="$(_gs_site_big_asset 2>/dev/null || true)"
    if [[ -n "$big" ]]; then
      sz="$(stat -c %s "${SITE_ROOT}${big}" 2>/dev/null || echo 0)"
      got="$(curl -sk --compressed --connect-timeout 5 --max-time 15 --resolve "${d}:443:${pub}" -o /dev/null -w '%{size_download}' "https://${d}${big}" 2>/dev/null || true)"
      if [[ "${got:-0}" -gt 16384 ]]; then
        _audit_ok "Ответ > 16 КБ (${big}, ${got} байт) отдаётся через 443 целиком (с самой ноды; из РФ — gorecshit --dpi-check)"
      else
        _audit_info "Большой файл ${big} (${sz} байт) через 443 с ноды: получено ${got:-0} байт (hairpin/таймаут — не вывод)"
      fi
    else
      _audit_info "На сайте нет файла > 64 КБ (нужен для теста заморозки 16 КБ) — обновите сайт: sudo gorecshit --site-refresh"
    fi
  fi
  if [[ "$diff" -eq 0 && "$same" -gt 0 ]]; then
    _audit_ok "Итог: ${same} зонд(ов) получили один и тот же ответ — по активному зондированию нода неотличима от сайта"
  elif [[ "$diff" -gt 0 ]]; then
    _audit_warn "Итог: ${diff} зонд(ов) увидели другое — это признак для ТСПУ. Self-steal (меню 10) + target на свой сайт"
  fi
  return 0
}

_audit_fp_deviation() {
  step "Отпечаток TCP/IP (отклонения от обычного Linux-сервера)"
  local v
  v="$(sysctl -n net.ipv4.ip_default_ttl 2>/dev/null || echo 64)"
  if [[ "$v" == "64" ]]; then _audit_ok "TTL=64 (обычный Linux)"; else _audit_warn "TTL=${v} — у Linux 64; нестандартный TTL выделяет сервер (sysctl net.ipv4.ip_default_ttl=64)"; fi
  v="$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || echo 1)"
  if [[ "$v" == "0" ]]; then
    _audit_warn "tcp_timestamps=0 — почти все Linux-серверы шлют timestamps; отключение само по себе выделяет (JA4T)"
    if [[ -f /etc/sysctl.d/99-gorecshit-tcp-timestamps.conf ]]; then
      _audit_info "Это поставил старый флаг --tcp-timestamps-off. Вернуть: sudo gorecshit --stealth (меню 9 предложит)"
    fi
  else
    _audit_ok "tcp_timestamps=${v}"
  fi
  v="$(sysctl -n net.ipv4.tcp_sack 2>/dev/null || echo 1)"
  [[ "$v" == "1" ]] && _audit_ok "tcp_sack=1" || _audit_warn "tcp_sack=${v} — нестандартно (верните 1)"
  v="$(sysctl -n net.ipv4.tcp_window_scaling 2>/dev/null || echo 1)"
  [[ "$v" == "1" ]] && _audit_ok "tcp_window_scaling=1" || _audit_warn "tcp_window_scaling=${v} — нестандартно (верните 1)"
  v="$(sysctl -n net.ipv4.tcp_ecn 2>/dev/null || echo 2)"
  [[ "$v" == "2" || "$v" == "0" ]] && _audit_ok "tcp_ecn=${v}" || _audit_info "tcp_ecn=${v} — у большинства серверов 2"
  if iptables -t mangle -S 2>/dev/null | grep -q 'TCPMSS'; then
    _audit_info "Есть правила TCPMSS — MSS отличается от обычного (меняйте только при проблемах с MTU)"
  fi
  return 0
}

_audit_antiprobe_vs_probes() {
  local f=/usr/local/sbin/gorecshit-anti-probe.sh lim
  [[ -f "$f" ]] || return 0
  lim="$(grep -oE 'hashlimit-above [0-9]+/min' "$f" 2>/dev/null | head -1 | grep -oE '[0-9]+' || true)"
  if [[ -n "$lim" && "$lim" -lt 60 ]]; then
    _audit_warn "Anti-probe режет новые подключения уже после ${lim}/мин — одиночный зонд может получить DROP вместо сайта (это признак). Обновите: меню 1"
  elif [[ -n "$lim" ]]; then
    _audit_ok "Anti-probe: лимит ${lim} новых/мин с IP — одиночные зонды получают сайт, а не DROP"
  fi
  return 0
}

_audit_public_words() {
  # говорящие пути/имена в публичных веб-конфигах хоста (не в нашем сайте)
  local f hits
  for f in /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* /etc/caddy/Caddyfile; do
    [[ -f "$f" ]] || continue
    [[ "$f" == "$SITE_NGINX_CONF" ]] && continue
    hits="$(grep -hoE '^[[:space:]]*(location|handle|handle_path|reverse_proxy|route)[[:space:]]+[^{]*' "$f" 2>/dev/null | LC_ALL=C grep -iE "$GS_SUSPECT_PATH_RE" | sed -E 's/^[[:space:]]+//' | head -3 | paste -sd';' - || true)"
    [[ -n "$hits" ]] && _audit_warn "${f}: говорящие пути «${hits}» — видны через CDN/зонды; переименуйте (и в Hosts панели)"
  done
  return 0
}

_audit_cdn_chain() {
  # nginx в Docker (remnawave-nginx и подобные): имена/сертификат/пути/«/» — read-only
  command -v docker >/dev/null 2>&1 || return 0
  local -a cs=()
  mapfile -t cs < <(docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | awk 'tolower($2) ~ /nginx|caddy|angie|openresty/ {print $1}' || true)
  [[ ${#cs[@]} -gt 0 ]] || return 0
  step "Веб-сервер в Docker (CDN/xhttp-цепочка): имена, сертификат, пути"
  local c conf names certs paths n ip a pub="${AUDIT_PUB_IP:-}" tmp
  tmp="$(mktemp)"
  for c in "${cs[@]}"; do
    conf="$(timeout 10 docker exec "$c" nginx -T 2>/dev/null || true)"
    if [[ -z "$conf" ]]; then
      _audit_info "${c}: nginx -T недоступен (не nginx или нет прав) — пропуск"
      continue
    fi
    names="$(grep -E '^[[:space:]]*server_name[[:space:]]' <<<"$conf" | sed -E 's/^[[:space:]]*server_name[[:space:]]+//; s/;.*//' | tr ' ' '\n' | grep -vE '^(_|localhost|)$' | sort -u | paste -sd' ' - || true)"
    certs="$(grep -E '^[[:space:]]*ssl_certificate[[:space:]]' <<<"$conf" | awk '{print $2}' | tr -d ';' | sort -u || true)"
    paths="$(grep -E '^[[:space:]]*location[[:space:]]' <<<"$conf" | sed -E 's/^[[:space:]]*location[[:space:]]+//; s/[[:space:]]*\{.*//' | sort -u | paste -sd' ' - || true)"
    _audit_info "${c}: server_name: ${names:-—}"
    for n in $names; do
      [[ "$n" == \** ]] && continue
      a="$(_site_resolve A "$n" 2>/dev/null | paste -sd' ' - || true)"
      if [[ -z "$a" ]]; then
        _audit_err "${c}: ${n} нет в DNS — если это origin для CDN, CDN не достучится; Let's Encrypt не продлит сертификат"
      elif [[ -n "$pub" && " $a " == *" $pub "* ]]; then
        _audit_ok "${c}: ${n} → ${pub}"
      else
        for ip in $a; do _site_ip_is_cloudflare "$ip" && a="${a} (Cloudflare)"; done
        _audit_warn "${c}: ${n} → ${a} (не этот IP ${pub:-?})"
      fi
      LC_ALL=C grep -qiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"$n" && _audit_warn "${c}: имя ${n} содержит vpn/proxy/… — видно в SNI и в CT-логах"
    done
    local cf
    for cf in $certs; do
      if timeout 6 docker exec "$c" cat "$cf" >"$tmp" 2>/dev/null && [[ -s "$tmp" ]]; then
        local end
        end="$(openssl x509 -enddate -noout -in "$tmp" 2>/dev/null | cut -d= -f2 || true)"
        if [[ -z "$end" ]]; then
          _audit_info "${c}: ${cf} не читается как PEM-сертификат — пропуск"
          continue
        fi
        if ! openssl x509 -checkend $(( 14 * 86400 )) -noout -in "$tmp" >/dev/null 2>&1; then
          _audit_err "${c}: сертификат ${cf} истекает/истёк (${end})"
        else
          _audit_ok "${c}: сертификат ${cf} до ${end}"
        fi
        _audit_cert_names_report "$tmp" "${c}"
        local nn sans
        sans="$(openssl x509 -noout -text -in "$tmp" 2>/dev/null | grep -oE 'DNS:[^, ]+' | sed 's/DNS://' | paste -sd' ' - || true)"
        for nn in $names; do
          [[ " $sans " == *" $nn "* || " $sans " == *" *.${nn#*.} "* ]] || _audit_warn "${c}: имя ${nn} есть в server_name, но не в сертификате ${cf} — CDN/клиент получат ошибку сертификата"
        done
      fi
    done
    if [[ -n "$paths" ]]; then
      local p bad=""
      for p in $paths; do
        LC_ALL=C grep -qiE "$GS_SUSPECT_PATH_RE" <<<"$p" && bad="${bad} ${p}"
      done
      if [[ -n "$bad" ]]; then
        _audit_warn "${c}: говорящие пути:${bad} — переименуйте в нейтральные (например /api/v2/<random>) в nginx, inbound и Hosts"
      else
        _audit_ok "${c}: пути нейтральные (${paths})"
      fi
    fi
    # что видно на «/» по первому имени
    local first="${names%% *}" code
    if [[ -n "$first" ]]; then
      code="$(curl -sk -o /dev/null -w '%{http_code} %{size_download}' --connect-timeout 4 --max-time 8 --resolve "${first}:443:127.0.0.1" "https://${first}/" 2>/dev/null || true)"
      case "$code" in
        200\ *) _audit_ok "${c}: https://${first}/ → ${code% *} (${code#* } байт) — на «/» есть страница" ;;
        "") _audit_info "${c}: https://${first}/ локально не ответил" ;;
        *) _audit_warn "${c}: https://${first}/ → ${code% *} — на «/» нет сайта (пустой 404 у «сайта» подозрителен); положите статический сайт в root" ;;
      esac
    fi
  done
  rm -f "$tmp"
  return 0
}

_audit_volume() {
  step "Объём трафика и подключения на IP"
  local iface rx tx up days gbd n443 nips
  iface="$(ip -o route show default 2>/dev/null | awk '{print $5; exit}' || true)"
  [[ -n "$iface" ]] || { _audit_info "Нет default route — пропуск"; return 0; }
  rx="$(cat "/sys/class/net/${iface}/statistics/rx_bytes" 2>/dev/null || echo 0)"
  tx="$(cat "/sys/class/net/${iface}/statistics/tx_bytes" 2>/dev/null || echo 0)"
  up="$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)"
  if [[ "${up:-0}" -gt 3600 ]]; then
    days=$(( up / 86400 )); [[ "$days" -ge 1 ]] || days=1
    gbd=$(( (rx + tx) / 1048576 * 86400 / up / 1024 ))
    _audit_info "${iface}: ~${gbd} ГБ/сутки (rx+tx с загрузки, аптайм ${days} дн.)"
    if [[ "$gbd" -gt 1500 ]]; then
      _audit_warn "Очень много трафика для «сайта» на одном IP (${gbd} ГБ/сут) — разнесите пользователей по нодам/IP"
    fi
  fi
  n443="$(ss -Htn state established '( sport = :443 )' 2>/dev/null | wc -l | tr -d ' ' || echo 0)"
  nips="$(ss -Htn state established '( sport = :443 )' 2>/dev/null | awk '{print $4}' | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//; s/^::ffff://' | sort -u | wc -l | tr -d ' ' || echo 0)"
  _audit_info "Сейчас на :443 ${n443} соединений с ${nips} IP"
  if [[ "${nips:-0}" -gt 0 && $(( n443 / nips )) -gt 40 ]]; then
    _audit_info "В среднем >40 TLS-сессий на клиента — много параллельных сессий к одному SNI нетипично для браузера (mux в клиенте снижает число)"
  fi
  return 0
}

_audit_conn_load() {
  # нагрузка на IP ноды: established-соединения и уникальные клиентские IP на портах Xray (read-only, ss)
  # пороги: --conn-warn IPS[:CONNS] или GORECSHIT_CONN_WARN (по умолчанию 150 IP / 3000 соединений)
  step "Нагрузка на IP ноды: пользователи и соединения"
  local ib_ports="${AUDIT_IB_PORTS:-}" expr="" p rows nconn nips top tip tcnt warn_ips warn_conns
  if [[ -z "${CONN_WARN_SET:-}" && "${GORECSHIT_CONN_WARN:-}" =~ ^[0-9]+(:[0-9]+)?$ ]]; then
    CONN_WARN_IPS="${GORECSHIT_CONN_WARN%%:*}"
    [[ "$GORECSHIT_CONN_WARN" == *:* ]] && CONN_WARN_CONNS="${GORECSHIT_CONN_WARN##*:}"
  fi
  warn_ips="${CONN_WARN_IPS:-150}"; warn_conns="${CONN_WARN_CONNS:-3000}"
  [[ -n "$ib_ports" ]] || ib_ports="443"
  command -v ss >/dev/null 2>&1 || { _audit_info "ss не найден — пропуск"; return 0; }
  for p in ${ib_ports//,/ }; do
    [[ "$p" =~ ^[0-9]+$ ]] || continue
    expr="${expr:+${expr} or }sport = :${p}"
  done
  [[ -n "$expr" ]] || return 0
  rows="$(ss -Htn state established "( ${expr} )" 2>/dev/null | awk '{print $4}' \
          | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//; s/^::ffff://' || true)"
  if [[ -z "$rows" ]]; then
    _audit_info "Порты ${ib_ports}: сейчас нет установленных соединений"
    return 0
  fi
  nconn="$(grep -c . <<<"$rows" || true)"
  nips="$(sort -u <<<"$rows" | grep -c . || true)"
  _audit_info "Порты ${ib_ports}: ${nconn} соединений с ${nips} уникальных IP (пороги: ${warn_ips} IP / ${warn_conns} соединений)"
  if [[ "${nips:-0}" -gt "$warn_ips" || "${nconn:-0}" -gt "$warn_conns" ]]; then
    _audit_warn "На одном IP слишком много пользователей/соединений для «обычного сайта» — такой IP заметен по статистике (много абонентов → один хостерский IP, долгие сессии). Поднять порог: --conn-warn IPS[:CONNS]"
    echo "     Как разгрузить: вторая нода/IP у другого хостера и часть пользователей туда (отдельный Internal Squad в панели);"
    echo "     лимит устройств (HWID) на пользователя; mux в клиентах (меньше параллельных сессий); РФ-вход (relay) перед нодой;"
    echo "     ориентир — до 100–150 активных пользователей на один IP"
  else
    _audit_ok "Нагрузка на IP в пределах порога"
  fi
  top="$(sort <<<"$rows" | uniq -c | sort -rn | head -3 || true)"
  read -r tcnt tip <<<"$(head -1 <<<"$top")"
  if [[ "${tcnt:-0}" -gt 200 ]]; then
    _audit_warn "Один клиентский IP держит ${tcnt} соединений — похоже на раздачу ключа (NAT/общий доступ) или клиент без mux; IP не печатаю"
  fi
  if _gs_is_private_ip "${tip:-}"; then
    _audit_info "Самые активные адреса — приватные (relay/балансировщик/CDN перед нодой): число «пользователей» занижено"
  fi
  return 0
}

_sub_extract_hosts() {
  # stdin — тело подписки; stdout — «host|sni|scheme» по одной ссылке (base64/plain links, Clash YAML, sing-box/xray JSON)
  local py=""
  IFS= read -r -d '' py <<'PY' || true
import sys, base64, re, json, urllib.parse
raw = sys.stdin.buffer.read().decode('utf-8', 'replace').strip()
def b64(s):
    s = re.sub(r'\s+', '', s)
    s += '=' * (-len(s) % 4)
    for f in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return f(s).decode('utf-8', 'replace')
        except Exception:
            pass
    return None
text = raw
if '://' not in raw and not raw.lstrip().startswith(('{', '[', 'proxies', 'port', 'mixed-port')):
    d = b64(raw)
    if d:
        text = d
out = set()
for line in text.splitlines():
    line = line.strip()
    m = re.match(r'^([a-z0-9]+)://(.+)$', line, re.I)
    if not m:
        continue
    sch, rest = m.group(1).lower(), m.group(2)
    host = sni = ''
    if sch == 'vmess':
        d = b64(rest.split('#')[0])
        try:
            j = json.loads(d or '')
            host = str(j.get('add', '')); sni = str(j.get('sni') or j.get('host') or '')
        except Exception:
            continue
    else:
        if sch == 'ss' and '@' not in rest.split('#')[0]:
            d = b64(rest.split('#')[0])
            if d and '@' in d:
                rest = d
        try:
            u = urllib.parse.urlsplit(sch + '://' + rest)
            host = u.hostname or ''
            q = urllib.parse.parse_qs(u.query)
            sni = (q.get('sni') or q.get('peer') or q.get('host') or [''])[0]
        except Exception:
            continue
    if host:
        out.add('%s|%s|%s' % (host, sni, sch))
if not out:
    for k in re.findall(r'(?:"server"|"address"|\bserver)\s*:\s*"?([A-Za-z0-9.:\[\]-]+)"?', text):
        out.add('%s||cfg' % k.strip('[]'))
for o in sorted(out):
    print(o)
PY
  python3 -c "$py" 2>/dev/null
}

run_sub_check() {
  # --sub-check URL (или GORECSHIT_SUB_URL): не светится ли «голый» IP ноды в ссылках подписки (read-only)
  local url="${SUB_CHECK_URL:-${GORECSHIT_SUB_URL:-}}" body hosts h sni sch pub4 pub6 bad=0 rawip=0 n=0 cls
  step "Подписка: не светится ли IP ноды вместо домена"
  if [[ -z "$url" ]]; then
    _audit_info "Ссылка подписки не задана (--sub-check URL или GORECSHIT_SUB_URL) — пропуск"
    return 0
  fi
  [[ "$url" =~ ^https?:// ]] || { _audit_err "Нужна ссылка вида https://…"; return 1; }
  command -v python3 >/dev/null 2>&1 || { _audit_warn "python3 не найден — разбор подписки невозможен"; return 0; }
  # URL с токеном подписки не кладём в argv (ps) и не печатаем — только хост
  body="$(printf 'url = "%s"\n' "$url" | curl -sS -L --max-time 20 -A 'v2rayN/7.0' -K - 2>/dev/null || true)"
  if [[ -z "$body" ]]; then
    _audit_warn "Подписка не скачалась (хост $(sed -E 's#^https?://([^/@]*@)?([^/:?]+).*#\2#' <<<"$url"))"
    return 0
  fi
  hosts="$(_sub_extract_hosts <<<"$body" || true)"
  if [[ -z "$hosts" ]]; then
    _audit_warn "В ответе нет ссылок (vless/vmess/trojan/ss/hy2) — проверьте, что это ссылка подписки"
    return 0
  fi
  pub4="$(_audit_detect_public_ipv4 2>/dev/null || true)"
  pub6="$(_audit_detect_public_ipv6 2>/dev/null || true)"
  while IFS='|' read -r h sni sch; do
    [[ -n "$h" ]] || continue
    n=$((n+1))
    if [[ -n "$pub4" && "$h" == "$pub4" ]] || [[ -n "$pub6" && "${h,,}" == "${pub6,,}" ]]; then
      bad=$((bad+1))
      _audit_err "${sch}: адрес сервера — «голый» IP ЭТОЙ ноды (${h}). IP из подписки уходит в базы и блок-листы целиком; ставьте домен/поддомен ноды"
    elif [[ "$h" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || "$h" == *:*:* ]]; then
      rawip=$((rawip+1))
      _audit_warn "${sch}: адрес сервера — IP ${h} (другая нода?) — лучше домен"
    fi
    if [[ -n "$sni" ]]; then
      cls="$(_audit_sni_classify "$sni" "" 2>/dev/null || true)"
      case "$cls" in
        brand) _audit_warn "${sch} ${h}: SNI ${sni} — чужой крупный бренд (SNI ≠ сеть хостера)" ;;
        words) _audit_warn "${sch} ${h}: SNI ${sni} содержит vpn/proxy-слово" ;;
      esac
    fi
  done <<<"$hosts"
  if [[ "$bad" -eq 0 && "$rawip" -eq 0 ]]; then
    _audit_ok "Подписка: ссылок ${n}, IP этой ноды не светится (везде домены)"
  else
    _audit_info "Подписка: ссылок ${n}, с IP этой ноды: ${bad}, с другими IP: ${rawip}"
  fi
  [[ "$bad" -eq 0 ]]
}

_audit_nodeport_scope() {
  local np line
  np="$(_audit_node_port)"
  line="$(ss -Hltn "( sport = :${np} )" 2>/dev/null | awk '{print $4}' | head -1 || true)"
  [[ -n "$line" ]] || return 0
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiE 'Status:\s*active'; then
    if ufw status 2>/dev/null | grep -E "^${np}(/tcp)?[[:space:]]" | grep -qiE 'Anywhere'; then
      _audit_err "Порт ноды ${np} открыт в UFW для всех (Anywhere) — должен быть только с IP панели (меню 1)"
    else
      _audit_ok "Порт ноды ${np} (слушает ${line}) в UFW не открыт для всех"
    fi
  fi
  return 0
}

_gs_registry_write() {
  # /var/lib/gorecshit/node.env — реестр «нода → домен → SNI → target» (только файл, без сети)
  [[ "$(id -u)" -eq 0 && "${DRY_RUN:-0}" -eq 0 ]] || return 0
  mkdir -p "$GS_STATE_DIR" 2>/dev/null || return 0
  local sd=""
  [[ -f "$SITE_STATE_FILE" ]] && sd="$(sed -n 's/^SITE_DOMAIN=//p' "$SITE_STATE_FILE" | head -1)"
  {
    echo "# Managed by ${SCRIPT_NAME} ${VERSION} — реестр ноды (перезаписывается при --audit/--selfcheck)"
    echo "UPDATED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "GORECSHIT_VERSION=${VERSION}"
    echo "PUBLIC_IP=${AUDIT_PUB_IP:-}"
    echo "COUNTRY=${AUDIT_PUB_CC:-}"
    echo "HOSTNAME=$(hostname 2>/dev/null || true)"
    echo "SITE_DOMAIN=${sd}"
    echo "REALITY_SNI=${AUDIT_REG_SNI:-}"
    echo "REALITY_TARGET=${AUDIT_REG_DEST:-}"
    echo "CLIENT_PORTS=${AUDIT_REG_PORTS:-}"
    echo "SNI_PROBLEM=${AUDIT_SNI_BAD:-0}"
  } >"${GS_REGISTRY_FILE}.tmp" 2>/dev/null && mv -f "${GS_REGISTRY_FILE}.tmp" "$GS_REGISTRY_FILE" 2>/dev/null || true
  chmod 600 "$GS_REGISTRY_FILE" 2>/dev/null || true
  return 0
}

_audit_v290_extras() {
  echo
  _audit_tspu_probe
  echo
  _audit_fp_deviation
  _audit_antiprobe_vs_probes
  _audit_nodeport_scope
  _audit_public_words
  echo
  _audit_cdn_chain
  echo
  _audit_volume
  _audit_conn_load
  if [[ -n "${SUB_CHECK_URL:-${GORECSHIT_SUB_URL:-}}" ]]; then echo; run_sub_check || true; fi
  _audit_client_fp_advice
  _gs_registry_write
  return 0
}

# ---------- v2.9.0: сайт — большой файл, новости по таймеру, нейтральные имена ----------

_gs_site_big_asset() {
  # путь (от корня сайта) файла > 64 КБ — для теста заморозки 16 КБ; пусто — нет
  local root="${SITE_ROOT:-}" f
  [[ -n "$root" && -d "$root" ]] || return 1
  if [[ -s "${root}/assets/img/cover.svg" ]]; then echo "/assets/img/cover.svg"; return 0; fi
  f="$(find "$root" -type f -size +64k -printf '%P\n' 2>/dev/null | head -1 || true)"
  [[ -n "$f" ]] || return 1
  echo "/${f}"
}

_site_write_cover() {
  # _site_write_cover OUT — детерминированная SVG-иллюстрация 120–260 КБ (реальный «тяжёлый» ресурс сайта)
  local out="$1" seed="${SITE_RNG:-1}" accent="${2:-#3456a3}"
  mkdir -p "$out/assets/img"
  awk -v seed="$seed" -v accent="$accent" 'BEGIN{
    srand(seed % 2147483647);
    n = 1400 + int(rand()*1200);
    printf "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1200 520\" width=\"1200\" height=\"520\">\n";
    printf "<rect width=\"1200\" height=\"520\" fill=\"#f4f2ee\"/>\n<g fill-opacity=\".55\">\n";
    for (i=0;i<n;i++){
      x=rand()*1200; y=rand()*520; r=2+rand()*26;
      c=sprintf("#%02x%02x%02x", 60+int(rand()*170), 60+int(rand()*170), 60+int(rand()*170));
      if (rand()<0.5) printf "<circle cx=\"%.2f\" cy=\"%.2f\" r=\"%.2f\" fill=\"%s\"/>\n", x, y, r, c;
      else printf "<path d=\"M%.2f %.2fq%.2f %.2f %.2f %.2ft%.2f %.2fz\" fill=\"%s\"/>\n", x, y, rand()*60-30, rand()*60-30, rand()*80-40, rand()*80-40, rand()*70-35, rand()*70-35, c;
    }
    printf "</g>\n<rect x=\"0\" y=\"440\" width=\"1200\" height=\"80\" fill=\"%s\" fill-opacity=\".85\"/>\n</svg>\n", accent;
  }' >"$out/assets/img/cover.svg"
  # ссылка с главной (как обычная обложка), один раз
  if [[ -f "$out/index.html" ]] && ! grep -q '/assets/img/cover.svg' "$out/index.html"; then
    awk 'BEGIN{done=0} { if (!done && index($0,"</main>")>0) { sub("</main>", "<figure class=\"cover\"><img src=\"/assets/img/cover.svg\" alt=\"\" loading=\"lazy\" width=\"1200\" height=\"520\" style=\"width:100%;height:auto;display:block;margin:24px 0\"></figure></main>"); done=1 } print }' \
      "$out/index.html" >"$out/index.html.tmp" && mv -f "$out/index.html.tmp" "$out/index.html"
  fi
  return 0
}

_site_suggest_domains() {
  # 6 нейтральных примеров имён (без vpn/proxy) — для подсказки
  local -a w=(atelier masterskaya lavka studio-dom foto-ugol kofeinya pekarnya-na-uglu velomaster buhgalter-plus cvetochnaya mebel-ruchnoi tur-zametki perevod-tochno arhbyuro yazyk-klub sad-i-dom remont-ruk knizhnaya-polka)
  local -a z=(ru su com net online site store pro)
  local i a b n
  for i in 1 2 3 4 5 6; do
    a="${w[RANDOM % ${#w[@]}]}"; b="${z[RANDOM % ${#z[@]}]}"; n=$(( RANDOM % 90 + 10 ))
    if (( RANDOM % 2 )); then printf '  www.%s.%s\n' "$a" "$b"; else printf '  www.%s%s.%s\n' "$a" "$n" "$b"; fi
  done
}

_site_domain_blocked() {
  # rc 0 — домен с vpn/proxy/… и без --site-allow-vpn-word
  [[ "${SITE_ALLOW_VPN_WORD:-0}" -eq 1 ]] && return 1
  # уже установленный сайт не ломаем (только предупреждение) — блок для новых доменов
  [[ -n "${SITE_STATE_DOMAIN:-}" && "${SITE_STATE_DOMAIN,,}" == "${SITE_DOMAIN,,}" ]] && return 1
  LC_ALL=C grep -qiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"${SITE_DOMAIN:-}"
}

_site_domain_block_msg() {
  local w
  w="$(LC_ALL=C grep -oiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"$SITE_DOMAIN" | head -1 || true)"
  err "Домен ${SITE_DOMAIN} содержит «${w}». SNI и имя в сертификате DPI видит открытым текстом, а сертификат попадает в публичные CT-логи — такое имя само выдаёт ноду."
  local base
  base="$(awk -F. '{ if (NF >= 2) print $(NF-1) "." $NF; else print $0 }' <<<"$SITE_DOMAIN")"
  if LC_ALL=C grep -qiE "$SITE_DOMAIN_FORBIDDEN_RE" <<<"$base"; then
    echo "  Поддомен не поможет: слово сидит в базовом домене ${base}. Нужен отдельный нейтральный домен, например:"
    _site_suggest_domains
  else
    echo "  Слово только в поддомене — достаточно нейтрального поддомена того же домена: shop.${base}, info.${base}, www.${base}"
  fi
  echo "  Осознанно оставить имя: добавьте флаг --site-allow-vpn-word"
}

_site_news_templates() {
  # строки «slug|title|lead|p1|p2» для новостей (общие для любого малого бизнеса); %S — услуга, %M — месяц
  cat <<'NT'
grafik-%Y-%m|График работы на %M|Рассказываем, как работаем в %M, чтобы вы могли заранее спланировать визит.|В %M работаем в обычном режиме, кроме праздничных дней — их отметили в разделе «Контакты».|Если удобнее другое время, напишите нам: постараемся подобрать окно вне графика.
okna-%Y-%m|Свободные окна на %M|Открыли запись на %M — пока есть свободные даты.|Записаться можно по телефону или почте, указанным в контактах. Подтверждаем в течение рабочего дня.|Если планируете крупный заказ, лучше написать заранее — так мы спокойно всё подготовим.
usluga-%Y-%m|%S: что нового|Немного обновили формат услуги «%S» по отзывам клиентов.|Сделали процесс короче и понятнее: меньше согласований, больше времени на сам результат.|Цены остались прежними, подробности — в разделе с услугами.
itogi-%Y-%m|Итоги месяца: %M|Короткий отчёт о том, что успели сделать за %M.|Закрыли все заказы в срок, обновили часть оборудования и немного навели порядок на сайте.|Спасибо всем, кто доверяет нам свои задачи — это лучшая мотивация.
sovet-%Y-%m|Совет месяца|Небольшая подсказка, которая экономит время и нервы.|Перед обращением соберите все исходные данные в одном месте — так мы быстрее поймём задачу и точнее назовём сроки.|Не стесняйтесь задавать вопросы: лучше уточнить заранее, чем переделывать потом.
NT
}

_site_awk_page() {
  # _site_awk_page TEMPLATE404 OUT TITLE DESC BODYFILE — страница по каркасу 404.html (шапка/подвал сайта)
  local tpl="$1" out="$2" title="$3" desc="$4" body="$5"
  awk -v t="$title" -v d="$desc" -v bf="$body" '
    function repl(s, a, b,   i, r) { r=""; while ((i=index(s,a))>0) { r=r substr(s,1,i-1) b; s=substr(s,i+length(a)) } return r s }
    BEGIN { skip=0 }
    /<article/ && !done { while ((getline l < bf) > 0) print l; close(bf); skip=1; done=1; next }
    skip { if (index($0,"</article>")>0) skip=0; next }
    { $0=repl($0, "content=\"Страница не найдена.\"", "content=\"" d "\""); $0=repl($0, "Страница не найдена", t); print }
  ' "$tpl" >"$out"
}

site_refresh_content() {
  # Новости на сайте по мере течения времени (детерминированно: тот же день → тот же сайт). Без nginx/сети.
  step "Обновление контента сайта-маскировки"
  SITE_DOMAIN=""
  if ! _site_load_state || [[ -z "$SITE_DOMAIN" ]]; then
    warn "Сайт-маскировка не установлена (меню 10) — обновлять нечего"
    return 0
  fi
  if _site_replaced_by_xhttp; then
    warn "Домен ${SITE_DOMAIN} переведён на XHTTP — новости сайта-маскировки не обновляю. Сменить сайт: sudo gorecshit --xhttp-site"
    return 0
  fi
  local root="${SITE_ROOT:-/var/www/${SITE_DOMAIN}}"
  if [[ ! -f "${root}/404.html" ]]; then
    warn "Нет ${root}/404.html — пересоздайте сайт: sudo gorecshit --site-domain ${SITE_DOMAIN}"
    return 1
  fi
  local anchor="${SITE_EPOCH:-}"
  if [[ ! "$anchor" =~ ^[0-9]+$ ]]; then
    anchor="$(stat -c %Y "$SITE_STATE_FILE" 2>/dev/null || date +%s)"
  fi
  local nd="${SITE_NEWS_DAYS:-9}"
  [[ "$nd" =~ ^[0-9]+$ && "$nd" -ge 1 && "$nd" -le 60 ]] || nd=9
  local now period=$(( nd * 86400 )) k kstart
  now="$(date +%s)"
  k=$(( (now - anchor) / period ))
  [[ "$k" -ge 0 ]] || k=0
  # на сайте — последние 24 новости (старые уходят, как в обычном архиве)
  kstart=$(( k - 23 )); [[ "$kstart" -ge 1 ]] || kstart=1
  _site_theme_data "${SITE_THEME:-it}" 2>/dev/null || true
  local -a tpls=() serv=()
  mapfile -t tpls < <(_site_news_templates)
  local sv; for sv in "${SITE_T_SERV[@]}"; do serv+=("${sv%%|*}"); done
  [[ ${#serv[@]} -gt 0 ]] || serv=("Консультация")
  local -a months=(январе феврале марте апреле мае июне июле августе сентябре октябре ноябре декабре)
  local -a months_n=(январь февраль март апрель май июнь июль август сентябрь октябрь ноябрь декабрь)
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%b[DRY]%b %s: новостей к сегодняшнему дню: %s (шаг %s дн. от %s)\n' "${C_YEL}" "${C_RESET}" "$root" "$(( k - kstart + 1 ))" "$nd" "$(date -d "@$anchor" +%F)"
    return 0
  fi
  local tmp i e slug title lead p1 p2 tp mi s y m news_ul="" ti prev_ti=-1
  local -a n_slug=() n_epoch=() n_title=() n_lead=()
  tmp="$(mktemp -d)"
  mkdir -p "${tmp}/news"
  _site_seed_from "${SITE_DOMAIN}|news|${SITE_SEED:-}"
  for (( i=1; i<kstart; i++ )); do _site_next; _site_next; done
  for (( i=kstart; i<=k; i++ )); do
    _site_next
    e=$(( anchor + i * period - (SITE_RNG % (period < 100000 ? period / 2 : 50000)) ))
    [[ "$e" -le "$now" ]] || continue
    ti=$(( (SITE_RNG / 13) % ${#tpls[@]} ))
    [[ "$ti" -eq "$prev_ti" ]] && ti=$(( (ti + 1) % ${#tpls[@]} ))
    prev_ti="$ti"
    tp="${tpls[ti]}"
    _site_next
    s="${serv[(SITE_RNG / 7) % ${#serv[@]}]}"
    mi=$(( $(date -d "@$e" +%-m) - 1 )); y="$(date -d "@$e" +%Y)"; m="$(date -d "@$e" +%m)"
    IFS='|' read -r slug title lead p1 p2 <<<"$tp"
    slug="${slug//%Y/$y}"; slug="${slug//%m/$m}-${i}"
    title="${title//%M/${months_n[mi]}}"; title="${title//%S/$s}"
    lead="${lead//%M/${months[mi]}}"; lead="${lead//%S/$s}"
    p1="${p1//%M/${months[mi]}}"; p1="${p1//%S/$s}"
    p2="${p2//%M/${months[mi]}}"; p2="${p2//%S/$s}"
    title="$(_site_html_esc "$title")"; lead="$(_site_html_esc "$lead")"
    mkdir -p "${tmp}/news/${slug}"
    {
      echo "<article class=\"post\">"
      echo "<p class=\"post-meta\"><a href=\"/news/\">Новости</a> · $(_site_ru_date "$e")</p>"
      echo "<h1>${title}</h1>"
      echo "<p class=\"lead\"><strong>${lead}</strong></p>"
      echo "<p>$(_site_html_esc "$p1")</p>"
      echo "<p>$(_site_html_esc "$p2")</p>"
      echo "<p><a href=\"/news/\">← Все новости</a></p>"
      echo "</article>"
    } >"${tmp}/body"
    _site_awk_page "${root}/404.html" "${tmp}/news/${slug}/index.html" "$title" "$lead" "${tmp}/body"
    touch -d "@$e" "${tmp}/news/${slug}/index.html" 2>/dev/null || true
    n_slug=("$slug" "${n_slug[@]}"); n_epoch=("$e" "${n_epoch[@]}"); n_title=("$title" "${n_title[@]}"); n_lead=("$lead" "${n_lead[@]}")
    news_ul="<li><a href=\"/news/${slug}/\">${title}</a> <span class=\"post-meta\">· $(_site_ru_date "$e")</span></li>"$'\n'"${news_ul}"
  done
  if [[ ${#n_slug[@]} -gt 0 ]]; then
    printf '<article class="page">\n<h1>Новости</h1>\n<ul class="news">\n%s</ul>\n<p class="post-meta"><a href="/rss.xml">RSS</a></p>\n</article>\n' "$news_ul" >"${tmp}/body"
    _site_awk_page "${root}/404.html" "${tmp}/news/index.html" "Новости" "Новости и объявления" "${tmp}/body"
    touch -d "@${n_epoch[0]}" "${tmp}/news/index.html" 2>/dev/null || true
  fi
  rm -f "${tmp}/body"
  if [[ ${#n_slug[@]} -gt 0 ]] && ! _site_reject_if_forbidden "${tmp}/news" "${SITE_DOMAIN}" "В новостях нашлось запрещённое слово"; then
    rm -rf "$tmp"; return 1
  fi
  # публикация: news/ целиком + sitemap
  rm -rf "${root}/news.new"
  if [[ ${#n_slug[@]} -gt 0 ]]; then
    mv "${tmp}/news" "${root}/news.new"
    rm -rf "${root}/news"; mv "${root}/news.new" "${root}/news"
  else
    rm -rf "${root}/news"
  fi
  if [[ -f "${root}/sitemap.xml" ]]; then
    { grep -v '/news/' "${root}/sitemap.xml" | grep -v '</urlset>' || true
      if [[ ${#n_slug[@]} -gt 0 ]]; then
        printf '  <url><loc>https://%s/news/</loc><lastmod>%s</lastmod></url>\n' "$SITE_DOMAIN" "$(date -d "@${n_epoch[0]}" +%Y-%m-%d)"
        for i in "${!n_slug[@]}"; do
          printf '  <url><loc>https://%s/news/%s/</loc><lastmod>%s</lastmod></url>\n' "$SITE_DOMAIN" "${n_slug[i]}" "$(date -d "@${n_epoch[i]}" +%Y-%m-%d)"
        done
      fi
      echo '</urlset>'
    } >"${root}/sitemap.xml.tmp" && mv -f "${root}/sitemap.xml.tmp" "${root}/sitemap.xml"
    [[ ${#n_slug[@]} -gt 0 ]] && touch -d "@${n_epoch[0]}" "${root}/sitemap.xml" 2>/dev/null || true
  fi
  # RSS (v2.9.0 --site-alive): последние новости, даты публикации как у страниц
  if [[ ${#n_slug[@]} -gt 0 ]]; then
    local brand="${SITE_BRAND:-$SITE_DOMAIN}"
    {
      echo '<?xml version="1.0" encoding="UTF-8"?>'
      echo '<rss version="2.0"><channel>'
      printf '<title>%s — новости</title><link>https://%s/news/</link><description>Новости и объявления</description><language>ru</language>\n' "$(_site_html_esc "$brand")" "$SITE_DOMAIN"
      printf '<lastBuildDate>%s</lastBuildDate>\n' "$(LC_ALL=C date -u -d "@${n_epoch[0]}" '+%a, %d %b %Y %H:%M:%S GMT')"
      for i in "${!n_slug[@]}"; do
        [[ "$i" -lt 15 ]] || break
        printf '<item><title>%s</title><link>https://%s/news/%s/</link><guid>https://%s/news/%s/</guid><pubDate>%s</pubDate><description>%s</description></item>\n' \
          "${n_title[i]}" "$SITE_DOMAIN" "${n_slug[i]}" "$SITE_DOMAIN" "${n_slug[i]}" \
          "$(LC_ALL=C date -u -d "@${n_epoch[i]}" '+%a, %d %b %Y %H:%M:%S GMT')" "${n_lead[i]}"
      done
      echo '</channel></rss>'
    } >"${root}/rss.xml.tmp" && mv -f "${root}/rss.xml.tmp" "${root}/rss.xml"
    touch -d "@${n_epoch[0]}" "${root}/rss.xml" 2>/dev/null || true
  else
    rm -f "${root}/rss.xml"
  fi
  # тяжёлый ресурс для теста 16 КБ (старые сайты без него)
  if [[ ! -s "${root}/assets/img/cover.svg" ]]; then
    _site_seed_from "${SITE_DOMAIN}|cover|${SITE_SEED:-}"
    _site_write_cover "$root"
    touch -d "@${anchor}" "${root}/assets/img/cover.svg" 2>/dev/null || true
    [[ -f "${root}/index.html" ]] && touch -d "@${anchor}" "${root}/index.html" 2>/dev/null || true
  fi
  chmod -R a+rX "$root" 2>/dev/null || true
  rm -rf "$tmp"
  ok "Сайт ${SITE_DOMAIN}: новостей ${#n_slug[@]} (по одной примерно раз в ${nd} дн.), sitemap и rss.xml обновлены; nginx не трогали"
}

site_autorefresh_set() {
  # site_autorefresh_set on|off — systemd-таймер обновления контента (раз в сутки, случайный час)
  local mode="$1" svc=/etc/systemd/system/gorecshit-site-refresh.service tmr=/etc/systemd/system/gorecshit-site-refresh.timer
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then err "Нужен root"; return 1; fi
  if [[ "$mode" == "off" ]]; then
    [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] disable + remove $tmr"; return 0; }
    systemctl disable --now gorecshit-site-refresh.timer >/dev/null 2>&1 || true
    rm -f "$svc" "$tmr"; systemctl daemon-reload 2>/dev/null || true
    ok "Автообновление сайта выключено"
    return 0
  fi
  if [[ ! -f "$SITE_STATE_FILE" ]]; then err "Сайт-маскировка не установлена (меню 10)"; return 1; fi
  [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] write $svc + $tmr (daily, RandomizedDelaySec=8h)"; return 0; }
  cat >"$svc" <<UNIT
[Unit]
Description=gorecshit: обновление контента сайта-маскировки (новости/sitemap, без nginx)

[Service]
Type=oneshot
Nice=10
ExecStart=/usr/local/sbin/gorecshit --site-refresh --yes
UNIT
  cat >"$tmr" <<'UNIT'
[Unit]
Description=gorecshit: ежедневное обновление контента сайта

[Timer]
OnCalendar=daily
RandomizedDelaySec=8h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now gorecshit-site-refresh.timer >/dev/null 2>&1 || true
  ok "Автообновление сайта включено (раз в сутки в случайное время). Выключить: sudo gorecshit --site-autorefresh off"
}

# ---------- v2.9.0: профиль «обычный сайт» (opt-in): ping отвечает, закрытые порты → RST ----------

_web_profile_strip() {
  # убрать наши блоки из before.rules/after.rules (идемпотентно)
  local f
  for f in /etc/ufw/before.rules /etc/ufw/after.rules; do
    [[ -f "$f" ]] || continue
    if grep -q '# gorecshit-web-begin' "$f"; then
      sed -i '/# gorecshit-web-begin/,/# gorecshit-web-end/d' "$f"
    fi
  done
}

web_profile_set() {
  # Профиль «обычный сайт» через сами правила UFW (переживает reload/перезагрузку; ufw disable убирает его целиком)
  local mode="$1" bdir="" f
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then err "Нужен root"; return 1; fi
  step "Профиль «обычный сайт» (${mode})"
  if ! command -v ufw >/dev/null 2>&1 || [[ ! -f /etc/ufw/before.rules || ! -f /etc/ufw/after.rules ]]; then
    err "Нет UFW (/etc/ufw/before.rules, after.rules) — профиль работает только поверх защиты из меню 1"; return 1
  fi
  if [[ "$mode" == "off" ]]; then
    if ! grep -qs '# gorecshit-web-begin' /etc/ufw/before.rules /etc/ufw/after.rules; then
      ok "Профиль и так выключен"; return 0
    fi
    [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] убрать блоки gorecshit-web из before/after.rules + ufw reload"; return 0; }
    _web_profile_strip
    if ufw status 2>/dev/null | grep -qiE 'Status:\s*active'; then
      _ensure_scanner_ipset >/dev/null 2>&1 || true
      ufw --force reload >/dev/null 2>&1 || warn "ufw reload вернул ошибку"
      _reapply_gorecshit_fw_scripts
    fi
    ok "Профиль выключен: снова «тишина» (ping и закрытые порты — DROP)"
    return 0
  fi
  if ! ufw status 2>/dev/null | grep -qiE 'Status:\s*active'; then
    err "UFW не активен — профиль не включаю (сначала меню 1)"; return 1
  fi
  if ! grep -qE '^DEFAULT_INPUT_POLICY="?DROP' /etc/default/ufw 2>/dev/null; then
    err "Политика UFW по умолчанию не DROP — профиль не нужен/не включаю"; return 1
  fi
  echo "Что изменится (только IPv4):"
  echo "  • ping отвечает (не чаще 5/с), как у обычного веб-сервера;"
  echo "  • закрытые TCP-порты отвечают RST (не чаще 50/с), а не молчат."
  echo "Разрешённые порты (SSH, клиентские, панель), сканер-блок и anti-probe не трогаются:"
  echo "RST ставится в ufw-after-input — туда попадает только то, что UFW и так отбрасывал."
  if [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable && ! _tty_ask_yn "Включить профиль «обычный сайт»?"; then
    log "Отменено"; return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then echo "[DRY] before.rules: echo-request ACCEPT (limit); after.rules: REJECT tcp-reset (limit); ufw reload"; return 0; fi
  bdir="${BACKUP_ROOT:-/root/hardening-backups}/web-profile-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$bdir"
  cp -a /etc/ufw/before.rules /etc/ufw/after.rules "$bdir/"
  _web_profile_strip
  local ins_b ins_a tmp
  ins_b="# gorecshit-web-begin ${VERSION} (профиль «обычный сайт»: ping отвечает)"$'\n'
  ins_b+="-A ufw-before-input -p icmp --icmp-type echo-request -m limit --limit 5/sec --limit-burst 10 -j ACCEPT"$'\n'
  ins_b+="# gorecshit-web-end"
  ins_a="# gorecshit-web-begin ${VERSION} (профиль «обычный сайт»: закрытые порты → RST)"$'\n'
  ins_a+="-A ufw-after-input -p tcp -m conntrack --ctstate NEW -m limit --limit 50/sec --limit-burst 100 -j REJECT --reject-with tcp-reset"$'\n'
  ins_a+="# gorecshit-web-end"
  tmp="$(mktemp)"
  if grep -q '# gorecshit-managed-end' /etc/ufw/before.rules; then
    awk -v ins="$ins_b" '{print} /# gorecshit-managed-end/ && !d {print ins; d=1}' /etc/ufw/before.rules >"$tmp"
  else
    awk -v ins="$ins_b" '{print} /ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT/ && !d {print ins; d=1}' /etc/ufw/before.rules >"$tmp"
  fi
  if ! grep -q 'gorecshit-web-begin' "$tmp"; then
    rm -f "$tmp"; err "Не нашёл место в before.rules — ничего не меняю"; return 1
  fi
  cat "$tmp" >/etc/ufw/before.rules
  # after.rules: перед первым COMMIT (таблица filter)
  awk -v ins="$ins_a" '/^COMMIT/ && !d {print ins; d=1} {print}' /etc/ufw/after.rules >"$tmp"
  if ! grep -q 'gorecshit-web-begin' "$tmp"; then
    cp -a "$bdir/before.rules" /etc/ufw/before.rules; rm -f "$tmp"
    err "Не нашёл COMMIT в after.rules — ничего не меняю"; return 1
  fi
  cat "$tmp" >/etc/ufw/after.rules
  rm -f "$tmp"
  _ensure_scanner_ipset >/dev/null 2>&1 || true
  if ! ufw --force reload >/dev/null 2>&1 || ! ufw status 2>/dev/null | grep -qiE 'Status:\s*active'; then
    warn "ufw reload не прошёл — возвращаю правила из ${bdir}"
    cp -a "$bdir/before.rules" /etc/ufw/before.rules; cp -a "$bdir/after.rules" /etc/ufw/after.rules
    ufw --force reload >/dev/null 2>&1 || true
    _reapply_gorecshit_fw_scripts
    return 1
  fi
  _reapply_gorecshit_fw_scripts
  ok "Профиль «обычный сайт» включён (бэкап: ${bdir}). Выключить: sudo gorecshit --web-profile off"
}

# ---------- v2.9.0: --find-sni — соседи по /24 с TLS1.3 + h2 + валидным сертификатом ----------

_find_sni_one() {
  # _find_sni_one IP → "IP|name|tls|alpn|verify|dns" или пусто
  local ip="$1" out name sans v alpn proto a dns="-"
  out="$(timeout 4 openssl s_client -connect "${ip}:443" -tls1_3 -alpn h2 </dev/null 2>/dev/null | tr -d '\0' || true)"
  grep -q 'BEGIN CERTIFICATE' <<<"$out" || return 0
  sans="$(printf '%s\n' "$out" | openssl x509 -noout -text 2>/dev/null | grep -oE 'DNS:[^, ]+' | sed 's/DNS://' | grep -v '^\*' | head -3 | paste -sd' ' - || true)"
  name="${sans%% *}"
  [[ -n "$name" ]] || return 0
  LC_ALL=C grep -qiE "$GS_BRAND_SNI_RE|$SITE_DOMAIN_FORBIDDEN_RE|cloudflare|localhost|invalid|example" <<<"$name" && return 0
  out="$(timeout 5 openssl s_client -connect "${ip}:443" -servername "$name" -tls1_3 -alpn h2 -verify_return_error </dev/null 2>&1 | tr -d '\0' || true)"
  proto="$(grep -oE 'TLSv1\.3' <<<"$out" | head -1 || true)"
  alpn="$(grep -iE '^ALPN protocol:' <<<"$out" | head -1 | sed 's/.*: *//' | tr -d '\r' || true)"
  v="no"; grep -qE 'Verify return code: 0|Verification: OK' <<<"$out" && v="ok"
  a="$(getent ahostsv4 "$name" 2>/dev/null | awk '{print $1}' | sort -u | paste -sd' ' - || true)"
  [[ " $a " == *" $ip "* ]] && dns="ok"
  printf '%s|%s|%s|%s|%s|%s\n' "$ip" "$name" "${proto:--}" "${alpn:--}" "$v" "$dns"
}

run_find_sni() {
  step "Поиск SNI среди соседей по /24 (медленно, только чтение)"
  command -v openssl >/dev/null 2>&1 || { err "нужен openssl"; return 1; }
  local pub="${FIND_SNI_IP:-}"
  [[ -n "$pub" ]] || pub="$(_audit_detect_public_ipv4 2>/dev/null || true)"
  is_ipv4 "$pub" || { err "Не определён IPv4 ноды (укажите: --find-sni IP)"; return 1; }
  local net="${pub%.*}" i ip tmp running=0
  echo "Сеть ${net}.0/24 (нода ${pub}). Опрос по 4 адреса за раз, ~2–6 минут. Свой домен (меню 10) всё равно надёжнее."
  [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] TLS1.3+h2 опрос ${net}.1-254:443"; return 0; }
  tmp="$(mktemp -d)"
  for i in $(seq 1 254); do
    ip="${net}.${i}"
    [[ "$ip" == "$pub" ]] && continue
    _find_sni_one "$ip" >"${tmp}/${i}" 2>/dev/null &
    running=$((running + 1))
    if [[ "$running" -ge 4 ]]; then wait || true; running=0; sleep 0.3; fi
  done
  wait || true
  local rows
  rows="$(cat "${tmp}"/* 2>/dev/null | grep -v '^$' || true)"
  rm -rf "$tmp"
  if [[ -z "$rows" ]]; then
    warn "Подходящих соседей не нашлось. Вариант: свой домен + сайт (меню 10)"
    return 0
  fi
  printf '%-16s %-40s %-8s %-5s %-7s %s\n' "IP" "имя" "TLS" "ALPN" "серт" "DNS→IP"
  menu_sep
  local good="" r ip2 name proto alpn v dns
  while IFS='|' read -r ip2 name proto alpn v dns; do
    printf '%-16s %-40s %-8s %-5s %-7s %s\n' "$ip2" "${name:0:40}" "$proto" "$alpn" "$v" "$dns"
    if [[ "$proto" == "TLSv1.3" && "$alpn" == "h2" && "$v" == "ok" && "$dns" == "ok" && -z "$good" ]]; then good="$name"; fi
  done <<<"$rows"
  menu_sep
  if [[ -n "$good" ]]; then
    ok "Подходит: ${good} (TLS 1.3 + h2 + валидный сертификат + DNS указывает на этот же /24)"
    echo "  В панели (REALITY): \"target\": \"${good}:443\", \"serverNames\": [\"${good}\"], Hosts → SNI = ${good};"
    echo "  добавьте limitFallbackUpload/Download. Это чужой сайт — свой домен (меню 10) надёжнее."
  else
    warn "Полностью подходящих (TLS1.3 + h2 + валидный серт + DNS) нет — лучше свой домен (меню 10)"
  fi
}

# ---------- v2.9.0: помощники транспортов (печатают JSON для панели; порт открывают только по согласию) ----------

_gs_open_port() {
  # _gs_open_port PORT tcp|udp COMMENT
  local p="$1" proto="$2" c="$3"
  command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiE 'Status:\s*active' || { log "UFW не активен — порт открывать не нужно"; return 0; }
  if ufw status 2>/dev/null | grep -qE "^${p}/${proto}[[:space:]]+ALLOW"; then ok "${p}/${proto} уже открыт"; return 0; fi
  if [[ "${OPEN_PORTS:-0}" -eq 1 ]] || { [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable && _tty_ask_yn "Открыть ${p}/${proto} в UFW сейчас?"; }; then
    [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] ufw allow ${p}/${proto}"; return 0; }
    ufw allow "${p}/${proto}" comment "$c" >/dev/null 2>&1 && ok "UFW: ${p}/${proto} открыт" || warn "ufw allow ${p}/${proto} не удался"
    echo "  Anti-probe на новом порту: sudo gorecshit --client-ports 443,${p} (полная установка, меню 1) — по желанию"
  else
    echo "  Открыть позже: sudo ufw allow ${p}/${proto}"
  fi
}

_gs_site_or_placeholder() {
  local d=""
  [[ -f "$SITE_STATE_FILE" ]] && d="$(sed -n 's/^SITE_DOMAIN=//p' "$SITE_STATE_FILE" | head -1)"
  printf '%s' "${d:-www.<ваш-домен>}"
}

helper_xhttp() {
  local port="${HELPER_XHTTP_PORT:-8443}" d sid path tgt="127.0.0.1:9443"
  is_port "$port" || { err "Неверный порт: ${port}"; return 1; }
  step "Помощник: VLESS + xhttp (packet-up) + REALITY на порту ${port}"
  d="$(_gs_site_or_placeholder)"
  if [[ -f "$SITE_STATE_FILE" ]]; then
    tgt="$(sed -n 's/^SITE_LISTEN=//p' "$SITE_STATE_FILE" | head -1):$(sed -n 's/^SITE_PORT=//p' "$SITE_STATE_FILE" | head -1)"
    [[ "$tgt" == ":" ]] && tgt="127.0.0.1:9443"
  fi
  sid="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  path="/api/v2/$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
  if ss -Hltn "( sport = :${port} )" 2>/dev/null | grep -q .; then
    warn "Порт ${port} уже кем-то занят: $(ss -Hltnp "( sport = :${port} )" 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -1) — выберите другой: --helper-xhttp 2053"
  fi
  echo "Зачем: у части провайдеров ТСПУ рвёт долгие TLS-сессии Vision на 443; xhttp идёт множеством"
  echo "обычных HTTP/2-запросов и на другом порту выживает (net4people #546). Это ЗАПАСНОЙ вход, 443 остаётся."
  echo
  echo "Панель → Config Profiles → профиль ноды → inbounds → добавить:"
  cat <<JSON
{
  "tag": "VLESS-XHTTP-REALITY-${port}",
  "listen": "0.0.0.0",
  "port": ${port},
  "protocol": "vless",
  "settings": { "clients": [], "decryption": "none" },
  "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] },
  "streamSettings": {
    "network": "xhttp",
    "xhttpSettings": { "path": "${path}", "mode": "packet-up" },
    "security": "reality",
    "realitySettings": {
      "target": "${tgt}",
      "xver": 0,
      "serverNames": ["${d}"],
      "privateKey": "<тот же privateKey, что у inbound на 443>",
      "shortIds": ["${sid}"],
      "maxTimeDiff": 90000
    }
  }
}
JSON
  echo
  echo "Hosts → новый хост: адрес ${d}, порт ${port}, SNI ${d}, path ${path}, fingerprint chrome, БЕЗ flow."
  _gs_open_port "$port" tcp "gorecshit-xhttp"
}

helper_hy2() {
  local port="${HELPER_HY2_PORT:-443}" d obfs live
  is_port "$port" || { err "Неверный порт: ${port}"; return 1; }
  step "Помощник: Hysteria2 (UDP ${port}) + Salamander"
  d="$(_gs_site_or_placeholder)"
  live="/etc/letsencrypt/live/${d}"
  obfs="$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
  echo "Зачем: заморозка «16 КБ» и политика TLS-сессий бьют по TCP; QUIC/UDP часто проходит там,"
  echo "где TCP режут. Минус: на части мобильных сетей UDP к зарубежным IP режут целиком."
  echo "Нужен xray ≥ 26.3.27 в remnanode и настоящий сертификат (сайт из меню 10)."
  [[ -s "${live}/fullchain.pem" ]] || warn "Нет ${live}/fullchain.pem — сначала сайт-маскировка (меню 10)"
  if ! grep -qs '/etc/letsencrypt' /opt/remnanode/docker-compose.yml 2>/dev/null; then
    echo
    echo "⚠️  Контейнеру remnanode нужен доступ к сертификату. В /opt/remnanode/docker-compose.yml в volumes:"
    echo "      - /etc/letsencrypt:/etc/letsencrypt:ro"
    echo "    затем в окно обслуживания: cd /opt/remnanode && docker compose up -d (gorecshit сам Docker не трогает)"
  fi
  echo
  echo "Панель → профиль ноды → inbounds → добавить:"
  cat <<JSON
{
  "tag": "HYSTERIA2-${port}",
  "listen": "0.0.0.0",
  "port": ${port},
  "protocol": "hysteria",
  "settings": { "version": 2, "clients": [] },
  "streamSettings": {
    "network": "hysteria",
    "security": "tls",
    "tlsSettings": {
      "alpn": ["h3"],
      "certificates": [{ "certificateFile": "${live}/fullchain.pem", "keyFile": "${live}/privkey.pem" }]
    },
    "hysteriaSettings": { "version": 2 },
    "finalmask": {
      "udp": [{ "type": "salamander", "settings": { "password": "${obfs}" } }],
      "quicParams": { "congestion": "bbr" }
    }
  }
}
JSON
  echo
  echo "Hosts → хост Hysteria2: адрес ${d}, порт ${port}, SNI ${d}, obfs salamander / пароль ${obfs}."
  echo "(Пароль obfs — это не секрет пользователей; пользователи берутся из панели.) Клиенты: Happ, Hiddify, v2RayTun."
  _gs_open_port "$port" udp "gorecshit-hy2"
}

# ---------- v2.9.0: тест заморозки 16 КБ из РФ (check-host HTTP) ----------

_gs_checkhost_http() {
  # _gs_checkhost_http URL NODE... → печатает «ok total» по ответам 200/3xx
  local url="$1"; shift
  local qs="" n body rid res
  for n in "$@"; do qs="${qs}&node=${n}"; done
  body="$(_audit_http_get "https://check-host.net/check-http?host=$(printf '%s' "$url" | sed 's/&/%26/g')${qs}" 20)"
  rid="$(printf '%s' "$body" | grep -oE '"request_id"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"([^"]+)"/\1/' || true)"
  [[ -n "$rid" ]] || { echo "0 0"; return 0; }
  res="$(_audit_checkhost_poll "$rid" $(( $(date +%s) + 40 )))"
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$res" | python3 -c '
import json,sys
try: d=json.loads(sys.stdin.read() or "{}")
except Exception: d={}
o=t=0
for k,v in (d or {}).items():
  if v is None: continue
  t+=1
  try:
    it=v[0]
    if it and it[0]==1 and str(it[3] or "")[:1] in ("2","3"): o+=1
  except Exception: pass
print(o,t)' 2>/dev/null || echo "0 0"
  else
    echo "0 0"
  fi
}

run_freeze_test() {
  step "Тест заморозки «16 КБ» и доступности из РФ (check-host, точки в российских ДЦ)"
  SITE_DOMAIN=""
  _site_load_state >/dev/null 2>&1 || true
  local d="${SITE_DOMAIN:-}" big
  if [[ -z "$d" ]]; then
    _audit_info "Нужен сайт-маскировка (меню 10): тест качает с ноды маленький и большой файл по её домену"
    return 0
  fi
  big="$(_gs_site_big_asset 2>/dev/null || true)"
  if [[ -z "$big" ]]; then
    _audit_info "На сайте нет файла > 64 КБ — sudo gorecshit --site-refresh (добавит), затем повторите"
    return 0
  fi
  AUDIT_RU_NODES=(); AUDIT_FOREIGN_NODES=()
  _audit_pick_checkhost_nodes || true
  if [[ ${#AUDIT_RU_NODES[@]} -eq 0 ]]; then _audit_warn "check-host: нет российских точек — пропуск"; return 0; fi
  local -a ru=("${AUDIT_RU_NODES[@]:0:4}")
  local small_r big_r so st bo bt
  small_r="$(_gs_checkhost_http "https://${d}/robots.txt" "${ru[@]}")"
  big_r="$(_gs_checkhost_http "https://${d}${big}" "${ru[@]}")"
  read -r so st <<<"$small_r"; read -r bo bt <<<"$big_r"
  _audit_info "Маленький файл (robots.txt, < 1 КБ): ${so}/${st} точек РФ"
  _audit_info "Большой файл (${big}, $(stat -c %s "${SITE_ROOT}${big}" 2>/dev/null || echo '?') байт): ${bo}/${bt} точек РФ"
  if [[ "${st:-0}" -eq 0 ]]; then
    _audit_warn "check-host не дал результатов (лимит/сеть) — повторите позже"
  elif [[ "$so" -eq 0 ]]; then
    _audit_err "Из РФ не открывается даже маленький файл — IP недоступен из РФ (блок IP/подсети). Сервер это не исправит: смена IP, РФ-вход или CDN"
  elif [[ "$bo" -lt "$so" ]]; then
    _audit_err "Маленький файл проходит, большой — нет: похоже на заморозку «16 КБ» по IP/ASN хостера. Маскировка тут не поможет: РФ-вход (relay), CDN или другой хостер/AS"
  else
    _audit_ok "Большой файл проходит так же, как маленький — заморозки «16 КБ» с этих точек не видно"
  fi
  _audit_info "Точки check-host стоят в российских ДЦ; мобильные сети и белые списки строже — финальная проверка только с телефона"
}

# ---------- v2.9.0: самопроверка (--selfcheck) + таймер + Telegram (opt-in) ----------

run_selfcheck() {
  # Короткая проверка; rc 1 при проблемах. Сообщение в Telegram — только если настроено (GS_SELFCHECK_ENV).
  local -a probs=() oks=()
  local pub d live code np
  pub="$(_audit_detect_public_ipv4 2>/dev/null || true)"
  AUDIT_PUB_IP="$pub"
  if ss -Hltn '( sport = :443 )' 2>/dev/null | grep -q .; then oks+=("443 слушается"); else probs+=("на 443 никто не слушает (Xray упал?)"); fi
  SITE_DOMAIN=""
  if _site_load_state >/dev/null 2>&1 && [[ -n "$SITE_DOMAIN" ]]; then
    d="$SITE_DOMAIN"; live="/etc/letsencrypt/live/${d}/fullchain.pem"
    if [[ -s "$live" ]] && openssl x509 -checkend $(( 14 * 86400 )) -noout -in "$live" >/dev/null 2>&1; then oks+=("сертификат ${d} > 14 дней")
    else probs+=("сертификат ${d} истекает/нет"); fi
    code="$(_site_local_get / -o /dev/null -w '%{http_code}' 2>/dev/null || true)"
    [[ "$code" == "200" ]] && oks+=("сайт отвечает 200") || probs+=("сайт на ${SITE_LISTEN}:${SITE_PORT} ответил «${code:-нет}»")
    if [[ -n "$pub" ]]; then
      if _site_resolve A "$d" 2>/dev/null | grep -qx "$pub"; then oks+=("DNS ${d} → ${pub}"); else probs+=("DNS ${d} не указывает на ${pub}"); fi
    fi
  fi
  np="$(_audit_node_port)"
  if ss -Hltn "( sport = :${np} )" 2>/dev/null | grep -q .; then oks+=("порт ноды ${np}"); else probs+=("порт ноды ${np} не слушается (связь с панелью)"); fi
  # доступность 443 из РФ (TCP, check-host)
  if [[ -n "$pub" ]]; then
    AUDIT_RU_NODES=(); AUDIT_FOREIGN_NODES=()
    if _audit_pick_checkhost_nodes 2>/dev/null; then
      local rid res ro rt fo ft
      rid="$(_audit_checkhost_start tcp "${pub}:443" "${AUDIT_RU_NODES[@]:0:4}" "${AUDIT_FOREIGN_NODES[@]:0:2}" 2>/dev/null || true)"
      if [[ -n "$rid" ]]; then
        res="$(_audit_checkhost_poll "$rid" $(( $(date +%s) + 30 )))"
        read -r ro rt fo ft <<<"$(printf '%s' "$res" | _audit_summarize_tcp_result "${AUDIT_RU_NODES[@]:0:4}" -- "${AUDIT_FOREIGN_NODES[@]:0:2}")"
        if [[ "${rt:-0}" -gt 0 && "${ro:-0}" -eq 0 && "${fo:-0}" -gt 0 ]]; then probs+=("443 не открывается из РФ (${ro}/${rt}), из-за рубежа — да: блок IP")
        elif [[ "${rt:-0}" -gt 0 ]]; then oks+=("443 из РФ ${ro}/${rt}"); fi
      fi
    fi
  fi
  _audit_node_country "$pub" 2>/dev/null || true
  _gs_registry_write
  local host msg
  host="$(hostname 2>/dev/null || echo node)"
  if [[ ${#probs[@]} -eq 0 ]]; then
    ok "Самопроверка ${host} (${pub:-?}): всё в порядке — $(IFS=';'; echo "${oks[*]}")"
  else
    warn "Самопроверка ${host} (${pub:-?}): проблем ${#probs[@]}:"
    printf '  - %s\n' "${probs[@]}"
  fi
  if _gs_tg_ready && { [[ ${#probs[@]} -gt 0 ]] || [[ "$GS_TG_ALWAYS" == "1" ]]; }; then
    if [[ ${#probs[@]} -gt 0 ]]; then
      msg="⚠️ ${host} ${pub:-}: $(IFS=';'; echo "${probs[*]}")"
    else
      msg="✅ ${host} ${pub:-}: $(IFS=';'; echo "${oks[*]}")"
    fi
    _gs_tg_send "$msg" || warn "Не удалось отправить отчёт в Telegram"
  fi
  [[ ${#probs[@]} -eq 0 ]]
}

selfcheck_install() {
  local mode="$1" svc=/etc/systemd/system/gorecshit-selfcheck.service tmr=/etc/systemd/system/gorecshit-selfcheck.timer
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then err "Нужен root"; return 1; fi
  if [[ "$mode" == "off" ]]; then
    [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] remove selfcheck timer"; return 0; }
    systemctl disable --now gorecshit-selfcheck.timer >/dev/null 2>&1 || true
    rm -f "$svc" "$tmr"; systemctl daemon-reload 2>/dev/null || true
    ok "Ежедневная самопроверка выключена (файл ${GS_SELFCHECK_ENV} оставлен; удалить: rm -f ${GS_SELFCHECK_ENV})"
    return 0
  fi
  [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] write $svc + $tmr; optional $GS_SELFCHECK_ENV (0600)"; return 0; }
  local tok="${GORECSHIT_TG_TOKEN:-}" chat="${GORECSHIT_TG_CHAT:-}"
  if [[ -z "$tok" ]] && [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable; then
    if _tty_ask_yn "Присылать отчёты о проблемах в Telegram (нужен токен бота и chat_id)?"; then
      read -r -s -p 'Токен бота (ввод скрыт): ' tok </dev/tty || true; echo
      prompt_user 'chat_id: ' chat
    fi
  fi
  if [[ -n "$tok" && -n "$chat" ]]; then
    mkdir -p "$(dirname "$GS_SELFCHECK_ENV")"
    ( umask 077; printf 'TG_TOKEN=%s\nTG_CHAT=%s\nTG_ALWAYS=0\n' "$tok" "$chat" >"$GS_SELFCHECK_ENV" )
    chmod 600 "$GS_SELFCHECK_ENV"; chown root:root "$GS_SELFCHECK_ENV" 2>/dev/null || true
    ok "Telegram: настройки в ${GS_SELFCHECK_ENV} (только root). Отчёт придёт только при проблеме (TG_ALWAYS=1 — каждый день)"
  fi
  cat >"$svc" <<'UNIT'
[Unit]
Description=gorecshit: ежедневная самопроверка ноды (443, сайт, сертификат, DNS, доступность из РФ)
After=network-online.target

[Service]
Type=oneshot
Nice=10
ExecStart=/usr/local/sbin/gorecshit --selfcheck
SuccessExitStatus=0 1
UNIT
  cat >"$tmr" <<'UNIT'
[Unit]
Description=gorecshit: ежедневная самопроверка

[Timer]
OnCalendar=daily
RandomizedDelaySec=4h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now gorecshit-selfcheck.timer >/dev/null 2>&1 || true
  ok "Ежедневная самопроверка включена. Сейчас вручную: sudo gorecshit --selfcheck  · выключить: --selfcheck-remove"
}

# ---------- v2.9.0: общие помощники — Telegram и systemd-таймеры ----------

GS_CANARY_LIST=/etc/gorecshit/canary.list
GS_TRAP_LOG=/var/log/nginx/gorecshit-site.log
GS_TRAP_FMT_CONF=/etc/nginx/conf.d/gorecshit-trap.conf
GS_BG_URLS_FILE=/etc/gorecshit/bg-traffic.urls
GS_SPARE_DIR=/var/lib/gorecshit/spare

_gs_tg_ready() {
  # rc 0 — Telegram настроен (GS_SELFCHECK_ENV); заполняет GS_TG_TOKEN/GS_TG_CHAT/GS_TG_ALWAYS
  GS_TG_TOKEN=""; GS_TG_CHAT=""; GS_TG_ALWAYS="0"
  [[ -r "$GS_SELFCHECK_ENV" ]] || return 1
  local k v
  while IFS='=' read -r k v; do
    v="${v%\"}"; v="${v#\"}"
    case "$k" in TG_TOKEN) GS_TG_TOKEN="$v" ;; TG_CHAT) GS_TG_CHAT="$v" ;; TG_ALWAYS) GS_TG_ALWAYS="$v" ;; esac
  done <"$GS_SELFCHECK_ENV"
  [[ -n "$GS_TG_TOKEN" && -n "$GS_TG_CHAT" ]]
}

_gs_tg_send() {
  # _gs_tg_send TEXT — токен только через stdin (-K -), в argv/ps его нет
  _gs_tg_ready || return 1
  printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$GS_TG_TOKEN" \
    | curl -fsS --max-time 10 -o /dev/null -K - \
        --data-urlencode "chat_id=${GS_TG_CHAT}" --data-urlencode "text=${1}" 2>/dev/null
}

_gs_tg_setup() {
  # спросить токен/chat_id (или GORECSHIT_TG_TOKEN/_CHAT) и сохранить в GS_SELFCHECK_ENV (0600, root)
  _gs_tg_ready && return 0
  local tok="${GORECSHIT_TG_TOKEN:-}" chat="${GORECSHIT_TG_CHAT:-}"
  if [[ -z "$tok" ]] && [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]] && _tty_usable; then
    if _tty_ask_yn "Присылать уведомления в Telegram (нужен токен бота и chat_id)?"; then
      read -r -s -p 'Токен бота (ввод скрыт): ' tok </dev/tty || true; echo
      prompt_user 'chat_id: ' chat
    fi
  fi
  [[ -n "$tok" && -n "$chat" ]] || return 1
  mkdir -p "$(dirname "$GS_SELFCHECK_ENV")"
  ( umask 077; printf 'TG_TOKEN=%s\nTG_CHAT=%s\nTG_ALWAYS=0\n' "$tok" "$chat" >"$GS_SELFCHECK_ENV" )
  chmod 600 "$GS_SELFCHECK_ENV"; chown root:root "$GS_SELFCHECK_ENV" 2>/dev/null || true
  ok "Telegram: настройки в ${GS_SELFCHECK_ENV} (только root)"
}

_gs_timer_set() {
  # _gs_timer_set NAME on|off "Описание" "OnCalendar" "RandomizedDelaySec" "ExecStart"
  local name="$1" mode="$2" desc="${3:-}" cal="${4:-daily}" delay="${5:-1h}" exec="${6:-}"
  local svc="/etc/systemd/system/${name}.service" tmr="/etc/systemd/system/${name}.timer"
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then err "Нужен root"; return 1; fi
  if [[ "$mode" == "off" ]]; then
    [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] disable + remove ${tmr}"; return 0; }
    systemctl disable --now "${name}.timer" >/dev/null 2>&1 || true
    rm -f "$svc" "$tmr"; systemctl daemon-reload 2>/dev/null || true
    return 0
  fi
  [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] write ${svc} + ${tmr} (${cal}, RandomizedDelaySec=${delay}): ${exec}"; return 0; }
  printf '[Unit]\nDescription=gorecshit: %s\nAfter=network-online.target\n\n[Service]\nType=oneshot\nNice=10\nExecStart=%s\nSuccessExitStatus=0 1\n' \
    "$desc" "$exec" >"$svc"
  printf '[Unit]\nDescription=gorecshit: %s\n\n[Timer]\nOnCalendar=%s\nRandomizedDelaySec=%s\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n' \
    "$desc" "$cal" "$delay" >"$tmr"
  systemctl daemon-reload
  systemctl enable --now "${name}.timer" >/dev/null 2>&1 || true
}

_gs_all_timers_off() {
  # для --rollback: все v2.9.0-таймеры
  local n
  for n in gorecshit-site-refresh gorecshit-selfcheck gorecshit-bg-traffic gorecshit-probe-alert gorecshit-canary; do
    systemctl disable --now "${n}.timer" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/${n}.service" "/etc/systemd/system/${n}.timer"
  done
  systemctl daemon-reload 2>/dev/null || true
}

# ---------- v2.9.0: «живой» сайт (--site-alive) ----------

site_alive_set() {
  # site_alive_set on|off — ежедневный таймер: свежая новость (шаг SITE_NEWS_DAYS), lastmod, sitemap.xml, rss.xml
  local mode="$1" nd="${SITE_NEWS_DAYS:-3}"
  [[ "$nd" =~ ^[0-9]+$ && "$nd" -ge 1 && "$nd" -le 60 ]] || nd=3
  if [[ "$mode" == "off" ]]; then
    _gs_timer_set gorecshit-site-refresh off || return 1
    ok "«Живой» сайт выключен (уже опубликованные новости остаются)"
    return 0
  fi
  if _site_replaced_by_xhttp; then
    err "Домен переведён на XHTTP. «Живой» сайт-маскировка здесь больше не используется."
    return 1
  fi
  if [[ ! -f "$SITE_STATE_FILE" && "$DRY_RUN" -eq 0 ]]; then err "Сайт-маскировка не установлена (меню 10)"; return 1; fi
  echo "Раз в сутки в случайное время: новость примерно раз в ${nd} дн. (тексты нейтральные, без сети), lastmod в sitemap.xml, rss.xml."
  echo "Каждый день новая запись у маленькой фирмы выглядит неестественно — по умолчанию шаг 3 дня (--site-news-days N)."
  _gs_timer_set gorecshit-site-refresh on "«живой» сайт — новости, sitemap, rss (без nginx)" daily 8h \
    "/usr/local/sbin/gorecshit --site-refresh --site-news-days ${nd} --yes" || return 1
  [[ "$DRY_RUN" -eq 1 ]] && return 0
  SITE_NEWS_DAYS="$nd" site_refresh_content || true
  ok "«Живой» сайт включён. Выключить: sudo gorecshit --site-alive off"
}

# ---------- v2.9.0: фоновый «обычный» исходящий трафик (--bg-traffic, по умолчанию ВЫКЛ) ----------

_bg_default_urls() {
  cat <<'URLS'
https://deb.debian.org/debian/dists/stable/InRelease
https://security.debian.org/debian-security/dists/stable-security/InRelease
https://archive.ubuntu.com/ubuntu/dists/noble/InRelease
https://cdn.jsdelivr.net/npm/jquery@3.7.1/package.json
https://cdnjs.cloudflare.com/ajax/libs/normalize/8.0.1/normalize.min.css
https://fonts.googleapis.com/css2?family=Roboto:wght@400;700&display=swap
https://www.wikipedia.org/
https://letsencrypt.org/
https://ntp.org/
https://www.kernel.org/
https://github.com/
https://registry.npmjs.org/
URLS
}

run_bg_traffic() {
  # один «тик»: 1–3 случайных GET с паузами; лимит 2 МБ на ответ
  local -a urls=()
  if [[ -s "$GS_BG_URLS_FILE" ]]; then
    mapfile -t urls < <(grep -E '^https://' "$GS_BG_URLS_FILE" || true)
  fi
  [[ ${#urls[@]} -gt 0 ]] || mapfile -t urls < <(_bg_default_urls)
  local n i u
  n=$(( (RANDOM % 3) + 1 ))
  for (( i=0; i<n; i++ )); do
    u="${urls[RANDOM % ${#urls[@]}]}"
    curl -s -o /dev/null --max-time 20 --max-filesize 2097152 -A 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36' "$u" 2>/dev/null || true
    sleep $(( (RANDOM % 40) + 5 ))
  done
  return 0
}

bg_traffic_set() {
  local mode="$1"
  if [[ "$mode" == "off" ]]; then
    _gs_timer_set gorecshit-bg-traffic off || return 1
    ok "Фоновый трафик выключен"
    return 0
  fi
  warn "Фоновый трафик: раз в ~20–40 мин 1–3 HTTPS-запроса к обычным сайтам (зеркала обновлений, CDN, новости), < 10 МБ/сутки."
  echo "  Зачем: «чистый» VPN-сервер почти не ходит в интернет сам — у обычного сервера есть свои обновления/CDN."
  echo "  ⚠️  Проверьте правила хостера (ToS): часть хостеров запрещает «искусственный» трафик. Список сайтов: ${GS_BG_URLS_FILE}"
  if [[ "${CLI_ASSUME_YES:-0}" -eq 0 && "$DRY_RUN" -eq 0 ]]; then
    _tty_usable && ! _tty_ask_yn "Включить фоновый трафик?" && { warn "Не включаю"; return 0; }
  fi
  if [[ "$DRY_RUN" -eq 0 && ! -s "$GS_BG_URLS_FILE" ]]; then
    mkdir -p "$(dirname "$GS_BG_URLS_FILE")"
    { echo "# gorecshit --bg-traffic: по одному https:// URL в строке (маленькие ответы)"; _bg_default_urls; } >"$GS_BG_URLS_FILE"
  fi
  _gs_timer_set gorecshit-bg-traffic on "фоновый обычный трафик (опционально)" '*:0/30' 15m \
    "/usr/local/sbin/gorecshit --bg-traffic-run" || return 1
  ok "Фоновый трафик включён. Выключить: sudo gorecshit --bg-traffic off"
}

# ---------- v2.9.0: ловушка сканеров (--probe-alert): лог nginx-сайта → Telegram ----------

GS_TRAP_UA_RE='zgrab|masscan|nmap|censys|shodan|python-requests|python-urllib|aiohttp|go-http-client|libwww|curl/|wget/|httpx|nuclei|sqlmap|nikto|expanse|l9explore|l9tcpid|zmeu|netcraft|internetmeasurement|palo alto|leakix|odin|binaryedge|criminalip|fofa|quake|xray-|v2ray|clash|okhttp|scanner|^-$|^$'
GS_TRAP_PATH_RE='^/(\.env|\.git|wp-login|wp-admin|xmlrpc|phpmyadmin|pma|cgi-bin|actuator|boaform|HNAP1|owa|ecp|remote|vpn|vless|vmess|xray|v2ray|trojan|reality|ws|grpc|sub|api/v1/|panel|admin|manager|login\.action|\.well-known/security|server-status|solr|console|shell|setup\.cgi)'

_trap_log_conf_write() {
  # log_format в http-контексте (conf.d) — сам по себе ничего не логирует
  local tmp
  tmp="$(mktemp)"
  cat >"$tmp" <<'NG'
# Managed by gorecshit — формат лога ловушки сканеров (--probe-alert)
log_format gs_trap '$remote_addr|$proxy_protocol_addr|$time_iso8601|$status|$request_method|$request_uri|$http_user_agent|$ssl_server_name|$server_port';
NG
  install -m 644 "$tmp" "$GS_TRAP_FMT_CONF"; rm -f "$tmp"
}

probe_alert_set() {
  # opt-in: в nginx-конфиге сайта access_log off → лог ловушки (ответы nginx НЕ меняются); таймер каждые 10 мин
  local mode="$1" conf="${SITE_NGINX_CONF}" bk=""
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then err "Нужен root"; return 1; fi
  if [[ "$mode" == "off" ]]; then
    [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] access_log off в ${conf}, rm ${GS_TRAP_FMT_CONF}, таймер off"; return 0; }
    _gs_timer_set gorecshit-probe-alert off || true
    _gs_set_state_kv SITE_TRAP 0
    if [[ -f "$conf" ]] && grep -q 'gs_trap' "$conf"; then
      bk="${conf}.gs-trap.bak"; cp -a "$conf" "$bk"
      sed -i -E 's#^([[:space:]]*)access_log [^;]* gs_trap;#\1access_log off;#' "$conf"
      if nginx -t >/dev/null 2>&1; then systemctl reload nginx 2>/dev/null || true; rm -f "$bk"
      else cp -a "$bk" "$conf"; err "nginx -t не прошёл — конфиг возвращён"; return 1; fi
    fi
    rm -f "$GS_TRAP_FMT_CONF" /etc/logrotate.d/gorecshit-trap
    nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null || true
    ok "Ловушка сканеров выключена (лог ${GS_TRAP_LOG} оставлен)"
    return 0
  fi
  if [[ ! -f "$conf" ]] || ! command -v nginx >/dev/null 2>&1; then err "Нет nginx-сайта (${conf}) — сначала сайт-маскировка (меню 10)"; return 1; fi
  echo "Ловушка: nginx сайта начнёт писать короткий лог (${GS_TRAP_LOG}, ротация 7 дней). Ответы сайта не меняются."
  echo "Раз в 10 минут лог разбирается: сканерные User-Agent, «говорящие» пути (/.env, /vless, /sub…), адреса из блок-листа сканеров."
  echo "В Telegram уходит подсеть /24 источника — не чаще раза в сутки на подсеть и не больше одного сообщения за проход."
  if [[ "${SITE_PP:-0}" -ne 1 ]]; then
    warn "Без proxy_protocol (xver) в REALITY зонды через 443 видны как 127.0.0.1 — реальные адреса будут только у :80. Полная картина: --site-proxy-protocol + xver 1 в панели"
  fi
  [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] ${GS_TRAP_FMT_CONF}; ${conf}: access_log off → ${GS_TRAP_LOG} gs_trap; nginx -t; reload; таймер 10 мин"; return 0; }
  _gs_tg_setup || warn "Telegram не настроен — находки будут только в выводе: sudo gorecshit --probe-scan"
  bk="${conf}.gs-trap.bak"; cp -a "$conf" "$bk"
  _trap_log_conf_write
  sed -i -E "s#^([[:space:]]*)access_log off;#\\1access_log ${GS_TRAP_LOG} gs_trap;#" "$conf"
  if ! nginx -t >/dev/null 2>&1; then
    cp -a "$bk" "$conf"; rm -f "$GS_TRAP_FMT_CONF"
    err "nginx -t не прошёл — всё возвращено:"; nginx -t 2>&1 | tail -3 >&2
    return 1
  fi
  rm -f "$bk"
  systemctl reload nginx 2>/dev/null || true
  printf '%s {\n  daily\n  rotate 7\n  missingok\n  notifempty\n  compress\n  delaycompress\n  create 0640 root adm\n  postrotate\n    [ -s /run/nginx.pid ] && kill -USR1 "$(cat /run/nginx.pid)" 2>/dev/null || true\n  endscript\n}\n' \
    "$GS_TRAP_LOG" >/etc/logrotate.d/gorecshit-trap
  _gs_set_state_kv SITE_TRAP 1
  _gs_timer_set gorecshit-probe-alert on "ловушка сканеров (разбор лога сайта)" '*:0/10' 2m \
    "/usr/local/sbin/gorecshit --probe-scan --yes" || return 1
  ok "Ловушка сканеров включена. Разбор вручную: sudo gorecshit --probe-scan · выключить: --probe-alert off"
}

_gs_set_state_kv() {
  # _gs_set_state_kv KEY VAL — в state-файл сайта (для повторной генерации конфига)
  [[ -f "$SITE_STATE_FILE" ]] || return 0
  if grep -q "^${1}=" "$SITE_STATE_FILE"; then sed -i "s#^${1}=.*#${1}=${2}#" "$SITE_STATE_FILE"
  else echo "${1}=${2}" >>"$SITE_STATE_FILE"; fi
}

_trap_classify() {
  # stdin — строки лога gs_trap (с 1-го байта новых), stdout — «subnet|count|reason|sample»
  local scan_ipset="${1:-}"
  awk -F'|' -v uare="$GS_TRAP_UA_RE" -v pre="$GS_TRAP_PATH_RE" -v ipset="$scan_ipset" '
    BEGIN { IGNORECASE = 1; n = split(ipset, a, " "); for (i = 1; i <= n; i++) blk[a[i]] = 1 }
    {
      if (NF < 7) next
      ip = ($2 != "" && $2 != "-") ? $2 : $1
      if (ip == "" || ip == "-") next
      if (ip ~ /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|::1$)/) next
      r = ""
      ua = $7; path = $6; m = $5
      if (tolower(ua) ~ uare) r = "UA «" substr(ua, 1, 40) "»"
      else if (path ~ pre) r = "путь " substr(path, 1, 40)
      else if (m !~ /^(GET|HEAD|POST|OPTIONS)$/) r = "метод " m
      else if ($8 == "" || $8 == "-") { if ($9 != "80") r = "TLS без SNI" }
      split(ip, o, ".")
      net = (ip ~ /:/) ? ip : o[1] "." o[2] "." o[3] ".0/24"
      if (net in blk) r = (r == "" ? "подсеть из блок-листа сканеров" : r ", блок-лист")
      if (r == "") next
      cnt[net]++; if (!(net in why)) why[net] = r
    }
    END { for (k in cnt) print k "|" cnt[k] "|" why[k] }'
}

run_probe_scan() {
  # разбор новых строк лога ловушки; Telegram — не чаще раза в сутки на подсеть, одно сообщение за проход
  step "Ловушка сканеров: разбор ${GS_TRAP_LOG}"
  [[ -r "$GS_TRAP_LOG" ]] || { _audit_info "Лога нет — ловушка не включена (--probe-alert on)"; return 0; }
  local st="${GS_STATE_DIR}/trap.state" off=0 ino size cur_ino="" lines rows sentf="${GS_STATE_DIR}/trap.sent"
  mkdir -p "$GS_STATE_DIR" 2>/dev/null || true
  ino="$(stat -c %i "$GS_TRAP_LOG" 2>/dev/null || echo 0)"; size="$(stat -c %s "$GS_TRAP_LOG" 2>/dev/null || echo 0)"
  [[ -r "$st" ]] && read -r cur_ino off <"$st" 2>/dev/null || true
  [[ "$cur_ino" == "$ino" && "${off:-0}" =~ ^[0-9]+$ && "$off" -le "$size" ]] || off=0
  lines="$(tail -c +"$(( off + 1 ))" "$GS_TRAP_LOG" 2>/dev/null | head -n 200000 || true)"
  echo "$ino $size" >"$st" 2>/dev/null || true
  local sets=""
  if command -v ipset >/dev/null 2>&1; then
    sets="$(ipset list scanner-block 2>/dev/null | grep -oE '^[0-9.]+/24' | head -20000 | paste -sd' ' - || true)"
  fi
  rows="$(_trap_classify "$sets" <<<"$lines" | sort -t'|' -k2,2nr || true)"
  if [[ -z "$rows" ]]; then _audit_ok "Новых зондов не видно"; return 0; fi
  local net cnt why msg="" now n=0 last
  now="$(date +%s)"
  touch "$sentf" 2>/dev/null || true
  while IFS='|' read -r net cnt why; do
    [[ -n "$net" ]] || continue
    _audit_warn "${net}: ${cnt} запрос(ов) — ${why}"
    last="$(awk -v k="$net" '$1 == k {print $2}' "$sentf" 2>/dev/null | tail -1 || true)"
    if [[ -z "$last" || $(( now - last )) -gt 86400 ]] && [[ "$n" -lt 10 ]]; then
      msg="${msg}${net} ×${cnt} (${why})"$'\n'; n=$((n + 1))
      { grep -v "^${net//./\\.} " "$sentf" 2>/dev/null || true; echo "$net $now"; } >"${sentf}.tmp" && mv -f "${sentf}.tmp" "$sentf"
    fi
  done <<<"$rows"
  if [[ -n "$msg" ]]; then
    if _gs_tg_send "🔎 $(hostname 2>/dev/null || echo node): зонды по сайту-маскировке"$'\n'"${msg}Ответы — обычные страницы nginx."; then
      _audit_info "Отправлено в Telegram подсетей: ${n}"
    fi
  fi
  return 0
}

# ---------- v2.9.0: канарейка (--canary) — запускать на РФ-VPS, проверяет список нод ----------

_canary_check_one() {
  # _canary_check_one HOST PORT SNI → "ok|tcp|tls"
  local h="$1" p="$2" sni="$3" out
  if ! timeout 6 bash -c "exec 3<>/dev/tcp/${h}/${p}" 2>/dev/null; then echo tcp; return 0; fi
  local hp="${h}:${p}"; [[ "$h" == *:* ]] && hp="[${h}]:${p}"
  local -a sn=(-servername "$sni")
  [[ "$sni" =~ ^[0-9.]+$ || "$sni" == *:* ]] && sn=(-noservername)
  out="$(timeout 8 openssl s_client -connect "$hp" "${sn[@]}" -tls1_3 </dev/null 2>&1 | tr -d '\0' || true)"
  if grep -q 'BEGIN CERTIFICATE' <<<"$out"; then echo ok; else echo tls; fi
}

canary_add() {
  # canary_add "HOST[:PORT] [SNI] [имя]"
  local line="$1" h
  h="${line%% *}"
  [[ -n "$h" ]] || { err "--canary-add HOST[:PORT] [SNI] [имя]"; return 1; }
  [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] + ${line} → ${GS_CANARY_LIST}"; return 0; }
  mkdir -p "$(dirname "$GS_CANARY_LIST")"
  [[ -f "$GS_CANARY_LIST" ]] || printf '# gorecshit --canary: HOST[:PORT] [SNI] [имя] — по одной ноде в строке\n' >"$GS_CANARY_LIST"
  local hh="${h%%:*}"
  if grep -qE "^${hh//./\\.}(:[0-9]+)?( |$)" "$GS_CANARY_LIST"; then warn "${hh} уже в списке"; return 0; fi
  echo "$line" >>"$GS_CANARY_LIST"
  chmod 600 "$GS_CANARY_LIST"
  ok "Добавлено в ${GS_CANARY_LIST}: ${line}"
}

run_canary() {
  # проверка всех нод из списка; алерт при смене состояния (down после 2 неудач подряд, затем «восстановлена»)
  step "Канарейка: доступность нод (TCP + TLS с SNI)"
  [[ -s "$GS_CANARY_LIST" ]] || { warn "Список пуст: sudo gorecshit --canary-add node.example.ru[:443] [SNI] [имя]"; return 0; }
  local st="${GS_STATE_DIR}/canary.state" line hp h p sni name r prev fails msg="" down=0 total=0
  mkdir -p "$GS_STATE_DIR" 2>/dev/null || true
  touch "$st" 2>/dev/null || true
  local tmp; tmp="$(mktemp)"
  while read -r hp sni name; do
    [[ -n "$hp" && "$hp" != \#* ]] || continue
    total=$((total + 1))
    h="${hp%:*}"; p="${hp##*:}"; [[ "$hp" == *:* && "$p" =~ ^[0-9]+$ ]] || { h="$hp"; p=443; }
    h="${h#[}"; h="${h%]}"
    [[ -n "$sni" && "$sni" != "-" ]] || sni="$h"
    [[ -n "$name" ]] || name="$h"
    r="$(_canary_check_one "$h" "$p" "$sni")"
    [[ "$r" == ok ]] || { sleep 5; r="$(_canary_check_one "$h" "$p" "$sni")"; }
    read -r prev fails <<<"$(awk -v k="${h}:${p}" '$1 == k {print $2, $3}' "$st" | tail -1)"
    prev="${prev:-ok}"; fails="${fails:-0}"
    if [[ "$r" == ok ]]; then
      _audit_ok "${name} (${h}:${p}, SNI ${sni}): доступна"
      [[ "$prev" == down ]] && msg="${msg}✅ ${name}: снова доступна"$'\n'
      echo "${h}:${p} ok 0" >>"$tmp"
    else
      down=$((down + 1)); fails=$((fails + 1))
      _audit_err "${name} (${h}:${p}): не отвечает (${r}) — попытка ${fails}"
      if [[ "$fails" -ge 2 && "$prev" != down ]]; then
        msg="${msg}❌ ${name} (${h}:${p}): недоступна из этой точки (${r}), 2 проверки подряд"$'\n'
        echo "${h}:${p} down ${fails}" >>"$tmp"
      else
        echo "${h}:${p} ${prev/ok/fail} ${fails}" >>"$tmp"
      fi
    fi
  done <"$GS_CANARY_LIST"
  mv -f "$tmp" "$st"
  if [[ -n "$msg" ]]; then
    _gs_tg_send "🐤 Канарейка $(hostname 2>/dev/null || echo ru-vps):"$'\n'"${msg}" || warn "Telegram не настроен/не ответил"
  fi
  _audit_info "Нод: ${total}, недоступны сейчас: ${down}"
  [[ "$down" -eq 0 ]]
}

canary_set() {
  local mode="$1"
  if [[ "$mode" == "off" ]]; then
    _gs_timer_set gorecshit-canary off || return 1
    ok "Канарейка выключена (список ${GS_CANARY_LIST} оставлен)"
    return 0
  fi
  echo "Канарейка ставится на VPS В РОССИИ (лучше у домашнего/мобильного провайдера): раз в час проверяет TCP + TLS с SNI до каждой ноды."
  echo "Ничего на ноды не ставит и к ним не подключается, кроме обычного TLS-рукопожатия как у клиента."
  [[ "$DRY_RUN" -eq 0 ]] && { _gs_tg_setup || warn "Telegram не настроен — алертов не будет, только вывод: sudo gorecshit --canary-run"; }
  _gs_timer_set gorecshit-canary on "канарейка — доступность нод из РФ" hourly 5m \
    "/usr/local/sbin/gorecshit --canary-run --yes" || return 1
  ok "Канарейка включена. Список: ${GS_CANARY_LIST} (--canary-add) · проверить сейчас: --canary-run · выключить: --canary off"
}

# ---------- v2.9.0: запасная нода (--spare-export / --spare-import) и уникальные домены ----------

suggest_unique_site() {
  # уникальный набор для новой ноды: нейтральные домены + случайные тема и сид (сайты нод не похожи друг на друга)
  local th seed
  th="$(_site_random_theme "${SITE_PREV_THEME:-}")"
  seed="$(od -An -N4 -tu4 /dev/urandom 2>/dev/null | tr -d ' ' || echo $RANDOM$RANDOM)"
  echo "Нейтральные имена (проверьте, что свободны; без vpn/proxy/…; лучше разные регистраторы для разных нод):"
  _site_suggest_domains
  echo "Тема сайта: ${th} · сид: ${seed} (у каждой ноды свои — шаблон не повторяется)"
  echo "Команда: sudo gorecshit --site-domain www.<ваш-домен> --site-theme ${th} --site-seed ${seed}"
  SPARE_THEME="$th"; SPARE_SEED="$seed"
}

spare_export() {
  # архив для быстрого подъёма замены: настройки gorecshit без секретов и сертификатов
  local out="${1:-}" ts tmp d
  ts="$(date +%Y%m%d-%H%M%S)"
  [[ -n "$out" ]] || out="${GS_SPARE_DIR}/gorecshit-spare-${ts}.tar.gz"
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then err "Нужен root"; return 1; fi
  step "Запасной комплект ноды → ${out}"
  [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] tar: state сайта, реестр, список канарейки, sysctl/ufw-настройки gorecshit, bringup.sh (без ключей/сертификатов/токенов)"; return 0; }
  tmp="$(mktemp -d)"; d="${tmp}/spare"; mkdir -p "$d"
  SITE_DOMAIN=""; _site_load_state >/dev/null 2>&1 || true
  [[ -f "$SITE_STATE_FILE" ]] && grep -vE '^(SITE_DOMAIN|SITE_EMAIL|SITE_SEED|SITE_ROOT|SITE_THEME|SITE_BRAND|SITE_CITY|SITE_EPOCH)=' "$SITE_STATE_FILE" >"${d}/site.env.template" 2>/dev/null || true
  [[ -f "$GS_REGISTRY_FILE" ]] && cp -a "$GS_REGISTRY_FILE" "${d}/old-node.env" 2>/dev/null || true
  [[ -f "$GS_CANARY_LIST" ]] && cp -a "$GS_CANARY_LIST" "${d}/canary.list" 2>/dev/null || true
  [[ -f "$GS_BG_URLS_FILE" ]] && cp -a "$GS_BG_URLS_FILE" "${d}/bg-traffic.urls" 2>/dev/null || true
  cp -a /etc/sysctl.d/*gorecshit* "${d}/" 2>/dev/null || true
  command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null >"${d}/ufw-status.txt" || true
  suggest_unique_site >"${d}/NEW-DOMAIN.txt"
  cat >"${d}/bringup.sh" <<EOF
#!/usr/bin/env bash
# Подъём замены ноды (gorecshit ${VERSION}). Запуск на НОВОМ сервере под root:
#   bash bringup.sh www.<новый-домен> [PANEL_IP]
set -euo pipefail
D="\${1:?нужен новый домен: bash bringup.sh www.example.ru [PANEL_IP]}"
P="\${2:-}"
command -v gorecshit >/dev/null 2>&1 || bash <(curl -fsSL https://raw.githubusercontent.com/gorecvpn/gorecshit/main/install.sh) --yes \${P:+--panel-ip "\$P"}
gorecshit --site-domain "\$D" --site-theme ${SPARE_THEME} --site-seed ${SPARE_SEED} --yes
[ -f canary.list ] && install -m 600 -D canary.list ${GS_CANARY_LIST} || true
echo "Дальше: A-запись \$D → IP нового сервера; в панели новая нода + target/serverNames из вывода выше;"
echo "        в Hosts замените адрес старой ноды на \$D (не IP). Потом: gorecshit --audit"
EOF
  chmod 700 "${d}/bringup.sh"
  cat >"${d}/README.txt" <<EOF
Запасной комплект gorecshit ${VERSION}, создан $(date '+%F %T %Z') на $(hostname 2>/dev/null).
Внутри НЕТ приватных ключей REALITY, сертификатов, токенов Telegram и пользователей — их выдаёт панель/LE заново.
1) Купите/подготовьте новый домен (NEW-DOMAIN.txt — варианты; не берите домен старой ноды: он уже в CT-логах рядом со старым IP).
2) Новый сервер: скопируйте архив, tar xzf …; cd spare; bash bringup.sh www.<новый-домен> <IP панели>
3) Или: sudo gorecshit --spare-import архив.tar.gz (распакует и покажет шаги)
EOF
  mkdir -p "$(dirname "$out")"
  ( umask 077; tar -C "$tmp" -czf "$out" spare )
  rm -rf "$tmp"
  ok "Готово: ${out} (0600). Скопируйте его с ноды заранее — в день блокировки старый IP может быть недоступен"
}

spare_import() {
  local f="${1:-}" dst="${GS_SPARE_DIR}/imported"
  [[ -s "$f" ]] || { err "--spare-import ФАЙЛ.tar.gz"; return 1; }
  if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then err "Нужен root"; return 1; fi
  tar -tzf "$f" 2>/dev/null | grep -qvE '^spare(/|$)' && { err "Архив не похож на запасной комплект gorecshit"; return 1; }
  [[ "$DRY_RUN" -eq 1 ]] && { echo "[DRY] tar xzf ${f} → ${dst}"; return 0; }
  rm -rf "$dst"; mkdir -p "$dst"
  tar -C "$dst" -xzf "$f" --no-same-owner
  ok "Распаковано в ${dst}/spare"
  sed -n '1,40p' "${dst}/spare/README.txt" 2>/dev/null || true
  [[ -f "${dst}/spare/NEW-DOMAIN.txt" ]] && cat "${dst}/spare/NEW-DOMAIN.txt"
  echo "Запуск: cd ${dst}/spare && bash bringup.sh www.<новый-домен> [IP панели]"
}

# ---------- v2.11.0: ускорение ноды (меню 11 → 21, --speed-tune) ----------
# 1) sysctl: BBR + fq + буферы (/etc/sysctl.d/99-zz-bbr.conf, значения как в speed-tune.sh и configure_sysctl)
# 2) nginx → Xray (xhttp): upstream keepalive 64, без буферизации, http/1.1, Connection "", таймауты 300s, http2
# Xray и параметры xhttp (packet-up, GET, X-Data, xmux …) не трогаются. Панель Remnawave не трогается.
SPEED_TUNE_BACKUP_ROOT="/var/lib/gorecshit"
SPEED_NGINX_ETC="/etc/nginx"
SPEED_SYSCTL_FILE="/etc/sysctl.d/99-zz-bbr.conf"
SPEED_MODULES_FILE="/etc/modules-load.d/gorecshit-bbr.conf"
SPEED_SYSCTL_BODY=""
SPEED_SYSCTL_KEYS="net.core.default_qdisc net.ipv4.tcp_congestion_control net.core.rmem_max net.core.wmem_max net.core.rmem_default net.core.wmem_default net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.core.somaxconn net.core.netdev_max_backlog net.ipv4.tcp_fastopen net.ipv4.tcp_mtu_probing net.ipv4.tcp_slow_start_after_idle net.ipv4.tcp_notsent_lowat fs.file-max net.netfilter.nf_conntrack_max"

_speed_sysctl_body() {
  # _speed_sysctl_body HEADER QDISC WITH_BBR(1|0) → SPEED_SYSCTL_BODY
  local header="$1" qdisc="$2" bbr="${3:-1}"
  SPEED_SYSCTL_BODY="${header}
net.core.default_qdisc = ${qdisc}
"
  if [[ "$bbr" -eq 1 ]]; then
    SPEED_SYSCTL_BODY+="net.ipv4.tcp_congestion_control = bbr
"
  fi
  SPEED_SYSCTL_BODY+="net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.ipv4.tcp_rmem = 4096 131072 67108864
net.ipv4.tcp_wmem = 4096 131072 67108864
net.core.somaxconn = 4096
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_notsent_lowat = 16384
fs.file-max = 2097152
net.netfilter.nf_conntrack_max = 1048576
"
}

_tune_bbr_available() {
  # rc 0 — bbr есть среди доступных; при apply пробуем modprobe tcp_bbr
  local avail=""
  if [[ "${DRY_RUN:-0}" -eq 0 ]]; then modprobe tcp_bbr >/dev/null 2>&1 || true; fi
  avail="$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || cat /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null || true)"
  [[ " ${avail} " == *" bbr "* ]]
}

_tune_norm() { tr -s '[:space:]' ' ' <<<"${1:-}" | sed 's/^ //; s/ $//'; }

tune_sysctl() {
  step "sysctl: BBR + fq + буферы (${SPEED_SYSCTL_FILE})"
  local qdisc="fq" bbr=1 ts bk k want got body line f conflict="" iface root
  if modprobe sch_fq >/dev/null 2>&1 || [[ -d /sys/module/sch_fq ]] || grep -qw fq /proc/sys/net/core/default_qdisc 2>/dev/null; then
    qdisc="fq"
  elif [[ "${DRY_RUN:-0}" -eq 1 ]]; then
    qdisc="fq"
  else
    qdisc="fq_codel"
    warn "модуль sch_fq недоступен — ставлю default_qdisc=fq_codel"
  fi
  if _tune_bbr_available; then
    ok "tcp_bbr доступен ($(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || echo '?'))"
  else
    bbr=0
    warn "tcp_bbr недоступен в этом ядре — BBR не включаю (остальное применяю). Проверьте: sysctl net.ipv4.tcp_available_congestion_control"
  fi
  ts="$(date +%Y%m%d-%H%M%S)"
  bk="${SPEED_TUNE_BACKUP_ROOT}/speed-tune-${ts}"
  _speed_sysctl_body "# Managed by ${SCRIPT_NAME} ${VERSION} — speed-tune: BBR + ${qdisc} + throughput buffers" "$qdisc" "$bbr"
  body="$SPEED_SYSCTL_BODY"
  if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
    printf '%b[DRY]%b бэкап %s и текущих значений → %s/\n' "${C_YEL}" "${C_RESET}" "$SPEED_SYSCTL_FILE" "$bk"
    printf '%b[DRY]%b write %s:\n' "${C_YEL}" "${C_RESET}" "$SPEED_SYSCTL_FILE"
    sed 's/^/      /' <<<"$body"
    [[ "$bbr" -eq 1 ]] && printf '%b[DRY]%b write %s (tcp_bbr) + modprobe tcp_bbr\n' "${C_YEL}" "${C_RESET}" "$SPEED_MODULES_FILE"
    printf '%b[DRY]%b sysctl --system, затем вывод фактических значений (sysctl -n)\n' "${C_YEL}" "${C_RESET}"
    return 0
  fi
  local same=0
  if [[ -f "$SPEED_SYSCTL_FILE" && "$(cat "$SPEED_SYSCTL_FILE" 2>/dev/null)" == "${body%$'\n'}" ]]; then
    if [[ "$bbr" -eq 0 ]] || grep -qx 'tcp_bbr' "$SPEED_MODULES_FILE" 2>/dev/null; then same=1; fi
  fi
  if [[ "$same" -eq 1 ]]; then
    ok "${SPEED_SYSCTL_FILE} уже содержит нужные значения — файл не меняю (повторно применяю и проверяю)"
  else
  mkdir -p "$bk"
  chmod 700 "$bk" 2>/dev/null || true
  [[ -e "$SPEED_SYSCTL_FILE" ]] && cp -a "$SPEED_SYSCTL_FILE" "$bk/"
  [[ -e "$SPEED_MODULES_FILE" ]] && cp -a "$SPEED_MODULES_FILE" "$bk/"
  : >"$bk/sysctl.before"
  for k in $SPEED_SYSCTL_KEYS; do
    printf '%s = %s\n' "$k" "$(sysctl -n "$k" 2>/dev/null || echo '<нет>')" >>"$bk/sysctl.before"
  done
  ok "Бэкап: ${bk}/ (прежние значения: sysctl.before${SPEED_SYSCTL_FILE:+, файл ${SPEED_SYSCTL_FILE##*/} если был})"
  backup_file "$SPEED_SYSCTL_FILE"
  backup_file "$SPEED_MODULES_FILE"
  local existed_sysctl=0 existed_mod=0
  [[ -e "$SPEED_SYSCTL_FILE" ]] && existed_sysctl=1
  [[ -e "$SPEED_MODULES_FILE" ]] && existed_mod=1
  write_content "$SPEED_SYSCTL_FILE" "$body"
  chmod 644 "$SPEED_SYSCTL_FILE" 2>/dev/null || true
  if [[ "$bbr" -eq 1 ]]; then
    write_content "$SPEED_MODULES_FILE" "# Managed by ${SCRIPT_NAME} ${VERSION} — BBR после перезагрузки
tcp_bbr
"
    chmod 644 "$SPEED_MODULES_FILE" 2>/dev/null || true
  elif [[ -e "$SPEED_MODULES_FILE" ]] && grep -q "Managed by ${SCRIPT_NAME}" "$SPEED_MODULES_FILE" 2>/dev/null; then
    rm -f "$SPEED_MODULES_FILE"
  fi
  local rb=""
  [[ "$existed_sysctl" -eq 0 ]] && rb+="rm -f $(printf '%q' "$SPEED_SYSCTL_FILE")"$'\n'
  [[ "$existed_mod" -eq 0 && "$bbr" -eq 1 ]] && rb+="rm -f $(printf '%q' "$SPEED_MODULES_FILE")"$'\n'
  [[ -n "$rb" ]] && _rb_append_block "gorecshit-speed-sysctl" "${rb}sysctl --system >/dev/null 2>&1 || true"
  fi
  sysctl --system >/dev/null 2>&1 || true
  sysctl -p "$SPEED_SYSCTL_FILE" >/dev/null 2>&1 || true
  # tc: только одиночный root-qdisc (pfifo_fast/fq_codel); mq на многоочередных NIC не трогаем — не режем скорость
  if [[ "$qdisc" == "fq" ]]; then
    iface="$(ip -o route show default 2>/dev/null | awk '{print $5; exit}' || true)"
    if [[ -n "$iface" ]] && command -v tc >/dev/null 2>&1; then
      root="$(tc qdisc show dev "$iface" 2>/dev/null | awk 'NR==1 {print $2}' || true)"
      case "$root" in
        pfifo_fast|fq_codel|pfifo) tc qdisc replace dev "$iface" root fq 2>/dev/null && ok "tc: ${iface} root ${root} → fq" || warn "tc qdisc replace ${iface} не удался (не критично)" ;;
        fq) log "tc: ${iface} уже root fq" ;;
        *) log "tc: ${iface} root=${root:-?} — не меняю (fq станет qdisc по умолчанию для новых очередей / после перезагрузки)" ;;
      esac
    fi
  fi
  echo
  echo "Применено (sysctl -n), ожидалось из ${SPEED_SYSCTL_FILE}:"
  local bad=0
  while IFS= read -r line; do
    [[ "$line" == *=* && "$line" != \#* ]] || continue
    k="${line%%=*}"; k="$(_tune_norm "$k")"
    want="$(_tune_norm "${line#*=}")"
    got="$(_tune_norm "$(sysctl -n "$k" 2>/dev/null || true)")"
    if [[ -z "$got" ]]; then
      printf '  %-44s %s\n' "$k" "— (ключа нет в этом ядре/модуле)"
    elif [[ "$got" == "$want" ]]; then
      printf '  %-44s %s\n' "$k" "$got"
    else
      printf '  %-44s %s  (ожидалось %s)\n' "$k" "$got" "$want"; bad=1
    fi
  done <<<"$body"
  if [[ "$bbr" -eq 0 ]]; then
    printf '  %-44s %s\n' "net.ipv4.tcp_congestion_control" "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?') (bbr недоступен)"
  fi
  if [[ "$bad" -eq 1 ]]; then
    for f in /etc/sysctl.conf /etc/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf /run/sysctl.d/*.conf; do
      [[ -f "$f" && "$f" != "$SPEED_SYSCTL_FILE" ]] || continue
      for k in net.core.default_qdisc net.ipv4.tcp_congestion_control net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.ipv4.tcp_fastopen net.ipv4.tcp_mtu_probing; do
        if grep -qE "^[[:space:]]*${k//./\\.}[[:space:]]*=" "$f" 2>/dev/null; then conflict+=" ${f}(${k##*.})"; fi
      done
    done
    warn "часть значений не совпала с файлом.${conflict:+ Те же ключи задают:${conflict}.} Файлы 99-zz-* и /etc/sysctl.conf применяются последними — проверьте порядок."
  else
    ok "sysctl применён и сохранится после перезагрузки (${SPEED_SYSCTL_FILE})"
  fi
  return 0
}

_tune_nginx_py() {
  # _tune_nginx_py DEST — python-разборщик nginx.conf (см. комментарии в файле)
  cat >"$1" <<'GS_TUNE_PY'
#!/usr/bin/env python3
# gorecshit speed-tune: tweak nginx locations that proxy to local Xray (xhttp).
# usage: nginx_tune.py STAGEDIR MODERN(0|1) PORTS(comma) FILE...
# Writes STAGEDIR/manifest.tsv ("REALPATH<TAB>STAGEFILE" per changed file); notes on stdout.
# exit: 0 ok (matches found, maybe no changes), 11 no matching location, 2 parse error
import os, re, sys

KEEPALIVE = "64"
WANT = [  # (directive, args-normalized, text)
    ("proxy_http_version", ["1.1"], "proxy_http_version 1.1;"),
    ("proxy_buffering", ["off"], "proxy_buffering off;"),
    ("proxy_request_buffering", ["off"], "proxy_request_buffering off;"),
    ("proxy_read_timeout", ["300s"], "proxy_read_timeout 300s;"),
    ("proxy_send_timeout", ["300s"], "proxy_send_timeout 300s;"),
]
CONN_TEXT = 'proxy_set_header Connection "";'


class Node:
    __slots__ = ("words", "start", "end", "kids", "bstart", "bend", "parent", "isblock")

    def __init__(self):
        self.words = []; self.kids = []; self.parent = None
        self.start = self.end = self.bstart = self.bend = -1
        self.isblock = False

    @property
    def name(self):
        return self.words[0][0] if self.words else ""

    @property
    def args(self):
        return [unq(w[0]) for w in self.words[1:]]


def unq(s):
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    return s


def tokenize(t):
    i, n, out = 0, len(t), []
    while i < n:
        c = t[i]
        if c in " \t\r\n":
            i += 1
        elif c == "#":
            while i < n and t[i] != "\n":
                i += 1
        elif c in ";{}":
            out.append((c, i, i + 1)); i += 1
        else:
            s = i
            while i < n:
                c = t[i]
                if c in "\"'":
                    q = c; i += 1
                    while i < n and t[i] != q:
                        i += 2 if t[i] == "\\" else 1
                    i += 1
                elif c == "$" and i + 1 < n and t[i + 1] == "{":
                    while i < n and t[i] != "}":
                        i += 1
                    i += 1
                elif c in " \t\r\n;{}" or c == "#" and i == s:
                    break
                elif c == "\\":
                    i += 2
                else:
                    i += 1
            out.append(("w", s, i))
    return out


def parse(text):
    toks = tokenize(text)
    root = Node(); root.isblock = True
    stack = [root]; cur = None
    for kind, s, e in toks:
        if kind == "w":
            if cur is None:
                cur = Node(); cur.start = s; cur.parent = stack[-1]
            cur.words.append((text[s:e], s, e))
        elif kind == ";":
            if cur is None:
                continue
            cur.end = e; stack[-1].kids.append(cur); cur = None
        elif kind == "{":
            if cur is None:
                cur = Node(); cur.start = s; cur.parent = stack[-1]
            cur.isblock = True; cur.bstart = e
            stack[-1].kids.append(cur); stack.append(cur); cur = None
        else:  # }
            if len(stack) < 2:
                raise ValueError("лишняя }")
            b = stack.pop(); b.bend = s; b.end = e
    if len(stack) != 1 or cur is not None:
        raise ValueError("несбалансированные скобки или оборванная директива")
    return root


def walk(n):
    for k in n.kids:
        yield k
        if k.isblock:
            yield from walk(k)


def line_start(text, pos):
    j = text.rfind("\n", 0, pos) + 1
    return j if text[j:pos].strip() == "" else None


def indent_of(text, pos):
    j = text.rfind("\n", 0, pos) + 1
    m = re.match(r"[ \t]*", text[j:pos])
    return m.group(0) if m else ""


def del_span(text, n):
    """span to delete a whole directive (incl. its own line when alone on it)"""
    s, e = n.start, n.end
    ls = line_start(text, s)
    if ls is not None:
        k = e
        while k < len(text) and text[k] in " \t\r":
            k += 1
        if k >= len(text) or text[k] == "\n":
            return ls, min(k + 1, len(text))
    return s, e


def main():
    stage, modern, ports, files = sys.argv[1], sys.argv[2] == "1", sys.argv[3].split(","), sys.argv[4:]
    ports = [p for p in ports if p]
    os.makedirs(stage, exist_ok=True)
    texts, trees = {}, {}
    for f in files:
        try:
            texts[f] = open(f, encoding="utf-8", errors="surrogateescape").read()
            trees[f] = parse(texts[f])
        except Exception as ex:  # noqa
            print("ERROR: %s: не разобрать (%s) — файл пропущен" % (f, ex)); continue
    files = [f for f in files if f in trees]
    # global upstreams
    ups = {}  # name -> (file, node, [servers])
    for f in files:
        for n in walk(trees[f]):
            if n.name == "upstream" and n.isblock and len(n.args) == 1:
                srv = [k.args[0] for k in n.kids if k.name == "server" and k.args]
                ups[n.args[0]] = (f, n, srv)
    names = set(ups)
    edits = {f: [] for f in files}
    notes = []
    created = {}  # (file, port) -> name
    uptouched = set()
    found = 0
    srv_http2 = set()

    def up_match(name, port):
        u = ups.get(name)
        return bool(u) and len(u[2]) == 1 and u[2][0] == "127.0.0.1:" + port

    def fix_keepalive(f, un):
        uf, un_node, _ = ups[un]
        if (uf, un) in uptouched:
            return
        uptouched.add((uf, un))
        t = texts[uf]
        ka = [k for k in un_node.kids if k.name == "keepalive"]
        if len(ka) == 1 and ka[0].args == [KEEPALIVE]:
            return
        if ka:
            first = ka[0]
            w = first.words[1]
            edits[uf].append((w[1], w[2], KEEPALIVE))
            for x in ka[1:]:
                edits[uf].append(del_span(t, x) + ("",))
        else:
            last = un_node.kids[-1]
            ind = indent_of(t, last.start) or (indent_of(t, un_node.start) + "    ")
            edits[uf].append((last.end, last.end, "\n%skeepalive %s;" % (ind, KEEPALIVE)))
        notes.append("upstream %s (%s): keepalive %s" % (un, os.path.basename(uf), KEEPALIVE))

    for f in files:
        t = texts[f]
        for loc in [n for n in walk(trees[f]) if n.name == "location" and n.isblock]:
            pp = [k for k in loc.kids if k.name == "proxy_pass" and len(k.words) == 2]
            if len(pp) != 1:
                continue
            target = unq(pp[0].words[1][0])
            m = re.match(r"^http://127\.0\.0\.1:(\d+)(/.*)?$", target)
            mu = re.match(r"^http://([A-Za-z0-9_.-]+)(/.*)?$", target)
            port = None; upname = None
            if m and m.group(1) in ports:
                port = m.group(1)
            elif mu and not m:
                for p in ports:
                    if up_match(mu.group(1), p):
                        port, upname = p, mu.group(1)
                        break
            if port is None:
                continue
            found += 1
            where = "%s: location %s" % (os.path.basename(f), " ".join(loc.args))
            if any(k.name == "proxy_set_header" and k.args and k.args[0].lower() == "upgrade" for k in loc.kids):
                notes.append("SKIP %s — есть proxy_set_header Upgrade (WebSocket), Connection \"\" его сломает" % where)
                continue
            ind = indent_of(t, pp[0].start)
            # --- upstream
            if upname is None:
                srv = loc.parent
                while srv is not None and srv.name != "server":
                    srv = srv.parent
                upname = None
                for (cf, cp), cn in created.items():
                    if cf == f and cp == port:
                        upname = cn
                if upname is None:
                    for nm, (uf, _, _) in ups.items():
                        if uf == f and up_match(nm, port):
                            upname = nm; break
                if upname is None:
                    base = "gorecshit_xray" if port == "10000" else "gorecshit_xray_" + port
                    nm, i = base, 1
                    while nm in names:
                        i += 1; nm = "%s_%d" % (base, i)
                    upname = nm; names.add(nm); created[(f, port)] = nm
                    anchor = srv if srv is not None else loc
                    ls = line_start(t, anchor.start)
                    pos = anchor.start if ls is None else ls
                    sind = indent_of(t, anchor.start)
                    blk = "%supstream %s {\n%s    server 127.0.0.1:%s;\n%s    keepalive %s;\n%s}\n\n" % (
                        sind, nm, sind, port, sind, KEEPALIVE, sind)
                    if ls is None:
                        blk = "upstream %s { server 127.0.0.1:%s; keepalive %s; }\n" % (nm, port, KEEPALIVE)
                    edits[f].append((pos, pos, blk))
                    notes.append("%s: создан upstream %s → 127.0.0.1:%s (keepalive %s)" % (os.path.basename(f), nm, port, KEEPALIVE))
                suffix = (m.group(2) or "") if m else ""
                w = pp[0].words[1]
                edits[f].append((w[1], w[2], "http://%s%s" % (upname, suffix)))
                notes.append("%s: proxy_pass → http://%s%s" % (where, upname, suffix))
            else:
                fix_keepalive(f, upname)
            # --- directives in location
            adds = []
            for name, want, text in WANT:
                cur = [k for k in loc.kids if k.name == name]
                if len(cur) == 1 and cur[0].args == want:
                    continue
                if cur:
                    w = cur[0].words[1]
                    edits[f].append((w[1], cur[0].end - 1, want[0]))
                    for x in cur[1:]:
                        edits[f].append(del_span(t, x) + ("",))
                else:
                    adds.append(text)
                notes.append("%s: %s" % (where, text))
            cur = [k for k in loc.kids if k.name == "proxy_set_header" and k.args and k.args[0].lower() == "connection"]
            if not (len(cur) == 1 and cur[0].args == ["Connection", ""]):
                if cur:
                    c0 = cur[0]
                    edits[f].append((c0.start, c0.end, CONN_TEXT))
                    for x in cur[1:]:
                        edits[f].append(del_span(t, x) + ("",))
                else:
                    adds.append(CONN_TEXT)
                notes.append("%s: %s" % (where, CONN_TEXT))
            if adds:
                pos = pp[0].end
                edits[f].append((pos, pos, "".join("\n%s%s" % (ind, a) for a in adds)))
            # --- http2 on the 443 ssl listeners of the enclosing server
            srv = loc.parent
            while srv is not None and srv.name != "server":
                srv = srv.parent
            if srv is not None and id(srv) not in srv_http2:
                srv_http2.add(id(srv))
                ls_ = [k for k in srv.kids if k.name == "listen" and k.args
                       and re.search(r"(^|:)443$", k.args[0]) and "ssl" in k.args and "quic" not in k.args]
                has_on = any(k.name == "http2" and k.args and k.args[0] == "on" for k in srv.kids)
                if ls_ and not has_on and not any("http2" in k.args for k in ls_):
                    if modern:
                        last = ls_[-1]
                        edits[f].append((last.end, last.end, "\n%shttp2 on;" % indent_of(t, last.start)))
                        notes.append("%s: http2 on;" % where)
                    else:
                        for k in ls_:
                            edits[f].append((k.end - 1, k.end - 1, " http2"))
                        notes.append("%s: listen 443 ssl http2" % where)
    if not found:
        print("NONE")
        return 11
    man = open(os.path.join(stage, "manifest.tsv"), "w")
    for i, f in enumerate(files):
        es = sorted(edits[f], key=lambda x: (x[0], x[1]), reverse=True)
        if not es:
            continue
        t = texts[f]
        prev = None
        for s, e, r in es:
            if prev is not None and e > prev:
                print("ERROR: %s: пересекающиеся правки — файл пропущен" % f); t = None; break
            t = t[:s] + r + t[e:]
            prev = s
        if t is None or t == texts[f]:
            continue
        try:
            parse(t)
        except Exception as ex:  # noqa
            print("ERROR: %s: результат не разбирается (%s) — файл пропущен" % (f, ex)); continue
        sf = os.path.join(stage, "f%d" % i)
        open(sf, "w", encoding="utf-8", errors="surrogateescape").write(t)
        man.write("%s\t%s\n" % (f, sf))
    man.close()
    for n_ in notes:
        print("NOTE: " + n_)
    print("FOUND: %d" % found)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as ex:  # noqa
        print("ERROR: %s" % ex)
        sys.exit(2)
GS_TUNE_PY
}

tune_nginx() {
  step "nginx → Xray (xhttp): ускорение проксирования"
  local etc="$SPEED_NGINX_ETC" f real stage py out rc=0 tports="" modern=0 p st
  local -a cands=() files=() chg_real=() chg_stage=() chg_bak=()
  if ! command -v nginx >/dev/null 2>&1; then log "nginx не установлен — часть nginx пропущена"; return 0; fi
  if ! command -v python3 >/dev/null 2>&1; then warn "нужен python3 для разбора конфигов nginx — часть nginx пропущена"; return 0; fi
  [[ -d "$etc" ]] || { log "${etc} не найден — часть nginx пропущена"; return 0; }
  tports="10000"
  [[ -n "${XH_PORT_SET:-}" ]] && tports="${XH_PORT}"
  for st in "$XH_STATE_DIR"/xhttp-*.env; do
    [[ -f "$st" ]] || continue
    p="$(_xh_state_get "$st" XH_PORT)"
    [[ "$p" =~ ^[0-9]+$ && ",${tports}," != *",${p},"* ]] && tports+=",${p}"
  done
  cands=("$etc/nginx.conf" "$etc"/conf.d/*.conf "$etc"/sites-enabled/*)
  for f in "${cands[@]}"; do
    [[ -e "$f" ]] || continue
    real="$(readlink -f "$f" 2>/dev/null || printf '%s' "$f")"
    [[ -f "$real" ]] || continue
    case " ${files[*]-} " in *" ${real} "*) continue ;; esac
    files+=("$real")
  done
  [[ ${#files[@]} -gt 0 ]] || { log "конфигов nginx не найдено — пропускаю"; return 0; }
  _site_nginx_ge_1251 && modern=1
  stage="$(mktemp -d /var/tmp/gorecshit-tune.XXXXXX 2>/dev/null || mktemp -d)"
  py="${stage}/nginx_tune.py"
  out="${stage}/out.txt"
  _tune_nginx_py "$py"
  python3 "$py" "${stage}/st" "$modern" "$tports" "${files[@]}" >"$out" 2>&1 || rc=$?
  if [[ "$rc" -eq 11 ]]; then
    log "location с proxy_pass на 127.0.0.1:${tports//,/ или :} не найден (conf.d, sites-enabled, nginx.conf) — часть nginx пропущена"
    rm -rf -- "$stage"; return 0
  elif [[ "$rc" -ne 0 ]]; then
    warn "разбор конфигов nginx не удался (код ${rc}): $(head -c 300 "$out" | tr '\n' ' ') — nginx не трогаю"
    rm -rf -- "$stage"; return 0
  fi
  local line
  while IFS= read -r line; do
    case "$line" in
      ERROR:*|"NOTE: SKIP"*) warn "${line#NOTE: }" ;;
      NOTE:*) log "${line#NOTE: }" ;;
    esac
  done <"$out"
  if [[ ! -s "${stage}/st/manifest.tsv" ]]; then
    ok "nginx уже настроен (upstream keepalive, буферы, таймауты, http2) — ничего не меняю"
    rm -rf -- "$stage"; return 0
  fi
  while IFS=$'\t' read -r real f; do
    [[ -n "$real" ]] || continue
    chg_real+=("$real"); chg_stage+=("$f")
  done <"${stage}/st/manifest.tsv"
  if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
    local i
    for i in "${!chg_real[@]}"; do
      printf '%b[DRY]%b %s будет изменён (бэкап → %s/), diff:\n' "${C_YEL}" "${C_RESET}" "${chg_real[$i]}" "$XH_BACKUP_DIR"
      diff -u "${chg_real[$i]}" "${chg_stage[$i]}" | tail -n +3 | sed 's/^/      /' || true
    done
    printf '%b[DRY]%b nginx -t → reload; при ошибке откат из бэкапа\n' "${C_YEL}" "${C_RESET}"
    rm -rf -- "$stage"; return 0
  fi
  if ! nginx -t >/dev/null 2>&1; then
    warn "nginx -t не проходит ещё ДО правок — nginx не трогаю. Исправьте конфиг: nginx -t"
    nginx -t 2>&1 | tail -5 >&2 || true
    rm -rf -- "$stage"; return 0
  fi
  local i tmp bak
  for i in "${!chg_real[@]}"; do
    real="${chg_real[$i]}"
    bak="$(_xh_backup_conf "$real" "$(basename "$real" .conf)")"
    chg_bak+=("$bak")
    backup_file "$real"
    tmp="$(dirname "$real")/.${real##*/}.tune.$$"
    cp -p "$real" "$tmp"
    cat "${chg_stage[$i]}" >"$tmp"
    mv -f "$tmp" "$real"
  done
  if ! nginx -t >/dev/null 2>&1; then
    err "nginx -t не прошёл после правок — возвращаю прежние конфиги:"
    nginx -t 2>&1 | tail -6 >&2 || true
    for i in "${!chg_real[@]}"; do cp -a "${chg_bak[$i]}" "${chg_real[$i]}"; done
    if nginx -t >/dev/null 2>&1; then ok "откат выполнен, nginx -t OK"; else err "после отката nginx -t всё ещё не проходит — проверьте вручную"; fi
    rm -rf -- "$stage"; return 1
  fi
  if ! _xh_nginx_reload; then
    err "nginx не перезагрузился — возвращаю прежние конфиги (journalctl -u nginx)"
    for i in "${!chg_real[@]}"; do cp -a "${chg_bak[$i]}" "${chg_real[$i]}"; done
    if nginx -t >/dev/null 2>&1; then _xh_nginx_reload >/dev/null 2>&1 || true; fi
    rm -rf -- "$stage"; return 1
  fi
  for i in "${!chg_real[@]}"; do ok "nginx: ${chg_real[$i]} обновлён (бэкап ${chg_bak[$i]:-—})"; done
  _rb_append_block "gorecshit-speed-nginx" 'nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null || true'
  rm -rf -- "$stage"
  return 0
}

run_speed_tune() {
  local part="${SPEED_TUNE_PART:-all}" ans="" rc=0
  step "Ускорение ноды (--speed-tune): ${part}"
  echo "Что делается: sysctl (BBR + fq + буферы 64 МБ, переживает перезагрузку) и nginx → Xray для xhttp"
  echo "(upstream keepalive 64, без буферизации, HTTP/1.1, Connection \"\", таймауты 300s, http2). Xray и параметры xhttp не меняются."
  if [[ "${DRY_RUN:-0}" -eq 0 ]]; then
    if [[ "$(id -u)" -ne 0 ]]; then err "Нужен root: sudo gorecshit --speed-tune"; return 1; fi
    if [[ "${CLI_ASSUME_YES:-0}" -eq 0 ]]; then
      if _tty_usable; then
        prompt_user "Применить? Бэкапы в ${SPEED_TUNE_BACKUP_ROOT}/ [y/N] " ans
        [[ "$ans" =~ ^[YyДд]$ ]] || { warn "Отменено"; return 1; }
      else
        err "Нет терминала для вопроса: запустите в TTY, добавьте --yes или --dry-run"
        return 1
      fi
    fi
    preflight
    write_rollback_script
  fi
  if [[ "$part" == all || "$part" == sysctl ]]; then tune_sysctl || rc=1; fi
  if [[ "$part" == all || "$part" == nginx ]]; then tune_nginx || rc=1; fi
  if [[ "$rc" -eq 0 ]]; then
    [[ "${DRY_RUN:-0}" -eq 1 ]] || ok "Готово. Откат запуска: $(rollback_hint_cmd)  (бэкапы sysctl: ${SPEED_TUNE_BACKUP_ROOT}/speed-tune-*, nginx: ${XH_BACKUP_DIR}/)"
  fi
  return "$rc"
}

speed_tune_menu() {
  local a="" old="${DRY_RUN:-0}" rc=0
  echo
  echo "  1) 📋 Показать план (ничего не меняет, --speed-tune --dry-run)"
  echo "  2) 🚀 Применить всё: sysctl + nginx"
  echo "  3) ⚙️  Только sysctl (BBR, fq, буферы)"
  echo "  4) 🌐 Только nginx для xhttp"
  echo "  0) ← Назад"
  prompt_user 'Пункт [0-4]: ' a
  case "$a" in
    1) DRY_RUN=1; SPEED_TUNE_PART=all; run_speed_tune || rc=1; DRY_RUN="$old" ;;
    2) SPEED_TUNE_PART=all; run_speed_tune || rc=1 ;;
    3) SPEED_TUNE_PART=sysctl; run_speed_tune || rc=1 ;;
    4) SPEED_TUNE_PART=nginx; run_speed_tune || rc=1 ;;
    *) return 0 ;;
  esac
  SPEED_TUNE_PART=all
  return "$rc"
}

# ---------- v2.9.0: меню 11 ----------

anti_detect_menu() {
  local c=""
  while true; do
    echo
    printf '%b🧭 Защита от обнаружения — дополнительные инструменты:%b\n' "${C_BOLD}" "${C_RESET}"
    echo "  1) 🔎 Найти SNI среди соседей по /24 (--find-sni, медленно, только чтение)"
    echo "  2) 📰 Обновить контент сайта сейчас (новости, sitemap; --site-refresh)"
    echo "  3) ⏱  Автообновление сайта раз в сутки: включить (--site-autorefresh on)"
    echo "  4) ⏹  Автообновление сайта: выключить"
    echo "  5) 🌍 Профиль «обычный сайт»: ping отвечает, закрытые порты → RST (--web-profile on)"
    echo "  6) 🔇 Профиль «обычный сайт»: выключить (вернуть тишину)"
    echo "  7) 🧩 Запасной вход xhttp + REALITY на другом порту (--helper-xhttp, JSON для панели)"
    echo "  8) ⚡ Hysteria2 по UDP (--helper-hy2, JSON для панели)"
    echo "  9) 🧊 Тест заморозки «16 КБ» и доступности из РФ (--freeze-test)"
    echo "  10) ✅ Самопроверка сейчас (--selfcheck)"
    echo "  11) 📅 Ежедневная самопроверка (+ Telegram по желанию): включить"
    echo "  12) 🗑  Ежедневная самопроверка: выключить"
    echo "  13) 🔗 Проверить подписку: не светится ли IP ноды (--sub-check, ссылка не сохраняется)"
    echo "  14) 👥 Нагрузка на IP: пользователи и соединения сейчас (--conn-warn)"
    echo "  15) 🌱 «Живой» сайт: новости, sitemap, rss по таймеру — включить / выключить (--site-alive)"
    echo "  16) 🚗 Фоновый обычный трафик — включить / выключить (--bg-traffic, по умолчанию выкл)"
    echo "  17) 🪤 Ловушка сканеров + Telegram — включить / выключить (--probe-alert)"
    echo "  18) 🐤 Канарейка (ставить на РФ-VPS): добавить ноду / включить / выключить / проверить"
    echo "  19) 🧳 Запасной комплект для замены ноды (--spare-export)"
    echo "  20) 🎲 Идеи домена + уникальная тема/сид для новой ноды (--suggest-domains)"
    echo "  21) 🚀 Ускорение ноды: BBR/sysctl + nginx для xhttp (--speed-tune, есть план без изменений)"
    echo "  0) ← Назад"
    prompt_user 'Пункт [0-21]: ' c
    case "$c" in
      1) run_find_sni || true ;;
      2) site_refresh_content || true ;;
      3) site_autorefresh_set on || true ;;
      4) site_autorefresh_set off || true ;;
      5) web_profile_set on || true ;;
      6) web_profile_set off || true ;;
      7) local p=""; prompt_user 'Порт (Enter = 8443): ' p; HELPER_XHTTP_PORT="${p:-8443}"; helper_xhttp || true ;;
      8) local p2=""; prompt_user 'UDP-порт (Enter = 443): ' p2; HELPER_HY2_PORT="${p2:-443}"; helper_hy2 || true ;;
      9) run_freeze_test || true ;;
      10) run_selfcheck || true ;;
      11) selfcheck_install on || true ;;
      12) selfcheck_install off || true ;;
      13) local su=""
          if _tty_usable; then read -r -s -p 'Ссылка подписки (ввод скрыт): ' su </dev/tty || true; echo; fi
          SUB_CHECK_URL="$su"; run_sub_check || true; SUB_CHECK_URL="" ;;
      14) _audit_conn_load || true ;;
      15) local a15=""; prompt_user '1 — включить, 2 — выключить: ' a15
          case "$a15" in 1) site_alive_set on || true ;; 2) site_alive_set off || true ;; esac ;;
      16) local a16=""; prompt_user '1 — включить, 2 — выключить: ' a16
          case "$a16" in 1) bg_traffic_set on || true ;; 2) bg_traffic_set off || true ;; esac ;;
      17) local a17=""; prompt_user '1 — включить, 2 — выключить, 3 — разобрать лог сейчас: ' a17
          case "$a17" in 1) probe_alert_set on || true ;; 2) probe_alert_set off || true ;; 3) run_probe_scan || true ;; esac ;;
      18) local a18="" n18=""; prompt_user '1 — добавить ноду, 2 — включить, 3 — выключить, 4 — проверить сейчас: ' a18
          case "$a18" in
            1) prompt_user 'HOST[:PORT] [SNI] [имя]: ' n18; [[ -n "$n18" ]] && { canary_add "$n18" || true; } ;;
            2) canary_set on || true ;; 3) canary_set off || true ;; 4) run_canary || true ;;
          esac ;;
      19) spare_export "" || true ;;
      20) suggest_unique_site || true ;;
      21) speed_tune_menu || true ;;
      0|q|Q|"") return 0 ;;
      *) warn "Неизвестный пункт: $c" ;;
    esac
  done
}

run_hardening() {
  system_upgrade
  install_packages
  configure_sysctl
  configure_nofile
  configure_resolv_v4
  configure_ssh
  configure_fail2ban
  install_blocklist
  configure_ufw
  configure_anti_probe
  configure_docker_user
  configure_egress_guard
  configure_stealth
  configure_decoy_web
  configure_site || warn "Сайт-маскировка не установлена (остальная защита применена) — повтор: gorecshit --site-domain <домен>"
  [[ "${SITE_STRICT_FAIL:-0}" -eq 1 ]] && warn "Сайт-маскировка: строгая самопроверка TLS 1.3 / HTTP/2 не пройдена (см. выше) — gorecshit --audit"
  configure_hostname_tz
  configure_docker_journal
  maybe_apply_docker_daemon_restart
  configure_certbot_hooks
  migrate_boot_order 0 || warn "Порядок запуска firewall: см. выше — повтор: sudo gorecshit --fix-boot"
  final_verify
  install_cli_command  # ensure CLI after hardening
  restore_apt_timers
}

main() {
  parse_args "$@"
  if [[ -z "$PANEL_IP" && -n "${GORECSHIT_PANEL_IP:-}" ]]; then
    PANEL_IP="$GORECSHIT_PANEL_IP"
  fi

  printf '%b%s%b v%s\n' "${C_BOLD}" "$SCRIPT_NAME" "${C_RESET}" "$VERSION"

  # Always refresh CLI entrypoint when root (does not re-run hardening)
  install_cli_command

  if [[ "$DO_UPDATE_ONLY" -eq 1 ]]; then
    self_update_from_github
    exit 0
  fi

  if [[ "$DO_FIX_BOOT_ONLY" -eq 1 ]]; then
    run_fix_boot_only
    exit 0
  fi

  if [[ "$DO_SITE_FIX443_ONLY" -eq 1 ]]; then
    if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then err "Нужен root: sudo gorecshit --site-fix-443"; exit 1; fi
    site_fix_443 1 || exit 1
    exit 0
  fi

  # v2.9.1 speedtest — read-only, до миграций, Xray не трогаем
  if [[ "$DO_SPEEDTEST" -eq 1 ]]; then run_speedtest || exit $?; exit 0; fi
  # v2.10.0 VLESS XHTTP через nginx + TLS
  if [[ "$DO_XHTTP_NGINX" -eq 1 ]]; then run_xhttp_nginx_only || exit 1; exit 0; fi
  if [[ "$DO_XHTTP_SITE" -eq 1 ]]; then xhttp_site_switch || exit 1; exit 0; fi
  if [[ "$DO_XHTTP_JSON" -eq 1 ]]; then xhttp_show_json || exit 1; exit 0; fi
  # v2.11.0 ускорение ноды (sysctl + nginx → Xray)
  if [[ "$DO_SPEED_TUNE" -eq 1 ]]; then run_speed_tune || exit 1; exit 0; fi

  # v2.9.0 one-shot инструменты (до миграций: ничего лишнего на живой ноде не запускают)
  if [[ "$DO_FIND_SNI" -eq 1 ]]; then run_find_sni; exit $?; fi
  if [[ "$DO_FREEZE_TEST" -eq 1 ]]; then run_freeze_test; exit 0; fi
  if [[ "$DO_SUB_CHECK" -eq 1 && "$DO_AUDIT" -eq 0 ]]; then run_sub_check; exit $?; fi
  if [[ "$DO_SUGGEST" -eq 1 ]]; then suggest_unique_site; exit 0; fi
  if [[ "$DO_BG_RUN" -eq 1 ]]; then run_bg_traffic; exit 0; fi
  if [[ -n "$SITE_ALIVE$BG_TRAFFIC$PROBE_ALERT$CANARY_MODE$CANARY_ADD$SPARE_IMPORT" || "$DO_PROBE_SCAN" -eq 1 || "$DO_CANARY_RUN" -eq 1 || "$DO_SPARE_EXPORT" -eq 1 ]]; then
    if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then err "Нужен root (sudo gorecshit …)"; exit 1; fi
    local _rc2=0
    if [[ -n "$SITE_ALIVE" ]]; then site_alive_set "$SITE_ALIVE" || _rc2=1; fi
    if [[ -n "$BG_TRAFFIC" ]]; then bg_traffic_set "$BG_TRAFFIC" || _rc2=1; fi
    if [[ -n "$PROBE_ALERT" ]]; then probe_alert_set "$PROBE_ALERT" || _rc2=1; fi
    if [[ "$DO_PROBE_SCAN" -eq 1 ]]; then run_probe_scan || _rc2=1; fi
    if [[ -n "$CANARY_ADD" ]]; then canary_add "$CANARY_ADD" || _rc2=1; fi
    if [[ -n "$CANARY_MODE" ]]; then canary_set "$CANARY_MODE" || _rc2=1; fi
    if [[ "$DO_CANARY_RUN" -eq 1 ]]; then run_canary || _rc2=1; fi
    if [[ "$DO_SPARE_EXPORT" -eq 1 ]]; then spare_export "$SPARE_EXPORT" || _rc2=1; fi
    if [[ -n "$SPARE_IMPORT" ]]; then spare_import "$SPARE_IMPORT" || _rc2=1; fi
    exit "$_rc2"
  fi
  if [[ "$HELPER_XHTTP" -eq 1 || "$HELPER_HY2" -eq 1 ]]; then
    [[ "$HELPER_XHTTP" -eq 1 ]] && { helper_xhttp || exit 1; }
    [[ "$HELPER_HY2" -eq 1 ]] && { helper_hy2 || exit 1; }
    exit 0
  fi
  if [[ "$DO_SITE_REFRESH" -eq 1 || -n "$SITE_AUTOREFRESH" || -n "$WEB_PROFILE" || "$DO_SELFCHECK" -eq 1 || -n "$SELFCHECK_MODE" ]]; then
    if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then err "Нужен root (sudo gorecshit …)"; exit 1; fi
    local _rc=0
    if [[ "$DO_SITE_REFRESH" -eq 1 ]]; then site_refresh_content || _rc=1; fi
    if [[ -n "$SITE_AUTOREFRESH" ]]; then site_autorefresh_set "$SITE_AUTOREFRESH" || _rc=1; fi
    if [[ -n "$WEB_PROFILE" ]]; then web_profile_set "$WEB_PROFILE" || _rc=1; fi
    if [[ -n "$SELFCHECK_MODE" ]]; then selfcheck_install "$SELFCHECK_MODE" || _rc=1; fi
    if [[ "$DO_SELFCHECK" -eq 1 ]]; then run_selfcheck || _rc=1; fi
    exit "$_rc"
  fi

  # v2.8.1 one-time migration on existing nodes (not for read-only audit / dpi / rollback / dry-run)
  if [[ "$(id -u)" -eq 0 && "$DRY_RUN" -eq 0 && "$DO_AUDIT" -eq 0 && "$DO_DPI_CHECK" -eq 0 \
        && "$DO_SPEEDTEST" -eq 0 && "$DO_STATUS_ONLY" -eq 0 && "$DO_ROLLBACK" -eq 0 && ! -f "$BOOT_ORDER_MARKER" ]]; then
    migrate_boot_order 0 || warn "Миграция порядка запуска firewall не завершена — повтор: sudo gorecshit --fix-boot"
  fi
  # v2.8.3: сайт public на ноде держит 443 → selfsteal (ничего не делает, если режим уже selfsteal)
  if [[ "$(id -u)" -eq 0 && "$DRY_RUN" -eq 0 && "$DO_AUDIT" -eq 0 && "$DO_DPI_CHECK" -eq 0 \
        && "$DO_SPEEDTEST" -eq 0 && "$DO_STATUS_ONLY" -eq 0 && "$DO_ROLLBACK" -eq 0 && "$DO_SITE_ONLY" -eq 0 && "$DO_SITE" -eq 0 ]]; then
    site_fix_443 0 || warn "Сайт-маскировка не переведена в selfsteal — повтор: sudo gorecshit --site-fix-443"
  fi

  # Interactive menu when TTY and no --yes and not a one-shot action flag
  # Also open menu when invoked as `gorecshit` with zero args (even if not a TTY? require TTY)
  if [[ "$ASSUME_YES" -eq 0 && "$DO_ROLLBACK" -eq 0 && "$CHECK_ONLY" -eq 0 \
        && "$DO_REFRESH_LISTS_ONLY" -eq 0 && "$DO_STATUS_ONLY" -eq 0 && "$DO_DPI_CHECK" -eq 0 \
        && "$DO_AUDIT" -eq 0 && "$DO_SPEEDTEST" -eq 0 \
        && "$DO_FINGERPRINT_ONLY" -eq 0 \
        && "$DO_SITE_ONLY" -eq 0 \
        && "$DO_UPDATE_ONLY" -eq 0 \
        && "$DO_FIX_BOOT_ONLY" -eq 0 \
        && "$DO_SITE_FIX443_ONLY" -eq 0 \
        && -t 0 && -t 1 ]]; then
    interactive_menu
  fi

  if [[ "$DO_STATUS_ONLY" -eq 1 ]]; then
    show_status_summary || true
    exit 0
  fi

  if [[ "$DO_DPI_CHECK" -eq 1 ]]; then
    run_dpi_check
    exit 0
  fi

  if [[ "$DO_AUDIT" -eq 1 ]]; then
    run_node_audit
    exit 0
  fi

  if [[ "$DO_FINGERPRINT_ONLY" -eq 1 ]]; then
    run_fingerprint_only
    exit 0
  fi

  if [[ "$DO_SITE_ONLY" -eq 1 ]]; then
    run_site_only
    exit 0
  fi

  if [[ "$DO_REFRESH_LISTS_ONLY" -eq 1 ]]; then
    if [[ "$(id -u)" -ne 0 ]]; then err "Must run as root"; exit 1; fi
    if [[ -x /usr/local/sbin/scanner-block-refresh.sh ]]; then
      /usr/local/sbin/scanner-block-refresh.sh
      exit 0
    fi
    warn "Защита ещё не установлена — списки сканеров обновляет пункт 1 (он их и ставит)"
    if [[ "$CLI_ASSUME_YES" -eq 1 ]] || ! _tty_usable; then
      err "scanner-block-refresh.sh не установлен — сначала: gorecshit → пункт 1 (или --panel-ip X --yes)"
      exit 1
    fi
    if _tty_ask_yn "Запустить полную установку защиты сейчас (пункт 1)?"; then
      DO_REFRESH_LISTS_ONLY=0
      apply_modules_csv "all"
      prompt_panel_ip
      FROM_MENU=1
      ASSUME_YES=1
    else
      log "Ок, установку не запускаем. Позже: gorecshit → пункт 1"
      exit 0
    fi
  fi

  if [[ "$DO_ROLLBACK" -eq 1 ]]; then
    if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then err "Must run as root"; exit 1; fi
    do_rollback
  fi

  prompt_panel_ip
  preflight
  detect_remnanode
  write_rollback_script

  if [[ "$ASSUME_YES" -eq 0 && "$DRY_RUN" -eq 0 ]] && can_prompt_user; then
    echo
    log "Будет применён hardening: panel=${PANEL_IP} node_port=${NODE_PORT} clients=${CLIENT_PORTS} udp=${CLIENT_UDP_PORTS} mode=${MODE} relays=${RELAY_IPS}"
    local ans
    prompt_user 'Продолжить? [y/N] ' ans
    [[ "$ans" =~ ^[Yy]$ ]] || { warn "Отменено"; exit 0; }
  fi

  run_hardening
}

main "$@"
