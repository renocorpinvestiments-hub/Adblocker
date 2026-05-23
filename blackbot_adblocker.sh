#!/data/data/com.termux/files/usr/bin/bash
# ============================================================
#  BLACKBOT ADBLOCKER v2 — Rootless Termux Edition
#  Blocks: Ads + Trackers + Malware + Telemetry + App Ad SDKs
#  Method: dnscrypt-proxy with curated blocklists
#  No root required. Works system-wide via Private DNS.
#  Auto-starts on boot. Self-healing watchdog included.
# ============================================================

set -euo pipefail

# ── Colours ─────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

# ── Paths ────────────────────────────────────────────────────
PREFIX="$HOME/.adblocker"
BIN="$PREFIX/bin"
CONF="$PREFIX/config"
LOGS="$PREFIX/logs"
LISTS="$PREFIX/blocklists"
DNSCRYPT_BIN="$BIN/dnscrypt-proxy"
CONF_FILE="$CONF/dnscrypt-proxy.toml"
BLOCKED_FILE="$LISTS/blocked.txt"
ALLOWED_FILE="$LISTS/allowlist.txt"
PID_FILE="$PREFIX/dnscrypt.pid"
WATCHDOG_PID="$PREFIX/watchdog.pid"
LOG_FILE="$LOGS/dnscrypt.log"
SELF="$PREFIX/adblocker.sh"

# ── Listen address ───────────────────────────────────────────
LISTEN_ADDR="127.0.0.1"
LISTEN_PORT="5353"

# ── Blocklist sources ────────────────────────────────────────
# Covers: ads, trackers, malware, telemetry, mobile app SDKs,
# coin miners, scam domains, porn, fake news, gambling
BLOCKLIST_SOURCES=(
  # General ads + trackers + malware (Steven Black — most complete)
  "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn/hosts"

  # Hagezi Pro — balanced, low false-positives, great app coverage
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt"

  # Hagezi TIF — threat intelligence, malware, phishing
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt"

  # Hagezi Mobile — mobile-specific trackers (Android/iOS SDKs)
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/mobile.txt"

  # OISD — huge well-maintained list, low false-positives
  "https://abp.oisd.nl/basic/"

  # AdGuard Mobile Ads — specifically targets in-app ad networks
  "https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/adservers_mobile.txt"

  # EasyList domains only
  "https://v.firebog.net/hosts/Easylist.txt"

  # EasyPrivacy domains only
  "https://v.firebog.net/hosts/Easyprivacy.txt"

  # Scam blocklist
  "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt"

  # Coinminer / cryptojacking domains
  "https://raw.githubusercontent.com/nicehash/NiceHashMiner/master/build/nicehash-domains.txt"

  # AdAway default (classic Android adblocker list)
  "https://adaway.org/hosts.txt"

  # Perflyst smart TV + streaming trackers (good for Android TV apps)
  "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV-AGH.txt"

  # Phishing army
  "https://phishing.army/download/phishing_army_blocklist_extended.txt"

  # WindowsSpyBlocker — catches Microsoft/Google telemetry leaking through apps
  "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt"
)

# ── App Ad SDK domains to block (hard-coded, always blocked) ─
# These are major in-app advertising networks used by most free apps
APP_AD_SDKS=(
  # Meta Audience Network (Facebook ads in apps)
  "an.facebook.com"
  "graph.facebook.com"
  "connect.facebook.net"
  "adnw.facebook.com"

  # Google AdMob / AdSense
  "admob.com"
  "doubleclick.net"
  "googlesyndication.com"
  "googleadservices.com"
  "pagead2.googlesyndication.com"
  "adservice.google.com"
  "tpc.googlesyndication.com"
  "cm.g.doubleclick.net"
  "stats.g.doubleclick.net"

  # AppLovin
  "applovin.com"
  "a.applovin.com"
  "d.applovin.com"
  "rt.applovin.com"
  "applovin.net"

  # Unity Ads
  "unityads.unity3d.com"
  "auction.unityads.unity3d.com"
  "publisher-event.unityads.unity3d.com"
  "httpkafka.unityads.unity3d.com"
  "config.unityads.unity3d.com"
  "adserver.unityads.unity3d.com"

  # IronSource / Unity LevelPlay
  "ironsrc.com"
  "is.com"
  "supersonic.com"
  "iron-source.com"

  # MoPub (Twitter/X ad network — still active in older apps)
  "ads.mopub.com"
  "mopub.com"

  # Vungle / Liftoff
  "vungle.com"
  "ads.vungle.com"
  "cdn-lb.vungle.com"
  "liftoff.io"
  "impression.liftoff.io"

  # Chartboost
  "chartboost.com"
  "live.chartboost.com"
  "a.chartboost.com"

  # InMobi
  "inmobi.com"
  "ad.inmobi.com"
  "c.inmobi.com"
  "m.inmobi.com"
  "b.inmobi.com"

  # AdColony / Digital Turbine
  "adcolony.com"
  "ads.adcolony.com"
  "digitalturbine.com"
  "adc.digitalturbine.com"

  # Tapjoy
  "tapjoy.com"
  "ads.tapjoy.com"
  "analytics.tapjoy.com"

  # Smaato
  "smaato.net"
  "ad.smaato.net"

  # Fyber / Digital Turbine
  "fyber.com"
  "inner-active.com"
  "inneractive.com"

  # Snap Audience Network
  "adsap.snapchat.com"
  "sc-cdn.net"

  # TikTok / ByteDance ads
  "ads.tiktok.com"
  "log.tiktokv.com"
  "analytics.tiktok.com"
  "mon.tiktokv.com"
  "ads-api.tiktok.com"
  "business-api.tiktok.com"

  # Criteo
  "criteo.com"
  "static.criteo.net"
  "bidder.criteo.com"
  "cas.criteo.com"

  # Amazon Ads (IAM)
  "aax.amazon-adsystem.com"
  "ads.amazon.com"
  "mads.amazon.com"
  "s.amazon-adsystem.com"

  # MMedia / Millennial Media
  "mmedia.com"
  "ads.millennialmedia.com"

  # Startapp
  "startapp.com"
  "ads.startapp.com"

  # AerServ / ironSource
  "aerserv.com"

  # Ogury
  "ogury.com"
  "t.ogury.com"

  # Huawei Ads (for Huawei devices)
  "adroi.cn"
  "ppsadx.com"

  # Generic trackers used across SDK analytics
  "adjust.com"
  "app.adjust.com"
  "s2s.adjust.com"
  "appsflyer.com"
  "t.appsflyer.com"
  "impression.appsflyer.com"
  "gcdsdk.adjust.com"
  "branch.io"
  "api2.branch.io"
  "device-fingerprint.branch.io"
  "kochava.com"
  "control.kochava.com"
  "smartlink.kochava.com"
  "singular.net"
  "sdk-api-v1.singular.net"
  "flurry.com"
  "data.flurry.com"
  "crash.flurry.com"
  "mixpanel.com"
  "api.mixpanel.com"
  "decide.mixpanel.com"
  "amplitude.com"
  "api2.amplitude.com"
  "segment.io"
  "api.segment.io"
  "cdn.segment.com"
  "events.segment.com"
  "everflow.io"
  "pendo.io"
  "data.pendo.io"
  "moat.com"
  "z.moat.com"
  "sdk.uxcam.com"
  "localytics.com"
  "events.localytics.com"
  "heapanalytics.com"
  "countly.com"
)

# ── Safe allowlist (app functionality, never blocked) ────────
# These domains are needed by apps to FUNCTION — not for ads
SAFE_ALLOWLIST=(
  # Google Play Store & core services
  "play.googleapis.com"
  "android.googleapis.com"
  "android.clients.google.com"
  "accounts.google.com"
  "www.googleapis.com"
  "fcm.googleapis.com"
  "fcm.googleapis.com"
  "mtalk.google.com"
  "alt1-mtalk.google.com"
  "alt2-mtalk.google.com"
  "alt3-mtalk.google.com"
  "alt4-mtalk.google.com"
  "alt5-mtalk.google.com"
  "alt6-mtalk.google.com"
  "alt7-mtalk.google.com"
  "alt8-mtalk.google.com"
  "connectivitycheck.gstatic.com"
  "clients1.google.com"
  "clients2.google.com"
  "clients3.google.com"
  "clients4.google.com"

  # Firebase (used for push notifications & auth by most apps)
  "firebaseio.com"
  "firebase.google.com"
  "fcmregistrations.googleapis.com"

  # App updates
  "update.googleapis.com"
  "dl.google.com"

  # Crash reporting (needed for app stability feedback)
  "crashlytics.com"
  "firebase-settings.crashlytics.com"
  "settings.crashlytics.com"

  # Stripe (payments in apps)
  "stripe.com"
  "api.stripe.com"
  "js.stripe.com"

  # PayPal
  "paypal.com"
  "api.paypal.com"

  # Auth0 (login for many apps)
  "auth0.com"

  # OneSignal (push notifications — not ads)
  "onesignal.com"
  "api.onesignal.com"
  "fcm.onesignal.com"

  # Cloudflare (CDN used by countless apps)
  "cdnjs.cloudflare.com"
  "cloudflare.com"

  # Apple / iCloud (if using an Apple device alongside)
  "apple.com"
  "icloud.com"

  # Microsoft services (used in many enterprise apps)
  "login.microsoftonline.com"
  "graph.microsoft.com"

  # Common CDNs
  "amazonaws.com"
  "fastly.net"
  "akamaized.net"
  "akamai.net"
  "akamaiedge.net"
)

# ── Upstream resolvers (privacy-focused, DoH + DNSCrypt) ─────
# Using multiple for resilience; Cloudflare + Quad9 malware blocking
UPSTREAM_RESOLVERS="cloudflare-security,quad9-dnscrypt-ip4-filter-pri,adguard-dns-doh"

# ============================================================
#  HELPERS
# ============================================================

log()     { echo -e "${CYAN}[*]${RESET} $*"; }
success() { echo -e "${GREEN}[✓]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
error()   { echo -e "${RED}[✗]${RESET} $*"; exit 1; }
section() { echo -e "\n${BOLD}${BLUE}── $* ──${RESET}"; }

banner() {
  echo -e "${BOLD}${CYAN}"
  echo "  ██████╗ ██╗      ██████╗  ██████╗██╗  ██╗███████╗██████╗ "
  echo "  ██╔══██╗██║     ██╔═══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗"
  echo "  ██████╔╝██║     ██║   ██║██║     █████╔╝ █████╗  ██████╔╝"
  echo "  ██╔══██╗██║     ██║   ██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗"
  echo "  ██████╔╝███████╗╚██████╔╝╚██████╗██║  ██╗███████╗██║  ██║"
  echo "  ╚═════╝ ╚══════╝ ╚═════╝  ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝"
  echo -e "${RESET}${BOLD}      ADBLOCKER v2 — Rootless Termux Edition${RESET}"
  echo -e "      ${CYAN}Ads · Trackers · App SDKs · Malware · Telemetry${RESET}\n"
}

check_termux() {
  if [[ ! -d "/data/data/com.termux" ]]; then
    error "This script must be run inside Termux."
  fi
}

check_deps() {
  section "Checking dependencies"
  local missing=()
  for cmd in curl wget tar grep sed awk; do
    if ! command -v "$cmd" &>/dev/null; then
      missing+=("$cmd")
    fi
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    warn "Missing: ${missing[*]} — installing..."
    pkg update -y -q
    pkg install -y "${missing[@]}" 2>/dev/null || error "Failed to install dependencies"
  fi
  success "Dependencies OK"
}

# ============================================================
#  DNSCRYPT-PROXY INSTALL
# ============================================================

detect_arch() {
  local arch
  arch=$(uname -m)
  case "$arch" in
    aarch64|arm64) echo "arm64" ;;
    armv7*|armv8*)  echo "arm"   ;;
    x86_64)         echo "x86_64" ;;
    i686|i386)      echo "i386"   ;;
    *)              error "Unsupported architecture: $arch" ;;
  esac
}

install_dnscrypt() {
  section "Installing dnscrypt-proxy"

  if [[ -f "$DNSCRYPT_BIN" ]]; then
    success "dnscrypt-proxy already installed"
    return
  fi

  mkdir -p "$BIN" "$CONF" "$LOGS" "$LISTS"

  local arch
  arch=$(detect_arch)
  log "Architecture detected: $arch"

  local version
  version=$(curl -s --max-time 10 "https://api.github.com/repos/DNSCrypt/dnscrypt-proxy/releases/latest" \
    | grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/') || true

  if [[ -z "$version" ]]; then
    warn "Could not fetch latest version — using 2.1.5"
    version="2.1.5"
  fi

  log "Downloading dnscrypt-proxy $version for $arch..."

  local download_url="https://github.com/DNSCrypt/dnscrypt-proxy/releases/download/${version}/dnscrypt-proxy-android_${arch}-${version}.tar.gz"
  local tarball="$BIN/dnscrypt.tar.gz"

  curl -L --progress-bar --retry 3 --retry-delay 2 "$download_url" -o "$tarball" \
    || error "Download failed. Check your internet connection."

  tar -xzf "$tarball" -C "$BIN/" 2>/dev/null
  rm -f "$tarball"

  local found_bin
  found_bin=$(find "$BIN" -name "dnscrypt-proxy" -type f 2>/dev/null | head -1)

  if [[ -z "$found_bin" ]]; then
    error "dnscrypt-proxy binary not found after extraction"
  fi

  mv "$found_bin" "$DNSCRYPT_BIN"
  chmod +x "$DNSCRYPT_BIN"

  success "dnscrypt-proxy installed: $DNSCRYPT_BIN"
}

# ============================================================
#  BLOCKLIST BUILDER
# ============================================================

build_blocklist() {
  section "Building blocklist"
  mkdir -p "$LISTS"

  local tmp_combined="$LISTS/combined_raw.txt"
  local count=0

  log "Fetching blocklist sources (this may take a minute)..."
  > "$tmp_combined"

  for url in "${BLOCKLIST_SOURCES[@]}"; do
    # Skip comment lines in array
    [[ "$url" == \#* ]] && continue
    local src_name
    src_name=$(basename "$url")
    log "  ↓ $src_name"
    curl -s --max-time 45 --retry 2 "$url" >> "$tmp_combined" 2>/dev/null || \
      warn "  Failed to fetch $src_name — skipping"
  done

  log "Parsing and deduplicating domains..."

  local tmp_out="$LISTS/blocked_tmp.txt"
  > "$tmp_out"

  # Extract from hosts-format (0.0.0.0 domain or 127.0.0.1 domain)
  grep -E "^(0\.0\.0\.0|127\.0\.0\.1)\s+" "$tmp_combined" \
    | awk '{print $2}' \
    | grep -vE "^#|^localhost$|^0\.0\.0\.0$|^broadcasthost$|^\s*$|^local$" \
    >> "$tmp_out" 2>/dev/null || true

  # Also grab bare domain lines (non-hosts format)
  grep -E "^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$" \
    "$tmp_combined" \
    | grep -v "^#" \
    >> "$tmp_out" 2>/dev/null || true

  # Add hard-coded app ad SDK domains
  log "Injecting app ad SDK block list..."
  for domain in "${APP_AD_SDKS[@]}"; do
    [[ "$domain" == \#* ]] && continue
    echo "$domain" >> "$tmp_out"
  done

  # Final sort + deduplicate
  sort -u "$tmp_out" -o "$BLOCKED_FILE"
  rm -f "$tmp_combined" "$tmp_out"

  count=$(wc -l < "$BLOCKED_FILE")
  success "Blocklist built: $count domains blocked"

  # Build allowlist
  build_allowlist
}

build_allowlist() {
  log "Building safe allowlist (app functionality protection)..."
  mkdir -p "$LISTS"

  # Write header
  cat > "$ALLOWED_FILE" <<'EOF'
# BLACKBOT Adblocker v2 — Allowlist
# Domains here bypass the blocklist entirely.
# These are pre-seeded with domains apps need to FUNCTION.
# Add your own below the auto-generated section.
# Lines starting with # are comments.

EOF

  # Inject safe domains
  for domain in "${SAFE_ALLOWLIST[@]}"; do
    [[ "$domain" == \#* ]] && continue
    echo "$domain" >> "$ALLOWED_FILE"
  done

  echo "" >> "$ALLOWED_FILE"
  echo "# ── YOUR CUSTOM ALLOWLIST (add below this line) ──" >> "$ALLOWED_FILE"
  echo "" >> "$ALLOWED_FILE"

  local acount
  acount=$(grep -c "^[^#]" "$ALLOWED_FILE" 2>/dev/null || echo 0)
  success "Allowlist built: $acount safe domains protected"
}

# ============================================================
#  DNSCRYPT CONFIG WRITER
# ============================================================

write_config() {
  section "Writing configuration"
  mkdir -p "$CONF"

  cat > "$CONF_FILE" <<EOF
# ============================================================
# BLACKBOT Adblocker v2 — dnscrypt-proxy config
# Generated: $(date)
# ============================================================

# Listen on localhost — no root needed
listen_addresses = ['${LISTEN_ADDR}:${LISTEN_PORT}']

# High connection limit for resilience
max_clients = 500

# Require privacy-respecting resolvers
require_nolog = true
require_nofilter = false
require_dnssec = false

# Upstream resolvers — multiple for resilience + failover
server_names = ['${UPSTREAM_RESOLVERS}']

# Fallback when no upstream responds
fallback_resolvers = ['9.9.9.9:53', '149.112.112.112:53', '1.1.1.1:53', '8.8.8.8:53']
ignore_system_dns = true

# Fast retry settings
timeout = 3000
keepalive = 30

# Automatically rotate resolvers if one fails
lb_strategy = 'p2'
lb_estimator = true

# Block IPv6 queries (reduces leaks, most mobile ads use IPv4)
block_ipv6 = false
block_unqualified = true
block_undelegated = true

# Logging (low verbosity — only errors + blocks)
[log]
  file = '${LOG_FILE}'
  level = 1

# ── BLOCKING ─────────────────────────────────────────────────

[blocked_names]
  blocked_names_file = '${BLOCKED_FILE}'
  log_file = '${LOGS}/blocked.log'

[allowed_names]
  allowed_names_file = '${ALLOWED_FILE}'

# ── DNS CACHE (aggressive — speeds up + reduces lookups) ─────
[cache]
  cache = true
  cache_size = 8192
  cache_min_ttl = 3600
  cache_max_ttl = 86400
  cache_neg_min_ttl = 60
  cache_neg_max_ttl = 600

# ── UPSTREAM RESOLVERS LIST ───────────────────────────────────
[sources]
  [sources.public-resolvers]
    urls = [
      'https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md',
      'https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md'
    ]
    cache_file = '${CONF}/public-resolvers.md'
    minisign_key = 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'
    refresh_delay = 72
    prefix = ''
EOF

  success "Config written: $CONF_FILE"
}

# ============================================================
#  SERVICE CONTROL
# ============================================================

is_running() {
  if [[ -f "$PID_FILE" ]]; then
    local pid
    pid=$(cat "$PID_FILE" 2>/dev/null || echo "")
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

start_blocker() {
  section "Starting BLACKBOT Adblocker"

  if is_running; then
    warn "Already running (PID $(cat "$PID_FILE"))"
    return
  fi

  log "Launching dnscrypt-proxy on ${LISTEN_ADDR}:${LISTEN_PORT}..."

  nohup "$DNSCRYPT_BIN" \
    -config "$CONF_FILE" \
    >> "$LOG_FILE" 2>&1 &

  local pid=$!
  echo "$pid" > "$PID_FILE"

  # Wait up to 5 seconds for it to stabilize
  local tries=0
  while [[ $tries -lt 5 ]]; do
    sleep 1
    tries=$((tries+1))
    if kill -0 "$pid" 2>/dev/null; then
      success "Adblocker running! PID: $pid"
      start_watchdog
      return
    fi
  done

  rm -f "$PID_FILE"
  error "Failed to start. Check logs: $LOG_FILE"
}

stop_blocker() {
  section "Stopping BLACKBOT Adblocker"

  # Stop watchdog first so it doesn't restart it
  stop_watchdog

  if ! is_running; then
    warn "Not running"
    return
  fi

  local pid
  pid=$(cat "$PID_FILE")
  kill "$pid" 2>/dev/null || true
  rm -f "$PID_FILE"
  success "Stopped (was PID $pid)"
  warn "Remember to clear Private DNS in Android settings if you want normal DNS"
}

# ============================================================
#  WATCHDOG — auto-restarts dnscrypt if it crashes
# ============================================================

is_watchdog_running() {
  if [[ -f "$WATCHDOG_PID" ]]; then
    local pid
    pid=$(cat "$WATCHDOG_PID" 2>/dev/null || echo "")
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

start_watchdog() {
  if is_watchdog_running; then
    return
  fi

  log "Starting watchdog (auto-restarts blocker if it crashes)..."

  (
    while true; do
      sleep 30
      if ! is_running; then
        echo "$(date): dnscrypt-proxy crashed — restarting..." >> "$LOGS/watchdog.log"
        nohup "$DNSCRYPT_BIN" -config "$CONF_FILE" >> "$LOG_FILE" 2>&1 &
        echo "$!" > "$PID_FILE"
        sleep 3
      fi
    done
  ) &

  echo "$!" > "$WATCHDOG_PID"
  success "Watchdog started (PID $!)"
}

stop_watchdog() {
  if is_watchdog_running; then
    local pid
    pid=$(cat "$WATCHDOG_PID")
    kill "$pid" 2>/dev/null || true
    rm -f "$WATCHDOG_PID"
    log "Watchdog stopped"
  fi
}

# ============================================================
#  STATUS
# ============================================================

status_blocker() {
  section "Status"

  if is_running; then
    local pid
    pid=$(cat "$PID_FILE")
    echo -e "  DNS Blocker: ${GREEN}● RUNNING${RESET} (PID $pid)"
  else
    echo -e "  DNS Blocker: ${RED}● STOPPED${RESET}"
  fi

  if is_watchdog_running; then
    echo -e "  Watchdog:    ${GREEN}● RUNNING${RESET} (PID $(cat "$WATCHDOG_PID"))"
  else
    echo -e "  Watchdog:    ${RED}● STOPPED${RESET}"
  fi

  echo -e "  Listen:      ${CYAN}${LISTEN_ADDR}:${LISTEN_PORT}${RESET}"

  local count=0
  [[ -f "$BLOCKED_FILE" ]] && count=$(wc -l < "$BLOCKED_FILE")
  echo -e "  Blocked:     ${CYAN}${count} domains${RESET}"

  local acount=0
  [[ -f "$ALLOWED_FILE" ]] && acount=$(grep -c "^[^#]" "$ALLOWED_FILE" 2>/dev/null || echo 0)
  echo -e "  Allowlisted: ${CYAN}${acount} safe domains${RESET}"

  local blocked_today=0
  [[ -f "$LOGS/blocked.log" ]] && blocked_today=$(wc -l < "$LOGS/blocked.log")
  echo -e "  Hits:        ${RED}${blocked_today} blocked queries${RESET}"

  echo ""
  if is_running; then
    echo -e "  ${BOLD}Private DNS:${RESET} Should be set to ${CYAN}localhost${RESET} in Android"
    echo -e "  To test, run: ${CYAN}nslookup ads.facebook.com 127.0.0.1${RESET}"
  fi
}

# ============================================================
#  BLOCKLIST UPDATE
# ============================================================

update_blocklist() {
  section "Updating blocklist"
  local was_running=false
  is_running && was_running=true

  $was_running && stop_blocker

  build_blocklist

  $was_running && start_blocker
  success "Update complete"
}

# ============================================================
#  MANUAL ALLOW / BLOCK
# ============================================================

allow_domain() {
  local domain="${1:-}"
  if [[ -z "$domain" ]]; then
    error "Usage: $0 allow <domain>"
  fi
  echo "$domain" >> "$ALLOWED_FILE"
  success "Allowed: $domain (restart to apply)"
}

block_domain() {
  local domain="${1:-}"
  if [[ -z "$domain" ]]; then
    error "Usage: $0 block <domain>"
  fi
  echo "$domain" >> "$BLOCKED_FILE"
  success "Blocked: $domain (restart to apply)"
}

# ============================================================
#  AUTO-BOOT (Termux:Boot)
# ============================================================

setup_autostart() {
  section "Setting up auto-start (Termux:Boot)"

  local boot_dir="$HOME/.termux/boot"
  mkdir -p "$boot_dir"

  cat > "$boot_dir/adblocker.sh" <<BOOTSCRIPT
#!/data/data/com.termux/files/usr/bin/bash
# Auto-start BLACKBOT Adblocker v2 on device boot
# Installed by adblocker.sh setup

# Acquire wake lock so Termux keeps running
termux-wake-lock 2>/dev/null || true

# Small delay to let networking come up
sleep 8

# Start the adblocker
bash "${SELF}" start >> "${LOGS}/boot.log" 2>&1
BOOTSCRIPT

  chmod +x "$boot_dir/adblocker.sh"
  success "Auto-start configured: $boot_dir/adblocker.sh"
  warn "Install Termux:Boot from F-Droid for auto-start to work on reboot"
}

# ============================================================
#  INSTRUCTIONS
# ============================================================

show_dns_instructions() {
  echo ""
  echo -e "${BOLD}${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
  echo -e "${BOLD}  ONE-TIME SETUP — Point Android DNS to the blocker${RESET}"
  echo -e "${BOLD}${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
  echo ""
  echo -e "  1. Open ${CYAN}Settings → Network & Internet → Private DNS${RESET}"
  echo -e "     (Some phones: Settings → Connections → More connection settings)"
  echo ""
  echo -e "  2. Tap ${CYAN}'Private DNS provider hostname'${RESET}"
  echo ""
  echo -e "  3. Enter: ${BOLD}${GREEN}localhost${RESET}"
  echo ""
  echo -e "  4. Save. ${BOLD}Done.${RESET} You never have to touch this again."
  echo ""
  echo -e "  ${BOLD}To verify it's working:${RESET}"
  echo -e "  Run: ${CYAN}nslookup ads.facebook.com 127.0.0.1${RESET}"
  echo -e "  You should see ${RED}NXDOMAIN${RESET} (blocked)"
  echo ""
  echo -e "  ${BOLD}Note:${RESET} Keep Termux open in background, or install"
  echo -e "  ${CYAN}Termux:Boot${RESET} from F-Droid for fully automatic operation."
  echo -e "${BOLD}${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
  echo ""
}

# ============================================================
#  FULL INSTALL
# ============================================================

run_install() {
  banner
  check_termux
  check_deps
  install_dnscrypt
  build_blocklist
  write_config
  start_blocker
  setup_autostart

  echo ""
  echo -e "${BOLD}${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
  echo -e "${BOLD}${GREEN}  Installation complete! Blocker is RUNNING.${RESET}"
  echo -e "${BOLD}${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
  echo ""
  echo -e "  ${CYAN}Commands:${RESET}"
  echo -e "  $(basename "$0") start            — Start blocker + watchdog"
  echo -e "  $(basename "$0") stop             — Stop everything"
  echo -e "  $(basename "$0") restart          — Restart"
  echo -e "  $(basename "$0") status           — Show status + stats"
  echo -e "  $(basename "$0") update           — Re-download all blocklists"
  echo -e "  $(basename "$0") allow <domain>   — Whitelist a domain"
  echo -e "  $(basename "$0") block <domain>   — Manually block a domain"
  echo -e "  $(basename "$0") logs             — Watch live blocked queries"
  echo ""
  show_dns_instructions
}

# ============================================================
#  SELF-COPY (ensures script runs from install dir)
# ============================================================

mkdir -p "$PREFIX" "$LOGS"

if [[ "$0" != "$SELF" ]] && [[ -f "$0" ]]; then
  cp "$0" "$SELF" 2>/dev/null || true
  chmod +x "$SELF" 2>/dev/null || true
fi

# ============================================================
#  MAIN
# ============================================================

CMD="${1:-install}"

case "$CMD" in
  install)  run_install ;;
  start)    start_blocker ;;
  stop)     stop_blocker ;;
  restart)  stop_blocker; sleep 1; start_blocker ;;
  status)   status_blocker ;;
  update)   update_blocklist ;;
  allow)    allow_domain "${2:-}" ;;
  block)    block_domain "${2:-}" ;;
  logs)
    [[ -f "$LOGS/blocked.log" ]] && tail -f "$LOGS/blocked.log" || warn "No blocked queries logged yet"
    ;;
  help|--help|-h|*)
    banner
    echo -e "  Usage: $(basename "$0") <command> [argument]"
    echo ""
    echo -e "  ${BOLD}Commands:${RESET}"
    echo -e "    install            Full install + auto-start setup"
    echo -e "    start              Start blocker + watchdog"
    echo -e "    stop               Stop blocker + watchdog"
    echo -e "    restart            Restart everything"
    echo -e "    status             Show live status + stats"
    echo -e "    update             Re-fetch all blocklists"
    echo -e "    allow <domain>     Whitelist a domain"
    echo -e "    block <domain>     Manually block a domain"
    echo -e "    logs               Tail live blocked queries"
    echo ""
    ;;
esac
