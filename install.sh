#!/bin/sh
set -eu

REPO="${ROUTE_RS_REPO:-adiirfan/route-rs}"
VERSION="${ROUTE_RS_VERSION:-latest}"
BASE_URL="${ROUTE_RS_BASE_URL:-}"
if [ -z "$BASE_URL" ]; then
    if [ "$VERSION" = "latest" ]; then
        BASE_URL="https://github.com/$REPO/releases/latest/download"
    else
        BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
    fi
fi

say() { printf '%s\n' "$*"; }
warn() { printf 'Warning: %s\n' "$*" >&2; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

has_cmd() { command -v "$1" >/dev/null 2>&1; }

fetch_to_file() {
    url="$1"
    out="$2"
    accept="${3:-}"
    if has_cmd curl; then
        if [ -n "$accept" ]; then
            curl -fsSL --connect-timeout 10 -H "Accept: $accept" "$url" -o "$out"
        else
            curl -fsSL --connect-timeout 10 "$url" -o "$out"
        fi
    elif has_cmd wget; then
        if [ -n "$accept" ]; then
            wget -qO "$out" -T 12 --header="Accept: $accept" "$url"
        else
            wget -qO "$out" -T 12 "$url"
        fi
    elif has_cmd uclient-fetch; then
        if [ -n "$accept" ]; then
            uclient-fetch -qO "$out" -T 12 --header="Accept: $accept" "$url"
        else
            uclient-fetch -qO "$out" -T 12 "$url"
        fi
    else
        die "Need curl, wget, or uclient-fetch to download files."
    fi
}

fetch_stdout() {
    url="$1"
    if has_cmd curl; then
        curl -fsSL --connect-timeout 10 "$url"
    elif has_cmd wget; then
        wget -qO- -T 12 "$url"
    elif has_cmd uclient-fetch; then
        uclient-fetch -qO- -T 12 "$url"
    else
        return 1
    fi
}

RELEASE_JSON_CACHE=""
download_release_asset() {
    _name="$1"
    _dest="$2"
    if fetch_to_file "$BASE_URL/$_name" "$_dest" 2>/dev/null; then
        return 0
    fi
    [ -z "${ROUTE_RS_BASE_URL:-}" ] || return 1
    if [ -z "$RELEASE_JSON_CACHE" ]; then
        if [ "$VERSION" = "latest" ]; then
            _api="https://api.github.com/repos/$REPO/releases/latest"
        else
            _api="https://api.github.com/repos/$REPO/releases/tags/$VERSION"
        fi
        RELEASE_JSON_CACHE=$(fetch_stdout "$_api" 2>/dev/null || true)
    fi
    [ -n "$RELEASE_JSON_CACHE" ] || return 1
    _asset_api=$(printf '%s' "$RELEASE_JSON_CACHE" | tr ',{}' '\n\n\n' | awk -F'"' -v n="$_name" '
        /\/releases\/assets\// { u = $4 }
        $2 == "name" && $4 == n { print u; exit }
    ')
    [ -n "$_asset_api" ] || return 1
    fetch_to_file "$_asset_api" "$_dest" "application/octet-stream"
}

calc_sha256() {
    file="$1"
    if has_cmd sha256sum; then
        sha256sum "$file" | awk '{print $1}'
    elif has_cmd shasum; then
        shasum -a 256 "$file" | awk '{print $1}'
    elif has_cmd openssl; then
        openssl dgst -sha256 "$file" | awk '{print $NF}'
    else
        return 1
    fi
}

gen_hex() {
    _bytes="${1:-12}"
    if has_cmd openssl; then
        openssl rand -hex "$_bytes"
    elif [ -r /dev/urandom ] && has_cmd od; then
        od -An -tx1 -N "$_bytes" /dev/urandom | tr -d ' \n'
    elif [ -r /dev/urandom ] && has_cmd hexdump; then
        hexdump -n "$_bytes" -e "$_bytes/1 \"%02x\"" /dev/urandom
    else
        printf '%s%s' "$(date +%s)" "$$"
    fi
}

TTY_INPUT=""
if [ -t 0 ]; then
    TTY_INPUT="/dev/stdin"
elif [ -r /dev/tty ]; then
    TTY_INPUT="/dev/tty"
fi

ask() {
    _prompt="$1"
    _default="${2:-}"
    _ans=""
    if [ "${ROUTE_RS_NONINTERACTIVE:-0}" = "1" ] || [ -z "$TTY_INPUT" ]; then
        printf '%s' "$_default"
        return 0
    fi
    if [ -n "$_default" ]; then
        printf '%s [%s]: ' "$_prompt" "$_default" >/dev/tty 2>/dev/null || printf '%s [%s]: ' "$_prompt" "$_default" >&2
    else
        printf '%s: ' "$_prompt" >/dev/tty 2>/dev/null || printf '%s: ' "$_prompt" >&2
    fi
    IFS= read -r _ans <"$TTY_INPUT" || _ans=""
    if [ -z "$_ans" ]; then
        printf '%s' "$_default"
    else
        printf '%s' "$_ans"
    fi
}

ask_yes_no() {
    _prompt="$1"
    _def="$2"
    if [ "$_def" = "y" ]; then
        _hint="Y/n"
    else
        _hint="y/N"
    fi
    _raw=$(ask "$_prompt ($_hint)" "$_def")
    case "$_raw" in
        [Yy]*) printf '1' ;;
        *) printf '0' ;;
    esac
}

detect_platform() {
    OS_KIND=""
    ASSET_PLAT=""
    ARCH_RAW=$(uname -m 2>/dev/null || echo "unknown")

    if [ -f /etc/openwrt_release ]; then
        OS_KIND="openwrt"
        OWRT_ARCH=$(sed -n "s/^DISTRIB_ARCH='\(.*\)'/\1/p" /etc/openwrt_release | head -n1 || true)
        case "$OWRT_ARCH" in
            mipsel_24kc*) ASSET_PLAT="openwrt-mipsel_24kc" ;;
            aarch64*) ASSET_PLAT="linux-aarch64" ;;
            x86_64*) ASSET_PLAT="linux-x86_64" ;;
            *)
                case "$ARCH_RAW" in
                    aarch64|arm64) ASSET_PLAT="linux-aarch64" ;;
                    x86_64|amd64) ASSET_PLAT="linux-x86_64" ;;
                    *) ASSET_PLAT="openwrt-$OWRT_ARCH" ;;
                esac
                ;;
        esac
        return 0
    fi

    if [ -n "${TERMUX_VERSION:-}" ] || [ -d /data/data/com.termux/files/usr ]; then
        OS_KIND="termux"
        case "$ARCH_RAW" in
            aarch64|arm64) ASSET_PLAT="android-arm64" ;;
            *) ASSET_PLAT="android-$ARCH_RAW" ;;
        esac
        return 0
    fi

    UNAME_S=$(uname -s 2>/dev/null || echo "unknown")
    case "$UNAME_S" in
        Linux)
            OS_KIND="linux"
            case "$ARCH_RAW" in
                x86_64|amd64) ASSET_PLAT="linux-x86_64" ;;
                aarch64|arm64) ASSET_PLAT="linux-aarch64" ;;
                *) ASSET_PLAT="linux-$ARCH_RAW" ;;
            esac
            ;;
        Darwin)
            OS_KIND="macos"
            case "$ARCH_RAW" in
                arm64|aarch64) ASSET_PLAT="macos-arm64" ;;
                x86_64|amd64) ASSET_PLAT="macos-x86_64" ;;
                *) ASSET_PLAT="macos-$ARCH_RAW" ;;
            esac
            ;;
        *)
            die "Unsupported OS: $UNAME_S ($ARCH_RAW)"
            ;;
    esac
}

detect_lan_ip() {
    if [ "$OS_KIND" = "openwrt" ] && has_cmd uci; then
        _ip=$(uci -q get network.lan.ipaddr 2>/dev/null | awk '{print $1}' || true)
        if [ -n "$_ip" ]; then
            printf '%s' "$_ip"
            return 0
        fi
    fi
    if has_cmd ip; then
        _ip=$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.*src \([0-9.]*\).*/\1/p' | head -n1 || true)
        if [ -n "$_ip" ]; then
            printf '%s' "$_ip"
            return 0
        fi
    fi
    if [ "$OS_KIND" = "macos" ] && has_cmd ipconfig; then
        for _iface in en0 en1; do
            _ip=$(ipconfig getifaddr "$_iface" 2>/dev/null || true)
            if [ -n "$_ip" ]; then
                printf '%s' "$_ip"
                return 0
            fi
        done
    fi
    if has_cmd hostname; then
        _ip=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
        if [ -n "$_ip" ]; then
            printf '%s' "$_ip"
            return 0
        fi
    fi
    printf '127.0.0.1'
}

read_service_logs() {
    case "$OS_KIND" in
        openwrt)
            logread 2>/dev/null | grep "route-rs" | tail -n 80 || true
            ;;
        termux)
            tail -n 80 "$HOME/route-rs/route-rs.log" 2>/dev/null || true
            ;;
        macos)
            tail -n 80 "$HOME/Library/Logs/route-rs.log" 2>/dev/null || true
            ;;
        linux)
            if [ "$(id -u)" -eq 0 ] && has_cmd journalctl && systemctl is-active --quiet route-rs 2>/dev/null; then
                journalctl -u route-rs -n 80 --no-pager 2>/dev/null || true
            elif has_cmd journalctl && systemctl --user is-active --quiet route-rs 2>/dev/null; then
                journalctl --user -u route-rs -n 80 --no-pager 2>/dev/null || true
            else
                tail -n 80 "$HOME/.local/share/route-rs/route-rs.log" 2>/dev/null || true
            fi
            ;;
    esac
}

uninstall_route_rs() {
    detect_platform
    say "Stopping and removing route-rs ($OS_KIND)..."
    case "$OS_KIND" in
        openwrt)
            /etc/init.d/route-rs stop 2>/dev/null || true
            /etc/init.d/route-rs disable 2>/dev/null || true
            rm -f /etc/init.d/route-rs /usr/bin/route-rs /etc/config/route-rs
            say "Removed binary and service. Database kept at /srv/route-rs/ if present."
            ;;
        termux)
            if [ -f "$HOME/route-rs/route-rs.pid" ]; then
                kill "$(cat "$HOME/route-rs/route-rs.pid")" 2>/dev/null || true
            fi
            rm -f "$PREFIX/bin/route-rs" "$HOME/.termux/boot/route-rs.sh" "$HOME/route-rs/start.sh" "$HOME/route-rs/stop.sh" "$HOME/route-rs/route-rs.env"
            say "Removed binary and Termux scripts. Database kept in $HOME/route-rs/."
            ;;
        macos)
            launchctl unload "$HOME/Library/LaunchAgents/dev.adiirfan.route-rs.plist" 2>/dev/null || true
            rm -f "$HOME/Library/LaunchAgents/dev.adiirfan.route-rs.plist" "$HOME/.local/bin/route-rs" /usr/local/bin/route-rs
            say "Removed binary and LaunchAgent. Database kept in $HOME/Library/Application Support/route-rs/."
            ;;
        linux)
            if [ "$(id -u)" -eq 0 ] && has_cmd systemctl; then
                systemctl disable --now route-rs 2>/dev/null || true
                rm -f /etc/systemd/system/route-rs.service /usr/local/bin/route-rs /etc/route-rs/gateway.env
                systemctl daemon-reload 2>/dev/null || true
            else
                if [ -f "$HOME/.local/share/route-rs/route-rs.pid" ]; then
                    kill "$(cat "$HOME/.local/share/route-rs/route-rs.pid")" 2>/dev/null || true
                    rm -f "$HOME/.local/share/route-rs/route-rs.pid"
                fi
                systemctl --user disable --now route-rs 2>/dev/null || true
                rm -f "$HOME/.config/systemd/user/route-rs.service" "$HOME/.local/bin/route-rs" "$HOME/.config/route-rs/gateway.env"
                systemctl --user daemon-reload 2>/dev/null || true
            fi
            say "Removed binary and service files. Gateway DB directory was kept."
            ;;
    esac
    exit 0
}

for arg in "$@"; do
    case "$arg" in
        --uninstall) uninstall_route_rs ;;
        -h|--help)
            cat <<'EOF'
route-rs interactive installer

Usage:
  sh install.sh               Interactive guided install & first-time setup
  sh install.sh --uninstall   Remove route-rs service and binary (keeps DB)

Environment overrides for automated runs:
  ROUTE_RS_VERSION=latest|v0.x.y
  ROUTE_RS_MODE=1|2|3|4       1=LAN only (-lan), 2=Tailscale (-full), 3=Cloudflare (-full), 4=Full/Web UI setup (-full)
  ROUTE_RS_PORT=20128
  ROUTE_RS_ENABLE_LAN=0|1
  ROUTE_RS_API_KEY=...
  ROUTE_RS_ADMIN_TOKEN=...
  ROUTE_RS_NONINTERACTIVE=1   Accept defaults / env values without prompting
EOF
            exit 0
            ;;
    esac
done

[ "${ROUTE_RS_UNINSTALL:-0}" = "1" ] && uninstall_route_rs

detect_platform
LAN_IP=$(detect_lan_ip)

say ""
say "============================================================"
say "  route-rs Interactive Setup"
say "  Detected: $OS_KIND ($ASSET_PLAT) | LAN IP: $LAN_IP"
say "============================================================"
say ""
say "How do you want to reach your AI gateway?"
say "  1) Local Wi-Fi / LAN only                 (-lan, lightest & fastest)"
say "  2) Private anywhere via Tailscale         (-full, includes Web UI setup)"
say "  3) Public HTTPS via Cloudflare            (-full, includes Web UI setup)"
say "  4) Full build (configure later in Web UI) (-full, Cloudflare + Tailscale ready)"
say ""

MODE="${ROUTE_RS_MODE:-}"
while [ -z "$MODE" ]; do
    _pick=$(ask "Choose option (1, 2, 3, or 4)" "1")
    case "$_pick" in
        1|2|3|4) MODE="$_pick" ;;
        *) say "Please enter 1, 2, 3, or 4." ;;
    esac
done

case "$MODE" in
    1) VARIANT="lan" ;;
    2|3|4) VARIANT="full" ;;
esac

PORT="${ROUTE_RS_PORT:-$(ask "HTTP port to listen on" "20128")}"

ENABLE_LAN="${ROUTE_RS_ENABLE_LAN:-}"
if [ -z "$ENABLE_LAN" ]; then
    if [ "$MODE" = "2" ] || [ "$MODE" = "3" ]; then
        ENABLE_LAN=$(ask_yes_no "Also allow fast direct access on your LAN ($LAN_IP:$PORT)?" "y")
    else
        ENABLE_LAN="1"
    fi
fi

if [ "$ENABLE_LAN" = "1" ]; then
    if [ "$OS_KIND" = "openwrt" ]; then
        BIND_HOST="${ROUTE_RS_HOST:-$LAN_IP}"
    else
        BIND_HOST="${ROUTE_RS_HOST:-0.0.0.0}"
    fi
else
    BIND_HOST="none"
fi

TS_ENABLED="0"
TS_HOSTNAME=""
TS_AUTH_KEY=""
CF_QUICK="0"
CF_TOKEN=""

if [ "$MODE" = "2" ]; then
    TS_ENABLED="1"
    say ""
    say "--- Tailscale Setup ---"
    say "Paste a Tailscale auth key (tskey-auth-...), OR leave blank"
    say "and approve the login link printed after startup."
    TS_HOSTNAME="${ROUTE_RS_TS_HOSTNAME:-$(ask "Node name inside Tailscale" "route-rs")}"
    TS_AUTH_KEY="${ROUTE_RS_TS_AUTH_KEY:-$(ask "Tailscale auth key (optional, Enter to approve via link)" "")}"
fi

if [ "$MODE" = "3" ]; then
    say ""
    say "--- Cloudflare Tunnel Setup ---"
    say "  1) Quick Tunnel (instant free https://*.trycloudflare.com URL; changes on restart)"
    say "  2) Named Tunnel (paste Cloudflare Zero Trust tunnel token for permanent domain)"
    if [ -n "${ROUTE_RS_CF_TOKEN:-}" ]; then
        CF_TOKEN="$ROUTE_RS_CF_TOKEN"
    elif [ "${ROUTE_RS_CF_QUICK:-0}" = "1" ]; then
        CF_QUICK="1"
    else
        _cf_pick=$(ask "Choose Cloudflare mode (1 or 2)" "1")
        if [ "$_cf_pick" = "2" ]; then
            CF_TOKEN=$(ask "Paste your Cloudflare Tunnel token" "")
            [ -n "$CF_TOKEN" ] || die "Named Tunnel token cannot be empty."
        else
            CF_QUICK="1"
        fi
    fi
fi

say ""
say "--- Gateway Security (API Key & Web UI Password) ---"
if [ "${ROUTE_RS_API_KEY+set}" = "set" ]; then
    API_KEY="$ROUTE_RS_API_KEY"
elif [ "${ROUTE_RS_NONINTERACTIVE:-0}" = "1" ] || [ -z "$TTY_INPUT" ]; then
    API_KEY=""
else
    DEFAULT_KEY="rr-sk-$(gen_hex 16)"
    API_KEY=$(ask "Gateway /v1 API key (Enter for generated key, or 'auto' to use DB key)" "$DEFAULT_KEY")
    [ "$API_KEY" = "auto" ] && API_KEY=""
fi

if [ "${ROUTE_RS_ADMIN_TOKEN+set}" = "set" ]; then
    ADMIN_TOKEN="$ROUTE_RS_ADMIN_TOKEN"
elif [ "${ROUTE_RS_NONINTERACTIVE:-0}" = "1" ] || [ -z "$TTY_INPUT" ]; then
    ADMIN_TOKEN=""
else
    DEFAULT_ADMIN="rr-adm-$(gen_hex 10)"
    ADMIN_TOKEN=$(ask "Web UI admin password (Enter for generated password, or 'auto' for DB password)" "$DEFAULT_ADMIN")
    [ "$ADMIN_TOKEN" = "auto" ] && ADMIN_TOKEN=""
fi

LOW_RAM="0"
LOG_PAYLOADS="1"
LOG_JSONL="1"
MAX_LOG_ROWS="5000"
if [ "$OS_KIND" = "openwrt" ] || [ "$OS_KIND" = "termux" ]; then
    LOW_RAM="1"
    LOG_PAYLOADS="0"
    LOG_JSONL="0"
    MAX_LOG_ROWS="500"
fi

# Determine install & data paths
SUDO=""
if [ "$OS_KIND" = "openwrt" ]; then
    [ "$(id -u)" -eq 0 ] || die "OpenWrt install must be run as root."
    BIN_PATH="/usr/bin/route-rs"
    DATA_DIR="${ROUTE_RS_DATA_DIR:-/srv/route-rs}"
    LOG_DIR="${ROUTE_RS_LOG_DIR:-/tmp/route-rs}"
elif [ "$OS_KIND" = "termux" ]; then
    BIN_PATH="$PREFIX/bin/route-rs"
    DATA_DIR="${ROUTE_RS_DATA_DIR:-$HOME/route-rs/data}"
    LOG_DIR="${ROUTE_RS_LOG_DIR:-$DATA_DIR}"
elif [ "$OS_KIND" = "macos" ]; then
    if [ -w /usr/local/bin ]; then
        BIN_PATH="/usr/local/bin/route-rs"
    else
        BIN_PATH="$HOME/.local/bin/route-rs"
    fi
    DATA_DIR="${ROUTE_RS_DATA_DIR:-$HOME/Library/Application Support/route-rs}"
    LOG_DIR="${ROUTE_RS_LOG_DIR:-$DATA_DIR}"
else
    if [ "$(id -u)" -eq 0 ]; then
        BIN_PATH="/usr/local/bin/route-rs"
        DATA_DIR="${ROUTE_RS_DATA_DIR:-/var/lib/route-rs}"
    elif has_cmd sudo && sudo -n true 2>/dev/null; then
        SUDO="sudo"
        BIN_PATH="/usr/local/bin/route-rs"
        DATA_DIR="${ROUTE_RS_DATA_DIR:-/var/lib/route-rs}"
    else
        BIN_PATH="$HOME/.local/bin/route-rs"
        DATA_DIR="${ROUTE_RS_DATA_DIR:-$HOME/.route-rs}"
    fi
    LOG_DIR="${ROUTE_RS_LOG_DIR:-$DATA_DIR}"
fi

ASSET_NAME="route-rs-${ASSET_PLAT}-${VARIANT}"
TMP_DIR=$(mktemp -d 2>/dev/null || printf '/tmp/route-rs-install.%s' "$$")
mkdir -p "$TMP_DIR"
trap 'rm -rf "$TMP_DIR"' EXIT

say ""
say "Downloading $ASSET_NAME ..."
BIN_TMP="$TMP_DIR/$ASSET_NAME"
if ! download_release_asset "$ASSET_NAME" "$BIN_TMP"; then
    die "Failed to download $ASSET_NAME from $BASE_URL"
fi

SUMS_TMP="$TMP_DIR/SHA256SUMS"
if download_release_asset "SHA256SUMS" "$SUMS_TMP" 2>/dev/null || download_release_asset "SHA256SUMS.txt" "$SUMS_TMP" 2>/dev/null; then
    EXPECTED_SHA=$(awk -v f="$ASSET_NAME" '$2 == f || $2 == ("dist/" f) || $2 == ("./" f) {print $1; exit}' "$SUMS_TMP")
    if [ -n "$EXPECTED_SHA" ]; then
        ACTUAL_SHA=$(calc_sha256 "$BIN_TMP" || true)
        if [ -n "$ACTUAL_SHA" ] && [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
            die "SHA-256 mismatch for $ASSET_NAME (expected $EXPECTED_SHA, got $ACTUAL_SHA)"
        fi
        say "Verified SHA-256 checksum."
    fi
fi

chmod +x "$BIN_TMP"
$SUDO mkdir -p "$(dirname "$BIN_PATH")" "$DATA_DIR"
if [ "$OS_KIND" = "openwrt" ]; then
    /etc/init.d/route-rs stop 2>/dev/null || true
fi
$SUDO mv "$BIN_TMP" "$BIN_PATH"
$SUDO chmod 755 "$BIN_PATH"

say "Installed binary to $BIN_PATH"

write_env_file() {
    _dest="$1"
    _low="$2"
    _def_ts="$3"
    _q() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
    {
        printf 'ROUTE_HOST=%s\n' "$(_q "$BIND_HOST")"
        printf 'ROUTE_PORT=%s\n' "$(_q "$PORT")"
        printf 'ROUTE_DATA_DIR=%s\n' "$(_q "$DATA_DIR")"
        printf 'ROUTE_LOG_DIR=%s\n' "$(_q "$LOG_DIR")"
        printf 'ROUTE_LOW_RAM=%s\n' "$(_q "$_low")"
        printf 'ROUTE_LOG_PAYLOADS=%s\n' "$(_q "$LOG_PAYLOADS")"
        printf 'ROUTE_LOG_JSONL=%s\n' "$(_q "$LOG_JSONL")"
        printf 'ROUTE_MAX_LOG_ROWS=%s\n' "$(_q "$MAX_LOG_ROWS")"
        [ -n "$API_KEY" ] && printf 'ROUTE_API_KEY=%s\n' "$(_q "$API_KEY")"
        [ -n "$ADMIN_TOKEN" ] && printf 'ROUTE_ADMIN_TOKEN=%s\n' "$(_q "$ADMIN_TOKEN")"
        printf 'ROUTE_TS_ENABLED=%s\n' "$(_q "$([ "$TS_ENABLED" = "1" ] && echo true || echo false)")"
        printf 'ROUTE_TS_HOSTNAME=%s\n' "$(_q "${TS_HOSTNAME:-$_def_ts}")"
        printf 'ROUTE_TS_PORT=%s\n' "$(_q "$PORT")"
        [ -n "$TS_AUTH_KEY" ] && printf 'ROUTE_TS_AUTH_KEY=%s\n' "$(_q "$TS_AUTH_KEY")"
        printf 'ROUTE_CF_QUICK=%s\n' "$(_q "$([ "$CF_QUICK" = "1" ] && echo true || echo false)")"
        [ -n "$CF_TOKEN" ] && printf 'ROUTE_CF_TOKEN=%s\n' "$(_q "$CF_TOKEN")"
        printf 'ROUTE_CF_TRANSPORT=%s\n' "$(_q "auto")"
    } >"$_dest"
}

if [ "$OS_KIND" = "openwrt" ]; then
    INIT_URL="https://raw.githubusercontent.com/$REPO/main/openwrt/route-rs.init"
    if ! fetch_to_file "$INIT_URL" /etc/init.d/route-rs 2>/dev/null; then
        cat <<'EOF' >/etc/init.d/route-rs
#!/bin/sh /etc/rc.common

START=96
STOP=10
USE_PROCD=1

PROG=/usr/bin/route-rs

start_service() {
	config_load route-rs

	local enabled host port data_dir log_dir low_ram log_payloads log_jsonl max_log_rows
	local api_key admin_token proxy
	local ts_enabled ts_hostname ts_port ts_auth_key ts_identity ts_control_url
	local cf_token cf_quick cf_transport
	config_get_bool enabled main enabled 1
	[ "$enabled" -eq 1 ] || return 0

	config_get host main host "192.168.1.1"
	config_get port main port "20128"
	config_get data_dir main data_dir "/srv/route-rs"
	config_get log_dir main log_dir "/tmp/route-rs"
	config_get_bool low_ram main low_ram 1
	config_get_bool log_payloads main log_payloads 0
	config_get_bool log_jsonl main log_jsonl 0
	config_get max_log_rows main max_log_rows "500"
	config_get api_key main api_key ""
	config_get admin_token main admin_token ""
	config_get proxy main proxy ""
	config_get_bool ts_enabled main ts_enabled 0
	config_get ts_hostname main ts_hostname "route-rs"
	config_get ts_port main ts_port "$port"
	config_get ts_auth_key main ts_auth_key ""
	config_get ts_identity main ts_identity ""
	config_get ts_control_url main ts_control_url ""
	config_get cf_token main cf_token ""
	config_get_bool cf_quick main cf_quick 0
	config_get cf_transport main cf_transport "auto"

	mkdir -p "$data_dir"
	[ "$log_jsonl" -eq 1 ] && mkdir -p "$log_dir"

	procd_open_instance
	procd_set_param command "$PROG"
	procd_set_param env \
		"ROUTE_HOST=$host" \
		"ROUTE_PORT=$port" \
		"ROUTE_DATA_DIR=$data_dir" \
		"ROUTE_LOG_DIR=$log_dir" \
		"ROUTE_LOW_RAM=$low_ram" \
		"ROUTE_LOG_PAYLOADS=$log_payloads" \
		"ROUTE_LOG_JSONL=$log_jsonl" \
		"ROUTE_MAX_LOG_ROWS=$max_log_rows" \
		${api_key:+"ROUTE_API_KEY=$api_key"} \
		${admin_token:+"ROUTE_ADMIN_TOKEN=$admin_token"} \
		${proxy:+"ROUTE_UPSTREAM_PROXY=$proxy"} \
		$([ "$ts_enabled" -eq 1 ] && echo "ROUTE_TS_ENABLED=true") \
		${ts_hostname:+"ROUTE_TS_HOSTNAME=$ts_hostname"} \
		${ts_port:+"ROUTE_TS_PORT=$ts_port"} \
		${ts_auth_key:+"ROUTE_TS_AUTH_KEY=$ts_auth_key"} \
		${ts_identity:+"ROUTE_TS_IDENTITY=$ts_identity"} \
		${ts_control_url:+"ROUTE_TS_CONTROL_URL=$ts_control_url"} \
		${cf_token:+"ROUTE_CF_TOKEN=$cf_token"} \
		$([ "$cf_quick" -eq 1 ] && echo "ROUTE_CF_QUICK=true") \
		${cf_transport:+"ROUTE_CF_TRANSPORT=$cf_transport"} \
		"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt" \
		"SSL_CERT_DIR=/etc/ssl/certs"
	procd_set_param respawn 3600 5 5
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}

service_triggers() {
	procd_add_reload_trigger "route-rs"
	procd_add_interface_trigger "interface.*.up" "lan" /etc/init.d/route-rs reload
}
EOF
    fi
    chmod +x /etc/init.d/route-rs

    touch /etc/config/route-rs
    uci -q delete route-rs.main 2>/dev/null || true
    uci set route-rs.main='route_rs'
    uci set route-rs.main.enabled='1'
    uci set route-rs.main.host="$BIND_HOST"
    uci set route-rs.main.port="$PORT"
    uci set route-rs.main.data_dir="$DATA_DIR"
    uci set route-rs.main.log_dir="$LOG_DIR"
    uci set route-rs.main.low_ram='1'
    uci set route-rs.main.log_payloads='0'
    uci set route-rs.main.log_jsonl='0'
    uci set route-rs.main.max_log_rows="$MAX_LOG_ROWS"
    uci set route-rs.main.api_key="$API_KEY"
    uci set route-rs.main.admin_token="$ADMIN_TOKEN"
    uci set route-rs.main.proxy=""
    uci set route-rs.main.ts_enabled="$TS_ENABLED"
    uci set route-rs.main.ts_hostname="${TS_HOSTNAME:-route-rs}"
    uci set route-rs.main.ts_port="$PORT"
    uci set route-rs.main.ts_auth_key="$TS_AUTH_KEY"
    uci set route-rs.main.cf_quick="$CF_QUICK"
    uci set route-rs.main.cf_token="$CF_TOKEN"
    uci set route-rs.main.cf_transport="auto"
    uci commit route-rs

    /etc/init.d/route-rs enable
    /etc/init.d/route-rs start
elif [ "$OS_KIND" = "termux" ]; then
    mkdir -p "$HOME/route-rs" "$DATA_DIR" "$HOME/.termux/boot"
    ENV_FILE="$HOME/route-rs/route-rs.env"
    write_env_file "$ENV_FILE" "$LOW_RAM" "route-rs-termux"
    chmod 600 "$ENV_FILE"

    cat <<EOF >"$HOME/route-rs/start.sh"
#!/data/data/com.termux/files/usr/bin/sh
set -eu
termux-wake-lock 2>/dev/null || true
if [ -f "\$HOME/route-rs/route-rs.pid" ] && kill -0 "\$(cat "\$HOME/route-rs/route-rs.pid")" 2>/dev/null; then
    exit 0
fi
set -a
. "\$HOME/route-rs/route-rs.env"
set +a
nohup "$BIN_PATH" >> "\$HOME/route-rs/route-rs.log" 2>&1 &
echo \$! > "\$HOME/route-rs/route-rs.pid"
EOF
    cat <<EOF >"$HOME/route-rs/stop.sh"
#!/data/data/com.termux/files/usr/bin/sh
if [ -f "\$HOME/route-rs/route-rs.pid" ]; then
    kill "\$(cat "\$HOME/route-rs/route-rs.pid")" 2>/dev/null || true
    rm -f "\$HOME/route-rs/route-rs.pid"
fi
EOF
    chmod +x "$HOME/route-rs/start.sh" "$HOME/route-rs/stop.sh"
    cp "$HOME/route-rs/start.sh" "$HOME/.termux/boot/route-rs.sh"
    chmod +x "$HOME/.termux/boot/route-rs.sh"

    "$HOME/route-rs/stop.sh"
    : >"$HOME/route-rs/route-rs.log"
    "$HOME/route-rs/start.sh"
elif [ "$OS_KIND" = "macos" ]; then
    APP_DIR="$HOME/Library/Application Support/route-rs"
    mkdir -p "$APP_DIR" "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
    ENV_FILE="$APP_DIR/route-rs.env"
    write_env_file "$ENV_FILE" "0" "route-rs-mac"
    chmod 600 "$ENV_FILE"

    RUN_WRAPPER="$APP_DIR/run.sh"
    cat <<EOF >"$RUN_WRAPPER"
#!/bin/sh
set -a
. "$ENV_FILE"
set +a
exec "$BIN_PATH"
EOF
    chmod +x "$RUN_WRAPPER"

    PLIST="$HOME/Library/LaunchAgents/dev.adiirfan.route-rs.plist"
    cat <<EOF >"$PLIST"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.adiirfan.route-rs</string>
  <key>ProgramArguments</key><array><string>$RUN_WRAPPER</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$HOME/Library/Logs/route-rs.log</string>
  <key>StandardErrorPath</key><string>$HOME/Library/Logs/route-rs.log</string>
</dict>
</plist>
EOF
    : >"$HOME/Library/Logs/route-rs.log"
    launchctl unload "$PLIST" 2>/dev/null || true
    launchctl load -w "$PLIST"
else
    # Linux
    if [ "$(id -u)" -eq 0 ] || [ -n "$SUDO" ]; then
        $SUDO mkdir -p /etc/route-rs
        ENV_TMP="$TMP_DIR/gateway.env"
        write_env_file "$ENV_TMP" "0" "route-rs-linux"
        $SUDO mv "$ENV_TMP" /etc/route-rs/gateway.env
        $SUDO chmod 600 /etc/route-rs/gateway.env
        if has_cmd systemctl && [ -d /run/systemd/system ]; then
            UNIT_TMP="$TMP_DIR/route-rs.service"
            cat <<EOF >"$UNIT_TMP"
[Unit]
Description=route-rs AI Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/route-rs/gateway.env
ExecStart=$BIN_PATH
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
            $SUDO mv "$UNIT_TMP" /etc/systemd/system/route-rs.service
            $SUDO systemctl daemon-reload
            $SUDO systemctl enable --now route-rs
        else
            nohup sh -c 'set -a; . /etc/route-rs/gateway.env; set +a; exec '"$BIN_PATH" >/var/log/route-rs.log 2>&1 &
        fi
    else
        CONF_DIR="$HOME/.config/route-rs"
        mkdir -p "$CONF_DIR" "$DATA_DIR" "$HOME/.config/systemd/user"
        ENV_FILE="$CONF_DIR/gateway.env"
        write_env_file "$ENV_FILE" "0" "route-rs-linux"
        chmod 600 "$ENV_FILE"
        if has_cmd systemctl && systemctl --user status >/dev/null 2>&1; then
            cat <<EOF >"$HOME/.config/systemd/user/route-rs.service"
[Unit]
Description=route-rs AI Gateway
After=network-online.target

[Service]
Type=simple
EnvironmentFile=$ENV_FILE
ExecStart=$BIN_PATH
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF
            if systemctl --user daemon-reload 2>/dev/null && systemctl --user enable --now route-rs 2>/dev/null; then
                :
            else
                : >"$DATA_DIR/route-rs.log"
                nohup sh -c 'set -a; . "'"$ENV_FILE"'"; set +a; exec "'"$BIN_PATH"'"' >>"$DATA_DIR/route-rs.log" 2>&1 &
                echo $! >"$DATA_DIR/route-rs.pid"
            fi
        else
            : >"$DATA_DIR/route-rs.log"
            nohup sh -c 'set -a; . "'"$ENV_FILE"'"; set +a; exec "'"$BIN_PATH"'"' >>"$DATA_DIR/route-rs.log" 2>&1 &
            echo $! >"$DATA_DIR/route-rs.pid"
        fi
    fi
fi

# Wait briefly for health / tunnel / Tailscale onboarding URL
REMOTE_URL=""
LOGIN_URL=""
i=0
while [ "$i" -lt 25 ]; do
    LOGS=$(read_service_logs)
    if [ "$MODE" = "2" ]; then
        REMOTE_URL=$(printf '%s\n' "$LOGS" | sed -n 's/.*route-rs tailscale connected as .* (\([^)]*\)).*/\1/p' | tail -n1 | awk -F', ' '{print $1}' || true)
        LOGIN_URL=$(printf '%s\n' "$LOGS" | sed -n 's/.*open: \([^ ]*\) .*/\1/p' | tail -n1 || true)
        if [ -n "$REMOTE_URL" ]; then
            break
        fi
        if [ -n "$LOGIN_URL" ] && [ "$i" -ge 3 ]; then
            say ""
            say "Action needed: open this Tailscale link in your browser to authorize this device:"
            say "  $LOGIN_URL"
            if [ -n "$TTY_INPUT" ] && [ "${ROUTE_RS_NONINTERACTIVE:-0}" != "1" ]; then
                say "Waiting up to 60s for you to approve (Ctrl+C to finish without waiting)..."
                w=0
                while [ "$w" -lt 30 ]; do
                    sleep 2
                    LOGS=$(read_service_logs)
                    REMOTE_URL=$(printf '%s\n' "$LOGS" | sed -n 's/.*route-rs tailscale connected as .* (\([^)]*\)).*/\1/p' | tail -n1 | awk -F', ' '{print $1}' || true)
                    if [ -n "$REMOTE_URL" ]; then
                        break 2
                    fi
                    w=$((w + 1))
                done
            fi
            break
        fi
    elif [ "$MODE" = "3" ]; then
        if [ "$CF_QUICK" = "1" ]; then
            REMOTE_URL=$(printf '%s\n' "$LOGS" | sed -n 's/.*route-rs cloudflare quick url: \([^ ]*\).*/\1/p' | tail -n1 || true)
        else
            CF_HOST=$(printf '%s\n' "$LOGS" | sed -n 's/.*route-rs cloudflare routed: \([^ ]*\).*/\1/p' | tail -n1 || true)
            [ -n "$CF_HOST" ] && REMOTE_URL="$CF_HOST"
        fi
        [ -n "$REMOTE_URL" ] && break
    else
        if [ "$ENABLE_LAN" = "1" ]; then
            if fetch_stdout "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 || fetch_stdout "http://$LAN_IP:$PORT/health" >/dev/null 2>&1; then
                break
            fi
        fi
    fi
    sleep 1
    i=$((i + 1))
done

HEALTH_OK="no"
if [ "$ENABLE_LAN" = "1" ]; then
    if fetch_stdout "http://$LAN_IP:$PORT/health" >/dev/null 2>&1 || fetch_stdout "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
        HEALTH_OK="yes"
    fi
fi

# Extract auto-generated DB credentials from logs when user chose 'auto'
LOGS=$(read_service_logs)
DISP_API_KEY="$API_KEY"
if [ -z "$DISP_API_KEY" ]; then
    DISP_API_KEY=$(printf '%s\n' "$LOGS" | sed -n 's/.*Auth \/v1[[:space:]]*: PROTECTED (\([^)]*\)).*/\1/p' | tail -n1 || true)
    [ -z "$DISP_API_KEY" ] && DISP_API_KEY="(check SQLite API Keys tab)"
fi
DISP_ADMIN_PW="$ADMIN_TOKEN"
if [ -z "$DISP_ADMIN_PW" ]; then
    DISP_ADMIN_PW=$(printf '%s\n' "$LOGS" | sed -n 's/.*initial password: \([^)]*\)).*/\1/p' | tail -n1 || true)
    [ -z "$DISP_ADMIN_PW" ] && DISP_ADMIN_PW="(existing password in DB; use --reset-admin-password to reset)"
fi

PRIMARY_URL="${REMOTE_URL:-http://$LAN_IP:$PORT}"

say ""
say "============================================================"
say "  route-rs installed & started!"
say "============================================================"
if [ "$ENABLE_LAN" = "1" ]; then
    say "  LAN Web UI     : http://$LAN_IP:$PORT/  (health: $HEALTH_OK)"
fi
if [ -n "$REMOTE_URL" ]; then
    say "  Remote Web UI  : $REMOTE_URL/"
elif [ "$MODE" = "2" ] && [ -n "$LOGIN_URL" ]; then
    say "  Tailscale URL  : pending login approval -> $LOGIN_URL"
elif [ "$MODE" = "3" ]; then
    say "  Cloudflare URL : check logs for URL if still connecting"
fi
say "  OpenAI Base    : $PRIMARY_URL/v1"
say "  Anthropic Base : $PRIMARY_URL"
say "  Gateway API Key: $DISP_API_KEY"
say "  Web UI Password: $DISP_ADMIN_PW"
if [ "$VARIANT" = "full" ]; then
    say "  Remote Access  : Open the Web UI -> Remote Access tab to manage Cloudflare & Tailscale live"
fi
say "  Data Dir       : $DATA_DIR"
say "============================================================"
