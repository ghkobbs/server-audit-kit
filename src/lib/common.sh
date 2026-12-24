# shellcheck shell=bash
# server-audit-kit shared library: configuration, secrets and notifications.
# Sourced by security-audit and security-login-alert; installed to
# /usr/local/lib/server-audit-kit/common.sh (or /usr/lib/server-audit-kit with the .deb).

CONF_DIR=${CONF_DIR:-/etc/security-audit}

# ---------- Configuration ----------
kit_defaults() {
  # shellcheck disable=SC2034  # settings are used by the scripts that source this file
  {
    SERVER_LABEL=""
    REQUIRED_FILES=""
    REQUIRE_UFW=yes
    REQUIRE_FAIL2BAN=yes
    DISK_WARN_PCT=85
    KEEP_DAYS=30
    ACK_MODE=manual
    IGNORE_LISTEN=""
    DOCKER_PUBLIC_PORTS_OK=""
    HEALTHCHECK_URL=""
    QUIET_HOURS=""
    DIGEST_DAY=Mon
    VERIFY_PACKAGES=yes
    WEB_ROOTS=""
    TLS_CERTS=auto
    TLS_HOSTS=""
    TLS_WARN_DAYS=21
    LYNIS=no
    RKHUNTER=no
    CHKROOTKIT=no
    PUBLIC_ADDRESS=""
    PUBLIC_PORTS_OK="22"
    LOGIN_ALERTS=no
    ALERT_NEW_IP=yes
    ALERT_HOURS=""
    ALERT_FAILED_BURST=50
    ALERT_SUDO=no
    ALERT_USER_CHANGES=yes
    FILE_WATCH=no
  }
}

kit_load_config() {
  kit_defaults
  # shellcheck disable=SC1091
  [ -r "$CONF_DIR/audit.conf" ] && . "$CONF_DIR/audit.conf"
  HOST=${SERVER_LABEL:-$(hostname)}
  KIT_VERSION=$(cat "$KIT_LIB_DIR/VERSION" 2>/dev/null || cat "$KIT_LIB_DIR/../../VERSION" 2>/dev/null || echo unknown)
  # shellcheck disable=SC2034
  KIT_VERSION=${KIT_VERSION%%$'\n'*}
}

# Secrets live in telegram.env (written by the installer) and notify.env (other channels).
kit_load_secrets() {
  # shellcheck disable=SC2034
  {
    TELEGRAM_BOT_TOKEN="" TELEGRAM_CHAT_ID=""
    NTFY_URL="" NTFY_TOKEN=""
    SLACK_WEBHOOK_URL="" DISCORD_WEBHOOK_URL=""
    PUSHOVER_TOKEN="" PUSHOVER_USER=""
    WEBHOOK_URL="" EMAIL_TO=""
    COLLECTOR_URL="" COLLECTOR_TOKEN=""
  }
  local f
  for f in "$CONF_DIR/telegram.env" "$CONF_DIR/notify.env"; do
    # shellcheck disable=SC1090
    [ -r "$f" ] && . "$f"
  done
  return 0
}

# Names of the notification channels that are configured.
kit_channels() {
  local c=""
  [ -n "$TELEGRAM_BOT_TOKEN" ] && [ -n "$TELEGRAM_CHAT_ID" ] && c+="telegram "
  [ -n "$NTFY_URL" ] && c+="ntfy "
  [ -n "$SLACK_WEBHOOK_URL" ] && c+="slack "
  [ -n "$DISCORD_WEBHOOK_URL" ] && c+="discord "
  [ -n "$PUSHOVER_TOKEN" ] && [ -n "$PUSHOVER_USER" ] && c+="pushover "
  [ -n "$WEBHOOK_URL" ] && c+="webhook "
  [ -n "$EMAIL_TO" ] && command -v sendmail >/dev/null 2>&1 && c+="email "
  echo "${c% }"
}

# ---------- Helpers ----------
# JSON string literal for $1.
json_str() {
  local s=$1
  s=${s//\\/\\\\}; s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}; s=${s//$'\r'/\\r}; s=${s//$'\t'/\\t}
  s=$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037')
  printf '"%s"' "$s"
}

# JSON array of strings from the arguments.
json_arr() {
  local out="" x
  for x in "$@"; do out+="${out:+,}$(json_str "$x")"; done
  printf '[%s]' "$out"
}

# Value quoted for a curl config file (-K): secrets go there so they never show in `ps`.
cfg_quote() {
  local s=$1
  s=${s//\\/\\\\}; s=${s//\"/\\\"}
  printf '"%s"' "$s"
}

# True when the current UTC hour falls in a "HH-HH" window (end exclusive, may wrap midnight).
hour_in_window() {
  local win=$1 h s e
  [[ $win =~ ^([0-9]{1,2})-([0-9]{1,2})$ ]] || return 1
  s=$((10#${BASH_REMATCH[1]})); e=$((10#${BASH_REMATCH[2]}))
  h=$((10#$(date -u +%H)))
  if [ "$s" -le "$e" ]; then [ "$h" -ge "$s" ] && [ "$h" -lt "$e" ]
  else [ "$h" -ge "$s" ] || [ "$h" -lt "$e" ]; fi
}

in_quiet_hours() { [ -n "$QUIET_HOURS" ] && hour_in_window "$QUIET_HOURS"; }

# curl that prints only the HTTP status code (000 on connection failure).
_http() {
  curl -sS --max-time 20 --retry 2 --retry-delay 5 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null
}

_sent() {  # channel code
  case $2 in 2??) return 0;; esac
  echo "notify: $1 send failed (HTTP ${2:-none})" >&2
  return 1
}

# ---------- Notifications ----------
# notify LEVEL TEXT [JSON]
#   LEVEL is info, warn or critical. During QUIET_HOURS, info and warn are delivered silently.
#   JSON (optional) is passed to the generic webhook as "summary".
# Returns 0 if at least one channel accepted the message, 1 if all failed, 2 if none is configured.
notify() {
  local level=$1 text=$2 json=${3:-} quiet=0 tried=0 ok=0 code prio
  [ "$level" != critical ] && in_quiet_hours && quiet=1

  if [ -n "$TELEGRAM_BOT_TOKEN" ] && [ -n "$TELEGRAM_CHAT_ID" ]; then
    tried=1
    code=$(_http -K <(printf 'url = %s\n' "$(cfg_quote "https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/sendMessage")") \
      --data-urlencode "chat_id=$TELEGRAM_CHAT_ID" --data-urlencode "text=${text:0:4000}" \
      --data "disable_notification=$([ $quiet = 1 ] && echo true || echo false)")
    _sent telegram "$code" && ok=1
  fi
  if [ -n "$NTFY_URL" ]; then
    tried=1
    case $level in critical) prio=5;; warn) prio=4;; *) prio=3;; esac
    [ $quiet = 1 ] && prio=2
    code=$(_http -K <(printf 'url = %s\n' "$(cfg_quote "$NTFY_URL")"
                      [ -n "$NTFY_TOKEN" ] && printf 'header = %s\n' "$(cfg_quote "Authorization: Bearer $NTFY_TOKEN")") \
      -H "Priority: $prio" -H "Tags: server-audit-kit,$level" --data-binary "$text")
    _sent ntfy "$code" && ok=1
  fi
  if [ -n "$SLACK_WEBHOOK_URL" ]; then
    tried=1
    code=$(_http -K <(printf 'url = %s\n' "$(cfg_quote "$SLACK_WEBHOOK_URL")") \
      -H 'Content-Type: application/json' --data-binary "{\"text\":$(json_str "$text")}")
    _sent slack "$code" && ok=1
  fi
  if [ -n "$DISCORD_WEBHOOK_URL" ]; then
    tried=1
    code=$(_http -K <(printf 'url = %s\n' "$(cfg_quote "$DISCORD_WEBHOOK_URL")") \
      -H 'Content-Type: application/json' --data-binary "{\"content\":$(json_str "${text:0:1900}")}")
    _sent discord "$code" && ok=1
  fi
  if [ -n "$PUSHOVER_TOKEN" ] && [ -n "$PUSHOVER_USER" ]; then
    tried=1
    case $level in critical) prio=1;; *) prio=0;; esac
    [ $quiet = 1 ] && prio=-1
    code=$(_http -K <(printf 'url = "https://api.pushover.net/1/messages.json"\ndata-urlencode = %s\ndata-urlencode = %s\n' \
                        "$(cfg_quote "token=$PUSHOVER_TOKEN")" "$(cfg_quote "user=$PUSHOVER_USER")") \
      --data-urlencode "message=${text:0:1000}" --data "priority=$prio")
    _sent pushover "$code" && ok=1
  fi
  if [ -n "$WEBHOOK_URL" ]; then
    tried=1
    code=$(_http -K <(printf 'url = %s\n' "$(cfg_quote "$WEBHOOK_URL")") -H 'Content-Type: application/json' \
      --data-binary "{\"host\":$(json_str "${HOST:-$(hostname)}"),\"level\":$(json_str "$level"),\"text\":$(json_str "$text"),\"summary\":${json:-null}}")
    _sent webhook "$code" && ok=1
  fi
  if [ -n "$EMAIL_TO" ] && command -v sendmail >/dev/null 2>&1; then
    tried=1
    if printf 'To: %s\nSubject: [%s] %s\nContent-Type: text/plain; charset=UTF-8\n\n%s\n' \
         "$EMAIL_TO" "$level" "${text%%$'\n'*}" "$text" | sendmail -t; then ok=1
    else echo "notify: email send failed" >&2; fi
  fi

  [ $tried = 0 ] && return 2
  [ $ok = 1 ]
}
