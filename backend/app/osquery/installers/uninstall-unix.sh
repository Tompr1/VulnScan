#!/bin/sh
# Removes osquery and everything v0cday put on this machine for @@CLIENT@@:
# the osquery package, its settings, its data and logs, the enrollment secret,
# the update program with its key and its timer. Then tells the platform, which
# shows the device as uninstalled.
#
# Run as root:  sudo sh osquery-uninstall.sh
#
# An osquery connected to something else than this client's platform is left
# alone, unless --force is given. Running it again is harmless.
set -u
umask 077
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin

URL="@@UPDATE_URL@@"
ENROLL="@@ENROLL_PATH@@"
SYSTEM="@@SYSTEM@@"
FORCE=no
[ "${1:-}" != --force ] || FORCE=yes

case "$SYSTEM" in
  macos)
    PROGRAM="/Library/Application Support/v0cday/osquery-updater"
    STATE="$PROGRAM"
    CONF_DIR=/private/var/osquery
    OSQUERYD=/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd ;;
  *)
    PROGRAM=/opt/v0cday/osquery-updater
    STATE=/var/lib/v0cday/osquery-updater
    CONF_DIR=/etc/osquery
    OSQUERYD=/opt/osquery/bin/osqueryd ;;
esac
DAEMONS=/Library/LaunchDaemons
UNITS=/etc/systemd/system

say() { echo "osquery-uninstall: $*"; }
stop() { say "$1" >&2; exit "${2:-1}"; }

[ "$(id -u)" -eq 0 ] || stop "run as root: sudo sh $0"
# This script may be deleting the folder it was started from.
cd /
WORK=$(mktemp -d) || stop "no temporary folder"
trap 'rm -rf "$WORK"' EXIT
CA="$WORK/v0cday-ca.pem"

@@INCLUDE calls-unix.sh@@

@@INCLUDE packages-linux.sh@@

with_systemd() { command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; }

# The kind of package (deb, rpm) "$1" is installed as; nothing: not installed.
package_kind() {
  if command -v dpkg-query >/dev/null 2>&1; then
    case "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" in
      ""|not-installed) ;;
      *) echo deb; return ;;
    esac
  fi
  if command -v rpm >/dev/null 2>&1 && rpm -q "$1" >/dev/null 2>&1; then echo rpm; fi
}

remove_linux_package() {
  case "$(package_kind "$1")" in
    deb) package_tool dpkg --purge "$1" ;;
    rpm) package_tool rpm -e "$1" ;;
  esac
}

# Whether this machine's osquery is the one v0cday installed for this client.
is_ours() {
  if [ -f "$CONF_DIR/osquery.flags" ]; then
    grep -qxF -e "--enroll_tls_endpoint=$ENROLL" "$CONF_DIR/osquery.flags"
  else
    [ -d "$STATE" ] || [ ! -e "$OSQUERYD" ]
  fi
}

update_running() {
  if [ "$SYSTEM" = macos ]; then
    launchctl print system/io.v0cday.osquery-update 2>/dev/null | grep -q "state = running"
  elif with_systemd; then
    case "$(systemctl is-active v0cday-osquery-update.service 2>/dev/null)" in active|activating) ;; *) return 1 ;; esac
  else
    return 1
  fi
}

# No new visit of the update program; one that is installing something ends first.
stop_updates() {
  rm -f /etc/cron.d/v0cday-osquery-update /etc/cron.hourly/v0cday-osquery-update
  if [ "$SYSTEM" != macos ] && with_systemd; then
    systemctl disable --now v0cday-osquery-update.timer >/dev/null 2>&1
  fi
  waited=0
  while update_running && [ "$waited" -lt 600 ]; do
    [ "$waited" -gt 0 ] || say "an update of osquery is running: waiting for its end"
    sleep 5
    waited=$((waited + 5))
  done
  if [ "$SYSTEM" = macos ]; then launchctl bootout system/io.v0cday.osquery-update >/dev/null 2>&1; fi
}

stop_osquery() {
  if [ "$SYSTEM" = macos ]; then
    launchctl bootout system/io.osquery.agent >/dev/null 2>&1
  elif with_systemd; then
    systemctl disable --now osqueryd >/dev/null 2>&1
  elif [ -x /etc/init.d/osqueryd ]; then
    /etc/init.d/osqueryd stop >/dev/null 2>&1
  fi
}

remove_osquery() {
  if [ "$SYSTEM" != macos ]; then
    remove_linux_package osquery
    return
  fi
  for link in /usr/local/bin/osqueryi /usr/local/bin/osqueryctl; do
    case "$(readlink "$link" 2>/dev/null)" in /opt/osquery/*) rm -f "$link" ;; esac
  done
  rm -rf /opt/osquery
  for receipt in io.osquery.agent io.v0cday.osquery-settings; do pkgutil --forget "$receipt" >/dev/null 2>&1; done
  return 0
}

# What must be gone at the end, one path per line.
leftovers() {
  if [ "$SYSTEM" = macos ]; then
    cat <<LIST
/opt/osquery
$CONF_DIR
/private/var/log/osquery
$DAEMONS/io.osquery.agent.plist
$DAEMONS/io.v0cday.osquery-update.plist
$PROGRAM
LIST
  else
    cat <<LIST
/opt/osquery
$CONF_DIR
/var/osquery
/var/log/osquery
/etc/default/osqueryd
/etc/init.d/osqueryd
/var/log/v0cday-osquery-install.log
$UNITS/v0cday-osquery-update.service
$UNITS/v0cday-osquery-update.timer
$PROGRAM
$STATE
LIST
  fi
}

remove_files() {
  leftovers | while IFS= read -r path; do rm -rf "$path"; done
  # The folders v0cday shares with nothing else, once empty.
  for folder in "$(dirname "$PROGRAM")" "$(dirname "$STATE")"; do rmdir "$folder" 2>/dev/null; done
  if [ "$SYSTEM" != macos ] && with_systemd; then
    systemctl daemon-reload
    systemctl reset-failed osqueryd v0cday-osquery-update.service >/dev/null 2>&1
  fi
}

is_ours || [ "$FORCE" = yes ] ||
  stop "this machine's osquery is not connected to @@CLIENT@@ on this platform: nothing removed (--force removes it all the same)" 3

# Needed at the end, to tell the platform.
if [ -f "$CONF_DIR/v0cday-ca.pem" ]; then cp "$CONF_DIR/v0cday-ca.pem" "$CA"; fi
key=$(find "$STATE/status" -name "key_*" 2>/dev/null | sed -n 's/^.*key_\([0-9a-f]\{64\}\)$/\1/p' | head -n 1)

say "removing osquery"
stop_updates
stop_osquery
remove_osquery || stop "the osquery package could not be removed: nothing else was, run this script again"
remove_files
# Those a single-file installer leaves; last, as removing one may start this script.
if [ "$SYSTEM" != macos ]; then
  for name in v0cday-osquery v0cday-osquery-uninstall; do remove_linux_package "$name"; done
  rmdir /opt/v0cday 2>/dev/null
fi

left=$(leftovers | while IFS= read -r path; do if [ -e "$path" ]; then echo "  $path"; fi; done)
if [ -n "$left" ]; then
  say "osquery was removed, but these could not be deleted:" >&2
  echo "$left" >&2
  exit 1
fi
say "osquery and its settings were removed from this machine"

if [ -z "$key" ]; then
  say "the platform could not be told (no key on this machine): put the device in the trash in Settings > osquery agents"
elif fetch /removed "{\"key\":\"$key\",\"by\":\"script\"}" "$WORK/answer" && grep -qx "known=yes" "$WORK/answer"; then
  say "the platform knows: the device shows as uninstalled"
else
  say "the platform could not be told: put the device in the trash in Settings > osquery agents"
fi
