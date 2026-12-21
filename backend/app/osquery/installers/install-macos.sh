#!/bin/sh
# Installs osquery for @@CLIENT@@ (v0cday) and connects it to the platform.
# Run as root from this folder:  sudo sh install.sh
#
# The official package (@@PACKAGE@@) is checked against its SHA-256, then
# installed unmodified with installer(8); the client's settings go to
# /private/var/osquery and osqueryd runs as the LaunchDaemon io.osquery.agent.
# Running it again upgrades or repairs the installation.
#
# osquery-update.sh is installed next to it and run every 5 minutes: it only updates
# osquery, and only if the client's administrators choose automatic updates.
# To do without it: launchctl disable system/io.v0cday.osquery-update
#
# To remove everything:
#   sudo sh "/Library/Application Support/v0cday/osquery-updater/osquery-uninstall.sh"
set -eu

PACKAGE="@@PACKAGE@@"
SHA256="@@SHA256@@"
CONF_DIR=/private/var/osquery
DAEMON=/Library/LaunchDaemons/io.osquery.agent.plist
UPDATER_DIR="/Library/Application Support/v0cday/osquery-updater"
UPDATER_DAEMON=/Library/LaunchDaemons/io.v0cday.osquery-update.plist

cd "$(dirname "$0")"
if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo sh $0" >&2
  exit 1
fi

# The single-file installer (.pkg) has just installed osquery itself, from the
# same package, checked by the platform.
if [ "${1:-}" != --osquery-installed ]; then
  actual=$(shasum -a 256 "$PACKAGE" | cut -d ' ' -f 1)
  if [ "$actual" != "$SHA256" ]; then
    echo "$PACKAGE does not match the official SHA-256: nothing installed." >&2
    exit 1
  fi
  installer -pkg "$PACKAGE" -target /
fi

install -d -m 0755 "$CONF_DIR"
install -m 0644 osquery.flags "$CONF_DIR/osquery.flags"
install -m 0600 enroll_secret "$CONF_DIR/enroll_secret"
if [ -f v0cday-ca.pem ]; then
  install -m 0644 v0cday-ca.pem "$CONF_DIR/v0cday-ca.pem"
fi

# Before osquery starts: its first inventory already reports the updater.
install -d -m 0755 -o root -g wheel "/Library/Application Support/v0cday" "$UPDATER_DIR"
install -m 0755 -o root -g wheel osquery-update.sh "$UPDATER_DIR/osquery-update.sh"
install -m 0755 -o root -g wheel osquery-uninstall.sh "$UPDATER_DIR/osquery-uninstall.sh"
sh "$UPDATER_DIR/osquery-update.sh" --prepare

# The package ships the daemon's definition; it runs osqueryd with
# --flagfile=/private/var/osquery/osquery.flags.
install -m 0644 -o root -g wheel "$CONF_DIR/io.osquery.agent.plist" "$DAEMON"
launchctl bootout system/io.osquery.agent >/dev/null 2>&1 || true
launchctl bootstrap system "$DAEMON"
launchctl enable system/io.osquery.agent
launchctl kickstart -k system/io.osquery.agent

cat > "$UPDATER_DAEMON" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.v0cday.osquery-update</string>
  <key>ProgramArguments</key>
  <array><string>/bin/sh</string><string>$UPDATER_DIR/osquery-update.sh</string></array>
  <key>StartInterval</key><integer>300</integer>
</dict>
</plist>
PLIST
chown root:wheel "$UPDATER_DAEMON"
chmod 0644 "$UPDATER_DAEMON"
launchctl bootout system/io.v0cday.osquery-update >/dev/null 2>&1 || true
launchctl enable system/io.v0cday.osquery-update
launchctl bootstrap system "$UPDATER_DAEMON"
echo "osquery @@VERSION@@ installed for @@CLIENT@@: the device enrolls within a minute."
