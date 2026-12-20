#!/bin/sh
# Installs osquery for @@CLIENT@@ (v0cday) and connects it to the platform.
# Run as root from this folder:  sudo sh install.sh
#
# The official package (@@PACKAGE@@) is checked against its SHA-256, then
# installed unmodified with installer(8); the client's settings go to
# /private/var/osquery and osqueryd runs as the LaunchDaemon io.osquery.agent.
# Running it again upgrades or repairs the installation.
set -eu

PACKAGE="@@PACKAGE@@"
SHA256="@@SHA256@@"
CONF_DIR=/private/var/osquery
DAEMON=/Library/LaunchDaemons/io.osquery.agent.plist

cd "$(dirname "$0")"
if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo sh $0" >&2
  exit 1
fi

actual=$(shasum -a 256 "$PACKAGE" | cut -d ' ' -f 1)
if [ "$actual" != "$SHA256" ]; then
  echo "$PACKAGE does not match the official SHA-256: nothing installed." >&2
  exit 1
fi

installer -pkg "$PACKAGE" -target /

install -d -m 0755 "$CONF_DIR"
install -m 0644 osquery.flags "$CONF_DIR/osquery.flags"
install -m 0600 enroll_secret "$CONF_DIR/enroll_secret"
if [ -f v0cday-ca.pem ]; then
  install -m 0644 v0cday-ca.pem "$CONF_DIR/v0cday-ca.pem"
fi

# The package ships the daemon's definition; it runs osqueryd with
# --flagfile=/private/var/osquery/osquery.flags.
install -m 0644 -o root -g wheel "$CONF_DIR/io.osquery.agent.plist" "$DAEMON"
launchctl bootout system/io.osquery.agent >/dev/null 2>&1 || true
launchctl bootstrap system "$DAEMON"
launchctl enable system/io.osquery.agent
launchctl kickstart -k system/io.osquery.agent
echo "osquery @@VERSION@@ installed for @@CLIENT@@: the device enrolls within a minute."
