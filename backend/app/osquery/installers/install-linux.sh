#!/bin/sh
# Installs osquery for @@CLIENT@@ (v0cday) and connects it to the platform.
# Run as root from this folder:  sudo sh install.sh
#
# The official package (@@PACKAGE@@) is checked against its SHA-256, then
# installed unmodified; the client's settings go to /etc/osquery and the
# osqueryd service is enabled and (re)started. Running it again upgrades or
# repairs the installation.
set -eu

PACKAGE="@@PACKAGE@@"
SHA256="@@SHA256@@"
CONF_DIR=/etc/osquery

cd "$(dirname "$0")"
if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo sh $0" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$PACKAGE" | cut -d ' ' -f 1)
else
  actual=$(openssl dgst -sha256 -r "$PACKAGE" | cut -d ' ' -f 1)
fi
if [ "$actual" != "$SHA256" ]; then
  echo "$PACKAGE does not match the official SHA-256: nothing installed." >&2
  exit 1
fi

case "$PACKAGE" in
  *.deb) dpkg -i "$PACKAGE" ;;
  *.rpm) rpm -Uvh --replacepkgs --oldpackage "$PACKAGE" ;;
  *) echo "Unknown package type: $PACKAGE" >&2; exit 1 ;;
esac

install -d -m 0755 "$CONF_DIR"
install -m 0644 osquery.flags "$CONF_DIR/osquery.flags"
install -m 0600 enroll_secret "$CONF_DIR/enroll_secret"
if [ -f v0cday-ca.pem ]; then
  install -m 0644 v0cday-ca.pem "$CONF_DIR/v0cday-ca.pem"
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable osqueryd >/dev/null 2>&1
  systemctl restart osqueryd
elif [ -x /etc/init.d/osqueryd ]; then
  /etc/init.d/osqueryd restart
else
  echo "osquery is installed, but no service manager was found: start /opt/osquery/bin/osqueryd --flagfile $CONF_DIR/osquery.flags" >&2
  exit 1
fi
echo "osquery @@VERSION@@ installed for @@CLIENT@@: the device enrolls within a minute."
