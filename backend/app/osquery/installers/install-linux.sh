#!/bin/sh
# Installs osquery for @@CLIENT@@ (v0cday) and connects it to the platform.
# Run as root from this folder:  sudo sh install.sh
#
# The official package (@@PACKAGE@@) is checked against its SHA-256, then
# installed unmodified; the client's settings go to /etc/osquery and the
# osqueryd service is enabled and (re)started. Running it again upgrades or
# repairs the installation.
#
# osquery-update.sh is installed next to it and run every 5 minutes: it only updates
# osquery, and only if the client's administrators choose automatic updates.
# To do without it: systemctl disable --now v0cday-osquery-update.timer
#
# To remove everything: sudo sh /opt/v0cday/osquery-updater/osquery-uninstall.sh
set -eu

PACKAGE="@@PACKAGE@@"
SHA256="@@SHA256@@"
CONF_DIR=/etc/osquery
UPDATER_DIR=/opt/v0cday/osquery-updater

@@INCLUDE packages-linux.sh@@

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
  *.deb) package_tool dpkg --force-confold -i "$PACKAGE" ;;
  *.rpm) package_tool rpm -Uvh --replacepkgs --oldpackage "$PACKAGE" ;;
  *) echo "Unknown package type: $PACKAGE" >&2; exit 1 ;;
esac

install -d -m 0755 "$CONF_DIR"
install -m 0644 osquery.flags "$CONF_DIR/osquery.flags"
install -m 0600 enroll_secret "$CONF_DIR/enroll_secret"
if [ -f v0cday-ca.pem ]; then
  install -m 0644 v0cday-ca.pem "$CONF_DIR/v0cday-ca.pem"
fi

# Before osquery starts: its first inventory already reports the updater.
install -d -m 0755 "$UPDATER_DIR"
install -m 0755 osquery-update.sh "$UPDATER_DIR/osquery-update.sh"
install -m 0755 osquery-uninstall.sh "$UPDATER_DIR/osquery-uninstall.sh"
sh "$UPDATER_DIR/osquery-update.sh" --prepare
if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
  echo "Neither curl nor wget is installed: osquery works, but cannot be updated automatically." >&2
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/v0cday-osquery-update.service <<UNIT
[Unit]
Description=Update of the osquery agent (v0cday)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/sh $UPDATER_DIR/osquery-update.sh
TimeoutStartSec=2700
# The journal keeps what the program says, not each of its visits.
SyslogLevel=notice
LogLevelMax=notice
UNIT
  cat > /etc/systemd/system/v0cday-osquery-update.timer <<UNIT
[Unit]
Description=Regular check for an update of the osquery agent (v0cday)

[Timer]
OnActiveSec=2min
OnBootSec=2min
OnUnitActiveSec=5min
RandomizedDelaySec=1min
AccuracySec=15s

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable v0cday-osquery-update.timer >/dev/null 2>&1
  systemctl restart v0cday-osquery-update.timer
  systemctl enable osqueryd >/dev/null 2>&1
  systemctl restart osqueryd
elif [ -x /etc/init.d/osqueryd ]; then
  /etc/init.d/osqueryd restart
  rm -f /etc/cron.d/v0cday-osquery-update /etc/cron.hourly/v0cday-osquery-update
  # Unlike systemd, cron starts a visit even when the one before is still
  # installing something: flock prevents it. Without flock, once an hour.
  if [ -d /etc/cron.d ] && lock=$(command -v flock); then
    printf '*/5 * * * * root %s -n %s /bin/sh %s/osquery-update.sh >/dev/null 2>&1\n' "$lock" "$UPDATER_DIR" "$UPDATER_DIR" > /etc/cron.d/v0cday-osquery-update
    chmod 0644 /etc/cron.d/v0cday-osquery-update
  elif [ -d /etc/cron.hourly ]; then
    printf '#!/bin/sh\nexec /bin/sh %s/osquery-update.sh >/dev/null 2>&1\n' "$UPDATER_DIR" > /etc/cron.hourly/v0cday-osquery-update
    chmod 0755 /etc/cron.hourly/v0cday-osquery-update
  fi
else
  echo "osquery is installed, but no service manager was found: start /opt/osquery/bin/osqueryd --flagfile $CONF_DIR/osquery.flags" >&2
  exit 1
fi
echo "osquery @@VERSION@@ installed for @@CLIENT@@: the device enrolls within a minute."
