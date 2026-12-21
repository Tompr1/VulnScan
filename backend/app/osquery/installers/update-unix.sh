#!/bin/sh
# Keeps osquery up to date for @@CLIENT@@ (v0cday). Run every hour as root by
# the timer the installer creates; does nothing unless this client's
# administrators chose automatic updates and a newer version.
#
# The platform answers with a version number and a SHA-256, never a command.
# This program downloads that version's official package from the platform,
# checks the SHA-256, then osquery's own signature (.pkg and .rpm; .deb
# packages carry none), refuses an older version than the one installed, and
# installs it. The client's settings are kept.
#
# Its state is the names of the empty files in "status", which osquery
# reports with the inventory.
#   sh osquery-update.sh --prepare   creates that folder and the device's key
#   sh osquery-update.sh             one visit
set -u
umask 077
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin

URL="@@UPDATE_URL@@"
PLATFORM="@@PLATFORM@@"

case "$PLATFORM" in
  macos)
    STATE="/Library/Application Support/v0cday/osquery-updater"
    CONF_DIR=/private/var/osquery
    OSQUERYD=/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd ;;
  *)
    STATE=/var/lib/v0cday/osquery-updater
    CONF_DIR=/etc/osquery
    OSQUERYD=/opt/osquery/bin/osqueryd ;;
esac
STATUS="$STATE/status"
WORK="$STATE/work"
CA="$CONF_DIR/v0cday-ca.pem"

log() { echo "osquery-update: $*"; }

# report <check|update> <result> <version>: one file, its date is the event's.
report() {
  rm -f "$STATUS/$1"_*
  : > "$STATUS/$1_$2_${3}_$PLATFORM"
}

prepare() {
  mkdir -p "$STATUS"
  chmod 700 "$STATE" "$STATUS"
  for known in "$STATUS"/key_*; do
    [ -e "$known" ] && return 0
  done
  key=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
  [ "${#key}" -eq 64 ] || { log "no random key"; return 1; }
  : > "$STATUS/key_$key"
}

# The version installed, "unknown" when it cannot be read.
installed_version() {
  found=$("$OSQUERYD" --version 2>/dev/null | sed -n 's/^osqueryd version \([0-9]*\.[0-9]*\.[0-9]*\).*/\1/p' | head -n 1)
  echo "${found:-unknown}"
}

# newer <a> <b>: whether version a is newer than b.
newer() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    split(a, x, "."); split(b, y, ".")
    for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) exit !(x[i] + 0 > y[i] + 0)
    exit 1
  }'
}

# fetch <path> <json body> <output file>
# The body goes through a file: a command line can be read by every user.
fetch() {
  printf '%s' "$2" > "$WORK/request"
  if command -v curl >/dev/null 2>&1; then
    if [ -f "$CA" ]; then set -- "$1" "$2" "$3" --cacert "$CA"; fi
    path=$1 output=$3
    shift 3
    curl --silent --show-error --fail --proto =https --tlsv1.2 --connect-timeout 20 --max-time 1800 "$@" \
      -H "Content-Type: application/json" --data "@$WORK/request" --output "$output" "$URL$path"
  elif command -v wget >/dev/null 2>&1; then
    if [ -f "$CA" ]; then set -- "$1" "$2" "$3" --ca-certificate="$CA"; fi
    path=$1 output=$3
    shift 3
    wget --quiet --tries=1 --timeout=60 --max-redirect=0 "$@" --header="Content-Type: application/json" --post-file="$WORK/request" \
      --output-document="$output" "$URL$path"
  else
    return 1
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d ' ' -f 1
  else openssl dgst -sha256 -r "$1" | cut -d ' ' -f 1; fi
}

# Whether osquery's publisher signed this package.
signed_by_osquery() {
  case "$PLATFORM" in
    macos)
      signature=$(/usr/sbin/pkgutil --check-signature "$1") || return 1
      echo "$signature" | grep -q "Status: signed by a developer certificate issued by Apple" &&
        echo "$signature" | grep -q "^ *1\. Developer ID Installer: .*(3522FA9PXF)$" ;;
    linux-rpm-*)
      # An empty key store holding osquery's key only: any other signature fails.
      mkdir -p "$WORK/rpmdb"
      osquery_key > "$WORK/osquery.asc"
      rpm --dbpath "$WORK/rpmdb" --import "$WORK/osquery.asc" || return 1
      checked=$(rpm --dbpath "$WORK/rpmdb" -Kv "$1") || return 1
      echo "$checked" | grep -qi "signature.*: OK$" && ! echo "$checked" | grep -Eqi ": (BAD|NOKEY|NOTTRUSTED|NOTFOUND)" ;;
    linux-deb-*)
      return 0 ;;  # .deb packages are not signed: only the SHA-256 speaks for them
    *) return 1 ;;
  esac
}

install_package() {
  case "$PLATFORM" in
    macos) /usr/sbin/installer -pkg "$1" -target / ;;
    linux-deb-*) DEBIAN_FRONTEND=noninteractive dpkg --force-confold -i "$1" </dev/null ;;
    linux-rpm-*) rpm -U "$1" ;;
    *) return 1 ;;
  esac
}

keep_settings() {
  for name in osquery.flags enroll_secret v0cday-ca.pem; do
    if [ -f "$CONF_DIR/$name" ]; then cp -p "$CONF_DIR/$name" "$WORK/$name" || return 1; fi
  done
}

restore_settings() {
  for name in osquery.flags enroll_secret v0cday-ca.pem; do
    if [ -f "$WORK/$name" ]; then cp -p "$WORK/$name" "$CONF_DIR/$name"; fi
  done
}

restart_osquery() {
  if [ "$PLATFORM" = macos ]; then
    launchctl bootstrap system /Library/LaunchDaemons/io.osquery.agent.plist >/dev/null 2>&1
    launchctl kickstart -k system/io.osquery.agent
  elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl restart osqueryd
  else
    /etc/init.d/osqueryd restart
  fi
}

# Still there ten seconds after its start.
osquery_runs() {
  sleep 10
  if [ "$PLATFORM" = macos ]; then
    launchctl print system/io.osquery.agent 2>/dev/null | grep -q "state = running"
  elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl is-active --quiet osqueryd
  else
    pgrep -x osqueryd >/dev/null 2>&1
  fi
}

fail() {  # <result> <version> <message>
  log "$3"
  report update "$1" "$2"
  exit 1
}

update_to() {  # <version> <sha256> <key> <installed>
  package="$WORK/osquery-$1.$PLATFORM"
  case "$PLATFORM" in
    macos) package="$package.pkg" ;;
    linux-deb-*) package="$package.deb" ;;
    *) package="$package.rpm" ;;
  esac
  log "updating osquery $4 to $1"
  fetch /package "{\"key\":\"$3\",\"platform\":\"$PLATFORM\",\"installed\":\"$4\",\"version\":\"$1\"}" "$package" ||
    fail download "$1" "the package could not be downloaded"
  [ "$(sha256_of "$package")" = "$2" ] || fail digest "$1" "the package does not match its SHA-256: nothing installed"
  signed_by_osquery "$package" || fail signature "$1" "the package is not signed by osquery: nothing installed"
  keep_settings || fail install "$1" "the settings could not be saved: nothing installed"
  install_package "$package" >&2
  outcome=$?
  restore_settings
  restart_osquery
  [ "$outcome" -eq 0 ] && [ "$(installed_version)" = "$1" ] || fail install "$1" "the package could not be installed"
  osquery_runs || fail start "$1" "osquery $1 is installed but does not run"
  report update updated "$1"
  log "osquery $1 installed"
}

main() {
  prepare || exit 1
  # osquery was removed from this device: never bring it back. Lost in an
  # update that failed, the platform must know: this call tells it.
  if [ ! -x "$OSQUERYD" ]; then
    log "osquery is not installed"
    [ -n "$(find "$STATUS" -name "update_install_*")" ] || exit 0
  fi
  rm -rf "$WORK"
  mkdir -p "$WORK"
  trap 'rm -rf "$WORK"' EXIT
  key=$(find "$STATUS" -name "key_*" | sed -n 's/^.*key_\([0-9a-f]\{64\}\)$/\1/p' | head -n 1)
  installed=$(installed_version)
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    report check no-downloader "$installed"
    log "neither curl nor wget is installed: osquery cannot be updated"
    exit 1
  fi
  if ! fetch "" "{\"key\":\"$key\",\"platform\":\"$PLATFORM\",\"installed\":\"$installed\"}" "$WORK/answer"; then
    report check no-contact "$installed"
    log "the platform did not answer"
    exit 1
  fi
  if grep -qx "action=none" "$WORK/answer"; then
    report check ok "$installed"
    exit 0
  fi
  version=$(sed -n 's/^version=\([0-9]\{1,6\}\.[0-9]\{1,6\}\.[0-9]\{1,6\}\)$/\1/p' "$WORK/answer" | head -n 1)
  sha256=$(sed -n 's/^sha256=\([0-9a-f]\{64\}\)$/\1/p' "$WORK/answer" | head -n 1)
  if ! grep -qx "action=update" "$WORK/answer" || [ -z "$version" ] || [ -z "$sha256" ] || ! newer "$version" "$installed"; then
    report check bad-answer "$installed"
    log "the platform's answer makes no sense: nothing done"
    exit 1
  fi
  report check ok "$installed"
  # A version that failed is tried again a day later, unless an administrator asks.
  if ! grep -qx "retry=yes" "$WORK/answer" && [ -n "$(find "$STATUS" -name "update_*_${version}_*" ! -name "update_updated_*" -mmin -1380 2>/dev/null)" ]; then
    log "osquery $version failed less than a day ago: waiting"
    exit 0
  fi
  update_to "$version" "$sha256" "$key" "$installed"
}

# osquery's public key (https://pkg.osquery.io/rpm/GPG), fingerprint
# 1484 120A C4E9 F8A1 A577  AEEE 97A8 0C63 C9D8 B80B.
osquery_key() {
  cat <<'KEY'
-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: GnuPG v1

mQINBFTC4xABEADYBQa4v0v1UI0ikTL1neuaWYOia23TE3R4BprcztGUlzO97cqF
AKkrvs0bze0NcCKxz+5mISRnkwIp4H8JaM3yffhC2Bx3Cc7fPcuyBmZtwMVS9/p/
yjP1LSVatLbBXjymzCyv4DNlyVtVe4UeMpek82PwBzcWPWB1hiNzQUr508vFT01x
c19B4Niswqwm1OjKNVtjFoinX4aU7ZqEo+EvPPthGMxMkfwGnQLpaqAv7PLGQbHz
Dd1fTwWOcOpzcfUP/6n1G7uRIiIdRkya5UDwCfJxYzNhM/7LA4mrd5JAqAUFIZX8
XHUXAysU+09beyBqY678Ary4rIqZCXx2/IrqzFrFGZAPZ8dR2B6aUN03F23stBvJ
+z7Ge4/JUvswqjpJ7P3Ug/tSI9mTcmjaCvIRHJecRKIlvb4OeRQ3pC7BY8f6hPoH
sx/I1ZIcd2mPf4GWwK0o4PjcnyvO3qSV4NDlwMRBqTZfdtxQ5jxEHBhPSrEs6kr2
wTBnk+YC2XGHuZzmJb7HEX0MTvSuihmWXRixEwOpHmP+2fy20v/6yeNsiKV7LtS/
4M7aIy1iwG/etiWtm6k+wMTmiAl017tqVm9kni80wuG5c6jVUw5maNHXvQiRIB7e
NN5fDGQL/1lQjXucbVzagbTyYrv9Agmg89TanC3+UYSS5FQ2qGse8q3lAwARAQAB
tCJvc3F1ZXJ5IChvc3F1ZXJ5KSA8b3NxdWVyeUBmYi5jb20+iQI3BBMBCgAhBQJU
wuMQAhsDBQsJCAcDBRUKCQgLBRYCAwEAAh4BAheAAAoJEJeoDGPJ2LgLEKoQAJ6w
8uKo8+WosiCbKrioPCirGH3RW703AQ+RHb5+XojpbCsuqnqDRI4dZKLhnI60kpLX
Fstz+P3PofYKFJDoSAwb0351StE6iWkCW5lWYIH/VpiYcSl5eg2+G8wd7aAL6huK
vt0NqsknmDa/4MuKFjWKSWjlApI5qu1ZV3h9C3n5qrWuMby5ooGM2VO93yKUu1l2
MVj72OCIWlG0RYfCRdyDtDfHFwtw5aKim8VpbD+w5Ge+Hyd0RCNaUPj7v6jaESjY
cH5zcpHt11j0kzfQ3byKHKuau+Yp8Nqj4fUJB+H9mILpy+AzJkxI+KbZBJ2LQ9rf
itmAy7/KjFG01i3mHMNmmRTNCfJijfP5wC/cAbG7H9QN25MsZ0oqo0NqkVYPjBAe
hY3qu35i+dH/yODy/2pK00UkobXqwsPlQyn/f7AhP7Rm+t8557LAo7GK8SyjN8Kv
zJAspACGogxx5l4fkWMKXoy5sEQyJ55jZAtC4Am3bA/hMgDycoIJ90y/Jl/mSb5k
GEcIUDI/MSWDhG8B0THyj7tGLAbWbx45nDQyrl6T9N5haDkVVIIz1UY+s1q89YXU
OK8afUibFh1drpfHx/sbHqMnAxDsA5HqYYjO5A7teKQTkvXn77zph7C/oi8g29WF
gHczO/S/I3qyGBkU+lsDG0JAVP5gMk4CKBb372svuQINBFTC4xABEAC2XUgq3NEP
4Uiz/3pWeNMvGKP+7JGZgDstgid86OYZ0aKA1vJ+khyJd3xT/dMH0wm7RVgjm9Jn
TEZvIpWpvxoVmxNUoM/DwlavYBJmsuI6jXPJBX+hfNkG9N9VlQBUZAZZIsSMLs4x
qGw1QyMcOf3KmqwmwHAqniyptZqGOt3GEPIUXHL7Cw+BVKy2Jt83z3glLEI9i+iS
dMWefMDmGxXMrTfIUxG39nFDtAV/8Jp3kbtTxduKfG12uy81ST39YjFAZzwavW3E
d5grtwJqpLA6vCK6iR2NMp2NT69HHey+cLlTqcgxPI8ptypPVF2WyvytvVLT7Hm2
Cpz6faACd5JKGWAc7Tb3ZjfG1zmJGcbu/1CFt8gSa/b0ZW1uw1fLAGBmsZq1t0XT
8IlLf1BpajgwxJRMfr+kjW8eoHnI8Gthb3PIip6bOZVTbPp67ybJ8kVPzpBY9ePo
xSF90uuvONpl7uJp7qgHNxtx4tacyzK7CEWiMXjOgmjHDjNTKFC4MNHs++Ube7o4
53CjmiFyrYObLwJPL5Gtir6owbk0jGlz8FIdp8UWMRzUR+7QDZZv10tRQ4FRg3V/
OUwE5clT8mbU66jXD6IK5+tKfYJO4cr4dhpcbyVp5ZGM9yDGmXCvwCg37jFXScGK
3FQZOFxiOeXITFq6ooLVhu0EG7yKCKSSuwARAQABiQIfBBgBCgAJBQJUwuMQAhsM
AAoJEJeoDGPJ2LgL6jkQANDHRpPX5cpfJHt/NsKYKz7ABoFkXtv+xA/AW92C+hNP
3aeo5MOGwHtJ4hQI0s2Z/r9mH8C7IQ2UOlEvl1r5GXUmoMqKbvNkjJo+kWG+3gd8
es/Ua3nuQGGuGb1TzP2ONHlsvkiKz4pTEc8Owrg3dTE065fbYxsgyCOOuMksmEll
s6ypl0nCjAcrTEvx7t/yyqR8p8GUnSXbIx5q0KMKYxiA0mV4jvoWCPkNJxVk9YY4
Ot9bl4QkPK100rEEPaMWvj01DYveZRz1Ab22zBCaj82dMEFtuulg7jNm1DNHKFd2
Z1Dy/rDJBcF59A/1K5HiZERDyGSw6p0nnMjtU+PGGT/7slzRah+IpK6XLl/2/U5k
X3T3k+2M+zT+U+/f6jHpq23ii9lPFLe3qZ3mEuDWNnV6ui6D1oCWpF2DqVLoxjjF
gDJCamKZURaPsA6GRlZhCogHKmpnShezPm4StMS7ECp7+XXMzvVIFTlfkwCfDkMK
qifLlfpRxyhQkmWdiBe9WP7mO3QIOLGzSFr+CKSWl1QOownASYD7UiQdP06Pceae
Rc7zizaDGqJKw/uiXwcq0ExiiIVdyC4PZ6nh/yISNqQDa308u0qkDxycNVHgjYSv
gaS/aDkkb7zrq/37KTGwlMHFgVNgnRw3LB0zHRw/1+FDlRCfhEedS4rsUS8EvZHm
=4n44
-----END PGP PUBLIC KEY BLOCK-----
KEY
}

[ "$(id -u)" -eq 0 ] || { echo "Run as root" >&2; exit 1; }
if [ "${1:-}" = --prepare ]; then prepare; else main; fi
