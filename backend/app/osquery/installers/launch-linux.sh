#!/bin/sh
# launch.sh <script> <log>: runs a script once the installation calling this
# one is over. dpkg and rpm run one installation at a time: a package cannot
# install or remove another one itself.
unset DPKG_FRONTEND_LOCKED DPKG_MAINTSCRIPT_PACKAGE DPKG_MAINTSCRIPT_NAME
umask 077
copy=$(mktemp /var/tmp/v0cday-osquery.XXXXXX) || exit 1
cp "$1" "$copy" || exit 1
command='/bin/sh "$0" >"$1" 2>&1; rm -f "$0"'
if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ] &&
   systemd-run --quiet --collect --description="osquery for v0cday" /bin/sh -c "$command" "$copy" "$2"; then
  exit 0
fi
if command -v setsid >/dev/null 2>&1; then
  setsid /bin/sh -c "$command" "$copy" "$2" >/dev/null 2>&1 </dev/null &
else
  nohup /bin/sh -c "$command" "$copy" "$2" >/dev/null 2>&1 </dev/null &
fi
exit 0
