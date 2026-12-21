# package_tool <command…>: dpkg or rpm, waiting for the installation already
# running on this machine, if any (up to ten minutes).
package_tool() {
  waited=0
  while :; do
    outcome=0
    said=$("$@" 2>&1 </dev/null) || outcome=$?
    case "$outcome:$said" in
      0:*) [ -z "$said" ] || echo "$said"; return 0 ;;
      *"locked by another process"*|*"database is locked"*|*"transaction lock"*) ;;
      *) echo "$said" >&2; return "$outcome" ;;
    esac
    waited=$((waited + 5))
    [ "$waited" -le 600 ] || { echo "$said" >&2; return "$outcome"; }
    sleep 5
  done
}
