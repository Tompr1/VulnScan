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
