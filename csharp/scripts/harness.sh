# Sourced by the interop scripts, which set $reports to the log directory first.
pids=()
cleanup() {
  kill -TERM "${pids[@]}" 2>/dev/null || true
  for pid in "${pids[@]}"; do wait "$pid" || true; done
}
trap cleanup EXIT
start() {
  local name=$1
  shift
  : >"$reports/$name.log"
  "$@" >"$reports/$name.log" 2>&1 &
  pids+=("$!")
}
address() {
  local url
  for _ in {1..150}; do
    url=$(sed -n 's/^Listening on //p' "$reports/$1.log")
    if [[ -n "$url" ]]; then echo "$url"; return; fi
    sleep 0.2
  done
  cat "$reports/$1.log" >&2
  return 1
}
