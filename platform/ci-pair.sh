#!/usr/bin/env bash
# Sourced by ci.sh and native.sh. Call ci_pair directly under set -e, never as a
# conditional: Bash disables errexit inside functions used as conditions.
ci_pair() {
  local ci_log ci_first= ci_second= ci_rc1=0 ci_rc2=0
  [[ $# == 2 && $- == *e* ]] || return 2
  declare -F "$1" "$2" >/dev/null || return 2
  ci_log=$(mktemp "${RUNNER_TEMP:?}/ddh-pair.XXXXXXXX")

  # Give each branch its own process group. Only these two groups belong to us.
  set -m
  trap '_ci_pair_cancel 130' INT
  trap '_ci_pair_cancel 143' TERM
  trap '_ci_pair_cancel 129' HUP
  _ci_timed "$1" &
  ci_first=$!
  _ci_timed "$2" >"$ci_log" 2>&1 &
  ci_second=$!

  # Inspect both exits, including failures before a branch's final command.
  # Keep the second log intact so concurrent output cannot split a CI08 receipt.
  wait "$ci_first" || ci_rc1=$?
  ci_first=
  wait "$ci_second" || ci_rc2=$?
  ci_second=
  trap - INT TERM HUP
  set +m
  cat -- "$ci_log"
  rm -f -- "$ci_log"
  if (( ci_rc1 || ci_rc2 )); then
    printf 'CI failed (%s=%d, %s=%d)\n' "$1" "$ci_rc1" "$2" "$ci_rc2" >&2
  fi
  if (( ci_rc1 )); then return "$ci_rc1"; fi
  return "$ci_rc2"
}

_ci_timed() {
  set -euo pipefail
  SECONDS=0
  "$1"
  printf 'CI branch %s seconds=%d\n' "$1" "$SECONDS"
}

_ci_pair_cancel() {
  local ci_pid
  trap '' INT TERM HUP
  for ci_pid in "$ci_first" "$ci_second"; do
    if [[ -n $ci_pid ]]; then kill -TERM -- "-$ci_pid" 2>/dev/null || :; fi
  done
  # A task may have started a grandchild that ignores TERM. Keep its group
  # until the grace period ends, even if the direct child already exited.
  sleep 1
  for ci_pid in "$ci_first" "$ci_second"; do
    if [[ -n $ci_pid ]]; then
      kill -KILL -- "-$ci_pid" 2>/dev/null || :
      wait "$ci_pid" 2>/dev/null || :
    fi
  done
  rm -f -- "$ci_log"
  exit "$1"
}
