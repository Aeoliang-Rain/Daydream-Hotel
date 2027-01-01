#!/usr/bin/env bash
# Run from the repository root in Bash, including Git Bash on Windows.
set -euo pipefail
source platform/ci-pair.sh

if [[ ${1:-} == child ]]; then
  # The two branches must overlap, use separate shells and keep their logs intact.
  rendezvous() {
    touch "$RUNNER_TEMP/$1"
    local deadline=$((SECONDS + 10))
    until [[ -f "$RUNNER_TEMP/$2" ]]; do
      (( SECONDS < deadline )) || return 90
      sleep 0.05
    done
  }
  first() {
    export HOTEL_CHANNEL=development
    printf 'first-'
    rendezvous first second
    if [[ $failure == first ]]; then (exit 23); fi
    printf '%s\n' "$HOTEL_CHANNEL"
  }
  second() {
    export HOTEL_CHANNEL=stable
    rendezvous second first
    if [[ $failure == second ]]; then (exit 42) | cat; fi
    printf 'second-%s\n' "$HOTEL_CHANNEL"
  }
  if [[ $failure == cancel ]]; then
    controller=$BASHPID
    nested() {
      # The group leader exits on TERM. Its child must not outlive the job.
      (trap '' TERM; rendezvous first second; sleep 2; touch "$RUNNER_TEMP/late")
    }
    cancel() {
      rendezvous second first
      kill -TERM "$controller"
      sleep 5
    }
    ci_pair nested cancel
    exit 91
  fi
  export HOTEL_CHANNEL=parent
  ci_pair first second
  [[ $HOTEL_CHANNEL == parent ]]
  echo 'ready to publish'
  exit 0
fi

scratch=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/ddh-pair-test.XXXXXXXX")
trap 'rm -f -- "$scratch/first" "$scratch/second" "$scratch/late" "$scratch/output"; rmdir -- "$scratch"' EXIT
for mode in first second neither cancel; do
  rm -f -- "$scratch/first" "$scratch/second"
  # A new Bash keeps the caller's || from disabling errexit in the test subject.
  status=0
  RUNNER_TEMP="$scratch" failure="$mode" bash "$0" child >"$scratch/output" 2>&1 || status=$?
  case "$mode" in
    first) expected=23 ;;
    second) expected=42 ;;
    neither) expected=0 ;;
    cancel) expected=143 ;;
  esac
  if (( status != expected )); then
    cat "$scratch/output" >&2
    exit 1
  fi
  if [[ $mode == cancel ]]; then
    sleep 1.2
    [[ ! -e "$scratch/late" ]]
  fi
  if (( status )); then
    if grep -q 'ready to publish' "$scratch/output"; then exit 1; fi
  else
    grep -Fxq first-development "$scratch/output"
    grep -Fxq second-stable "$scratch/output"
    grep -Fxq 'ready to publish' "$scratch/output"
  fi
done
echo 'CI overlap, failure propagation and cancellation checks passed'
