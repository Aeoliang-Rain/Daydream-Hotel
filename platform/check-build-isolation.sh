#!/usr/bin/env bash
# GitHub-hosted Ubuntu. No accounts or system services are modified.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "$(id -u)" != 0 ]]
umask 077
dir=$(mktemp -d /tmp/ddh-role-test.XXXXXXXX)
trap 'rm -f -- "$dir/hotel" && rmdir -- "$dir"' EXIT
chmod 711 "$dir"
install -m 755 "$1/hotel" "$dir/hotel"
cmp "$1/hotel" "$dir/hotel"
[[ "$(id -u daemon)" != "$(id -u nobody)" ]]
for role in daemon nobody; do
  [[ "$(id -u "$role")" != "$(id -u)" ]]
  sudo -n -u "$role" -- test -x "$dir/hotel"
done
TMPDIR=/tmp TEST_ISOLATED_UIDS=1 node check-builds.mjs "$dir"
echo "Packaged API as daemon, compiler as nobody, signer as runner. Real Unix socket, inaccessible seed and publication checks passed"
