#!/usr/bin/env bash
# The filter's go-ftw tests against a webfast binary, in Docker (ci/ftw/compose.yaml: the binary
# on alpine, albedo as the backend, go-ftw; the images pinned there).
#
#   WEBFAST_BIN=path/to/webfast scripts/ftw-run.sh [all] [cve] [crs]     (none named: all, cve)
#
# all: every built-in set, as the filter ships; the tests of ci/ftw/ftw-all.yaml's `ignore` are
#      skipped, each for its reason. cve: the cve set alone, its tests only, nothing ignored.
# crs: the bundled OWASP CRS (a binary built with the ngfw-crs feature) on the CRS release's own
#      regression tests, at their settings (ci/ftw/ngfw-crs.yaml); the tests are CRS_TESTS (the
#      release's tests/regression/tests, its plugins directory next to it), or fetched from the
#      release webfast-ngfw-crs bundles, its checksum checked.
# Each pass starts a fresh webfast with its filter file and an empty log. The output of go-ftw,
# the filter's log and the server's own log of each pass go to FTW_OUT (default ci/ftw/out).
#
# The binary: webfast built with this checkout's modules, static as webfast's release builds it,
# e.g. in a webfast checkout next to this one (first `cargo update -p webfast-ngfw -p
# webfast-challenge` with the same two `--config`s: cargo drops a patch whose version is not the
# one webfast's lock has, and builds the git modules)
#   RUSTFLAGS=-Ctarget-feature=+crt-static cargo build --release -p webfast \
#     --target x86_64-unknown-linux-musl --features webfast-ngfw/libinjection \
#     --config 'patch."https://github.com/ops-pro/webfast-modules".webfast-ngfw.path="../webfast-modules/crates/webfast-ngfw"' \
#     --config 'patch."https://github.com/ops-pro/webfast-modules".webfast-challenge.path="../webfast-modules/crates/webfast-challenge"'
# (the patch rewrites webfast's Cargo.lock: do not commit it there).
set -uo pipefail

: "${WEBFAST_BIN:?WEBFAST_BIN names the webfast binary to test}"
WEBFAST_BIN=$(realpath "$WEBFAST_BIN") || exit 2
export WEBFAST_BIN
cd "$(dirname "$0")/../ci/ftw" || exit 2
FTW_OUT=$(mkdir -p "${FTW_OUT:-out}" && realpath "${FTW_OUT:-out}") || exit 2
export FTW_OUT

passes=("$@")
[ ${#passes[@]} -gt 0 ] || passes=(all cve)

# The CRS's regression tests of the release bundled (crates/webfast-ngfw-crs/src/lib.rs) and its
# test plugin (what a plugin adds to the CRS's lists: the tests of rules 901600 to 901660 are
# written against it), as CRS_TESTS_MOUNT and CRS_PLUGINS_MOUNT for the compose file: CRS_TESTS
# and the plugins directory next to it, or both fetched into crs-tests.
crs_tests() {
  if [ -n "${CRS_TESTS:-}" ]; then
    CRS_TESTS_MOUNT=$(realpath "$CRS_TESTS") || return 1
    CRS_PLUGINS_MOUNT=$(realpath "$CRS_TESTS/../plugins") || return 1
  else
    local version sum
    version=$(sed -n 's/^pub const CRS_VERSION: &str = "\(.*\)";/\1/p' ../../crates/webfast-ngfw-crs/src/lib.rs)
    sum=6cb21128c6e8099f701711bea446ebd2ecb0a3e8e8685339ef08252fb76df3ad
    [ "$version" = 4.32.0 ] || { echo "the checksum here is 4.32.0's, the crate bundles $version" >&2; return 1; }
    # Fetched once for a release: the directory says which one it holds, and another's goes.
    if [ "$(cat crs-tests/.version 2>/dev/null)" != "$version" ]; then
      curl -fsSL -o crs.tar.gz "https://github.com/coreruleset/coreruleset/archive/refs/tags/v$version.tar.gz" || return 1
      echo "$sum  crs.tar.gz" | sha256sum -c - >/dev/null || { echo "crs.tar.gz: not the release's checksum" >&2; return 1; }
      rm -rf crs-tests
      mkdir -p crs-tests
      tar -xzf crs.tar.gz -C crs-tests --strip-components=3 \
        "coreruleset-$version/tests/regression/tests" "coreruleset-$version/tests/regression/plugins" || return 1
      rm -f crs.tar.gz
      echo "$version" > crs-tests/.version
    fi
    CRS_TESTS_MOUNT=$(realpath crs-tests/tests) || return 1
    CRS_PLUGINS_MOUNT=$(realpath crs-tests/plugins) || return 1
  fi
  [ -n "$(find "$CRS_TESTS_MOUNT" -name '*.yaml' -print -quit)" ] || { echo "$CRS_TESTS_MOUNT: no tests of the release" >&2; return 1; }
  [ -f "$CRS_PLUGINS_MOUNT/crs-test-plugin-before.conf" ] || { echo "$CRS_PLUGINS_MOUNT: no test plugin of the release" >&2; return 1; }
  export CRS_TESTS_MOUNT CRS_PLUGINS_MOUNT
}
failed=()
for pass in "${passes[@]}"; do
  exclude=()
  unset CRS_TESTS_MOUNT CRS_PLUGINS_MOUNT
  case "$pass" in
    all) dir=/tests ;;
    cve) dir=/tests/rules/cve ;;
    crs)
      dir=/crs-tests
      crs_tests || { failed+=("$pass"); continue; }
      # The rules the engine does not load: the blocking evaluation (949, the filter decides) and
      # the response phases' (95x, 959, 980). 921140-1 writes a raw CR/LF in a header, which go-ftw
      # refuses to send (and stops the run).
      exclude=(--exclude '^(921140-1|949[0-9]{3}-[0-9]+|95[0-9]{4}-[0-9]+|980[0-9]{3}-[0-9]+)$')
      ;;
    *) echo "unknown pass $pass (all, cve, crs)" >&2; exit 2 ;;
  esac
  export FTW_PASS=$pass
  echo "== $pass"
  docker compose down -v --remove-orphans >/dev/null 2>&1
  if ! docker compose up -d --wait webfast albedo; then
    docker compose logs webfast >"$FTW_OUT/webfast-$pass.log" 2>&1
    failed+=("$pass")
    continue
  fi
  # The filter creates its log at its first line, and go-ftw opens it before its first request.
  docker compose exec -T webfast touch /var/log/web/ngfw.log
  docker compose run --rm -T goftw run --config "/ftw-$pass.yaml" -d "$dir" \
    --show-failures-only --read-timeout 5s "${exclude[@]}" \
    2>&1 | tee "$FTW_OUT/ftw-$pass.txt"
  [ "${PIPESTATUS[0]}" -eq 0 ] || failed+=("$pass")
  docker compose cp webfast:/var/log/web/ngfw.log "$FTW_OUT/ngfw-$pass.log" >/dev/null 2>&1
  docker compose logs webfast >"$FTW_OUT/webfast-$pass.log" 2>&1
  docker compose down -v >/dev/null 2>&1
done

if [ ${#failed[@]} -gt 0 ]; then
  echo "failed: ${failed[*]} (logs in $FTW_OUT)" >&2
  exit 1
fi
echo "all passed: ${passes[*]}"
