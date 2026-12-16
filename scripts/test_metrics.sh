#!/bin/sh
# Contract test for scripts/metrics.sh. Runs the script against stubbed
# gh/curl binaries so it never touches the network or the real repository.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

mkdir -p "$tmp/bin" "$tmp/fail-bin"

cat > "$tmp/bin/gh" <<'STUB'
#!/bin/sh
# Minimal stand-in for the six gh calls metrics.sh makes.
[ -n "${STUB_LOG:-}" ] && printf 'gh %s\n' "$*" >> "$STUB_LOG"
case "$*" in
  "api repos/acme/demo")
    printf '%s\n' '{"stargazers_count":7,"forks_count":2,"subscribers_count":3}'
    ;;
  "api repos/acme/demo/traffic/views")
    printf '%s\n' '{"count":34,"uniques":6}'
    ;;
  "api repos/acme/demo/traffic/clones")
    printf '%s\n' '{"count":3804,"uniques":499}'
    ;;
  "api repos/acme/demo/traffic/popular/referrers")
    printf '%s\n' '[{"referrer":"github.com","count":20,"uniques":5},{"referrer":"reddit.com","count":2,"uniques":1},{"referrer":"evil|pipe","count":1,"uniques":1}]'
    ;;
  "api repos/acme/demo/releases/latest")
    printf '%s\n' '{"tag_name":"v9.9.9","assets":[{"name":"a","download_count":40},{"name":"b","download_count":2}]}'
    ;;
  search\ code*)
    printf '%s\n' '[{"repository":{"nameWithOwner":"one/repo"}},{"repository":{"nameWithOwner":"two/repo"}}]'
    ;;
  *)
    printf 'unexpected gh call: %s\n' "$*" >&2
    exit 1
    ;;
esac
STUB

cat > "$tmp/bin/curl" <<'STUB'
#!/bin/sh
# Minimal stand-in for the two public APIs metrics.sh reads.
[ -n "${STUB_LOG:-}" ] && printf 'curl %s\n' "$*" >> "$STUB_LOG"
for arg in "$@"; do
  case "$arg" in
    *api.npmjs.org*)
      printf '%s\n' '{"downloads":1587}'
      exit 0
      ;;
    *crates.io*)
      printf '%s\n' '{"crate":{"downloads":82,"recent_downloads":11}}'
      exit 0
      ;;
  esac
done
printf 'unexpected curl call: %s\n' "$*" >&2
exit 1
STUB

cat > "$tmp/fail-bin/gh" <<'STUB'
#!/bin/sh
[ -n "${STUB_LOG:-}" ] && printf 'gh %s\n' "$*" >> "$STUB_LOG"
printf 'gh unavailable\n' >&2
exit 1
STUB

cat > "$tmp/fail-bin/curl" <<'STUB'
#!/bin/sh
[ -n "${STUB_LOG:-}" ] && printf 'curl %s\n' "$*" >> "$STUB_LOG"
printf 'curl unavailable\n' >&2
exit 1
STUB

chmod +x "$tmp/bin/gh" "$tmp/bin/curl" "$tmp/fail-bin/gh" "$tmp/fail-bin/curl"

run_ok() {
  PATH="$tmp/bin:$PATH" \
  DEPVET_TODAY=2026-12-16 \
  DEPVET_REPO=acme/demo \
  DEPVET_NPM_PACKAGE=@acme/dep-vet \
  DEPVET_CRATE=dep-vet \
  "$root/scripts/metrics.sh" "$@"
}

# Happy path: every cell, including a referrer that contains a table pipe.
actual=$(run_ok --no-header)
expected='| 2026-12-16 | 7 | 2 | 3 | 34 | 6 | 3804 | 499 | 1587 | 82 | 11 | v9.9.9 | 42 | github.com,reddit.com,evil\|pipe | 2 |'

if [ "$actual" != "$expected" ]; then
  fail "metrics row mismatch
--- expected
$expected
--- actual
$actual"
fi

expected_header='| date | stars | forks | watchers | views | view_uniques | clones | clone_uniques | npm_week | crates_total | crates_recent | release | release_downloads | top_referrers | action_users_min |'
header=$(run_ok --header-only)
[ "$(printf '%s\n' "$header" | sed -n '1p')" = "$expected_header" ] \
  || fail "unexpected header: $header"
[ "$(printf '%s\n' "$header" | sed -n '2p')" = '|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|' ] \
  || fail "unexpected separator: $header"
[ "$(printf '%s\n' "$header" | wc -l)" -eq 2 ] || fail "header-only printed extra lines: $header"

# Header-only is constant: it must not spend a single lookup.
: > "$tmp/calls.log"
export STUB_LOG="$tmp/calls.log"
header=$(run_ok --header-only) || fail "header-only failed"
if [ -s "$tmp/calls.log" ]; then
  fail "header-only made network calls: $(cat "$tmp/calls.log")"
fi
unset STUB_LOG

# A total lookup failure is still a usable row of ? cells, not blanks, exit 0.
failure_row=$(
  PATH="$tmp/fail-bin:$PATH" \
  DEPVET_TODAY=2026-12-16 \
  DEPVET_REPO=acme/demo \
  DEPVET_NPM_PACKAGE=@acme/dep-vet \
  DEPVET_CRATE=dep-vet \
  "$root/scripts/metrics.sh" --no-header
) || fail "metrics.sh must exit 0 when every lookup fails"

all_unknown='| 2026-12-16 | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? |'
[ "$failure_row" = "$all_unknown" ] || fail "failed lookups must print ? cells, got: $failure_row"
case "$failure_row" in
  *'|  |'*) fail "failed lookups left a blank cell: $failure_row" ;;
esac
[ "$(printf '%s' "$failure_row" | awk -F'|' '{print NF-2}')" = 15 ] \
  || fail "failure row lost a column: $failure_row"

# An unknown flag is a usage error, not a partial row.
status=0
PATH="$tmp/bin:$PATH" "$root/scripts/metrics.sh" --bogus >/dev/null 2>&1 || status=$?
[ "$status" = 2 ] || fail "unknown argument must exit 2, got $status"

# --help documents the whole environment block and touches nothing.
: > "$tmp/calls.log"
export STUB_LOG="$tmp/calls.log"
help=$(run_ok --help) || fail "--help failed"
case "$help" in
  *DEPVET_CRATE*) ;;
  *) fail "--help dropped the last environment line: $help" ;;
esac
if [ -s "$tmp/calls.log" ]; then
  fail "--help made network calls: $(cat "$tmp/calls.log")"
fi
unset STUB_LOG

printf 'metrics.sh contract ok\n'
