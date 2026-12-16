#!/bin/sh
# Contract test for scripts/metrics.sh. Runs the script against stubbed
# gh/curl binaries so it never touches the network or the real repository.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/bin"

cat > "$tmp/bin/gh" <<'STUB'
#!/bin/sh
# Minimal stand-in for the three gh calls metrics.sh makes.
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
    printf '%s\n' '[{"referrer":"github.com","count":20,"uniques":5},{"referrer":"reddit.com","count":2,"uniques":1}]'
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

chmod +x "$tmp/bin/gh" "$tmp/bin/curl"

actual=$(
  PATH="$tmp/bin:$PATH" \
  DEPVET_TODAY=2026-12-16 \
  DEPVET_REPO=acme/demo \
  DEPVET_NPM_PACKAGE=@acme/dep-vet \
  DEPVET_CRATE=dep-vet \
  "$root/scripts/metrics.sh" --no-header
)

expected='| 2026-12-16 | 7 | 2 | 3 | 34 | 6 | 3804 | 499 | 1587 | 82 | 11 | v9.9.9 | 42 | github.com,reddit.com | 2 |'

if [ "$actual" != "$expected" ]; then
  printf 'metrics row mismatch\n--- expected\n%s\n--- actual\n%s\n' "$expected" "$actual" >&2
  exit 1
fi

header=$(
  PATH="$tmp/bin:$PATH" \
  DEPVET_TODAY=2026-12-16 \
  DEPVET_REPO=acme/demo \
  "$root/scripts/metrics.sh" --header-only
)
case "$header" in
  '| date | stars |'*'| action_users |'*) ;;
  *)
    printf 'unexpected header: %s\n' "$header" >&2
    exit 1
    ;;
esac

printf 'metrics.sh contract ok\n'
