#!/bin/sh
# One-row distribution snapshot for Dep-Vet. Reads public APIs and the
# authenticated GitHub traffic endpoints; never writes outside stdout.
#
# Usage:
#   scripts/metrics.sh                 # header + one row
#   scripts/metrics.sh --no-header     # append-friendly row
#   scripts/metrics.sh --header-only   # table header
#
# Environment overrides: DEPVET_TODAY, DEPVET_REPO, DEPVET_NPM_PACKAGE,
# DEPVET_CRATE. A failed lookup prints ? instead of failing the whole run.
set -u

repo=${DEPVET_REPO:-nassih-yassine/Dep-Vet}
npm_package=${DEPVET_NPM_PACKAGE:-@nassihyas/dep-vet}
crate=${DEPVET_CRATE:-dep-vet}
today=${DEPVET_TODAY:-$(date -u +%F)}
user_agent="dep-vet-metrics/1.0 (+https://github.com/$repo)"

header='| date | stars | forks | watchers | views | view_uniques | clones | clone_uniques | npm_week | crates_total | crates_recent | release | release_downloads | top_referrers | action_users |'
separator='|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|'

mode=full
case "${1:-}" in
  --no-header) mode=row ;;
  --header-only) mode=header ;;
  -h|--help)
    sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
  '') ;;
  *)
    printf 'unknown argument: %s\n' "$1" >&2
    exit 2
    ;;
esac

value() {
  # value <fallback> <command...>
  fallback=$1
  shift
  "$@" 2>/dev/null || printf '%s' "$fallback"
}

repo_json=$(gh api "repos/$repo" 2>/dev/null) || repo_json=''
stars=$(printf '%s' "$repo_json" | jq -r '.stargazers_count // "?"' 2>/dev/null) || stars='?'
forks=$(printf '%s' "$repo_json" | jq -r '.forks_count // "?"' 2>/dev/null) || forks='?'
watchers=$(printf '%s' "$repo_json" | jq -r '.subscribers_count // "?"' 2>/dev/null) || watchers='?'

views_json=$(gh api "repos/$repo/traffic/views" 2>/dev/null) || views_json=''
views=$(printf '%s' "$views_json" | jq -r '.count // "?"' 2>/dev/null) || views='?'
view_uniques=$(printf '%s' "$views_json" | jq -r '.uniques // "?"' 2>/dev/null) || view_uniques='?'

clones_json=$(gh api "repos/$repo/traffic/clones" 2>/dev/null) || clones_json=''
clones=$(printf '%s' "$clones_json" | jq -r '.count // "?"' 2>/dev/null) || clones='?'
clone_uniques=$(printf '%s' "$clones_json" | jq -r '.uniques // "?"' 2>/dev/null) || clone_uniques='?'

referrers_json=$(gh api "repos/$repo/traffic/popular/referrers" 2>/dev/null) || referrers_json=''
referrers=$(printf '%s' "$referrers_json" | jq -r '[.[0:5][].referrer] | join(",")' 2>/dev/null) || referrers='?'
[ -n "$referrers" ] || referrers='?'

npm_json=$(curl -fsS --max-time 20 -A "$user_agent" \
  "https://api.npmjs.org/downloads/point/last-week/$npm_package" 2>/dev/null) || npm_json=''
npm_week=$(printf '%s' "$npm_json" | jq -r '.downloads // "?"' 2>/dev/null) || npm_week='?'

crate_json=$(curl -fsS --max-time 20 -A "$user_agent" \
  "https://crates.io/api/v1/crates/$crate" 2>/dev/null) || crate_json=''
crates_total=$(printf '%s' "$crate_json" | jq -r '.crate.downloads // "?"' 2>/dev/null) || crates_total='?'
crates_recent=$(printf '%s' "$crate_json" | jq -r '.crate.recent_downloads // "?"' 2>/dev/null) || crates_recent='?'

release_json=$(gh api "repos/$repo/releases/latest" 2>/dev/null) || release_json=''
release=$(printf '%s' "$release_json" | jq -r '.tag_name // "?"' 2>/dev/null) || release='?'
release_downloads=$(printf '%s' "$release_json" | jq -r '[.assets[].download_count] | add // 0' 2>/dev/null) || release_downloads='?'

action_users=$(gh search code "uses: $repo/.github/workflows/dep-vet.yml" \
  --limit 100 --json repository 2>/dev/null | jq -r 'length' 2>/dev/null) || action_users='?'
[ -n "$action_users" ] || action_users='?'

row="| $today | $stars | $forks | $watchers | $views | $view_uniques | $clones | $clone_uniques | $npm_week | $crates_total | $crates_recent | $release | $release_downloads | $referrers | $action_users |"

case "$mode" in
  header) printf '%s\n%s\n' "$header" "$separator" ;;
  row) printf '%s\n' "$row" ;;
  full) printf '%s\n%s\n%s\n' "$header" "$separator" "$row" ;;
esac
