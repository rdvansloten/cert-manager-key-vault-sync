#!/usr/bin/env bash
# Bumps the app and chart version for Renovate PRs that change the image.
# Usage: bash .github/scripts/bump-release.sh [base-branch] [patch|minor|major|security]
# security keeps the app version, adds or increments an -rN suffix, and bumps the chart patch version.
set -euo pipefail

base="${1:-main}"
part="${2:-patch}"
chart_dir="charts/cert-manager-key-vault-sync-chart"

ref=""
for candidate in "origin/$base" "$base" HEAD; do
  if git rev-parse -q --verify "$candidate^{commit}" >/dev/null; then
    ref="$candidate"
    break
  fi
done

read_field() {
  git show "$ref:$chart_dir/Chart.yaml" | awk -v key="$1:" '$1 == key { print $2 }'
}

bump() {
  local version="${1#v}" major minor patch revision
  revision="${version##*-r}"
  [ "$revision" != "$version" ] || revision=0
  version="${version%%-r*}"
  IFS=. read -r major minor patch <<<"$version"
  case "$part" in
    major) echo "v$((major + 1)).0.0" ;;
    minor) echo "v$major.$((minor + 1)).0" ;;
    patch) echo "v$major.$minor.$((patch + 1))" ;;
    security) echo "v$major.$minor.$patch-r$((revision + 1))" ;;
    *) echo "Unknown version part: $part" >&2; exit 1 ;;
  esac
}

bump_chart() {
  local saved_part="$part"
  [ "$part" != "security" ] || part=patch
  bump "$1"
  part="$saved_part"
}

# Portable in-place edit (GNU and BSD sed differ on -i)
edit() {
  local file="$1"
  shift
  sed "$@" "$file" >"$file.tmp" && mv "$file.tmp" "$file"
}

old_app="$(read_field appVersion)"
old_chart="$(read_field version)"
new_app="$(bump "$old_app")"
new_chart="$(bump_chart "$old_chart")"

edit "$chart_dir/Chart.yaml" \
  -e "s/^version: .*/version: $new_chart/" \
  -e "s/^appVersion: .*/appVersion: $new_app/"

edit "$chart_dir/values.yaml" \
  -e "s/^  tag: .*/  tag: $new_app/"

edit app/main.py \
  -e "s/^current_version = .*/current_version = \"$new_app\"/"

edit README.md \
  -e "s/^\(| Helm Chart  | \)v[0-9.]*/\1$new_chart/" \
  -e "s/^\(| Application | \)v[0-9.]*\(-r[0-9][0-9]*\)*/\1$new_app/" \
  -e "s/--version v[0-9.]*/--version $new_chart/g"

# One line per changed dependency: "`new` from `old`", digests shortened
ENTRIES="$(git diff --no-color -U0 "$ref" -- Dockerfile app/apk-requirements-x86_64.txt app/apk-requirements-aarch64.txt app/requirements.txt app/build-constraints.txt | awk '
  function clean(line) {
    sub(/^[ \t]+/, "", line)
    sub(/ *\\$/, "", line)
    sub(/ *;.*/, "", line)
    if (line ~ /^FROM /) {
      sub(/^FROM /, "", line)
      sub(/ [Aa][Ss] .*/, "", line)
      i = index(line, "@sha256:")
      if (i) line = substr(line, 1, i + 19)
      return line
    }
    if (line ~ /^[A-Za-z0-9][A-Za-z0-9._-]*==?[^ =]+$/) return line
    return ""
  }
  function key(line) { split(line, parts, /[=<>~!:@ ]/); return parts[1] }
  /^\+\+\+ / {
    ctx = ""
    if (match($2, /apk-requirements-[A-Za-z0-9_]+\.txt$/)) ctx = substr($2, RSTART + 17, RLENGTH - 21)
    next
  }
  /^--- / { next }
  /^-/ { line = clean(substr($0, 2)); if (line != "") old[ctx SUBSEP key(line)] = line; next }
  /^\+/ {
    line = clean(substr($0, 2))
    if (line == "" || seen[ctx SUBSEP line]++) next
    order[++n] = line
    arch[n] = ctx
  }
  END {
    for (i = 1; i <= n; i++) {
      k = arch[i] SUBSEP key(order[i])
      suffix = (arch[i] != "") ? " (" arch[i] ")" : ""
      if (k in old && old[k] != order[i]) printf "- `%s` from `%s`%s\n", order[i], old[k], suffix
      else if (!(k in old)) printf "- `%s`%s\n", order[i], suffix
    }
  }
')"
[ -n "$ENTRIES" ] || ENTRIES="- Dependency updates by Renovate"
export ENTRIES

# Replace this version's section if it exists, otherwise add it above the latest release
heading="Updated"
[ "$part" != "security" ] || heading="Security"
awk -v ver="$new_app" -v heading="$heading" -v date="$(date -u +%F)" '
  /^## \[/ {
    if (index($0, "## [" ver "]") == 1) { skip = 1; next }
    skip = 0
    if (!done) {
      print "## [" ver "] - " date "\n\n### " heading "\n\n" ENVIRON["ENTRIES"] "\n"
      done = 1
    }
  }
  skip { next }
  { print }
' CHANGELOG.md >CHANGELOG.md.tmp && mv CHANGELOG.md.tmp CHANGELOG.md

echo "Bumped application $old_app -> $new_app and Helm chart $old_chart -> $new_chart"
