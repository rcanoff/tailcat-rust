#!/usr/bin/env bash
# Creates the tag and GitHub release of one product from the current main. Nothing else creates releases.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=rcanoff/tailcat-rust
url="https://github.com/$repo.git"
# gh must not follow the caller's settings to another repository or server.
unset GH_REPO
export GH_HOST=github.com

latest=false
case $#:${1:-} in
  1:rust) name=Rust ;;
  # Swift packages use the plain version tags, so only they are the repository's latest release.
  1:swift) name=Swift latest=true ;;
  1:npm) name=npm ;;
  *) echo 'Usage: just release rust|swift|npm' >&2; exit 2 ;;
esac
product=$1
head=$(git rev-parse HEAD)

check_checkout() {
  branch=$(git branch --show-current)
  changes=$(git status --porcelain --untracked-files=normal)
  [[ $branch == main && -z $changes ]] || { echo 'Release from clean main.' >&2; exit 1; }
  [[ $(git rev-parse HEAD) == "$head" ]] || { echo 'HEAD changed during the release checks.' >&2; exit 1; }
}

# Sets `tag` if this commit can still be released.
select_tag() {
  check_checkout
  remote=$(git ls-remote "$url" refs/heads/main)
  [[ ${remote%%[[:space:]]*} == "$head" ]] || { echo 'Local main is not current.' >&2; exit 1; }
  # Fails if a local tag differs from the one on GitHub. The plan then rejects a tag that is already used.
  git fetch --no-prune --tags "$url"
  tag=$(node release/plan.mjs tag "$product")
}

select_tag
passed=$(gh run list -R "$repo" --workflow ci.yml --branch main --event push --commit "$head" \
  --status success --limit 1 --json headSha --jq '.[0].headSha')
[[ $passed == "$head" ]] || { echo 'Wait for CI to pass on main.' >&2; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/tailcat-release.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
title="$name ${tag##*v}"
awk -v heading="## $title" '/^## / {if (printing) exit; printing = ($0 == heading); next} printing {print}' CHANGELOG.md > "$work/notes"
grep -Eq '^[^#[:space:]]' "$work/notes" || { echo "CHANGELOG.md has no notes under \"## $title\"." >&2; exit 1; }

assets=()
if [[ $product == swift ]]; then
  archive=CTailcat.xcframework.zip
  # A concurrent prepare can replace dist/. Test and publish one private copy.
  cp "dist/$tag/$archive" "dist/$tag/$archive.sha256" "$work/" || {
    echo "Copy the original $archive and $archive.sha256 from the checkout that prepared them to dist/$tag/ here." >&2
    echo 'Only if they are lost, run `just apple-prepare` again and merge the new checksum in a new PR.' >&2
    exit 1
  }
  bash apple/release.sh check "$work"
  docs="$work/Tailcat.doccarchive.tar.gz"
  [[ -s $docs ]] || { echo 'Missing Swift DocC archive.' >&2; exit 1; }
  # The Swift tests take long enough for main or the tags to change.
  selected=$tag
  select_tag
  [[ $tag == "$selected" ]] || { echo 'The selected tag changed during the release checks.' >&2; exit 1; }
  assets=("$work/$archive" "$work/$archive.sha256" "$docs")
fi

# The lookups above take time. Publish only the commit and notes that they checked.
check_checkout
# gh stages assets on a draft before publishing the tag and release. Bash 3 rejects a plain empty array.
gh release create "$tag" -R "$repo" --target "$head" --title "$title" --latest="$latest" \
  --notes-file "$work/notes" ${assets[@]+"${assets[@]}"}
