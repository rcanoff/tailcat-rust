#!/usr/bin/env bash
# This Ubuntu step only dispatches and awaits the corresponding private macOS build.
set -euo pipefail
: "${GH_TOKEN:?Missing MINI_CI_DISPATCH repository secret}"
request="$1:$GITHUB_RUN_ID:$GITHUB_RUN_ATTEMPT:$GITHUB_SHA"
api=repos/rcanoff/mini-ci/actions
run=$(gh api -H 'X-GitHub-Api-Version: 2026-03-10' "$api/workflows/build.yml/dispatches" \
  -f ref=main -f "inputs[request]=$request" --jq .workflow_run_id)
[[ $run =~ ^[0-9]+$ ]]
echo "Waiting for https://github.com/rcanoff/mini-ci/actions/runs/$run ($request)"
trap 'gh api -X POST "$api/runs/$run/cancel" >/dev/null || true' EXIT
trap 'exit 1' INT TERM
failures=0
# A failed or cancelled private build must fail its public check, not skip it.
while (( SECONDS < 6900 )); do
  # GitHub assigns the request title asynchronously after accepting a dispatch.
  if result=$(gh api "$api/runs/$run" --jq 'if .conclusion == null then "pending" else [.display_title, .run_attempt, .conclusion] | join(" ") end'); then
    failures=0
  else
    failures=$((failures + 1))
    if (( failures >= 3 )); then echo '::error::Cannot read MiniCI status'; exit 1; fi
    result=pending
  fi
  if [[ $result != pending ]]; then trap - EXIT; fi
  case "$result" in
    "$request 1 success") echo "run=$run" >> "$GITHUB_OUTPUT"; exit 0 ;;
    pending) sleep 20 & wait $! ;;
    "$request 1 cancelled") echo '::error::MiniCI cancelled. If the PR merge commit changed, update the branch instead of retrying.'; exit 1 ;;
    *) echo "::error::Unexpected MiniCI result: $result"; exit 1 ;;
  esac
done
echo '::error::Timed out waiting for the Mac mini'
exit 1
