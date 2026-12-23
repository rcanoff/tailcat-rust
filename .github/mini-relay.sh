#!/usr/bin/env bash
# This Ubuntu step only dispatches and awaits the corresponding private macOS build.
# It holds the dispatch App's key, so workflows fetch it by Git blob ID and verify that before use.
# After any change, put the new `git hash-object` ID in every workflow that runs it.
# Keep it identical in rcanoff/abridge and rcanoff/tailcat-rust.
set +x
set -euo pipefail
: "${MINI_CI_APP_ID:?Missing repository secret}" "${MINI_CI_APP_PRIVATE_KEY:?Missing repository secret}"
export -n MINI_CI_APP_ID MINI_CI_APP_PRIVATE_KEY
if ! [[ $1 =~ ^(macos|rust|native|node)$ && $MINI_CI_APP_ID =~ ^[0-9]+$ ]]; then
  echo '::error::Expected a MiniCI build name and a numeric MINI_CI_APP_ID'
  exit 1
fi

task=$1
request="$task:$GITHUB_RUN_ID:$GITHUB_RUN_ATTEMPT:$GITHUB_SHA"
actions=repos/rcanoff/mini-ci/actions
installation='' token='' expires=0
status='' reply='' awaiting=''
scratch=$(mktemp -d "$RUNNER_TEMP/mini.XXXXXX")
# unsent, unconfirmed (GitHub may have started a build), running or finished
build=unsent run=''

fail() {
  echo "::error::$1"
  exit 1
}

pause() {
  # Bash handles a signal during wait, but not until a foreground sleep has ended.
  # A sleep that outlives this script must not hold the step's output open.
  sleep "$1" > /dev/null 2>&1 &
  wait $!
}

# Reads the answer to the latest request: the HTTP status, then the filtered body.
receive() {
  status='' reply=''
  [[ -n $awaiting ]] || return 1
  { read -t 5 -r status && read -t 5 -r reply; } <&3 || true
  awaiting=''
  [[ $status == 2* && -n $reply ]]
}

# http METHOD PATH TOKEN JQ_FILTER [JSON]: sets $status and $reply. Never retries.
# Credentials go through pipes, never into arguments, the environment or files.
http() {
  # A new pipe for each request keeps the answer to an interrupted one apart.
  rm -f "$scratch/answer"
  mkfifo "$scratch/answer"
  curl -q --silent --show-error --connect-timeout 5 --max-time 20 \
    --config <(printf 'header = "Authorization: Bearer %s"\n' "$3") \
    --header 'Accept: application/vnd.github+json' \
    --header 'X-GitHub-Api-Version: 2026-03-10' \
    --write-out '\n"%{http_code}"\n' --request "$1" ${5:+--data "$5"} "https://api.github.com/$2" |
    jq -rs ".[-1], (if .[-1][:1] == \"2\" then .[0] | $4 else empty end)" 2>/dev/null > "$scratch/answer" &
  exec 3< "$scratch/answer"
  awaiting=$!
  wait "$awaiting" || true
  receive
}

base64url() {
  openssl base64 -A | tr '+/' '-_' | tr -d '='
}

# mint read|write: sets $minted and $minted_until to a new token for Actions on mini-ci only.
mint() {
  local now unsigned signature jwt
  now=$(date +%s)
  unsigned=$(printf '{"alg":"RS256","typ":"JWT"}' | base64url)
  unsigned+=.$(printf '{"iat":%d,"exp":%d,"iss":"%s"}' $((now - 60)) $((now + 540)) "$MINI_CI_APP_ID" | base64url)
  signature=$(printf %s "$unsigned" |
    openssl dgst -sha256 -binary -sign <(printf '%s\n' "$MINI_CI_APP_PRIVATE_KEY") 2>/dev/null | base64url) || return 1
  jwt=$unsigned.$signature
  if [[ -z $installation ]]; then
    # Refuse an App that can do more, such as register runners.
    http GET repos/rcanoff/mini-ci/installation "$jwt" \
      'select(.repository_selection == "selected" and (.permissions | del(.metadata)) == {actions: "write"}) | .id | numbers' || return 1
    installation=$reply
  fi
  http POST "app/installations/$installation/access_tokens" "$jwt" \
    "select(.permissions.actions == \"$1\" and [.repositories[].full_name] == [\"rcanoff/mini-ci\"])
      | \"\\(.expires_at | fromdateiso8601) \\(.token)\"" \
    "{\"repositories\":[\"mini-ci\"],\"permissions\":{\"actions\":\"$1\"}}" || return 1
  [[ $reply =~ ^([0-9]+)\ ([A-Za-z0-9_.-]+)$ ]] || return 1
  minted_until=${BASH_REMATCH[1]} minted=${BASH_REMATCH[2]}
  echo "::add-mask::$minted"
}

# For the times when no usable token is left. Minting has no side effects, so it can repeat.
require_token() {
  local attempt
  for attempt in 1 2 3; do
    if mint "$1"; then return; fi
    if (( attempt < 3 )); then pause 5; fi
  done
  fail 'Cannot get a MiniCI token. The dispatch App needs only Actions write, on only rcanoff/mini-ci.'
}

# Tokens last one hour and a build can take longer. Ten spare minutes cover a cancellation at any time.
refresh() {
  local now
  now=$(date +%s)
  if (( now < expires - 600 )); then return; fi
  if mint write; then
    token=$minted expires=$minted_until
  else
    (( now < expires - 60 ))
  fi
}

find_run() {
  http GET "$actions/workflows/build.yml/runs?event=workflow_dispatch&per_page=100" "$token" \
    "[.workflow_runs[] | select(.display_title == \"$request\") | .id] | select(length == 1) | .[0]"
}

finish() {
  # Remove the files whatever happens. The script keeps the exit status it had before this trap.
  cancel_build || true
  rm -rf "$scratch"
}

# In an EXIT trap, a bare return passes on the status from before the trap, so return 0 explicitly.
cancel_build() {
  # GitHub stops this step 10 seconds after a cancellation. Use them all.
  trap '' INT TERM
  if [[ $build == unconfirmed ]] && { receive || find_run; }; then
    run=$reply build=running
  fi
  if [[ $build != running ]]; then return 0; fi
  if http POST "$actions/runs/$run/cancel" "$token" '"accepted"' || [[ $status == 409 ]]; then return 0; fi
  if mint write && http POST "$actions/runs/$run/cancel" "$minted" '"accepted"'; then return 0; fi
  echo "::warning::Could not cancel MiniCI run $run"
}

trap finish EXIT
trap 'exit 1' INT TERM
started=$(date +%s)
require_token write
token=$minted expires=$minted_until

build=unconfirmed
if ! http POST "$actions/workflows/build.yml/dispatches" "$token" '.workflow_run_id | numbers' \
  "{\"ref\":\"main\",\"inputs\":{\"request\":\"$request\"}}"; then
  if [[ $status == 4* && $status != 408 ]]; then
    build=unsent
    fail "GitHub refused the MiniCI dispatch (HTTP $status)"
  fi
  # A second dispatch could start a second build, so look for the first one instead. If it appears
  # later, the Mini rejects it because this job is no longer running.
  for attempt in 1 2 3 4 5 6; do
    # GitHub assigns the request title asynchronously after accepting a dispatch.
    pause 10
    if find_run; then break; fi
  done
  if [[ -z $reply ]]; then fail 'Cannot confirm the MiniCI dispatch, so it was not repeated'; fi
fi
run=$reply build=running
echo "Waiting for https://github.com/rcanoff/mini-ci/actions/runs/$run ($request)"

failures=0
# A failed or cancelled private build must fail its public check, not skip it.
while (( $(date +%s) - started < 6900 )); do
  if refresh && http GET "$actions/runs/$run" "$token" \
    "if .conclusion == null then \"pending\"
      elif .id == $run and .run_attempt == 1 and .display_title == \"$request\" then .conclusion
      else \"mismatch\" end"; then
    failures=0
  else
    if [[ $status == 401 ]]; then expires=0; fi
    failures=$((failures + 1))
    if (( failures >= 3 )); then fail 'Cannot read MiniCI status'; fi
    reply=pending
  fi
  if [[ $reply != pending ]]; then build=finished; fi
  # Never log text from the API. A title can contain anything.
  case "$reply" in
    success)
      if [[ $task == node ]]; then
        # Only the download step uses this token. It can read Actions but not dispatch or cancel.
        require_token read
        echo "token=$minted" >> "$GITHUB_OUTPUT"
      fi
      echo "run=$run" >> "$GITHUB_OUTPUT"
      exit 0
      ;;
    pending) pause 20 ;;
    cancelled) fail 'MiniCI cancelled. If the PR merge commit changed, update the branch instead of retrying.' ;;
    mismatch) fail 'The MiniCI run does not match this request' ;;
    *) fail 'MiniCI did not succeed. See the run above.' ;;
  esac
done
fail 'Timed out waiting for the Mac mini'
