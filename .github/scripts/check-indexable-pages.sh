#!/usr/bin/env bash
# After a deploy, check that the site still lists every page it listed as
# indexable before the deploy.
#
# A requirement, specification or example page is indexable only while the
# launch gate is open: the build carries a conformance report for its own
# commit and no MUST-family requirement has a verdict of FAIL, MISSING_TEST or
# CHECK. A build without a valid report serves every one of those pages as
# noindex and an empty sitemap, and nothing else in the pipeline notices.
#
# Fails when:
#   - the origin runs the expected commit without a conformance report for it,
#   - the origin never runs the expected commit,
#   - the report is not valid or the launch gate is closed,
#   - no page is indexable,
#   - a page that was indexable before the deploy is still in the registry but
#     is no longer indexable.
#
# A page whose requirement, specification or example this build removed from
# the registry is reported and allowed.
set -euo pipefail

ORIGIN=""
COMMIT=""
BEFORE=""
ATTEMPTS=30
INTERVAL=10

usage() {
  cat <<'EOF'
Usage:
  check-indexable-pages.sh --origin URL --commit SHA [--before FILE]
                           [--attempts N] [--interval SECONDS]

  --before FILE  The body of GET {origin}/api/conformance/sitemap as it was
                 before the deploy. Without it, or when the file is empty,
                 only the launch gate and a non-empty list are checked.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --origin) ORIGIN="${2%/}"; shift 2 ;;
    --commit) COMMIT="$2"; shift 2 ;;
    --before) BEFORE="$2"; shift 2 ;;
    --attempts) ATTEMPTS="$2"; shift 2 ;;
    --interval) INTERVAL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$ORIGIN" || -z "$COMMIT" ]]; then
  usage >&2
  exit 2
fi

fail() {
  echo "::error title=Indexable pages::$1"
  exit 1
}

# 1. The launch gate, for this commit.
summary=""
for attempt in $(seq 1 "$ATTEMPTS"); do
  summary="$(curl -fsS "${ORIGIN}/api/conformance/specs" | jq -c '{commit, report_valid, launch_gate_open}' || true)"
  [[ -n "$summary" ]] || summary='{}'
  served="$(jq -r '.commit // empty' <<<"$summary")"
  if [[ "$served" == "$COMMIT" ]]; then
    break
  fi
  # While a deploy rolls out, two requests can reach machines on different
  # builds, so neither answer is final until the last attempt.
  running="$(curl -fsS "${ORIGIN}/health" | jq -r '.commit // empty' || true)"
  if [[ "$attempt" == "$ATTEMPTS" ]]; then
    if [[ "$running" == "$COMMIT" ]]; then
      fail "${ORIGIN} runs ${COMMIT} but its conformance report is for '${served}'. A build without a report for its own commit serves every requirement, specification and example page as noindex."
    fi
    fail "${ORIGIN} runs '${running}', not ${COMMIT}. Either this build never started, or a later deploy has replaced it and that deploy's own run checks it."
  fi
  echo "${ORIGIN} runs '${running}' with a conformance report for '${served}', waiting for ${COMMIT} (${attempt}/${ATTEMPTS})"
  sleep "$INTERVAL"
done
echo "conformance summary: ${summary}"

if [[ "$(jq -r '.report_valid' <<<"$summary")" != "true" ]]; then
  fail "The conformance report ${ORIGIN} serves for ${COMMIT} is not valid, so the launch gate is closed and every requirement, specification and example page is noindex."
fi
if [[ "$(jq -r '.launch_gate_open' <<<"$summary")" != "true" ]]; then
  fail "The launch gate is closed for ${COMMIT}: a MUST-family requirement has a verdict of FAIL, MISSING_TEST or CHECK. Every requirement, specification and example page is noindex until it passes."
fi

# 2. The pages listed now.
after_file="$(mktemp)"
trap 'rm -f "$after_file"' EXIT
curl -fsS "${ORIGIN}/api/conformance/sitemap" | jq -r '.[].path' | tr -d '\r' | sort -u > "$after_file"
after_count="$(wc -l < "$after_file" | tr -d ' ')"
if [[ "$after_count" == "0" ]]; then
  fail "${ORIGIN}/api/conformance/sitemap lists no page for ${COMMIT}."
fi

if [[ -z "$BEFORE" || ! -s "$BEFORE" ]]; then
  echo "::warning title=Indexable pages::No list from before the deploy, so pages were not compared. ${after_count} pages are indexable now."
  exit 0
fi

# 3. Every page listed before is listed now, or left the registry.
before_paths="$(jq -r '.[].path' "$BEFORE" | tr -d '\r' | sort -u)"
before_count="$(grep -c . <<<"$before_paths" || true)"
missing="$(comm -23 <(echo "$before_paths") "$after_file" | grep . || true)"
added_count="$(comm -13 <(echo "$before_paths") "$after_file" | grep -c . || true)"

lost=()
removed=()
while IFS= read -r path; do
  [[ -z "$path" ]] && continue
  case "$path" in
    /example/*) lookup="examples/${path#/example/}" ;;
    /spec/*/*) lookup="requirements/${path##*/}" ;;
    /spec/*) lookup="specs/${path#/spec/}" ;;
    *) lost+=("$path (not a conformance page path)"); continue ;;
  esac
  status="$(curl -sS -o /dev/null -w '%{http_code}' "${ORIGIN}/api/conformance/${lookup}")"
  case "$status" in
    404) removed+=("$path") ;;
    200) lost+=("$path") ;;
    *) lost+=("$path (GET /api/conformance/${lookup} answered ${status})") ;;
  esac
done <<<"$missing"

echo "indexable before the deploy: ${before_count}; now: ${after_count}; new: ${added_count}; left the registry: ${#removed[@]}; lost: ${#lost[@]}"
if [[ "${#removed[@]}" -gt 0 ]]; then
  printf '  left the registry: %s\n' "${removed[@]}"
fi

if [[ "${#lost[@]}" -gt 0 ]]; then
  printf '  no longer indexable: %s\n' "${lost[@]}"
  fail "${#lost[@]} page(s) that were indexable before this deploy are still in the registry but are no longer indexable: ${lost[*]}"
fi
echo "Every page that was indexable before the deploy is indexable for ${COMMIT}."
