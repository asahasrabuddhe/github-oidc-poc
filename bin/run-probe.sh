#!/usr/bin/env bash
# Runs inside the reusable workflow. Tokens stay in this process; only decoded claims are printed.
# Env: POLICY_OWNER_ID, POLICY_REPO_ID, POLICY_WORKFLOW, EXPECT_POLICY (ok or a deny reason),
#      POLICY_RELEASE_SHAS (optional, space-separated release commits)
set -euo pipefail
cd "$(dirname "$0")/.."

summary() { [ -n "${GITHUB_STEP_SUMMARY:-}" ] && printf '%s\n' "$*" >> "$GITHUB_STEP_SUMMARY" || true; }

echo "::group::id-token availability"
echo "actor=${GITHUB_ACTOR:-} event=${GITHUB_EVENT_NAME:-} triggering_actor=${GITHUB_TRIGGERING_ACTOR:-}"
if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; then
  echo "id-token: NOT AVAILABLE (ACTIONS_ID_TOKEN_REQUEST_URL unset)"
  summary "**id-token:** not available to this run (actor \`${GITHUB_ACTOR:-}\`, event \`${GITHUB_EVENT_NAME:-}\`)"
  echo "::error::This run did not get id-token: write"
  exit 1
fi
echo "id-token: available"
summary "**id-token:** available (actor \`${GITHUB_ACTOR:-}\`, event \`${GITHUB_EVENT_NAME:-}\`)"
echo "::endgroup::"

fetch() {
  curl -sS --fail-with-body -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" "$1" \
    | php -r '$j = json_decode(stream_get_contents(STDIN), true); echo $j["value"] ?? "";'
}

AUD="audience=wpcom-github-event-hub"
OIDC_TOKEN_A="$(fetch "${ACTIONS_ID_TOKEN_REQUEST_URL}&${AUD}")"
echo "::add-mask::${OIDC_TOKEN_A}"
OIDC_TOKEN_B="$(fetch "${ACTIONS_ID_TOKEN_REQUEST_URL}&${AUD}&repository=woocommerce/woocommerce&repository_owner_id=1")"
echo "::add-mask::${OIDC_TOKEN_B}"
export OIDC_TOKEN_A OIDC_TOKEN_B

echo "::group::claims (A = plain request, B = with injected repository params)"
php bin/probe.php OIDC_TOKEN_A OIDC_TOKEN_B
echo "::endgroup::"

ISSUER="$(OIDC_TOKEN="$OIDC_TOKEN_A" php -r 'require "src/autoload.php"; echo OidcPoc\Jwt::unverifiedClaims(getenv("OIDC_TOKEN"))["iss"];')"

echo "::group::JWKS shape"
php bin/jwks-shape.php "${ISSUER}/.well-known/jwks"
echo "::endgroup::"

ARGS=(--issuer "$ISSUER" --owner-id "$POLICY_OWNER_ID" --repo-id "$POLICY_REPO_ID" --workflow "$POLICY_WORKFLOW")
for sha in ${POLICY_RELEASE_SHAS:-}; do ARGS+=(--release-sha "$sha"); done
status=0
check() {
  local label="$1"; shift
  echo "::group::${label}"
  if out="$("$@")"; then r=pass; else r=FAIL; status=1; fi
  echo "$out"
  echo "::endgroup::"
  echo "${label}: ${r}"
  summary "- ${label}: **${r}** ($(echo "$out" | grep -E '^expect:' || true))"
}

summary ""
summary "### Verifier against live JWKS"
check "token A, live verify + policy (expect ${EXPECT_POLICY})" env OIDC_TOKEN="$OIDC_TOKEN_A" php bin/verify.php "${ARGS[@]}" --expect "$EXPECT_POLICY"
check "token A, one payload byte changed (expect bad_signature)" env OIDC_TOKEN="$OIDC_TOKEN_A" php bin/verify.php "${ARGS[@]}" --tamper --expect bad_signature
if [ "$EXPECT_POLICY" = ok ]; then
  check "token A replayed (expect replayed_jti)" env OIDC_TOKEN="$OIDC_TOKEN_A" php bin/verify.php "${ARGS[@]}" --expect replayed_jti
fi
check "token B, injected params (expect ${EXPECT_POLICY})" env OIDC_TOKEN="$OIDC_TOKEN_B" php bin/verify.php "${ARGS[@]}" --expect "$EXPECT_POLICY"
exit $status
