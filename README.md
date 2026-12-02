# GitHub OIDC for the Dependabot auto-merge workflow

Spike for the P2 [Dependabot auto-merge: no secrets in GitHub, one App, alerts through the event hub](https://qualityops.wordpress.com/2026/12/02/dependabot-auto-merge-no-secrets-in-github-one-app-alerts-through-the-event-hub/). It checks the P2's assumptions on github.com before any wpcom work starts. The "hub" here is a local PHP verifier, not wpcom.

The github.com questions are answered, and the design holds with one change. The P2's `job_workflow_ref` rule, `@refs/tags/v*`, would deny every caller that pins the workflow the way our README says, by commit SHA. GHES is not done.

## Answers

| Question | Answer | Evidence |
|---|---|---|
| 1. Does a Dependabot-triggered `pull_request` run get `id-token: write`? | Yes, on github.com. The run's actor was `dependabot[bot]`, it got a token, and the token verified. | [Dependabot PR run](https://github.com/asahasrabuddhe/github-oidc-poc/actions/runs/46876140685) from [PR #1](https://github.com/asahasrabuddhe/github-oidc-poc/pull/1) |
| 2. Are injected request parameters ignored? | Yes. Adding `&repository=woocommerce/woocommerce&repository_owner_id=1` to the token request URL left every repo claim unchanged, and the token still verified. | Every run, "claims" group and job summary |
| 3. Does `job_workflow_ref` name the reusable workflow at the caller's ref? | Yes. It is `owner/repo/.github/workflows/alerts-probe.yml@<ref>`, where `<ref>` is exactly what the caller wrote. That is `refs/tags/v0.1.0` for a tag, the bare 40-character SHA for a SHA, and `refs/heads/main` or `refs/pull/1/merge` for a local path call. `job_workflow_sha` always holds the commit. | [Tag](https://github.com/asahasrabuddhe/github-oidc-poc/actions/runs/46875826955), [SHA under the P2's rule](https://github.com/asahasrabuddhe/github-oidc-poc/actions/runs/46879813615), [SHA with release check](https://github.com/asahasrabuddhe/github-oidc-poc/actions/runs/46880096308) |
| 4. Does GitHub's JWKS include `x5c`, or only `n`/`e`? | Both. Of four keys, three carry `x5c` and `x5t`, and one has only `n`/`e`. Every key has `n`/`e`, and for the three with a certificate, the key built from `n`/`e` matches it. | "JWKS shape" in any run summary |
| 5. GHES: OIDC, `iss`, JWKS URL, same claims? | Not answered. Runs on `ajit3m/github-oidc-poc` fail at startup before any job runs. See [GHES](#ghes). | [Run 206180](https://github.a8c.com/ajit3m/github-oidc-poc/actions/runs/206180), [run 206182](https://github.a8c.com/ajit3m/github-oidc-poc/actions/runs/206182) |

Each answer comes from one or two runs, so treat them as strong indications rather than guarantees. Questions 2 and 3 match GitHub's documentation.

## What contradicts the P2

- **`job_workflow_ref` must not require `refs/tags/v*`.** The action's README tells callers to pin `dependabot-auto-merge.yml@<sha> # v1.10`, and woocommerce callers do. For those callers `job_workflow_ref` ends in `@<sha>`, so the P2's rule denies them. In [this run](https://github.com/asahasrabuddhe/github-oidc-poc/actions/runs/46879813615) the `sha` job got `workflow_not_pinned` under the tag-only rule.
- **Check `job_workflow_sha` against release commits.** Tags can be moved, so `refs/tags/v*` alone trusts whoever last moved a tag. The POC policy accepts the workflow path at a tag or at a full SHA, then requires `job_workflow_sha` to be the commit of a release tag. The hub can build that list from the action repo's tags. With it, [both caller styles pass](https://github.com/asahasrabuddhe/github-oidc-poc/actions/runs/46880096308) and a branch call is denied.

## What the P2 should add

- **Build keys from `n` and `e`.** One live key has no `x5c`. A JWT library that only reads certificates will fail on any token signed with that key.
- **Ignore the `jwk` and `x5c` headers too**, not only `jku` and `x5u`. All four can carry or point to an attacker's key.
- **Test HS256 signed with the public key.** This is the classic algorithm confusion attack, and the P2's test list only has `alg: none`.
- **Rate-limit the refetch on an unknown `kid`.** The POC refetches once, at most every 60 seconds, and never twice on a cold cache. Without that, anyone can make the hub fetch GitHub's JWKS on every request by sending a random `kid`.
- **One token per hub call.** The `jti` ledger denies a reused token, so a retry after a timeout must request a fresh token.

## Verifier

`src/` is PHP 8.2+ with no Composer dependencies. PHPUnit is a dev dependency only.

- `Verifier` accepts RS256 only and checks `alg` before any key lookup. It fetches keys only from a hard-coded JWKS URL per issuer, never from the token, and requires the unverified `iss` to match before fetching. It builds RSA keys from `n` and `e` and never reads `x5c`. Then it checks `exp`, `nbf` and `iat` with 60 seconds of leeway, and `aud`.
- `Policy` checks the numeric `repository_owner_id` and `repository_id`, the workflow path and release commit, `event_name` and `jti` replay. It never reads `sub`. It records the `jti` last, so a denied token doesn't burn it.
- Denials carry a stable reason code, one of `malformed`, `unexpected_alg`, `wrong_iss`, `unknown_kid`, `bad_signature`, `expired`, `not_yet_valid`, `missing_claim`, `wrong_aud`, `wrong_owner`, `wrong_repository`, `workflow_not_pinned`, `workflow_not_release`, `unexpected_event`, `replayed_jti`.

Each test was written first and seen failing. They use a locally generated RSA key and JWKS.

```bash
composer install
vendor/bin/phpunit
```

## Live probe

`caller.yml` runs on `pull_request` and `workflow_dispatch` with `id-token: write`, and calls the reusable `alerts-probe.yml` three ways, by tag (`pinned`), by commit SHA (`sha`) and by local path (`local`, the control). `bin/run-probe.sh` in each job:

- records whether the run got an OIDC request URL at all
- requests token A with `audience=wpcom-github-event-hub`, and token B with the injected repository parameters, masking both at once
- prints only `aud`, `iss`, `repository`, `repository_id`, `repository_owner_id`, `job_workflow_ref`, `job_workflow_sha`, `event_name`, `actor`, `jti` and `exp`, never a token
- prints the shape of each key in `{iss}/.well-known/jwks`
- runs the verifier and policy against the live JWKS, then with one payload byte changed (must be `bad_signature`), then replays token A (must be `replayed_jti`), then token B

Results also go to each run's job summary.

## GHES

`ajit3m/github-oidc-poc` on github.a8c.com is private, with the same code and the caller pointed at it. Both runs failed with `startup_failure` and no reason in the API. The repo's Actions permissions explain part of it:

- `allowed_actions: local_only`. Only actions hosted on github.a8c.com may run, so `shivammathur/setup-php` must come from `third-party-actions/shivammathur-setup-php`.
- `sha_pinning_required: true`. Every action must be pinned by full SHA.

After switching to SHA-pinned mirrors, the plain `Tests` workflow still fails at startup. That suggests something else blocks it, possibly no runners for repos in a personal namespace. It needs another try from a repo in an org with runners.

Still open for GHES:

- the real `iss` and JWKS URL. The P2 assumes `https://github.a8c.com/_services/token`, and the verifier won't trust it until a live token confirms it.
- whether the same claims appear, including `job_workflow_sha`
- whether `sha_pinning_required` also covers reusable workflow calls. If it does, GHES callers can only pin by SHA, which makes the release-commit check above required there.
- whether a Dependabot-triggered run gets `id-token: write`. Dependabot Updates was queued on the repo, so Dependabot appears to be on.

## Not covered

- Reaching either JWKS URL from wpcom.
- The wpcom endpoint, minting App tokens and fetching real alerts.

## What was run

- `vendor/bin/phpunit` locally on PHP 8.5 and in CI on PHP 8.2, 57 tests passing.
- `actionlint` on every workflow.
- `caller.yml` on github.com by dispatch at `v0.1.0` and at `v0.2.0`, with tag, SHA and local callers, and once from Dependabot's PR.
- The run logs were searched for `eyJ`, the start of any JWT, and none was found.
- On github.a8c.com, two dispatches, both `startup_failure`.
