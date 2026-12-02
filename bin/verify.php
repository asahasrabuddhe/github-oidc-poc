<?php

declare(strict_types=1);

// Verifies the token in $OIDC_TOKEN against the live JWKS, then applies the policy.
// Usage: php bin/verify.php --issuer URL --owner-id N --repo-id N --workflow owner/repo/.github/workflows/x.yml
//                           [--release-sha SHA ...] [--tamper] [--expect ok|<reason>]
// Prints "verify: ok|<reason>" and "policy: ok|<reason>". With --expect, exits 0
// only if the first failure (or ok) matches.

require __DIR__ . '/../src/autoload.php';

use OidcPoc\FileJtiStore;
use OidcPoc\HttpJwksSource;
use OidcPoc\Jwt;
use OidcPoc\Policy;
use OidcPoc\VerificationError;
use OidcPoc\Verifier;

$opts = getopt('', ['issuer:', 'audience:', 'owner-id:', 'repo-id:', 'workflow:', 'release-sha:', 'tamper', 'expect:']);
$token = getenv('OIDC_TOKEN') ?: '';
if ($token === '') {
    fwrite(STDERR, "OIDC_TOKEN is empty\n");
    exit(2);
}
if (isset($opts['tamper'])) {
    $token = Jwt::tamperPayload($token);
    echo "tamper: changed one payload byte, kept the original signature\n";
}

$outcome = 'ok';
try {
    $verifier = new Verifier(
        $opts['issuer'] ?? 'https://token.actions.githubusercontent.com',
        $opts['audience'] ?? 'wpcom-github-event-hub',
        new HttpJwksSource(),
    );
    echo 'jwks: ', $verifier->jwksUrl(), "\n";
    $claims = $verifier->verify($token);
    echo "verify: ok\n";

    $policy = new Policy(
        ownerIds: [(int) $opts['owner-id']],
        repositoryIds: isset($opts['repo-id']) ? [(int) $opts['repo-id']] : null,
        workflow: $opts['workflow'],
        events: ['pull_request', 'pull_request_target', 'workflow_dispatch'],
        jtiStore: new FileJtiStore(sys_get_temp_dir() . '/oidc-poc-jti.json'),
        releaseShas: isset($opts['release-sha']) ? array_values((array) $opts['release-sha']) : null,
    );
    try {
        $policy->check($claims);
        echo "policy: ok\n";
    } catch (VerificationError $e) {
        $outcome = $e->reason;
        echo 'policy: ', $e->getMessage(), "\n";
    }
} catch (VerificationError $e) {
    $outcome = $e->reason;
    echo 'verify: ', $e->getMessage(), "\n";
} catch (\InvalidArgumentException $e) {
    $outcome = 'issuer_not_pinned';
    echo 'verify: issuer_not_pinned: ', $e->getMessage(), "\n";
}

if (isset($opts['expect'])) {
    $match = $outcome === $opts['expect'];
    echo $match ? "expect: got {$outcome} as expected\n" : "expect: wanted {$opts['expect']}, got {$outcome}\n";
    exit($match ? 0 : 1);
}
exit($outcome === 'ok' ? 0 : 1);
