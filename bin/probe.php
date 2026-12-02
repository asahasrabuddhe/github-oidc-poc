<?php

declare(strict_types=1);

// Prints selected claims from the tokens in the named env vars. Never prints a token.
// Usage: php bin/probe.php OIDC_TOKEN_A [OIDC_TOKEN_B]
// With two tokens it also says whether the repo claims differ.

require __DIR__ . '/../src/autoload.php';

use OidcPoc\Jwt;

const FIELDS = ['aud', 'iss', 'repository', 'repository_id', 'repository_owner_id',
    'job_workflow_ref', 'job_workflow_sha', 'event_name', 'actor', 'jti', 'exp'];

$names = array_slice($argv, 1);
$summary = getenv('GITHUB_STEP_SUMMARY') ?: null;
$picked = [];

foreach ($names as $name) {
    $token = getenv($name);
    if ($token === false || $token === '') {
        fwrite(STDERR, "{$name} is empty\n");
        exit(2);
    }
    $claims = Jwt::unverifiedClaims($token);
    $picked[$name] = array_map(
        static fn (string $f) => $claims[$f] ?? null,
        array_combine(FIELDS, FIELDS),
    );
    echo "{$name}:\n";
    foreach ($picked[$name] as $field => $value) {
        printf("  %-20s %s\n", $field, json_encode($value, JSON_UNESCAPED_SLASHES));
    }
}

$lines = [];
if (count($picked) === 2) {
    [$a, $b] = array_values($picked);
    $changed = [];
    foreach (['repository', 'repository_id', 'repository_owner_id'] as $f) {
        if ($a[$f] !== $b[$f]) {
            $changed[] = $f;
        }
    }
    $verdict = $changed === []
        ? 'injected repository params were ignored (repo claims identical)'
        : 'INJECTED PARAMS CHANGED: ' . implode(', ', $changed);
    echo "\nresult: {$verdict}\n";
    $lines[] = "**Injection:** {$verdict}";
}

if ($summary !== null) {
    $md = "### OIDC claims\n\n| field | " . implode(' | ', array_keys($picked)) . " |\n|---|" . str_repeat('---|', count($picked)) . "\n";
    foreach (FIELDS as $f) {
        $md .= "| `{$f}` | " . implode(' | ', array_map(
            static fn (array $c) => '`' . json_encode($c[$f], JSON_UNESCAPED_SLASHES) . '`',
            $picked,
        )) . " |\n";
    }
    file_put_contents($summary, $md . "\n" . implode("\n", $lines) . "\n\n", FILE_APPEND);
}
