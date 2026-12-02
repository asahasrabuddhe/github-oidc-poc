<?php

declare(strict_types=1);

// Prints the shape of each key in a JWKS: kty, kid, alg, use, and whether x5c is present.
// Usage: php bin/jwks-shape.php https://.../.well-known/jwks

require __DIR__ . '/../src/autoload.php';

$url = $argv[1] ?? '';
$jwks = (new OidcPoc\HttpJwksSource())->fetch($url);
$summary = getenv('GITHUB_STEP_SUMMARY') ?: null;

echo "jwks: {$url}\n";
$md = "### JWKS shape\n\n`{$url}`\n\n| kid | kty | alg | use | n/e | x5c | x5t |\n|---|---|---|---|---|---|---|\n";
foreach ($jwks['keys'] ?? [] as $k) {
    $row = [
        $k['kid'] ?? '-', $k['kty'] ?? '-', $k['alg'] ?? '-', $k['use'] ?? '-',
        isset($k['n'], $k['e']) ? 'yes' : 'no',
        isset($k['x5c']) ? 'yes (' . count((array) $k['x5c']) . ')' : 'no',
        isset($k['x5t']) ? 'yes' : 'no',
    ];
    vprintf("  kid=%s kty=%s alg=%s use=%s n/e=%s x5c=%s x5t=%s\n", $row);
    $md .= '| ' . implode(' | ', $row) . " |\n";
}
if ($summary !== null) {
    file_put_contents($summary, $md . "\n", FILE_APPEND);
}
