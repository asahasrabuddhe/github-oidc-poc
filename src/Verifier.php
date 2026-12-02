<?php

declare(strict_types=1);

namespace OidcPoc;

/**
 * Verifies an Actions OIDC token: RS256 only, keys only from the pinned JWKS
 * for one hard-coded issuer, then iss, aud, exp and nbf. Claims-based policy
 * lives in Policy.
 */
final class Verifier
{
    /** Issuer => JWKS URL. Never derived from the token. */
    public const ISSUERS = [
        'https://token.actions.githubusercontent.com' => 'https://token.actions.githubusercontent.com/.well-known/jwks',
    ];

    private const LEEWAY = 60;
    /** Minimum seconds between refetches triggered by an unknown kid. */
    private const REFETCH_COOLDOWN = 60;

    private ?int $lastRefetch = null;

    /** @var array<string, array>|null kid => JWK */
    private ?array $keys = null;
    private \Closure $clock;

    public function __construct(
        private readonly string $issuer,
        private readonly string $audience,
        private readonly JwksSource $source,
        ?callable $clock = null,
    ) {
        if (!isset(self::ISSUERS[$issuer])) {
            throw new \InvalidArgumentException("Issuer not in the pinned list: {$issuer}");
        }
        $this->clock = $clock !== null ? \Closure::fromCallable($clock) : static fn (): int => time();
    }

    public function jwksUrl(): string
    {
        return self::ISSUERS[$this->issuer];
    }

    public function verify(string $token): array
    {
        [$header, $claims, $signature, $input] = Jwt::parse($token);

        if (($header['alg'] ?? null) !== 'RS256') {
            throw new VerificationError('unexpected_alg', var_export($header['alg'] ?? null, true));
        }
        // jku, x5u, jwk and x5c headers are deliberately never read.

        if (($claims['iss'] ?? null) !== $this->issuer) {
            throw new VerificationError('wrong_iss');
        }

        $kid = $header['kid'] ?? null;
        if (!is_string($kid) || $kid === '') {
            throw new VerificationError('unknown_kid', 'missing kid');
        }
        $jwk = $this->key($kid);

        if (openssl_verify($input, $signature, Jwk::rsaPublicKey($jwk), OPENSSL_ALGO_SHA256) !== 1) {
            throw new VerificationError('bad_signature');
        }

        $this->checkTimes($claims);
        $aud = $claims['aud'] ?? null;
        if (!($aud === $this->audience || (is_array($aud) && in_array($this->audience, $aud, true)))) {
            throw new VerificationError('wrong_aud');
        }

        return $claims;
    }

    private function key(string $kid): array
    {
        if ($this->keys === null) {
            $this->keys = $this->load();
        } elseif (!isset($this->keys[$kid])) {
            // Maybe a rotated key: refetch once, but not more than once per cooldown,
            // so junk kids cannot turn us into a JWKS request amplifier.
            $now = ($this->clock)();
            if ($this->lastRefetch === null || $now - $this->lastRefetch > self::REFETCH_COOLDOWN) {
                $this->lastRefetch = $now;
                $this->keys = $this->load();
            }
        }
        if (!isset($this->keys[$kid])) {
            throw new VerificationError('unknown_kid', $kid);
        }

        return $this->keys[$kid];
    }

    /** @return array<string, array> */
    private function load(): array
    {
        $jwks = $this->source->fetch($this->jwksUrl());
        $keys = [];
        foreach ($jwks['keys'] ?? [] as $jwk) {
            if (is_array($jwk) && ($jwk['kty'] ?? null) === 'RSA' && is_string($jwk['kid'] ?? null)
                && (!isset($jwk['use']) || $jwk['use'] === 'sig')
                && (!isset($jwk['alg']) || $jwk['alg'] === 'RS256')) {
                $keys[$jwk['kid']] = $jwk;
            }
        }

        return $keys;
    }

    private function checkTimes(array $claims): void
    {
        $now = ($this->clock)();
        if (!is_int($claims['exp'] ?? null)) {
            throw new VerificationError('missing_claim', 'exp');
        }
        if ($claims['exp'] + self::LEEWAY < $now) {
            throw new VerificationError('expired');
        }
        foreach (['nbf', 'iat'] as $claim) {
            if (isset($claims[$claim]) && (!is_int($claims[$claim]) || $claims[$claim] - self::LEEWAY > $now)) {
                throw new VerificationError('not_yet_valid', $claim);
            }
        }
    }
}
