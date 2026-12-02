<?php

declare(strict_types=1);

namespace OidcPoc\Tests\Support;

/** A locally generated RSA key that can sign tokens and publish itself as a JWK. */
final class TestKey
{
    public readonly string $kid;
    private \OpenSSLAsymmetricKey $private;

    public function __construct(?string $kid = null)
    {
        $this->kid = $kid ?? bin2hex(random_bytes(8));
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        if ($key === false) {
            throw new \RuntimeException('openssl_pkey_new failed');
        }
        $this->private = $key;
    }

    /** JWK with only n and e, the shape the verifier must handle. */
    public function jwk(): array
    {
        $rsa = openssl_pkey_get_details($this->private)['rsa'];

        return [
            'kty' => 'RSA',
            'alg' => 'RS256',
            'use' => 'sig',
            'kid' => $this->kid,
            'n' => self::b64url($rsa['n']),
            'e' => self::b64url($rsa['e']),
        ];
    }

    public function publicPem(): string
    {
        return openssl_pkey_get_details($this->private)['key'];
    }

    public function sign(array $claims, array $header = []): string
    {
        $header = $header + ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $this->kid];
        $input = self::b64url(json_encode($header)) . '.' . self::b64url(json_encode($claims));
        openssl_sign($input, $signature, $this->private, OPENSSL_ALGO_SHA256);

        return $input . '.' . self::b64url($signature);
    }

    public static function b64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
