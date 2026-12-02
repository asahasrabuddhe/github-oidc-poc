<?php

declare(strict_types=1);

namespace OidcPoc;

final class HttpJwksSource implements JwksSource
{
    public function __construct(private readonly int $timeoutSeconds = 5)
    {
    }

    public function fetch(string $url): array
    {
        if (!str_starts_with($url, 'https://')) {
            throw new \InvalidArgumentException('JWKS must be fetched over https');
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
        ]);
        $body = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);
        if ($body === false || $status !== 200) {
            throw new \RuntimeException("JWKS fetch failed ({$status}) {$error}");
        }

        return json_decode($body, true, 16, JSON_THROW_ON_ERROR);
    }
}
