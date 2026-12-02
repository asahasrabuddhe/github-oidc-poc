<?php

declare(strict_types=1);

namespace OidcPoc;

/** Parsing helpers. Nothing here establishes trust. */
final class Jwt
{
    public static function decodeSegment(string $segment): string
    {
        if ($segment === '' || !preg_match('/^[A-Za-z0-9_-]+$/', $segment) || strlen($segment) % 4 === 1) {
            throw new VerificationError('malformed', 'bad base64url');
        }
        $bytes = base64_decode(strtr($segment, '-_', '+/'), true);
        if ($bytes === false) {
            throw new VerificationError('malformed', 'bad base64url');
        }

        return $bytes;
    }

    /** @return array{0: array, 1: array, 2: string, 3: string} header, claims, signature bytes, signing input */
    public static function parse(string $token): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new VerificationError('malformed', 'expected three segments');
        }
        [$h, $p, $s] = $parts;
        $header = self::decodeJsonObject(self::decodeSegment($h));
        $claims = self::decodeJsonObject(self::decodeSegment($p));
        $signature = $s === '' ? '' : self::decodeSegment($s);

        return [$header, $claims, $signature, "{$h}.{$p}"];
    }

    /** Claims without any verification, for printing only. */
    public static function unverifiedClaims(string $token): array
    {
        return self::parse($token)[1];
    }

    /**
     * Change exactly one byte of the payload JSON (the first digit, bumped by one)
     * and re-encode, keeping the original signature. The JSON stays valid.
     */
    public static function tamperPayload(string $token): string
    {
        [$h, $p, $s] = explode('.', $token);
        $json = self::decodeSegment($p);
        if (!preg_match('/\d/', $json, $m, PREG_OFFSET_CAPTURE)) {
            throw new \RuntimeException('payload has no digit to flip');
        }
        $i = $m[0][1];
        $json[$i] = $json[$i] === '9' ? '8' : (string) ((int) $json[$i] + 1);

        return $h . '.' . rtrim(strtr(base64_encode($json), '+/', '-_'), '=') . '.' . $s;
    }

    private static function decodeJsonObject(string $json): array
    {
        try {
            $value = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new VerificationError('malformed', 'segment is not JSON');
        }
        if (!is_array($value) || ($value !== [] && array_is_list($value))) {
            throw new VerificationError('malformed', 'segment is not a JSON object');
        }

        return $value;
    }
}
