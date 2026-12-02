<?php

declare(strict_types=1);

namespace OidcPoc;

/** Turns an RSA JWK's n and e into a public key. x5c is never used. */
final class Jwk
{
    private const RSA_OID_SEQUENCE = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

    public static function rsaPublicKey(array $jwk): \OpenSSLAsymmetricKey
    {
        if (($jwk['kty'] ?? null) !== 'RSA' || !is_string($jwk['n'] ?? null) || !is_string($jwk['e'] ?? null)) {
            throw new VerificationError('bad_key', 'not an RSA JWK with n and e');
        }
        $n = Jwt::decodeSegment($jwk['n']);
        $e = Jwt::decodeSegment($jwk['e']);

        $rsaKey = self::der(0x30, self::derInteger($n) . self::derInteger($e));
        $spki = self::der(0x30, self::RSA_OID_SEQUENCE . self::der(0x03, "\x00" . $rsaKey));
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";

        $key = openssl_pkey_get_public($pem);
        if ($key === false) {
            throw new VerificationError('bad_key', 'openssl rejected the key');
        }

        return $key;
    }

    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '' || ord($bytes[0]) & 0x80) {
            $bytes = "\x00" . $bytes;
        }

        return self::der(0x02, $bytes);
    }

    private static function der(int $tag, string $content): string
    {
        $len = strlen($content);
        if ($len < 0x80) {
            return chr($tag) . chr($len) . $content;
        }
        $lenBytes = ltrim(pack('N', $len), "\x00");

        return chr($tag) . chr(0x80 | strlen($lenBytes)) . $lenBytes . $content;
    }
}
