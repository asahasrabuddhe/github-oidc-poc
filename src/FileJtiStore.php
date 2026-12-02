<?php

declare(strict_types=1);

namespace OidcPoc;

/** JSON file store with an exclusive lock, for the CLI. Not for production. */
final class FileJtiStore implements JtiStore
{
    public function __construct(private readonly string $path)
    {
    }

    public function claim(string $jti, int $expiresAt, int $now): bool
    {
        $fh = fopen($this->path, 'c+');
        flock($fh, LOCK_EX);
        try {
            $seen = json_decode(stream_get_contents($fh) ?: '{}', true) ?: [];
            $seen = array_filter($seen, static fn (int $exp): bool => $exp >= $now);
            if (isset($seen[$jti])) {
                return false;
            }
            $seen[$jti] = $expiresAt;
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, json_encode($seen));

            return true;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }
}
