<?php

declare(strict_types=1);

namespace OidcPoc;

final class InMemoryJtiStore implements JtiStore
{
    /** @var array<string, int> */
    private array $seen = [];

    public function claim(string $jti, int $expiresAt, int $now): bool
    {
        $this->seen = array_filter($this->seen, static fn (int $exp): bool => $exp >= $now);
        if (isset($this->seen[$jti])) {
            return false;
        }
        $this->seen[$jti] = $expiresAt;

        return true;
    }
}
