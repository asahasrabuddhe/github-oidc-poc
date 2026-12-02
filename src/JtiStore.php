<?php

declare(strict_types=1);

namespace OidcPoc;

interface JtiStore
{
    /** Record a jti until $expiresAt. Returns false if it was already recorded. */
    public function claim(string $jti, int $expiresAt, int $now): bool;
}
