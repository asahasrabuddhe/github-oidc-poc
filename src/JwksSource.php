<?php

declare(strict_types=1);

namespace OidcPoc;

interface JwksSource
{
    /** Fetch and decode a JWKS document. Throws on network or JSON errors. */
    public function fetch(string $url): array;
}
