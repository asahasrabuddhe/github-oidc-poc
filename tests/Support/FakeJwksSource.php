<?php

declare(strict_types=1);

namespace OidcPoc\Tests\Support;

use OidcPoc\JwksSource;

/** Serves a configurable key set and records every URL it was asked for. */
final class FakeJwksSource implements JwksSource
{
    /** @var list<string> */
    public array $requested = [];

    public function __construct(private array $jwks)
    {
    }

    public function serve(array $jwks): void
    {
        $this->jwks = $jwks;
    }

    public function fetch(string $url): array
    {
        $this->requested[] = $url;

        return $this->jwks;
    }
}
