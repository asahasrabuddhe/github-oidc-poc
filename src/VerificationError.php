<?php

declare(strict_types=1);

namespace OidcPoc;

/** A denied token. $reason is a stable code such as bad_signature or wrong_owner. */
final class VerificationError extends \RuntimeException
{
    public function __construct(public readonly string $reason, string $detail = '')
    {
        parent::__construct($detail === '' ? $reason : "{$reason}: {$detail}");
    }
}
