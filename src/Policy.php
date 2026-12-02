<?php

declare(strict_types=1);

namespace OidcPoc;

/**
 * Decides whether verified claims may act. Uses numeric owner and repo IDs,
 * requires the reusable workflow pinned to a tag, and never reads sub.
 */
final class Policy
{
    private \Closure $clock;

    /**
     * @param list<int>    $ownerIds
     * @param list<int>|null $repositoryIds null allows any repo under an allowed owner
     * @param string       $workflow  "owner/repo/.github/workflows/file.yml"
     * @param list<string> $events
     */
    public function __construct(
        private readonly array $ownerIds,
        private readonly ?array $repositoryIds,
        private readonly string $workflow,
        private readonly array $events,
        private readonly JtiStore $jtiStore,
        ?callable $clock = null,
    ) {
        $this->clock = $clock !== null ? \Closure::fromCallable($clock) : static fn (): int => time();
    }

    public function check(array $claims): void
    {
        if (!self::idIn($claims['repository_owner_id'] ?? null, $this->ownerIds)) {
            throw new VerificationError('wrong_owner');
        }
        if ($this->repositoryIds !== null && !self::idIn($claims['repository_id'] ?? null, $this->repositoryIds)) {
            throw new VerificationError('wrong_repository');
        }
        $pattern = '#^' . preg_quote($this->workflow, '#') . '@refs/tags/[A-Za-z0-9._-]+$#D';
        if (!is_string($claims['job_workflow_ref'] ?? null) || !preg_match($pattern, $claims['job_workflow_ref'])) {
            throw new VerificationError('workflow_not_pinned', (string) ($claims['job_workflow_ref'] ?? ''));
        }
        if (!in_array($claims['event_name'] ?? null, $this->events, true)) {
            throw new VerificationError('unexpected_event', (string) ($claims['event_name'] ?? ''));
        }
        // Last, so a token denied for another reason does not burn its jti.
        $jti = $claims['jti'] ?? null;
        if (!is_string($jti) || $jti === '' || !$this->jtiStore->claim($jti, (int) ($claims['exp'] ?? 0), ($this->clock)())) {
            throw new VerificationError('replayed_jti');
        }
    }

    private static function idIn(mixed $value, array $allowed): bool
    {
        if (is_int($value)) {
            $value = (string) $value;
        }
        if (!is_string($value) || !ctype_digit($value)) {
            return false;
        }

        return in_array($value, array_map('strval', $allowed), true);
    }
}
