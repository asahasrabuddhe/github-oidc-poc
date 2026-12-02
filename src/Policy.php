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
     * @param list<string>|null $releaseShas commits of the workflow's release tags. When set,
     *        callers may pin by tag or by full SHA, and job_workflow_sha must be one of these.
     *        When null, only tag refs are accepted and the SHA is not checked.
     */
    public function __construct(
        private readonly array $ownerIds,
        private readonly ?array $repositoryIds,
        private readonly string $workflow,
        private readonly array $events,
        private readonly JtiStore $jtiStore,
        ?callable $clock = null,
        private readonly ?array $releaseShas = null,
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
        $this->checkWorkflow($claims);
        if (!in_array($claims['event_name'] ?? null, $this->events, true)) {
            throw new VerificationError('unexpected_event', (string) ($claims['event_name'] ?? ''));
        }
        // Last, so a token denied for another reason does not burn its jti.
        $jti = $claims['jti'] ?? null;
        if (!is_string($jti) || $jti === '' || !$this->jtiStore->claim($jti, (int) ($claims['exp'] ?? 0), ($this->clock)())) {
            throw new VerificationError('replayed_jti');
        }
    }

    private function checkWorkflow(array $claims): void
    {
        $ref = $claims['job_workflow_ref'] ?? null;
        $sha = $claims['job_workflow_sha'] ?? null;
        $prefix = preg_quote($this->workflow, '#');
        $byTag = is_string($ref) && preg_match('#^' . $prefix . '@refs/tags/[A-Za-z0-9._-]+$#D', $ref) === 1;
        $bySha = $this->releaseShas !== null && is_string($ref)
            && preg_match('#^' . $prefix . '@([0-9a-f]{40})$#D', $ref, $m) === 1
            && $m[1] === $sha;
        if (!$byTag && !$bySha) {
            throw new VerificationError('workflow_not_pinned', (string) $ref);
        }
        // Tags can be moved, so the commit that actually ran must be a known release.
        if ($this->releaseShas !== null && !in_array($sha, $this->releaseShas, true)) {
            throw new VerificationError('workflow_not_release', (string) $sha);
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
