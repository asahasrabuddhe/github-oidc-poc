<?php

declare(strict_types=1);

namespace OidcPoc\Tests;

use OidcPoc\InMemoryJtiStore;
use OidcPoc\Policy;
use OidcPoc\VerificationError;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PolicyTest extends TestCase
{
    private const NOW = 1_800_000_000;
    private const WORKFLOW = 'asahasrabuddhe/github-oidc-poc/.github/workflows/alerts-probe.yml';
    private const RELEASE_SHA = '3e20cc234fe890546242d425bf862a827956dd4e';
    private const OTHER_SHA = 'a6126b097b3e78bffe7c85fafc4bae3cdc2bd969';

    private function policy(
        ?InMemoryJtiStore $store = null,
        array $events = ['pull_request', 'pull_request_target', 'workflow_dispatch'],
        ?array $releaseShas = null,
    ): Policy {
        return new Policy(
            ownerIds: [2000002],
            repositoryIds: [1000001],
            workflow: self::WORKFLOW,
            events: $events,
            jtiStore: $store ?? new InMemoryJtiStore(),
            clock: static fn (): int => self::NOW,
            releaseShas: $releaseShas,
        );
    }

    private function claims(array $overrides = []): array
    {
        return $overrides + [
            'sub' => 'repo:asahasrabuddhe/github-oidc-poc:pull_request',
            'repository' => 'asahasrabuddhe/github-oidc-poc',
            'repository_id' => '1000001',
            'repository_owner_id' => '2000002',
            'job_workflow_ref' => self::WORKFLOW . '@refs/tags/v0.1.0',
            'event_name' => 'pull_request',
            'jti' => bin2hex(random_bytes(8)),
            'exp' => self::NOW + 300,
        ];
    }

    private function assertDenied(string $reason, array $claims, ?Policy $policy = null): void
    {
        try {
            ($policy ?? $this->policy())->check($claims);
        } catch (VerificationError $e) {
            self::assertSame($reason, $e->reason);

            return;
        }
        self::fail("Claims were allowed; expected {$reason}");
    }

    public function testAllowsPinnedReusableWorkflowFromAllowedRepo(): void
    {
        $this->policy()->check($this->claims());
        $this->addToAssertionCount(1);
    }

    public function testWrongOwnerId(): void
    {
        $this->assertDenied('wrong_owner', $this->claims(['repository_owner_id' => '1']));
    }

    public function testOwnerIdMustBeNumeric(): void
    {
        $this->assertDenied('wrong_owner', $this->claims(['repository_owner_id' => '2000002abc']));
        $this->assertDenied('wrong_owner', $this->claims(['repository_owner_id' => ' 2000002']));
    }

    public function testWrongRepositoryId(): void
    {
        $this->assertDenied('wrong_repository', $this->claims(['repository_id' => '999']));
    }

    public function testSubjectSpoofingDoesNotHelp(): void
    {
        $this->assertDenied('wrong_owner', $this->claims([
            'sub' => 'repo:asahasrabuddhe/github-oidc-poc:pull_request',
            'repository' => 'asahasrabuddhe/github-oidc-poc',
            'repository_owner_id' => '1',
        ]));
    }

    /** @return iterable<string, array{string}> */
    public static function unpinnedRefs(): iterable
    {
        yield 'branch' => [self::WORKFLOW . '@refs/heads/main'];
        yield 'sha' => [self::WORKFLOW . '@0123456789abcdef0123456789abcdef01234567'];
        yield 'pull ref' => [self::WORKFLOW . '@refs/pull/1/merge'];
        yield 'tag with slash' => [self::WORKFLOW . '@refs/tags/v1/../../heads/main'];
        yield 'other workflow' => ['asahasrabuddhe/github-oidc-poc/.github/workflows/caller.yml@refs/tags/v0.1.0'];
        yield 'fork copy' => ['attacker/github-oidc-poc/.github/workflows/alerts-probe.yml@refs/tags/v0.1.0'];
        yield 'prefix trick' => ['evil/' . self::WORKFLOW . '@refs/tags/v0.1.0'];
        yield 'empty tag' => [self::WORKFLOW . '@refs/tags/'];
        yield 'missing' => [''];
    }

    #[DataProvider('unpinnedRefs')]
    public function testWorkflowMustBePinnedToTag(string $ref): void
    {
        $this->assertDenied('workflow_not_pinned', $this->claims(['job_workflow_ref' => $ref]));
    }

    public function testSha40RefIsDeniedWithoutAReleaseList(): void
    {
        $this->assertDenied('workflow_not_pinned', $this->claims([
            'job_workflow_ref' => self::WORKFLOW . '@' . self::RELEASE_SHA,
            'job_workflow_sha' => self::RELEASE_SHA,
        ]));
    }

    public function testShaPinnedCallerOfAReleaseCommitIsAllowed(): void
    {
        $this->policy(releaseShas: [self::RELEASE_SHA])->check($this->claims([
            'job_workflow_ref' => self::WORKFLOW . '@' . self::RELEASE_SHA,
            'job_workflow_sha' => self::RELEASE_SHA,
        ]));
        $this->addToAssertionCount(1);
    }

    public function testTagPinnedCallerOfAReleaseCommitIsAllowed(): void
    {
        $this->policy(releaseShas: [self::RELEASE_SHA])->check($this->claims([
            'job_workflow_sha' => self::RELEASE_SHA,
        ]));
        $this->addToAssertionCount(1);
    }

    public function testShaPinnedCallerOfAnUnreleasedCommitIsDenied(): void
    {
        $this->assertDenied('workflow_not_release', $this->claims([
            'job_workflow_ref' => self::WORKFLOW . '@' . self::OTHER_SHA,
            'job_workflow_sha' => self::OTHER_SHA,
        ]), $this->policy(releaseShas: [self::RELEASE_SHA]));
    }

    public function testMovedTagIsDenied(): void
    {
        $this->assertDenied('workflow_not_release', $this->claims([
            'job_workflow_sha' => self::OTHER_SHA,
        ]), $this->policy(releaseShas: [self::RELEASE_SHA]));
    }

    public function testMissingWorkflowShaIsDeniedWhenReleasesAreChecked(): void
    {
        $this->assertDenied('workflow_not_release', $this->claims(), $this->policy(releaseShas: [self::RELEASE_SHA]));
    }

    public function testRefShaMustMatchWorkflowSha(): void
    {
        $this->assertDenied('workflow_not_pinned', $this->claims([
            'job_workflow_ref' => self::WORKFLOW . '@' . self::OTHER_SHA,
            'job_workflow_sha' => self::RELEASE_SHA,
        ]), $this->policy(releaseShas: [self::RELEASE_SHA]));
    }

    public function testShortShaIsDenied(): void
    {
        $this->assertDenied('workflow_not_pinned', $this->claims([
            'job_workflow_ref' => self::WORKFLOW . '@3e20cc2',
            'job_workflow_sha' => self::RELEASE_SHA,
        ]), $this->policy(releaseShas: [self::RELEASE_SHA]));
    }

    public function testUnexpectedEvent(): void
    {
        $this->assertDenied('unexpected_event', $this->claims(['event_name' => 'push']));
    }

    public function testReplayedJti(): void
    {
        $policy = $this->policy();
        $claims = $this->claims();
        $policy->check($claims);

        $this->assertDenied('replayed_jti', $claims, $policy);
    }

    public function testMissingJti(): void
    {
        $claims = $this->claims();
        unset($claims['jti']);

        $this->assertDenied('replayed_jti', $claims);
    }

    public function testDeniedTokenDoesNotBurnItsJti(): void
    {
        $store = new InMemoryJtiStore();
        $claims = $this->claims();
        $this->assertDenied('unexpected_event', $claims, $this->policy($store, ['workflow_dispatch']));

        $this->policy($store)->check($claims);
        $this->addToAssertionCount(1);
    }
}
