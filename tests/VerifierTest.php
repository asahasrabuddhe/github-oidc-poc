<?php

declare(strict_types=1);

namespace OidcPoc\Tests;

use OidcPoc\Jwt;
use OidcPoc\Tests\Support\FakeJwksSource;
use OidcPoc\Tests\Support\TestKey;
use OidcPoc\VerificationError;
use OidcPoc\Verifier;
use PHPUnit\Framework\TestCase;

final class VerifierTest extends TestCase
{
    private const ISS = 'https://token.actions.githubusercontent.com';
    private const JWKS_URL = 'https://token.actions.githubusercontent.com/.well-known/jwks';
    private const AUD = 'wpcom-github-event-hub';
    private const NOW = 1_800_000_000;

    private TestKey $key;
    private FakeJwksSource $source;

    protected function setUp(): void
    {
        $this->key = new TestKey();
        $this->source = new FakeJwksSource(['keys' => [$this->key->jwk()]]);
    }

    private function verifier(): Verifier
    {
        return new Verifier(self::ISS, self::AUD, $this->source, static fn (): int => self::NOW);
    }

    private function claims(array $overrides = []): array
    {
        return $overrides + [
            'iss' => self::ISS,
            'aud' => self::AUD,
            'sub' => 'repo:asahasrabuddhe/github-oidc-poc:pull_request',
            'repository' => 'asahasrabuddhe/github-oidc-poc',
            'repository_id' => '1000001',
            'repository_owner_id' => '2000002',
            'job_workflow_ref' => 'asahasrabuddhe/github-oidc-poc/.github/workflows/alerts-probe.yml@refs/tags/v0.1.0',
            'event_name' => 'pull_request',
            'jti' => 'b0c1f3e6-0000-4000-8000-000000000001',
            'iat' => self::NOW - 10,
            'nbf' => self::NOW - 10,
            'exp' => self::NOW + 300,
        ];
    }

    private function assertRejected(string $reason, string $token, ?Verifier $verifier = null): void
    {
        try {
            ($verifier ?? $this->verifier())->verify($token);
        } catch (VerificationError $e) {
            self::assertSame($reason, $e->reason);

            return;
        }
        self::fail("Token was accepted; expected {$reason}");
    }

    public function testValidTokenReturnsClaims(): void
    {
        $claims = $this->verifier()->verify($this->key->sign($this->claims()));

        self::assertSame('asahasrabuddhe/github-oidc-poc', $claims['repository']);
        self::assertSame([self::JWKS_URL], $this->source->requested);
    }

    public function testOnePayloadByteChangedIsBadSignature(): void
    {
        $tampered = Jwt::tamperPayload($this->key->sign($this->claims()));

        $this->assertRejected('bad_signature', $tampered);
    }

    public function testTamperChangesExactlyOnePayloadByteAndKeepsValidJson(): void
    {
        $token = $this->key->sign($this->claims());
        $before = Jwt::decodeSegment(explode('.', $token)[1]);
        $after = Jwt::decodeSegment(explode('.', Jwt::tamperPayload($token))[1]);

        self::assertSame(strlen($before), strlen($after));
        self::assertSame(1, count(array_diff_assoc(str_split($before), str_split($after))));
        self::assertIsArray(json_decode($after, true, flags: JSON_THROW_ON_ERROR));
    }

    public function testAlgNoneIsRejected(): void
    {
        $token = TestKey::b64url(json_encode(['alg' => 'none', 'typ' => 'JWT']))
            . '.' . TestKey::b64url(json_encode($this->claims())) . '.';

        $this->assertRejected('unexpected_alg', $token);
    }

    public function testHs256SignedWithThePublicKeyIsRejected(): void
    {
        $header = TestKey::b64url(json_encode(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => $this->key->kid]));
        $payload = TestKey::b64url(json_encode($this->claims()));
        $mac = hash_hmac('sha256', "{$header}.{$payload}", $this->key->publicPem(), true);

        $this->assertRejected('unexpected_alg', "{$header}.{$payload}." . TestKey::b64url($mac));
        self::assertSame([], $this->source->requested, 'alg must be checked before any key lookup');
    }

    public function testJkuPointingAtAttackerJwksIsIgnored(): void
    {
        $attacker = new TestKey();
        $token = $attacker->sign($this->claims(), ['jku' => 'https://evil.example/jwks', 'kid' => $attacker->kid]);

        $this->assertRejected('unknown_kid', $token);
        self::assertSame([self::JWKS_URL], $this->source->requested);
    }

    public function testAttackerKeyReusingTheRealKidFailsSignature(): void
    {
        $attacker = new TestKey($this->key->kid);
        $token = $attacker->sign($this->claims(), [
            'jku' => 'https://evil.example/jwks',
            'jwk' => $attacker->jwk(),
        ]);

        $this->assertRejected('bad_signature', $token);
        self::assertNotContains('https://evil.example/jwks', $this->source->requested);
    }

    public function testUnknownKidOnColdCacheDoesNotFetchTwice(): void
    {
        $this->assertRejected('unknown_kid', (new TestKey())->sign($this->claims()));
        self::assertCount(1, $this->source->requested);
    }

    public function testUnknownKidRefetchesOnceThenDenies(): void
    {
        $verifier = $this->verifier();
        $verifier->verify($this->key->sign($this->claims()));

        $this->assertRejected('unknown_kid', (new TestKey())->sign($this->claims()), $verifier);
        self::assertCount(2, $this->source->requested);
    }

    public function testRefetchIsRateLimited(): void
    {
        $now = self::NOW;
        $verifier = new Verifier(self::ISS, self::AUD, $this->source, static function () use (&$now): int {
            return $now;
        });
        $verifier->verify($this->key->sign($this->claims()));

        $this->assertRejected('unknown_kid', (new TestKey())->sign($this->claims()), $verifier);
        $this->assertRejected('unknown_kid', (new TestKey())->sign($this->claims()), $verifier);
        self::assertCount(2, $this->source->requested);

        $now += 61;
        $this->assertRejected('unknown_kid', (new TestKey())->sign($this->claims(['exp' => $now + 300])), $verifier);
        self::assertCount(3, $this->source->requested);
    }

    public function testRefetchFindsRotatedKey(): void
    {
        $verifier = $this->verifier();
        $verifier->verify($this->key->sign($this->claims()));
        self::assertCount(1, $this->source->requested);

        $rotated = new TestKey();
        $this->source->serve(['keys' => [$this->key->jwk(), $rotated->jwk()]]);

        $claims = $verifier->verify($rotated->sign($this->claims(['jti' => 'rotated'])));
        self::assertSame('rotated', $claims['jti']);
        self::assertCount(2, $this->source->requested);
    }

    public function testKnownKidUsesCacheWithoutRefetch(): void
    {
        $verifier = $this->verifier();
        $verifier->verify($this->key->sign($this->claims()));
        $verifier->verify($this->key->sign($this->claims(['jti' => 'second'])));

        self::assertCount(1, $this->source->requested);
    }

    public function testJwkWithOnlyNAndEVerifies(): void
    {
        $jwk = $this->key->jwk();
        self::assertArrayNotHasKey('x5c', $jwk);

        self::assertIsArray($this->verifier()->verify($this->key->sign($this->claims())));
    }

    public function testX5cInJwksIsIgnoredInFavourOfNAndE(): void
    {
        $attacker = new TestKey();
        $jwk = $this->key->jwk() + ['x5c' => ['bm90IGEgY2VydA']];
        $this->source->serve(['keys' => [$jwk]]);

        self::assertIsArray($this->verifier()->verify($this->key->sign($this->claims())));
        $this->assertRejected('bad_signature', $attacker->sign($this->claims(), ['kid' => $this->key->kid]));
    }

    public function testNonRsaKeysInJwksAreSkipped(): void
    {
        $this->source->serve(['keys' => [['kty' => 'EC', 'kid' => $this->key->kid, 'crv' => 'P-256', 'x' => 'a', 'y' => 'b']]]);

        $this->assertRejected('unknown_kid', $this->key->sign($this->claims()));
    }

    public function testWrongIssuerIsRejectedBeforeFetchingKeys(): void
    {
        $this->assertRejected('wrong_iss', $this->key->sign($this->claims(['iss' => 'https://evil.example'])));
        self::assertSame([], $this->source->requested);
    }

    public function testWrongAudience(): void
    {
        $this->assertRejected('wrong_aud', $this->key->sign($this->claims(['aud' => 'sigstore'])));
    }

    public function testAudienceArrayContainingExpectedIsAccepted(): void
    {
        self::assertIsArray($this->verifier()->verify($this->key->sign($this->claims(['aud' => ['other', self::AUD]]))));
    }

    public function testExpired(): void
    {
        $this->assertRejected('expired', $this->key->sign($this->claims(['exp' => self::NOW - 61])));
    }

    public function testExpiryWithinLeewayIsAccepted(): void
    {
        self::assertIsArray($this->verifier()->verify($this->key->sign($this->claims(['exp' => self::NOW - 30]))));
    }

    public function testNotBeforeInTheFuture(): void
    {
        $this->assertRejected('not_yet_valid', $this->key->sign($this->claims(['nbf' => self::NOW + 120])));
    }

    public function testIssuedInTheFutureIsRejected(): void
    {
        $this->assertRejected('not_yet_valid', $this->key->sign($this->claims(['iat' => self::NOW + 120])));
    }

    public function testNonIntegerIatIsRejected(): void
    {
        $this->assertRejected('not_yet_valid', $this->key->sign($this->claims(['iat' => 'yesterday'])));
    }

    public function testMissingExpIsRejected(): void
    {
        $claims = $this->claims();
        unset($claims['exp']);

        $this->assertRejected('missing_claim', $this->key->sign($claims));
    }

    /** @return iterable<string, array{string}> */
    public static function malformedTokens(): iterable
    {
        yield 'empty' => [''];
        yield 'two parts' => ['a.b'];
        yield 'four parts' => ['a.b.c.d'];
        yield 'bad base64' => ['!!!.e30.sig'];
        yield 'header not json' => [TestKey::b64url('nope') . '.e30.c2ln'];
        yield 'header is a list' => [TestKey::b64url('[1]') . '.e30.c2ln'];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('malformedTokens')]
    public function testMalformedTokens(string $token): void
    {
        $this->assertRejected('malformed', $token);
    }

    public function testUnknownIssuerCannotBeConfigured(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new Verifier('https://evil.example', self::AUD, $this->source);
    }
}
