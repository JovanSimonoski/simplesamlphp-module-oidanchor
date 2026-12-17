<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidanchor\Service;

use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use PDO;
use PHPUnit\Framework\Attributes\CoversClass;
use Psr\Http\Message\RequestInterface;
use SimpleSAML\Module\oidanchor\Exception\ResolveException;
use SimpleSAML\Module\oidanchor\Repository\IssuedTrustMarkRepository;
use SimpleSAML\Module\oidanchor\Service\EntityConfigurationService;
use SimpleSAML\Module\oidanchor\Service\FederationKeyService;
use SimpleSAML\Module\oidanchor\Service\FederationResolver;
use SimpleSAML\Module\oidanchor\Service\TrustMarkStatusService;
use SimpleSAML\Test\Module\oidanchor\TestCase;

/**
 * This entity as an Intermediate: a leaf registered below it resolves, through it, to the Trust
 * Anchor of the superior federation. Every statement is served by a stub HTTP handler.
 */
#[CoversClass(FederationResolver::class)]
final class FederationResolverTest extends TestCase
{
    private const string LEAF = 'https://leaf.example.org';

    private const string SUPERIOR = 'https://superior.example.org';


    private FederationKeyService $leaf;

    private FederationKeyService $superior;

    /** @var array<string,string> Statement JWTs by URL. */
    private array $statements = [];


    protected function setUp(): void
    {
        parent::setUp();

        $this->leaf     = $this->foreignSigner(self::LEAF);
        $this->superior = $this->foreignSigner(self::SUPERIOR);
    }


    public function testResolvesThroughThisEntityToAConfiguredTrustAnchor(): void
    {
        $result = $this->resolver($this->superior->publicJwks())->resolve(self::LEAF, self::SUPERIOR);

        // Leaf configuration, this entity's statement about the leaf, the superior's statement
        // about this entity, and the superior's configuration.
        $issuers = self::issuers($result->trustChainTokens);
        $this->assertSame([self::LEAF, self::ENTITY_ID, self::SUPERIOR, self::SUPERIOR], $issuers);
        $this->assertSame(['federation_entity' => ['organization_name' => 'Leaf']], $result->metadata);
    }


    public function testStillResolvesToItself(): void
    {
        $result = $this->resolver($this->superior->publicJwks())->resolve(self::LEAF, self::ENTITY_ID);

        $this->assertSame([self::LEAF, self::ENTITY_ID, self::ENTITY_ID], self::issuers($result->trustChainTokens));
    }


    public function testRejectsATrustAnchorNotSignedWithItsConfiguredKeys(): void
    {
        $this->assertSame('invalid_trust_chain', $this->resolveError($this->leaf->publicJwks(), self::SUPERIOR));
    }


    public function testRejectsTrustAnchorsThatAreNotConfigured(): void
    {
        $superiorJwks = $this->superior->publicJwks();

        $this->assertSame('invalid_trust_anchor', $this->resolveError($superiorJwks, 'https://other.example.org'));
        $this->assertSame('invalid_trust_anchor', $this->resolveError(['keys' => []], self::SUPERIOR));
    }


    /**
     * @param list<string> $tokens
     * @return list<mixed>
     */
    private static function issuers(array $tokens): array
    {
        return array_map(static fn(string $jwt): mixed => self::decodeJwt($jwt)['payload']['iss'], $tokens);
    }


    /**
     * @param array<mixed> $superiorJwks The superior Trust Anchor's keys as configured here.
     */
    private function resolveError(array $superiorJwks, string $trustAnchor): string
    {
        try {
            $this->resolver($superiorJwks)->resolve(self::LEAF, $trustAnchor);
        } catch (ResolveException $e) {
            return $e->errorCode;
        }

        $this->fail('The trust chain resolved.');
    }


    /**
     * A resolver for this entity, configured as an Intermediate below the superior, with the
     * federation's statements published.
     *
     * @param array<mixed> $superiorJwks The superior Trust Anchor's keys as configured here.
     */
    private function resolver(array $superiorJwks): FederationResolver
    {
        $config = $this->moduleConfig([
            'authority_hints' => [self::SUPERIOR],
            'trust_anchors'   => [self::SUPERIOR => $superiorJwks],
            // The stub hosts need no DNS lookup.
            'resolve'         => ['allow_private_networks' => true],
        ]);
        $keys = $this->keys($config);

        $this->publish(self::LEAF . '/.well-known/openid-federation', $this->leaf, self::LEAF, self::LEAF, [
            'jwks'            => $this->leaf->publicJwks(),
            'authority_hints' => [self::ENTITY_ID],
            'metadata'        => ['federation_entity' => ['organization_name' => 'Leaf']],
        ]);

        // This entity's real Entity Configuration, which publishes the configured authority_hints.
        $this->statements[self::ENTITY_ID . '/.well-known/openid-federation'] = $keys->signEntityStatement(
            (new EntityConfigurationService($keys))->buildClaims($config, $this->pdo),
        );
        $this->publish(self::ENTITY_ID . '/federation/fetch?sub=' . self::LEAF, $keys, self::ENTITY_ID, self::LEAF, [
            'jwks' => $this->leaf->publicJwks(),
        ]);

        $superior = self::SUPERIOR;
        $this->publish($superior . '/.well-known/openid-federation', $this->superior, $superior, $superior, [
            'jwks'     => $this->superior->publicJwks(),
            'metadata' => ['federation_entity' => ['federation_fetch_endpoint' => $superior . '/fetch']],
        ]);
        $this->publish($superior . '/fetch?sub=' . self::ENTITY_ID, $this->superior, $superior, self::ENTITY_ID, [
            'jwks' => $keys->publicJwks(),
        ]);

        $handler = function (RequestInterface $request): PromiseInterface {
            $uri = $request->getUri();
            parse_str($uri->getQuery(), $query);
            $url = $uri->getScheme() . '://' . $uri->getHost() . $uri->getPath()
                . (is_string($query['sub'] ?? null) ? '?sub=' . $query['sub'] : '');

            return Create::promiseFor(isset($this->statements[$url])
                ? new Response(200, ['Content-Type' => 'application/entity-statement+jwt'], $this->statements[$url])
                : new Response(404));
        };

        return new FederationResolver(
            $config,
            $keys,
            new TrustMarkStatusService(new IssuedTrustMarkRepository($this->pdo)),
            $handler,
        );
    }


    /**
     * @param array<non-empty-string,mixed> $claims
     */
    private function publish(string $url, FederationKeyService $signer, string $iss, string $sub, array $claims): void
    {
        $now = time();

        $this->statements[$url] = $signer->signEntityStatement(
            ['iss' => $iss, 'sub' => $sub, 'iat' => $now, 'exp' => $now + 3600] + $claims,
        );
    }


    /**
     * Another entity of the federation, with its own key.
     */
    private function foreignSigner(string $entityId): FederationKeyService
    {
        $keys = new FederationKeyService($this->moduleConfig(['entity_id' => $entityId]), new PDO('sqlite::memory:'));
        $keys->keyManagement()->setAlgorithm('ES256');

        return $keys;
    }
}
