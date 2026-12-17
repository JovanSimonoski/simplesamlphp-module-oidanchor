<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidanchor\Service;

use Closure;
use PDO;
use SimpleSAML\Configuration;
use SimpleSAML\Module\oidanchor\Exception\ResolveException;
use SimpleSAML\Module\oidanchor\Repository\IssuedTrustMarkRepository;
use SimpleSAML\Module\oidanchor\Repository\TrustMarkSubjectRepository;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\EntityTypesEnum;
use SimpleSAML\OpenID\Exceptions\MetadataPolicyException;
use SimpleSAML\OpenID\Exceptions\TrustChainException;
use SimpleSAML\OpenID\Federation;
use SimpleSAML\OpenID\Federation\TrustChain;
use Throwable;

/**
 * Resolves a trust chain from a subject entity up to this Trust Anchor, or, when this entity is
 * an Intermediate, up to one of the external Trust Anchors configured in `trust_anchors`, and
 * produces the policy-applied metadata, the verified chain, and validated Trust Marks.
 *
 * The heavy lifting (discovery via authority_hints, HTTP fetching of entity configurations and
 * subordinate statements, signature verification, cycle/depth limits, metadata policy merge +
 * application) is delegated to simplesamlphp/openid's TrustChainResolver / TrustChain. This
 * service adds: the accepted-anchor check, verification of the anchor against the keys known for
 * it out of band, and persistence-aware Trust Mark validation via {@see TrustMarkStatusService}.
 */
class FederationResolver
{
    /**
     * @param \Closure|null $httpHandler The underlying HTTP handler for outbound fetches (tests).
     */
    public function __construct(
        private readonly Configuration $moduleConfig,
        private readonly FederationKeyService $keys,
        private readonly TrustMarkStatusService $trustMarkStatus,
        private readonly ?Closure $httpHandler = null,
    ) {
    }


    /**
     * The resolver as the module uses it: Trust Marks issued by this Trust Anchor are
     * status-checked against the module database.
     */
    public static function forModule(Configuration $moduleConfig, FederationKeyService $keys, PDO $pdo): self
    {
        $trustMarkStatus = new TrustMarkStatusService(
            new IssuedTrustMarkRepository($pdo),
            new TrustMarkSubjectRepository($pdo),
        );

        return new self($moduleConfig, $keys, $trustMarkStatus);
    }


    /**
     * @throws \SimpleSAML\Module\oidanchor\Exception\ResolveException
     */
    public function resolve(string $sub, string $trustAnchor, ?string $entityType = null): ResolveResult
    {
        // 1. Chains resolve to this entity itself, or to an external Trust Anchor configured with
        //    its keys (the federations this entity is an Intermediate in).
        $anchorJwks = $this->trustAnchorJwks($trustAnchor);
        if ($anchorJwks === null) {
            throw ResolveException::invalidTrustAnchor(sprintf(
                "This entity does not resolve trust chains to '%s'.",
                $trustAnchor,
            ));
        }

        // Per-call cache so repeated fetches of the same entity configuration are deduped.
        $federation = $this->buildFederation(new InMemoryCache());

        // 2. Pre-fetch the subject's entity configuration so we can return a precise 'not_found'
        //    when it is unreachable (distinct from chain/signature failures below).
        try {
            $federation->entityStatementFetcher()->fromCacheOrWellKnownEndpoint($sub);
        } catch (Throwable $e) {
            throw ResolveException::notFound(sprintf(
                "Could not fetch the entity configuration for '%s': %s",
                $sub,
                $e->getMessage(),
            ));
        }

        // 3. Discover + verify the chain to this TA (signatures, depth and cycles handled by the library).
        try {
            $bag = $federation->trustChainResolver()->for($sub, [$trustAnchor]);
        } catch (TrustChainException $e) {
            throw ResolveException::invalidTrustChain(sprintf(
                "Could not build a valid trust chain from '%s' to '%s': %s",
                $sub,
                $trustAnchor,
                $e->getMessage(),
            ), $e);
        }

        try {
            $chain = $bag->getShortestByTrustAnchorPriority($trustAnchor);
        } catch (Throwable $e) {
            throw ResolveException::invalidTrustChain('Error selecting trust chain: ' . $e->getMessage(), $e);
        }

        if ($chain === null) {
            throw ResolveException::invalidTrustChain(sprintf(
                "No trust chain from '%s' reaches trust anchor '%s'.",
                $sub,
                $trustAnchor,
            ));
        }

        // 4. The resolved anchor must have signed its entity configuration with the keys known for
        //    it out of band, not merely with the keys it publishes (don't trust a spoofed anchor).
        try {
            $chain->getResolvedTrustAnchor()->verifyWithKeySet($anchorJwks);
        } catch (Throwable $e) {
            throw ResolveException::invalidTrustChain(sprintf(
                "The resolved trust anchor '%s' is not signed with its known federation keys.",
                $trustAnchor,
            ), $e);
        }

        // 5. Metadata — already policy-merged + applied by the library.
        $metadata = $this->resolveMetadata($chain, $entityType);

        // 6. Trust Marks embedded in the leaf's entity configuration.
        $warnings   = [];
        $trustMarks = $this->validateTrustMarks($federation, $chain, $sub, $warnings);

        try {
            $expiration = $chain->getResolvedExpirationTime();
            $tokens     = $chain->jsonSerialize();
        } catch (Throwable $e) {
            throw ResolveException::invalidTrustChain('Trust chain is not usable: ' . $e->getMessage(), $e);
        }

        return new ResolveResult($sub, $chain, $tokens, $metadata, $trustMarks, $warnings, $expiration);
    }


    /**
     * Build the signed Resolve Response JWT (typ: resolve-response+jwt) from a resolution result.
     * Shared by the public endpoint and the admin tester so the output is identical.
     *
     * @throws \SimpleSAML\Module\oidanchor\Exception\ResolveException when the resolved chain has already expired (would yield exp <= iat).
     */
    public function buildSignedResponse(ResolveResult $result): string
    {
        $now = time();
        $exp = min($now + $this->config()['response_lifetime'], $result->expiration);

        if ($exp <= $now) {
            throw ResolveException::invalidTrustChain(sprintf(
                "The trust chain for '%s' has expired.",
                $result->sub,
            ));
        }

        $payload = [
            ClaimsEnum::Iss->value        => $this->keys->entityId(),
            ClaimsEnum::Sub->value        => $result->sub,
            ClaimsEnum::Iat->value        => $now,
            ClaimsEnum::Exp->value        => $exp,
            ClaimsEnum::Metadata->value   => $result->metadata,
            ClaimsEnum::TrustChain->value => $result->trustChainTokens,
        ];

        if ($result->trustMarks !== []) {
            $payload[ClaimsEnum::TrustMarks->value] = $result->trustMarks;
        }

        return $this->keys->signResolveResponse($payload);
    }


    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    private function buildFederation(InMemoryCache $cache): Federation
    {
        $client = FederationHttpClient::create(
            $this->moduleConfig,
            'oidanchor-resolve/1.0 (+' . $this->keys->entityId() . ')',
            $this->httpHandler,
        );

        return new Federation(
            supportedAlgorithms: $this->keys->verificationAlgorithms(),
            maxTrustChainDepth: $this->config()['max_chain_depth'],
            cache: $cache,
            client: $client,
        );
    }


    /**
     * The keys an accepted Trust Anchor must sign its entity configuration with: this entity's own
     * keys, or the JWKS configured in `trust_anchors` for an external one. null when the anchor
     * is not accepted (or is configured without keys).
     *
     * @return array<mixed>|null
     */
    private function trustAnchorJwks(string $trustAnchor): ?array
    {
        if ($trustAnchor === $this->keys->entityId()) {
            return $this->keys->publicJwks();
        }

        $jwks = $this->moduleConfig->getOptionalArray('trust_anchors', [])[$trustAnchor] ?? null;

        return is_array($jwks) && is_array($jwks['keys'] ?? null) && $jwks['keys'] !== [] ? $jwks : null;
    }


    /**
     * @return array<string,array<string,mixed>>
     * @throws \SimpleSAML\Module\oidanchor\Exception\ResolveException
     */
    private function resolveMetadata(TrustChain $chain, ?string $entityType): array
    {
        if ($entityType !== null && $entityType !== '') {
            $typeEnum = EntityTypesEnum::tryFrom($entityType);
            if ($typeEnum === null) {
                throw ResolveException::invalidRequest(sprintf("Unknown entity type '%s'.", $entityType));
            }
            $types = [$typeEnum];
        } else {
            $types = EntityTypesEnum::cases();
        }

        $metadata = [];

        foreach ($types as $typeEnum) {
            try {
                $resolved = $chain->getResolvedMetadata($typeEnum);
            } catch (MetadataPolicyException $e) {
                throw ResolveException::invalidTrustChain(sprintf(
                    "Metadata policy could not be applied for '%s': %s",
                    $typeEnum->value,
                    $e->getMessage(),
                ), $e);
            } catch (Throwable $e) {
                throw ResolveException::invalidTrustChain(sprintf(
                    "Could not resolve metadata for '%s': %s",
                    $typeEnum->value,
                    $e->getMessage(),
                ), $e);
            }

            if (is_array($resolved)) {
                $metadata[$typeEnum->value] = $resolved;
            }
        }

        if (($entityType !== null && $entityType !== '') && $metadata === []) {
            throw ResolveException::unsupportedParameter(sprintf(
                "The resolved entity declares no '%s' metadata.",
                $entityType,
            ));
        }

        return $metadata;
    }


    /**
     * @param list<string> $warnings
     * @return list<array{trust_mark_type:string,trust_mark:string}>
     */
    private function validateTrustMarks(Federation $federation, TrustChain $chain, string $sub, array &$warnings): array
    {
        try {
            $bag = $chain->getResolvedLeaf()->getTrustMarks();
        } catch (Throwable $e) {
            $warnings[] = 'Could not read trust_marks from the leaf entity configuration: ' . $e->getMessage();
            return [];
        }

        if ($bag === null) {
            return [];
        }

        // Map issuer => JWKS for every entity configuration in the chain (self-signed: own keys).
        $chainKeysByIssuer = [];
        foreach ($chain->getEntities() as $entity) {
            try {
                if ($entity->isConfiguration()) {
                    $chainKeysByIssuer[$entity->getIssuer()] = $entity->getJwks()->getValue();
                }
            } catch (Throwable) {
                // Ignore entities we cannot introspect.
            }
        }

        $result = [];

        foreach ($bag->getAll() as $claim) {
            $type = $claim->getTrustMarkType();
            $jwt  = $claim->getTrustMark();

            try {
                $mark    = $federation->trustMarkFactory()->fromToken($jwt);
                $iss     = $mark->getIssuer();
                $markSub = $mark->getSubject();
            } catch (Throwable $e) {
                // Covers malformed marks and ones rejected on iat/exp (e.g. expired).
                $warnings[] = sprintf("Dropped Trust Mark '%s': could not parse/validate (%s).", $type, $e->getMessage());
                continue;
            }

            if ($markSub !== $sub) {
                $warnings[] = sprintf(
                    "Dropped Trust Mark '%s': subject '%s' does not match the resolved entity.",
                    $type,
                    $markSub,
                );
                continue;
            }

            // Verify the signature against the right keys.
            if ($iss === $this->keys->entityId()) {
                $verifyJwks = $this->keys->publicJwks();
            } elseif (isset($chainKeysByIssuer[$iss])) {
                $verifyJwks = $chainKeysByIssuer[$iss];
            } else {
                $warnings[] = sprintf(
                    "Skipped Trust Mark '%s': issuer '%s' is neither this TA nor present in the trust chain.",
                    $type,
                    $iss,
                );
                continue;
            }

            try {
                $mark->verifyWithKeySet($verifyJwks);
            } catch (Throwable $e) {
                $warnings[] = sprintf(
                    "Dropped Trust Mark '%s': signature verification failed (%s).",
                    $type,
                    $e->getMessage(),
                );
                continue;
            }

            // Revocation / status.
            if ($iss === $this->keys->entityId()) {
                // Marks issued by us: authoritative in-process status check (step 8).
                $status = $this->trustMarkStatus->getStatus($type, $markSub, $jwt);
                if ($status['active'] !== true) {
                    $warnings[] = sprintf("Dropped Trust Mark '%s': status is '%s'.", $type, $status['status']);
                    continue;
                }
            } else {
                // TODO(step 9+): HTTP-call the foreign issuer's trust_mark_status endpoint. Out of scope
                // for this step — accepted here on signature + (already validated) iat/exp only.
                $warnings[] = sprintf(
                    "Trust Mark '%s' issued by '%s' accepted on signature+expiry only (foreign status check not implemented).",
                    $type,
                    $iss,
                );
            }

            $result[] = ['trust_mark_type' => $type, 'trust_mark' => $jwt];
        }

        return $result;
    }


    /**
     * Resolver tuning. The HTTP settings in the same `resolve` block are read by
     * {@see FederationHttpClient}.
     *
     * @return array{max_chain_depth:int, response_lifetime:int}
     */
    private function config(): array
    {
        $r = $this->moduleConfig->getOptionalArray('resolve', []);

        return [
            'max_chain_depth'   => (int) ($r['max_chain_depth'] ?? 6),
            'response_lifetime' => (int) ($r['response_lifetime'] ?? 600),
        ];
    }
}
