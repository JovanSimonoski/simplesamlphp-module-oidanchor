<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidanchor\Service;

use InvalidArgumentException;
use PDO;
use PHPUnit\Framework\Attributes\CoversClass;
use SimpleSAML\Module\oidanchor\Entity\TrustMarkType;
use SimpleSAML\Module\oidanchor\Repository\TrustMarkOwnerRepository;
use SimpleSAML\Module\oidanchor\Repository\TrustMarkTypeRepository;
use SimpleSAML\Module\oidanchor\Service\FederationKeyService;
use SimpleSAML\Module\oidanchor\Service\TrustMarkDelegationService;
use SimpleSAML\Test\Module\oidanchor\TestCase;

#[CoversClass(TrustMarkDelegationService::class)]
final class TrustMarkDelegationServiceTest extends TestCase
{
    private const string TYPE = 'https://owner.example.org/trust-marks/member';

    private const string OWNER = 'https://owner.example.org';


    private FederationKeyService $owner;

    private int $typeId;


    protected function setUp(): void
    {
        parent::setUp();

        $this->owner  = $this->foreignSigner(self::OWNER);
        $this->typeId = (new TrustMarkTypeRepository($this->pdo))->create(new TrustMarkType(
            trustMarkType:   self::TYPE,
            name:            'Member',
            description:     null,
            logoUri:         null,
            refUri:          null,
            defaultLifetime: null,
            extraClaims:     null,
            createdAt:       time(),
            updatedAt:       null,
        ));
    }


    public function testDelegationSignedByTheOwnerIsAccepted(): void
    {
        $this->registerOwner($this->owner->publicJwks());

        $claims = $this->service()->validate($this->delegation($this->owner), self::TYPE, self::ENTITY_ID);

        $this->assertSame(self::OWNER, $claims['iss']);
        $this->assertSame(self::ENTITY_ID, $claims['sub']);
    }


    public function testDelegationSignedWithAnotherKeyIsRejected(): void
    {
        $this->registerOwner($this->owner->publicJwks());
        $impostor = $this->foreignSigner(self::OWNER);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('does not verify');

        $this->service()->validate($this->delegation($impostor), self::TYPE, self::ENTITY_ID);
    }


    public function testDelegationWithoutARegisteredOwnerIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('no registered owner');

        $this->service()->validate($this->delegation($this->owner), self::TYPE, self::ENTITY_ID);
    }


    public function testDelegationIssuedByAnotherEntityIsRejected(): void
    {
        $this->registerOwner($this->owner->publicJwks());
        $other = $this->foreignSigner('https://other.example.org');

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('not by the type owner');

        $this->service()->validate(
            $this->delegation($other, ['iss' => 'https://other.example.org']),
            self::TYPE,
            self::ENTITY_ID,
        );
    }


    public function testDelegationForAnotherIssuerIsRejected(): void
    {
        $this->registerOwner($this->owner->publicJwks());

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('authorises issuer');

        $this->service()->validate(
            $this->delegation($this->owner, ['sub' => 'https://other.example.org']),
            self::TYPE,
            self::ENTITY_ID,
        );
    }


    private function service(): TrustMarkDelegationService
    {
        return new TrustMarkDelegationService($this->moduleConfig(), $this->pdo);
    }


    /**
     * An entity with its own key store (the test config key file is shared with this TA).
     */
    private function foreignSigner(string $entityId): FederationKeyService
    {
        $keys = new FederationKeyService($this->moduleConfig(['entity_id' => $entityId]), new PDO('sqlite::memory:'));
        $keys->keyManagement()->setAlgorithm('ES256');

        return $keys;
    }


    /**
     * @param array<mixed> $jwks
     */
    private function registerOwner(array $jwks): void
    {
        $owners  = new TrustMarkOwnerRepository($this->pdo);
        $ownerId = $owners->create(self::OWNER, $jwks, null);
        $owners->setOwnerOfType($this->typeId, $ownerId, null);
    }


    /**
     * @param array<string,mixed> $overrides
     */
    private function delegation(FederationKeyService $signer, array $overrides = []): string
    {
        return $signer->signTrustMarkDelegation($overrides + [
            'iss'             => self::OWNER,
            'sub'             => self::ENTITY_ID,
            'iat'             => time(),
            'exp'             => time() + 3600,
            'trust_mark_type' => self::TYPE,
        ]);
    }
}
