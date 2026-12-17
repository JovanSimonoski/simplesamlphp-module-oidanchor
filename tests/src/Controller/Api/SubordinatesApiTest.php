<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidanchor\Controller\Api;

use PHPUnit\Framework\Attributes\CoversClass;
use SimpleSAML\Configuration;
use SimpleSAML\Module\oidanchor\Controller\Api\SubordinatesApi;
use SimpleSAML\Test\Module\oidanchor\TestCase;
use Symfony\Component\HttpFoundation\Request;

#[CoversClass(SubordinatesApi::class)]
final class SubordinatesApiTest extends TestCase
{
    private string $subordinateId;


    protected function setUp(): void
    {
        parent::setUp();

        $config = $this->preloadModuleConfig([
            'database_dsn'       => $this->useFileDatabase(),
            'api_admin_username' => 'gateway',
            'api_admin_password' => 's3cret',
        ]);

        $key  = $this->keys($config)->publicJwks()['keys'][0];
        $jwks = ['keys' => [$key, ['kid' => 'second'] + $key]];

        $response = $this->api()->create($this->request('POST', [
            'entity_id' => 'https://leaf.example.org',
            'jwks'      => $jwks,
        ]));
        $this->assertSame(201, $response->getStatusCode(), (string) $response->getContent());

        $this->subordinateId = (string) json_decode((string) $response->getContent(), true)['id'];
    }


    public function testDeletingAKeyRemovesIt(): void
    {
        $response = $this->api()->deleteJwk($this->request('DELETE'), $this->subordinateId, 'second');

        $this->assertSame(200, $response->getStatusCode());
        $kids = array_column((array) $this->decode($response->getContent())['keys'], 'kid');
        $this->assertNotContains('second', $kids);
        $this->assertCount(1, $kids);
    }


    public function testDeletingAnUnknownKeyIsNotFound(): void
    {
        $response = $this->api()->deleteJwk($this->request('DELETE'), $this->subordinateId, 'no-such-kid');

        $this->assertSame(404, $response->getStatusCode());
        $this->assertStringContainsString('no-such-kid', (string) $response->getContent());
    }


    private function api(): SubordinatesApi
    {
        return new SubordinatesApi(Configuration::loadFromArray([]));
    }


    /**
     * @return array<string,mixed>
     */
    private function decode(string|false $content): array
    {
        return (array) json_decode((string) $content, true);
    }


    /**
     * @param array<string,mixed> $body
     */
    private function request(string $method, array $body = []): Request
    {
        return Request::create('/api/v1/admin/subordinates', $method, server: [
            'PHP_AUTH_USER' => 'gateway',
            'PHP_AUTH_PW'   => 's3cret',
        ], content: (string) json_encode($body));
    }
}
