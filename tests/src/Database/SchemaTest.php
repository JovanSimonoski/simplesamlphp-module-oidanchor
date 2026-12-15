<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidanchor\Database;

use PDOException;
use PHPUnit\Framework\Attributes\CoversClass;
use RuntimeException;
use SimpleSAML\Module\oidanchor\Database\Schema;
use SimpleSAML\Module\oidanchor\Repository\SubordinateRepository;
use SimpleSAML\Test\Module\oidanchor\TestCase;

#[CoversClass(Schema::class)]
#[CoversClass(SubordinateRepository::class)]
final class SchemaTest extends TestCase
{
    public function testAddsOnlyTheMissingColumns(): void
    {
        $this->pdo->exec('CREATE TABLE t (a TEXT)');

        Schema::addMissingColumns($this->pdo, 't', ['a' => 'TEXT', 'b' => 'INTEGER NOT NULL DEFAULT 0']);
        Schema::addMissingColumns($this->pdo, 't', ['a' => 'TEXT', 'b' => 'INTEGER NOT NULL DEFAULT 0']);

        $this->assertSame(['a', 'b'], Schema::columns($this->pdo, 't'));
    }


    public function testFailuresAreNotSwallowed(): void
    {
        $this->expectException(PDOException::class);

        Schema::addMissingColumns($this->pdo, 'missing_table', ['a' => 'TEXT']);
    }


    public function testAFailedMigrationIsRolledBack(): void
    {
        $this->pdo->exec('CREATE TABLE t (a TEXT)');

        try {
            Schema::atomically($this->pdo, function (): void {
                $this->pdo->exec("INSERT INTO t (a) VALUES ('x')");
                $this->pdo->exec('DROP TABLE t');
                throw new RuntimeException('interrupted');
            });
            $this->fail('The failure was swallowed.');
        } catch (RuntimeException $e) {
            $this->assertSame('interrupted', $e->getMessage());
        }

        $this->assertFalse($this->pdo->inTransaction());
        $this->assertSame(0, (int) $this->pdo->query('SELECT COUNT(*) FROM t')->fetchColumn());
    }


    public function testAMigrationJoinsAnOpenTransaction(): void
    {
        $this->pdo->exec('CREATE TABLE t (a TEXT)');
        $this->pdo->beginTransaction();

        Schema::atomically($this->pdo, function (): void {
            $this->pdo->exec("INSERT INTO t (a) VALUES ('x')");
        });

        $this->assertTrue($this->pdo->inTransaction());
        $this->pdo->rollBack();
        $this->assertSame(0, (int) $this->pdo->query('SELECT COUNT(*) FROM t')->fetchColumn());
    }


    public function testLegacySubordinatesTableIsMigratedKeepingEveryRow(): void
    {
        $this->createLegacySubordinates();

        $repo = new SubordinateRepository($this->pdo);

        $this->assertContains('id', Schema::columns($this->pdo, 'oidanchor_subordinates'));
        $this->assertSame(
            ['https://a.example.org', 'https://b.example.org'],
            array_map(static fn($s): string => $s->entityId, $repo->findAll()),
        );
        $this->assertSame(1, $repo->findByEntityId('https://a.example.org')?->id);
    }


    public function testAFailedSubordinatesMigrationLeavesTheTableInPlace(): void
    {
        $this->createLegacySubordinates();
        // A leftover table makes the rebuild fail part-way.
        $this->pdo->exec('CREATE TABLE oidanchor_subordinates_new (x TEXT)');

        try {
            new SubordinateRepository($this->pdo);
            $this->fail('The failed migration was swallowed.');
        } catch (PDOException) {
        }

        $this->assertNotContains('id', Schema::columns($this->pdo, 'oidanchor_subordinates'));
        $this->assertSame(2, (int) $this->pdo->query('SELECT COUNT(*) FROM oidanchor_subordinates')->fetchColumn());
    }


    private function createLegacySubordinates(): void
    {
        $this->pdo->exec(
            'CREATE TABLE oidanchor_subordinates (
                entity_id     TEXT    NOT NULL PRIMARY KEY,
                entity_type   TEXT,
                registered_at INTEGER NOT NULL
            )',
        );
        $this->pdo->exec(
            "INSERT INTO oidanchor_subordinates (entity_id, entity_type, registered_at) VALUES
                ('https://b.example.org', 'openid_relying_party', 200),
                ('https://a.example.org', 'openid_provider', 100)",
        );
    }
}
