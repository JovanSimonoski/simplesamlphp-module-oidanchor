<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidanchor\Database;

use PDO;
use Throwable;

/**
 * Helpers for the repositories' schema setup (SQLite).
 *
 * Columns are added after checking they are missing, never by running ALTER TABLE and treating
 * any failure as "already exists", so real errors (permissions, disk full) surface. Migrations
 * that rebuild a table run in a transaction, so an interruption cannot lose the table.
 */
final class Schema
{
    /**
     * The column names of a table; empty when the table does not exist.
     *
     * @return list<string>
     */
    public static function columns(PDO $pdo, string $table): array
    {
        $rows = $pdo->query('PRAGMA table_info(' . $table . ')')->fetchAll(PDO::FETCH_ASSOC);

        return array_values(array_map(
            static fn(array $row): string => (string) $row['name'],
            $rows,
        ));
    }


    /**
     * Add every listed column the table does not have yet, in order.
     *
     * @param array<string,string> $definitions Column name => type and constraints.
     */
    public static function addMissingColumns(PDO $pdo, string $table, array $definitions): void
    {
        $existing = self::columns($pdo, $table);

        foreach ($definitions as $name => $definition) {
            if (!in_array($name, $existing, true)) {
                $pdo->exec(sprintf('ALTER TABLE %s ADD COLUMN %s %s', $table, $name, $definition));
            }
        }
    }


    /**
     * Run a multi-statement migration atomically. Inside an open transaction it joins that one.
     *
     * @param callable(): void $migration
     */
    public static function atomically(PDO $pdo, callable $migration): void
    {
        if ($pdo->inTransaction()) {
            $migration();

            return;
        }

        $pdo->beginTransaction();

        try {
            $migration();
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();

            throw $e;
        }
    }
}
