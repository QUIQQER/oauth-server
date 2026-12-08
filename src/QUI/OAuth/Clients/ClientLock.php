<?php

namespace QUI\OAuth\Clients;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use QUI\OAuth\Setup;
use QUI\Utils\Doctrine;

final class ClientLock
{
    /** Acquire the client write lock for the lifetime of the caller's transaction. */
    public static function acquire(Connection $Connection, string $clientId): bool
    {
        if (!$Connection->isTransactionActive()) {
            throw new \LogicException('Locking an OAuth client requires an active transaction.');
        }

        $table = Doctrine::quoteIdentifier(Setup::getTable('oauth_clients'));
        $isSqlite = $Connection->getDatabasePlatform() instanceof SQLitePlatform;

        if ($isSqlite) {
            // SQLite requires a write before reading to acquire its writer lock.
            $Connection->createQueryBuilder()
                ->update($table)
                ->set('client_id', 'client_id')
                ->where('client_id = :clientId')
                ->setParameter('clientId', $clientId)
                ->executeStatement();
        }

        $Client = $Connection->createQueryBuilder()
            ->select('client_id')
            ->from($table)
            ->where('client_id = :clientId')
            ->setParameter('clientId', $clientId);

        if (!$isSqlite) {
            $Client->forUpdate();
        }

        return $Client->executeQuery()->fetchOne() === $clientId;
    }
}
