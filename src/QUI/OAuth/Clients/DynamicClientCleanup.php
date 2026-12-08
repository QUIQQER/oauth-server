<?php

namespace QUI\OAuth\Clients;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Doctrine\DBAL\Query\QueryBuilder;
use QUI;
use QUI\OAuth\ClientConfiguration;
use QUI\OAuth\Setup;
use QUI\Utils\Doctrine;

final class DynamicClientCleanup
{
    private const DEFAULT_RETENTION_DAYS = 30;
    private const BATCH_SIZE = 200;

    public static function run(): void
    {
        $Config = QUI::getPackage('quiqqer/oauth-server')->getConfig();
        $configuredDays = $Config?->getValue('general', 'dynamic_client_retention_days');
        $days = is_numeric($configuredDays) && (int)$configuredDays > 0
            ? (int)$configuredDays
            : self::DEFAULT_RETENTION_DAYS;
        $now = time();

        if ($days > intdiv($now, 86400)) {
            return;
        }

        $cutoff = $now - $days * 86400;
        $expiration = date('Y-m-d H:i:s', $now);
        $Connection = QUI::getDataBaseConnection();
        $lastClientId = '';

        do {
            $clients = self::unusedClients($Connection, $cutoff, $expiration)
                ->andWhere('client.client_id > :lastClientId')
                ->setParameter('lastClientId', $lastClientId)
                ->orderBy('client.client_id')
                ->setMaxResults(self::BATCH_SIZE)
                ->executeQuery()
                ->fetchAllAssociative();

            foreach ($clients as $client) {
                $lastClientId = (string)$client['client_id'];

                if (!ClientConfiguration::isDynamicRegistration($client['allowed_resources'])) {
                    continue;
                }

                $Connection->transactional(static function (Connection $Connection) use (
                    $lastClientId,
                    $cutoff,
                    $expiration
                ): void {
                    if (!ClientLock::acquire($Connection, $lastClientId)) {
                        return;
                    }

                    $configuration = self::unusedClients($Connection, $cutoff, $expiration)
                        ->select('client.allowed_resources')
                        ->andWhere('client.client_id = :clientId')
                        ->setParameter('clientId', $lastClientId)
                        ->executeQuery()
                        ->fetchOne();

                    if (ClientConfiguration::isDynamicRegistration($configuration)) {
                        Handler::removeOAuthClient($lastClientId);
                    }
                });
            }
        } while (count($clients) === self::BATCH_SIZE);
    }

    private static function unusedClients(Connection $Connection, int $cutoff, string $expiration): QueryBuilder
    {
        $Clients = $Connection->createQueryBuilder()
            ->select('client.client_id', 'client.allowed_resources')
            ->from(Doctrine::quoteIdentifier(Setup::getTable('oauth_clients')), 'client')
            ->where('client.c_date < :cutoff')
            ->andWhere('client.token_endpoint_auth_method = :publicAuthMethod')
            ->andWhere('client.client_secret_is_token = :permanentToken')
            ->andWhere('client.allowed_resources IS NOT NULL')
            ->setParameter('cutoff', $cutoff)
            ->setParameter('publicAuthMethod', 'none')
            ->setParameter('permanentToken', false, ParameterType::BOOLEAN)
            ->setParameter('expiration', $expiration);

        foreach (['oauth_access_tokens', 'oauth_refresh_tokens', 'oauth_authorization_codes'] as $table) {
            $Credentials = $Connection->createQueryBuilder()
                ->select('1')
                ->from(Doctrine::quoteIdentifier(Setup::getTable($table)), 'credential')
                ->where('credential.client_id = client.client_id')
                ->andWhere('credential.expires >= :expiration');

            if ($table === 'oauth_refresh_tokens') {
                $Credentials->andWhere('credential.revoked_at IS NULL');
            }

            $Clients->andWhere('NOT EXISTS (' . $Credentials->getSQL() . ')');
        }

        return $Clients;
    }
}
