<?php

namespace QUITest\QUI\OAuth\Integration;

use QUI;
use QUI\Cron\Manager;
use QUI\OAuth\ClientConfiguration;
use QUI\OAuth\Clients\DynamicClientCleanup;
use QUI\OAuth\Clients\Handler;
use QUI\OAuth\Setup;
use QUI\Utils\Doctrine;
use QUITest\QUI\OAuth\Support\OAuthDatabaseTestCase;

final class DynamicClientCleanupTest extends OAuthDatabaseTestCase
{
    private array $previousSettings;

    protected function setUp(): void
    {
        parent::setUp();

        $Config = QUI::getPackage('quiqqer/oauth-server')->getConfig();
        $this->previousSettings = $Config->getSection('general');
        $Config->del('general', 'dynamic_client_retention_days');

        self::getConnection()->beginTransaction();
    }

    protected function tearDown(): void
    {
        self::getConnection()->rollBack();
        QUI::getPackage('quiqqer/oauth-server')->getConfig()->setSection('general', $this->previousSettings);

        parent::tearDown();
    }

    public function testCronIsConfiguredForAutomaticSetup(): void
    {
        $definitions = Manager::getCronsFromFile(dirname(__DIR__, 2) . '/cron.xml');
        $cleanups = array_values(array_filter(
            $definitions,
            static fn(array $definition): bool => $definition['exec'] === '\\' . DynamicClientCleanup::class . '::run'
        ));

        self::assertCount(1, $cleanups);
        self::assertTrue($cleanups[0]['required']);
        self::assertTrue($cleanups[0]['autocreate'][0]['active']);
        self::assertSame('30 0 * * *', $cleanups[0]['autocreate'][0]['interval']);
    }

    public function testCleanupDeletesOldUnusedClientsAndKeepsRecentClients(): void
    {
        $neverUsed = self::createDynamicClient(31);
        $expired = self::createDynamicClient(31, true);
        $recent = self::createDynamicClient(29);

        foreach (['access_token', 'refresh_token', 'authorization_code'] as $credential) {
            self::insertCredential($expired, $credential, time() - 60);
        }

        self::getConnection()->insert(Doctrine::quoteIdentifier(Setup::getTable('oauth_access_limits')), [
            'client_id' => $expired,
            'scope' => '/test'
        ]);

        DynamicClientCleanup::run();
        DynamicClientCleanup::run();

        foreach (Setup::getClientTables() as $table) {
            self::assertSame(0, self::countClientRows($table, $expired));
        }

        self::assertSame(0, self::countClientRows(Setup::getTable('oauth_clients'), $neverUsed));
        self::assertSame($recent, Handler::getOAuthClient($recent)['client_id']);

        QUI::getPackage('quiqqer/oauth-server')->getConfig()->setValue('general', 'dynamic_client_retention_days', 14);
        DynamicClientCleanup::run();

        self::assertSame(0, self::countClientRows(Setup::getTable('oauth_clients'), $recent));
    }

    public function testCleanupKeepsClientsWithValidCredentials(): void
    {
        $preserved = [];

        foreach (['access_token', 'refresh_token', 'authorization_code'] as $credential) {
            $clientId = self::createDynamicClient(31, true);
            self::insertCredential($clientId, $credential, time() + 3600);
            $preserved[] = $clientId;
        }

        $revoked = self::createDynamicClient(31, true);
        self::insertCredential($revoked, 'refresh_token', time() + 3600, date('Y-m-d H:i:s'));

        DynamicClientCleanup::run();

        foreach ($preserved as $clientId) {
            self::assertSame($clientId, Handler::getOAuthClient($clientId)['client_id']);
        }

        self::assertSame(0, self::countClientRows(Setup::getTable('oauth_clients'), $revoked));
    }

    public function testCleanupKeepsManualClientsAndPermanentApiTokens(): void
    {
        $manualPublicClient = Handler::createAuthorizationClient(
            QUI::getUsers()->getSystemUser(),
            [],
            self::TEST_PREFIX . 'manual-pkce',
            ['https://example.test/callback'],
            ['https://example.test/api'],
            true
        );
        $preserved = [$manualPublicClient, self::createClient(), self::createClient([], true)];

        foreach ($preserved as $clientId) {
            self::setClientAge($clientId, 31);
        }

        DynamicClientCleanup::run();

        foreach ($preserved as $clientId) {
            self::assertSame($clientId, Handler::getOAuthClient($clientId)['client_id']);
        }
    }

    private static function createDynamicClient(int $ageInDays, bool $bound = false): string
    {
        $clientId = Handler::createDynamicAuthorizationClient(
            QUI::getUsers()->getSystemUser(),
            [],
            self::TEST_PREFIX . 'dynamic',
            ['https://example.test/callback'],
            ['authorization_code', 'refresh_token']
        );
        self::setClientAge($clientId, $ageInDays);

        if ($bound) {
            $resource = 'https://example.test/api';
            self::assertTrue(Handler::bindDynamicAuthorizationClientResource($clientId, $resource, $resource));
            self::assertTrue(ClientConfiguration::isDynamicRegistration(
                Handler::getOAuthClient($clientId)['allowed_resources']
            ));
        }

        return $clientId;
    }

    private static function setClientAge(string $clientId, int $ageInDays): void
    {
        self::getConnection()->update(
            Doctrine::quoteIdentifier(Setup::getTable('oauth_clients')),
            ['c_date' => time() - $ageInDays * 86400],
            ['client_id' => $clientId]
        );
    }

    private static function insertCredential(
        string $clientId,
        string $credential,
        int $expires,
        ?string $revokedAt = null
    ): void {
        $row = [
            $credential => bin2hex(random_bytes(20)),
            'client_id' => $clientId,
            'expires' => date('Y-m-d H:i:s', $expires)
        ];

        if ($revokedAt !== null) {
            $row['revoked_at'] = $revokedAt;
        }

        self::getConnection()->insert(Doctrine::quoteIdentifier(Setup::getTable('oauth_' . $credential . 's')), $row);
    }

    private static function countClientRows(string $table, string $clientId): int
    {
        return (int)self::getConnection()->createQueryBuilder()
            ->select('COUNT(*)')
            ->from(Doctrine::quoteIdentifier($table))
            ->where('client_id = :clientId')
            ->setParameter('clientId', $clientId)
            ->executeQuery()
            ->fetchOne();
    }
}
