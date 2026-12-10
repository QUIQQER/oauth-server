<?php

namespace QUITest\QUI\OAuth\Integration;

use GuzzleHttp\Psr7\ServerRequest;
use OAuth2;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Message\ResponseInterface;
use QUI;
use QUI\Events\Http\OutputParseEndEvent;
use QUI\OAuth\Clients\Handler;
use QUI\OAuth\Consent\Context;
use QUI\OAuth\Consent\Presentation;
use QUI\OAuth\Metadata;
use QUI\OAuth\Middleware\ResourceController;
use QUI\OAuth\RestProvider;
use QUI\OAuth\Server;
use QUI\OAuth\Setup;
use QUI\Permissions\Permission;
use QUI\Projects\Project;
use QUI\Projects\Site;
use QUI\REST\Server as RestServer;
use QUI\Security\CsrfToken;
use QUI\Smarty\Collector;
use QUI\Users\Auth\Handler as AuthHandler;
use QUITest\QUI\OAuth\Support\OAuthDatabaseTestCase;

class AuthorizationFlowTest extends OAuthDatabaseTestCase
{
    private const REDIRECT_URI = 'https://chat.openai.com/aip/oauth/callback';
    private const TEST_BASE_HOST = 'https://oauth.example.test';

    protected function setUp(): void
    {
        parent::setUp();

        $RestServer = new RestServer([
            'basePath' => '/api',
            'baseHost' => self::TEST_BASE_HOST
        ]);
        (new RestProvider())->register($RestServer);

        $ServerProperty = new \ReflectionProperty(RestServer::class, 'currentInstance');
        $ServerProperty->setValue(null, $RestServer);
    }

    public function testAuthorizationCodePkceRefreshResourceAndRevocationFlow(): void
    {
        $resource = Metadata::resource(RestServer::getCurrentInstance());
        $clientId = $this->createAuthorizationClient($resource);
        $clientSecret = 'pkce-fixture+%20:ampersand&';
        $verifier = str_repeat('a', 64);
        $challenge = self::challenge($verifier);
        $state = bin2hex(random_bytes(16));
        $OAuthServer = Server::getInstance()->getOAuth2Server();
        $authorizationRequest = $this->authorizationRequest(
            $clientId,
            $challenge,
            $state,
            $resource
        );
        $authorizationResponse = new OAuth2\Response();

        self::getConnection()->update(
            QUI\Utils\Doctrine::quoteIdentifier(Setup::getTable('oauth_clients')),
            ['user_id' => 99999999, 'client_secret' => $clientSecret],
            ['client_id' => $clientId]
        );

        $OAuthServer->handleAuthorizeRequest(
            $authorizationRequest,
            $authorizationResponse,
            true,
            (string)QUI::getUsers()->getSystemUser()->getUUID()
        );

        self::assertSame(302, $authorizationResponse->getStatusCode());
        $location = $authorizationResponse->getHttpHeader('Location');
        self::assertIsString($location);
        parse_str((string)parse_url($location, PHP_URL_QUERY), $redirectQuery);
        self::assertSame($state, $redirectQuery['state'] ?? null);
        self::assertNotEmpty($redirectQuery['code']);
        $code = (string)$redirectQuery['code'];

        $codeData = self::getConnection()->createQueryBuilder()
            ->select('*')
            ->from(QUI\Utils\Doctrine::quoteIdentifier(Setup::getTable('oauth_authorization_codes')))
            ->where('authorization_code = :code')
            ->setParameter('code', $code)
            ->executeQuery()
            ->fetchAssociative();
        self::assertIsArray($codeData);
        self::assertSame($resource, $codeData['resource']);
        self::assertSame((string)QUI::getUsers()->getSystemUser()->getUUID(), $codeData['user_id']);

        $TokenEndpoint = new QUI\OAuth\TokenEndpoint();
        $issuedAt = time();
        $tokenResponse = $TokenEndpoint->handle($this->tokenRequest(
            urlencode($clientId),
            urlencode($clientSecret),
            [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => self::REDIRECT_URI,
                'code_verifier' => $verifier
            ],
            redirectedAuthorization: true
        ));
        $tokens = json_decode((string)$tokenResponse->getBody(), true);

        self::assertSame(200, $tokenResponse->getStatusCode());
        self::assertIsArray($tokens);
        self::assertNotEmpty($tokens['access_token']);
        self::assertNotEmpty($tokens['refresh_token']);
        $Storage = QUI\OAuth\StorageFactory::create();
        $accessData = $Storage->getAccessToken((string)$tokens['access_token']);
        $refreshData = $Storage->getRefreshToken((string)$tokens['refresh_token']);
        self::assertIsArray($accessData);
        self::assertIsArray($refreshData);
        self::assertSame($resource, $accessData['resource']);
        self::assertSame($resource, $refreshData['resource']);
        self::assertSame((string)QUI::getUsers()->getSystemUser()->getUUID(), $accessData['user_id']);
        $configuredRefreshLifetime = QUI::getPackage(
            'quiqqer/oauth-server'
        )->getConfig()?->getValue('general', 'refresh_token_lifetime');
        $expectedRefreshLifetime = is_numeric($configuredRefreshLifetime)
            && (int)$configuredRefreshLifetime > 0
                ? (int)$configuredRefreshLifetime
                : 1209600;
        self::assertGreaterThanOrEqual(
            $issuedAt + $expectedRefreshLifetime,
            $refreshData['expires']
        );
        self::assertLessThanOrEqual(
            time() + $expectedRefreshLifetime,
            $refreshData['expires']
        );

        Handler::setSessionUser(QUI::getUsers()->getNobody());
        $Controller = $OAuthServer->getResourceController();
        self::assertInstanceOf(ResourceController::class, $Controller);
        $Controller->verify(
            '/quiqqer_oauth_test',
            new ServerRequest('GET', '/quiqqer_oauth_test', [
                'Authorization' => 'Bearer ' . $tokens['access_token']
            ])
        );
        self::assertSame(
            (string)QUI::getUsers()->getSystemUser()->getUUID(),
            (string)Handler::getSessionUser()->getUUID()
        );

        $refreshResponse = $TokenEndpoint->handle($this->tokenRequest(
            $clientId,
            $clientSecret,
            [
                'grant_type' => 'refresh_token',
                'refresh_token' => $tokens['refresh_token']
            ]
        ));
        $refreshedTokens = json_decode((string)$refreshResponse->getBody(), true);
        self::assertSame(200, $refreshResponse->getStatusCode());
        self::assertIsArray($refreshedTokens);
        self::assertNotSame($tokens['refresh_token'], $refreshedTokens['refresh_token']);
        $rotatedToken = $Storage->getRefreshToken(
            (string)$tokens['refresh_token']
        );
        $replacementToken = $Storage->getRefreshToken(
            (string)$refreshedTokens['refresh_token']
        );
        self::assertIsArray($rotatedToken);
        self::assertIsArray($replacementToken);
        self::assertSame(
            $refreshedTokens['refresh_token'],
            $rotatedToken['replaced_by']
        );
        self::assertSame(
            $rotatedToken['token_family_id'],
            $replacementToken['token_family_id']
        );
        self::assertSame(
            $resource,
            $Storage->getAccessToken((string)$refreshedTokens['access_token'])['resource']
        );

        $retryResponse = (new QUI\OAuth\TokenEndpoint())->handle(
            $this->tokenRequest(
                $clientId,
                $clientSecret,
                [
                    'grant_type' => 'refresh_token',
                    'refresh_token' => $tokens['refresh_token']
                ]
            )
        );
        $retryTokens = json_decode(
            (string)$retryResponse->getBody(),
            true
        );
        self::assertSame(200, $retryResponse->getStatusCode());
        self::assertIsArray($retryTokens);
        self::assertSame(
            $refreshedTokens['access_token'],
            $retryTokens['access_token']
        );
        self::assertSame(
            $refreshedTokens['refresh_token'],
            $retryTokens['refresh_token']
        );

        $revokeResponse = $TokenEndpoint->revoke($this->tokenRequest(
            urlencode($clientId),
            urlencode($clientSecret),
            [
                'token' => $refreshedTokens['access_token'],
                'token_type_hint' => 'access_token'
            ]
        ));
        self::assertSame(200, $revokeResponse->getStatusCode());
        self::assertFalse($Storage->getAccessToken((string)$refreshedTokens['access_token']));
    }

    public function testRefreshTokenReplayAfterGraceRevokesFamily(): void
    {
        $resource = Metadata::resource(RestServer::getCurrentInstance());
        $clientId = $this->createAuthorizationClient($resource);
        $client = Handler::getOAuthClient($clientId);
        $refreshToken = bin2hex(random_bytes(20));
        $Storage = QUI\OAuth\StorageFactory::create();
        $Storage->setRefreshToken(
            $refreshToken,
            $clientId,
            (string)QUI::getUsers()->getSystemUser()->getUUID(),
            time() + 3600,
            '/quiqqer_oauth_test'
        );
        $Storage->setRefreshTokenResource($refreshToken, $resource);
        $TokenEndpoint = new QUI\OAuth\TokenEndpoint();

        $refreshResponse = $TokenEndpoint->handle($this->tokenRequest(
            $clientId,
            (string)$client['client_secret'],
            [
                'grant_type' => 'refresh_token',
                'refresh_token' => $refreshToken
            ]
        ));
        $replacement = json_decode(
            (string)$refreshResponse->getBody(),
            true
        );
        self::assertSame(200, $refreshResponse->getStatusCode());
        self::assertIsArray($replacement);

        self::getConnection()->update(
            QUI\Utils\Doctrine::quoteIdentifier(
                Setup::getTable('oauth_refresh_tokens')
            ),
            ['replaced_at' => '2000-01-01 00:00:00'],
            ['refresh_token' => $refreshToken]
        );

        $replayResponse = (new QUI\OAuth\TokenEndpoint())->handle(
            $this->tokenRequest(
                $clientId,
                (string)$client['client_secret'],
                [
                    'grant_type' => 'refresh_token',
                    'refresh_token' => $refreshToken
                ]
            )
        );
        $replayError = json_decode(
            (string)$replayResponse->getBody(),
            true
        );
        self::assertSame(400, $replayResponse->getStatusCode());
        self::assertIsArray($replayError);
        self::assertSame('invalid_grant', $replayError['error']);
        self::assertStringContainsString(
            'reuse detected',
            $replayError['error_description']
        );

        $usedToken = $Storage->getRefreshToken($refreshToken);
        $replacementToken = $Storage->getRefreshToken(
            (string)$replacement['refresh_token']
        );
        self::assertIsArray($usedToken);
        self::assertIsArray($replacementToken);
        self::assertNotEmpty($usedToken['revoked_at']);
        self::assertNotEmpty($replacementToken['revoked_at']);
        self::assertFalse($Storage->getAccessToken(
            (string)$replacement['access_token']
        ));

        $revokedFamilyResponse = $TokenEndpoint->handle(
            $this->tokenRequest(
                $clientId,
                (string)$client['client_secret'],
                [
                    'grant_type' => 'refresh_token',
                    'refresh_token' => $replacement['refresh_token']
                ]
            )
        );
        self::assertSame(400, $revokedFamilyResponse->getStatusCode());
    }

    public function testRefreshTokenRevocationRevokesCompleteFamily(): void
    {
        $resource = Metadata::resource(RestServer::getCurrentInstance());
        $clientId = $this->createAuthorizationClient($resource);
        $client = Handler::getOAuthClient($clientId);
        $refreshToken = bin2hex(random_bytes(20));
        $Storage = QUI\OAuth\StorageFactory::create();
        $Storage->setRefreshToken(
            $refreshToken,
            $clientId,
            (string)QUI::getUsers()->getSystemUser()->getUUID(),
            time() + 3600,
            '/quiqqer_oauth_test'
        );
        $Storage->setRefreshTokenResource($refreshToken, $resource);
        $TokenEndpoint = new QUI\OAuth\TokenEndpoint();

        $refreshResponse = $TokenEndpoint->handle($this->tokenRequest(
            $clientId,
            (string)$client['client_secret'],
            [
                'grant_type' => 'refresh_token',
                'refresh_token' => $refreshToken
            ]
        ));
        $replacement = json_decode(
            (string)$refreshResponse->getBody(),
            true
        );
        self::assertSame(200, $refreshResponse->getStatusCode());
        self::assertIsArray($replacement);
        self::assertIsArray($Storage->getAccessToken(
            (string)$replacement['access_token']
        ));

        $revokeResponse = $TokenEndpoint->revoke($this->tokenRequest(
            $clientId,
            (string)$client['client_secret'],
            [
                'token' => $replacement['refresh_token'],
                'token_type_hint' => 'refresh_token'
            ]
        ));
        self::assertSame(200, $revokeResponse->getStatusCode());

        $usedToken = $Storage->getRefreshToken($refreshToken);
        $replacementToken = $Storage->getRefreshToken(
            (string)$replacement['refresh_token']
        );
        self::assertIsArray($usedToken);
        self::assertIsArray($replacementToken);
        self::assertNotEmpty($usedToken['revoked_at']);
        self::assertNotEmpty($replacementToken['revoked_at']);
        self::assertFalse($Storage->getAccessToken(
            (string)$replacement['access_token']
        ));
    }

    public function testTokenResponsesOmitScopeWhenNoScopeWasGranted(): void
    {
        $resource = Metadata::resource(RestServer::getCurrentInstance());
        $clientId = $this->createAuthorizationClient($resource);
        $client = Handler::getOAuthClient($clientId);
        $verifier = str_repeat('c', 64);
        $authorizationResponse = new OAuth2\Response();

        Server::getInstance()->getOAuth2Server()->handleAuthorizeRequest(
            $this->authorizationRequest(
                $clientId,
                self::challenge($verifier),
                'state-without-scope',
                $resource,
                null
            ),
            $authorizationResponse,
            true,
            (string)QUI::getUsers()->getSystemUser()->getUUID()
        );
        parse_str(
            (string)parse_url(
                (string)$authorizationResponse->getHttpHeader('Location'),
                PHP_URL_QUERY
            ),
            $redirectQuery
        );
        self::assertNotEmpty($redirectQuery['code']);

        $TokenEndpoint = new QUI\OAuth\TokenEndpoint();
        $tokenResponse = $TokenEndpoint->handle($this->tokenRequest(
            $clientId,
            (string)$client['client_secret'],
            [
                'grant_type' => 'authorization_code',
                'code' => (string)$redirectQuery['code'],
                'redirect_uri' => self::REDIRECT_URI,
                'code_verifier' => $verifier
            ]
        ));
        $tokens = json_decode((string)$tokenResponse->getBody(), true);

        self::assertSame(200, $tokenResponse->getStatusCode());
        self::assertIsArray($tokens);
        self::assertArrayNotHasKey('scope', $tokens);

        $refreshResponse = $TokenEndpoint->handle($this->tokenRequest(
            $clientId,
            (string)$client['client_secret'],
            [
                'grant_type' => 'refresh_token',
                'refresh_token' => (string)$tokens['refresh_token']
            ]
        ));
        $refreshedTokens = json_decode((string)$refreshResponse->getBody(), true);

        self::assertSame(200, $refreshResponse->getStatusCode());
        self::assertIsArray($refreshedTokens);
        self::assertArrayNotHasKey('scope', $refreshedTokens);
    }

    public function testAuthorizationRejectsMissingPkceAndUnregisteredResource(): void
    {
        $resource = Metadata::resource(RestServer::getCurrentInstance());
        $clientId = $this->createAuthorizationClient($resource);
        $OAuthServer = Server::getInstance()->getOAuth2Server();
        $missingPkceResponse = new OAuth2\Response();

        self::assertFalse($OAuthServer->validateAuthorizeRequest(
            $this->authorizationRequest($clientId, null, 'state-one', $resource),
            $missingPkceResponse
        ));
        self::assertSame(
            'invalid_request',
            self::redirectError($missingPkceResponse)
        );

        $invalidResourceResponse = new OAuth2\Response();
        self::assertFalse($OAuthServer->validateAuthorizeRequest(
            $this->authorizationRequest(
                $clientId,
                self::challenge(str_repeat('b', 64)),
                'state-two',
                'https://other.example.test/api'
            ),
            $invalidResourceResponse
        ));
        self::assertSame(
            'invalid_target',
            self::redirectError($invalidResourceResponse)
        );
    }

    public function testUnauthenticatedAuthorizationRendersLoginControl(): void
    {
        $RestServer = RestServer::getCurrentInstance();
        $resource = Metadata::resource($RestServer);
        $clientId = $this->createAuthorizationClient($resource);
        $query = [
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => '/quiqqer_oauth_test',
            'state' => 'login-control-state',
            'code_challenge' => self::challenge(str_repeat('l', 64)),
            'code_challenge_method' => 'S256',
            'resource' => $resource
        ];

        Handler::setSessionUser(QUI::getUsers()->getNobody());
        $headerListener = static function (QUI\Template $Template): void {
            $Template->extendHeader('<meta name="oauth-test-header" content="enabled">');
        };
        QUI::getEvents()->addEvent('onQuiqqerOAuthLoginHeader', $headerListener);

        try {
            $Response = $RestServer->getSlim()->handle(
                (new ServerRequest(
                    'GET',
                    self::TEST_BASE_HOST . '/api/oauth/authorize?'
                    . http_build_query($query)
                ))->withQueryParams($query)
            );
        } finally {
            QUI::getEvents()->removeEvent('onQuiqqerOAuthLoginHeader', $headerListener);
        }

        $body = (string)$Response->getBody();
        $contentSecurityPolicy = $Response->getHeaderLine(
            'Content-Security-Policy'
        );

        self::assertSame(200, $Response->getStatusCode());
        self::assertStringContainsString(
            'id="quiqqer-oauth-login-control"',
            $body
        );
        self::assertMatchesRegularExpression(
            '~<head>.*<meta name="oauth-test-header" content="enabled">.*</head>~s',
            $body
        );
        self::assertStringContainsString(
            'quiqqer/oauth-server/bin/js/authorization-login.js',
            $body
        );
        self::assertStringContainsString(
            'data-return-uri="https://oauth.example.test/api/oauth/authorize?',
            $body
        );
        self::assertStringContainsString(
            'state=login-control-state',
            $body
        );
        self::assertSame(1, preg_match('~data-language="([^"]+)" data-locale="([^"]+)"~', $body, $localeData));
        $language = $localeData[1];
        $locale = json_decode(htmlspecialchars_decode($localeData[2]), true, flags: JSON_THROW_ON_ERROR);
        self::assertNotEmpty($locale['modules']);

        if (in_array('frontend', $locale['manifest']['contexts'] ?? [], true)) {
            $frontendFiles = QUI\Translator::getJSContextTranslationFiles($language, 'frontend', $locale['manifest']);

            foreach (array_keys($frontendFiles) as $prefix) {
                self::assertContains($prefix . '/' . $language, $locale['modules']);
            }
        }

        self::assertStringContainsString(
            "script-src 'self'",
            $contentSecurityPolicy
        );
        self::assertStringContainsString(
            "connect-src 'self'",
            $contentSecurityPolicy
        );
    }

    public function testAuthorizationAddsAuthenticatorCspSourcesOnlyToTheLoginPage(): void
    {
        $RestServer = RestServer::getCurrentInstance();
        $resource = Metadata::resource($RestServer);
        $Request = (new ServerRequest('GET', self::TEST_BASE_HOST . '/api/oauth/authorize'))->withQueryParams([
            'response_type' => 'code',
            'client_id' => $this->createAuthorizationClient($resource),
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => '/quiqqer_oauth_test',
            'state' => 'login-csp-state',
            'code_challenge' => self::challenge(str_repeat('s', 64)),
            'code_challenge_method' => 'S256',
            'resource' => $resource
        ]);
        $AuthHandler = $this->createMock(AuthHandler::class);
        $AuthHandler->expects(self::once())
            ->method('getFrontendLoginContentSecurityPolicySources')
            ->willReturn([
                'script-src' => ['https://login.example.test/sdk.js', 'https://factor.example.test/sdk.js'],
                'frame-src' => ['https://login.example.test/frame/'],
                'img-src' => ['https://login.example.test/img/']
            ]);

        $HandlerProperty = new \ReflectionProperty(AuthHandler::class, 'Instance');
        $previousHandler = $HandlerProperty->getValue();
        $HandlerProperty->setValue(null, $AuthHandler);

        try {
            Handler::setSessionUser(QUI::getUsers()->getNobody());
            $LoginResponse = $RestServer->getSlim()->handle($Request);
            Handler::setSessionUser(QUI::getUsers()->getSystemUser());
            $ConsentResponse = $RestServer->getSlim()->handle($Request);
        } finally {
            $HandlerProperty->setValue(null, $previousHandler);
        }

        self::assertSame(200, $LoginResponse->getStatusCode());
        self::assertSame(200, $ConsentResponse->getStatusCode());
        self::assertSame([
            "default-src 'none'",
            "base-uri 'none'",
            "form-action 'self'",
            "frame-ancestors 'none'",
            "img-src 'self' data: https://login.example.test/img/",
            "style-src 'self' 'unsafe-inline'",
            "script-src 'self' https://login.example.test/sdk.js https://factor.example.test/sdk.js",
            "connect-src 'self'",
            "font-src 'self' data:",
            'frame-src https://login.example.test/frame/'
        ], explode('; ', $LoginResponse->getHeaderLine('Content-Security-Policy')));
        self::assertSame(
            "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
                . "img-src 'self' data:; style-src 'self'",
            $ConsentResponse->getHeaderLine('Content-Security-Policy')
        );
    }

    #[DataProvider('registrationPages')]
    public function testLoginRegistrationLinkAndTemplateEvents(
        bool $hasRegistrationPage,
        bool $hasSignUpPage,
        ?string $expectedUrl
    ): void {
        $ExpectedProject = $this->createStub(Project::class);
        $ExpectedProject->method('getLang')->willReturn('de');
        $RegistrationSite = $this->createStub(Site::class);
        $RegistrationSite->method('getUrlRewritten')->willReturn('/registrieren?from=oauth&lang=de');
        $SignUpSite = $this->createStub(Site::class);
        $SignUpSite->method('getUrlRewritten')->willReturn('/anmelden-und-registrieren');
        $ExpectedProject->method('getSites')->willReturnCallback(static function (array $params) use (
            $hasRegistrationPage,
            $hasSignUpPage,
            $RegistrationSite,
            $SignUpSite
        ): array {
            return match ($params['where']['type'] ?? null) {
                'quiqqer/frontend-users:types/registration' => $hasRegistrationPage ? [$RegistrationSite] : [],
                'quiqqer/frontend-users:types/registrationSignUp' => $hasSignUpPage ? [$SignUpSite] : [],
                default => []
            };
        });

        $RestServer = RestServer::getCurrentInstance();
        $resource = Metadata::resource($RestServer);
        $query = [
            'response_type' => 'code',
            'client_id' => $this->createAuthorizationClient($resource),
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => '/quiqqer_oauth_test',
            'state' => 'registration-link-state',
            'code_challenge' => self::challenge(str_repeat('r', 64)),
            'code_challenge_method' => 'S256',
            'resource' => $resource
        ];

        $beforeEvent = 'onQuiqqer::oauth-server::login::registration::before';
        $afterEvent = 'onQuiqqer::oauth-server::login::registration::after';
        $beforeListener = static function (Collector $Collector, ?Project $Project) use ($ExpectedProject): void {
            self::assertSame($ExpectedProject, $Project);
            $Collector->append('<div id="registration-before"></div>');
        };
        $afterListener = static function (Collector $Collector, ?Project $Project) use ($ExpectedProject): void {
            self::assertSame($ExpectedProject, $Project);
            $Collector->append('<div id="registration-after"></div>');
        };
        $Events = QUI::getEvents();
        $Rewrite = QUI::getRewrite();
        $ProjectProperty = new \ReflectionProperty($Rewrite, 'project');
        $previousProject = $ProjectProperty->getValue($Rewrite);
        $ProjectProperty->setValue($Rewrite, $ExpectedProject);
        $Events->addEvent($beforeEvent, $beforeListener);
        $Events->addEvent($afterEvent, $afterListener);

        try {
            Handler::setSessionUser(QUI::getUsers()->getNobody());
            $Request = (new ServerRequest('GET', '/api/oauth/authorize'))->withQueryParams($query);
            $Response = $RestServer->getSlim()->handle($Request);
        } finally {
            $Events->removeEvent($beforeEvent, $beforeListener);
            $Events->removeEvent($afterEvent, $afterListener);
            $ProjectProperty->setValue($Rewrite, $previousProject);
        }

        self::assertSame(200, $Response->getStatusCode());
        $body = (string)$Response->getBody();
        $before = strpos($body, 'id="registration-before"');
        $after = strpos($body, 'id="registration-after"');
        self::assertNotFalse($before);
        self::assertNotFalse($after);
        self::assertLessThan($after, $before);

        if ($expectedUrl === null) {
            self::assertStringNotContainsString('class="quiqqer-oauth-authorization-registration"', $body);

            return;
        }

        $link = strpos($body, 'href="' . $expectedUrl . '"');
        self::assertNotFalse($link);
        self::assertGreaterThan($before, $link);
        self::assertLessThan($after, $link);
    }

    public static function registrationPages(): array
    {
        return [
            'standalone page preferred' => [true, true, '/registrieren?from=oauth&amp;lang=de'],
            'combined page fallback' => [false, true, '/anmelden-und-registrieren'],
            'no registration page' => [false, false, null]
        ];
    }

    public function testAdminCreatedPkceClientReachesLoginAndConsentForItsRegisteredResource(): void
    {
        $redirectUri = 'https://client.example.test/oauth/callback';
        $resource = 'https://resource.example.test/mcp';
        $created = $this->callClientAdminAjax('create', [
            'userId' => QUI::getUsers()->getSystemUser()->getId(),
            'scopeSettings' => '{}',
            'title' => self::TEST_PREFIX . 'manual-pkce',
            'authorization' => json_encode([
                'redirectUris' => [$redirectUri],
                'resources' => [$resource]
            ], JSON_THROW_ON_ERROR)
        ]);
        self::assertArrayNotHasKey('Exception', $created);
        self::assertIsString($created['result']);

        $query = [
            'response_type' => 'code',
            'client_id' => $created['result'],
            'redirect_uri' => $redirectUri,
            'state' => 'manual-client-state',
            'code_challenge' => self::challenge(str_repeat('p', 64)),
            'code_challenge_method' => 'S256',
            'resource' => $resource
        ];
        $RestServer = RestServer::getCurrentInstance();
        $Slim = $RestServer->getSlim();
        $Request = new ServerRequest('GET', self::TEST_BASE_HOST . '/api/oauth/authorize');

        Handler::setSessionUser(QUI::getUsers()->getNobody());
        $WrongResourceRequest = $Request->withQueryParams(array_replace($query, [
            'resource' => 'https://resource.example.test/other'
        ]));
        $WrongResourceResponse = $Slim->handle($WrongResourceRequest);

        self::assertSame(302, $WrongResourceResponse->getStatusCode());
        $errorLocation = $WrongResourceResponse->getHeaderLine('Location');
        parse_str((string)parse_url($errorLocation, PHP_URL_QUERY), $error);
        self::assertSame('invalid_target', $error['error'] ?? null);
        self::assertStringNotContainsString('id="quiqqer-oauth-login-control"', (string)$WrongResourceResponse->getBody());

        $Request = $Request->withQueryParams($query);
        $LoginResponse = $Slim->handle($Request);
        self::assertSame(200, $LoginResponse->getStatusCode());
        self::assertStringContainsString('id="quiqqer-oauth-login-control"', (string)$LoginResponse->getBody());

        Handler::setSessionUser(QUI::getUsers()->getSystemUser());
        $ConsentResponse = $Slim->handle($Request);
        self::assertSame(200, $ConsentResponse->getStatusCode());
        $consent = (string)$ConsentResponse->getBody();
        self::assertStringContainsString('quiqqer-oauth-authorization-card--consent', $consent);
        self::assertSame(1, preg_match('/name="_oauth_consent_token" value="([a-f0-9]{64})"/', $consent, $matches));

        $ApprovalRequest = (new ServerRequest('POST', '/api/oauth/authorize'))->withParsedBody($query + [
            '_oauth_consent_token' => $matches[1],
            'decision' => 'approve'
        ]);
        $callback = self::getContinuationUrl($Slim->handle($ApprovalRequest));
        self::assertStringStartsWith($redirectUri . '?', $callback);
        parse_str((string)parse_url($callback, PHP_URL_QUERY), $approved);
        self::assertSame('manual-client-state', $approved['state'] ?? null);
        self::assertNotEmpty($approved['code']);
    }

    public function testAdminAjaxShowsValidationErrorsAndSavesExactUrisAndSecret(): void
    {
        $configuration = [
            'redirectUris' => ['https://client.example.test/callback?a=1&b=2'],
            'resources' => ['https://resource.example.test/mcp?a=1&b=2']
        ];
        $invalidConfiguration = array_replace($configuration, ['resources' => ['http://resource.example.test/mcp']]);
        $createData = [
            'userId' => QUI::getUsers()->getSystemUser()->getId(),
            'scopeSettings' => '{}',
            'title' => self::TEST_PREFIX . 'admin-ajax'
        ];

        $invalid = $this->callClientAdminAjax('create', $createData + [
            'authorization' => json_encode($invalidConfiguration, JSON_THROW_ON_ERROR)
        ]);
        self::assertSame(400, $invalid['Exception']['code']);
        self::assertStringContainsString('HTTPS', $invalid['Exception']['message']);

        $created = $this->callClientAdminAjax('create', $createData + [
            'authorization' => json_encode($configuration, JSON_THROW_ON_ERROR)
        ]);
        self::assertArrayNotHasKey('Exception', $created);
        $client = ['clientId' => $created['result']];

        $before = $this->callClientAdminAjax('get', $client)['result'];
        self::assertSame($configuration + ['editable' => true], $before['authorization']);
        self::assertNotEmpty($before['client_secret']);

        $invalid = $this->callClientAdminAjax('update', $client + [
            'data' => json_encode(['authorization' => $invalidConfiguration], JSON_THROW_ON_ERROR)
        ]);
        self::assertSame(400, $invalid['Exception']['code']);
        self::assertSame($before, $this->callClientAdminAjax('get', $client)['result']);

        $configuration['redirectUris'][] = 'https://client.example.test/second-callback';
        $configuration['resources'][] = 'https://resource.example.test/second-mcp';
        $newSecret = 'test&secret';
        $updated = $this->callClientAdminAjax('update', $client + [
            'data' => json_encode([
                'authorization' => $configuration,
                'clientSecret' => $newSecret,
                'clientSecretIsToken' => true
            ], JSON_THROW_ON_ERROR)
        ]);
        self::assertArrayNotHasKey('Exception', $updated);

        $after = $this->callClientAdminAjax('get', $client)['result'];
        self::assertSame($configuration + ['editable' => true], $after['authorization']);
        self::assertSame('client_secret_basic', $after['token_endpoint_auth_method']);
        self::assertSame($newSecret, $after['client_secret']);
        self::assertEmpty($after['client_secret_is_token']);
    }

    public function testAdminAjaxKeepsRestClientsAndDynamicResourceBindingIntact(): void
    {
        $User = QUI::getUsers()->getSystemUser();
        $created = $this->callClientAdminAjax('create', [
            'userId' => $User->getId(),
            'scopeSettings' => '{}',
            'title' => self::TEST_PREFIX . 'legacy-rest'
        ]);
        self::assertArrayNotHasKey('Exception', $created);

        $restClient = $this->callClientAdminAjax('get', ['clientId' => $created['result']])['result'];
        self::assertNull($restClient['authorization']);
        self::assertNotEmpty($restClient['client_secret']);

        $dynamicId = Handler::createDynamicAuthorizationClient(
            $User,
            [],
            self::TEST_PREFIX . 'admin-dynamic',
            [self::REDIRECT_URI],
            ['authorization_code']
        );
        $client = ['clientId' => $dynamicId];
        $before = $this->callClientAdminAjax('get', $client)['result'];
        self::assertFalse($before['authorization']['editable']);
        self::assertNull($before['client_secret']);

        $updated = $this->callClientAdminAjax('update', $client + [
            'data' => json_encode([
                'authorization' => [
                    'redirectUris' => [self::REDIRECT_URI],
                    'resources' => [Metadata::resource(RestServer::getCurrentInstance())]
                ]
            ], JSON_THROW_ON_ERROR)
        ]);
        self::assertSame(400, $updated['Exception']['code']);
        self::assertSame($before, $this->callClientAdminAjax('get', $client)['result']);
    }

    public function testConsentPageEscapesClientDataAndRejectsReplayedConsent(): void
    {
        $RestServer = RestServer::getCurrentInstance();
        $resource = Metadata::resource($RestServer);
        $clientId = $this->createAuthorizationClient(
            $resource,
            self::TEST_PREFIX . '<script>alert(1)</script>'
        );
        $verifier = str_repeat('c', 64);
        $query = [
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => '/quiqqer_oauth_test',
            'state' => 'consent-state',
            'code_challenge' => self::challenge($verifier),
            'code_challenge_method' => 'S256',
            'resource' => $resource
        ];

        Handler::setSessionUser(QUI::getUsers()->getSystemUser());
        $formWasParsed = false;
        $listener = static function (OutputParseEndEvent $Event) use (&$formWasParsed): void {
            if (str_contains($Event->getContent(), 'class="quiqqer-oauth-authorization-actions"')) {
                $formWasParsed = true;
            }
        };
        $Events = QUI::getEvents();
        $Events->addListener(OutputParseEndEvent::class, $listener);

        try {
            $getResponse = $RestServer->getSlim()->handle(
                (new ServerRequest('GET', '/api/oauth/authorize'))->withQueryParams($query)
            );
        } finally {
            $Events->removeListener(OutputParseEndEvent::class, $listener);
        }

        $body = (string)$getResponse->getBody();

        self::assertSame(200, $getResponse->getStatusCode());
        self::assertTrue($formWasParsed);
        self::assertStringNotContainsString('<script>alert(1)</script>', $body);
        self::assertStringContainsString('&lt;script&gt;alert(1)&lt;/script&gt;', $body);
        self::assertStringContainsString('quiqqer-oauth-authorization-card', $body);
        self::assertStringContainsString('quiqqer-oauth-authorization--consent', $body);
        self::assertStringContainsString('quiqqer-oauth-authorization-card--consent', $body);
        self::assertStringContainsString('quiqqer-oauth-authorization-content--consent', $body);
        self::assertStringContainsString('quiqqer-oauth-authorization-permissionList', $body);
        self::assertStringContainsString('quiqqer/oauth-server/bin/css/authorization.css', $body);

        $Project = QUI::getRewrite()->getProject();

        if ($Project?->getConfig('logo')) {
            self::assertStringContainsString('quiqqer-oauth-authorization-logo', $body);
            self::assertStringNotContainsString('quiqqer-oauth-authorization-brandName', $body);
        } else {
            self::assertStringNotContainsString('quiqqer-oauth-authorization-logo', $body);
            self::assertStringContainsString('quiqqer-oauth-authorization-brandName', $body);
        }

        self::assertStringContainsString("style-src 'self'", $getResponse->getHeaderLine('Content-Security-Policy'));
        self::assertStringContainsString(
            "form-action 'self';",
            $getResponse->getHeaderLine('Content-Security-Policy')
        );
        self::assertStringNotContainsString(
            "'unsafe-inline'",
            $getResponse->getHeaderLine('Content-Security-Policy')
        );
        self::assertMatchesRegularExpression(
            '/name="_oauth_consent_token" value="([a-f0-9]{64})"/',
            $body
        );
        preg_match('/name="_oauth_consent_token" value="([a-f0-9]{64})"/', $body, $matches);
        $post = $query + [
            '_oauth_consent_token' => $matches[1],
            'decision' => 'approve'
        ];

        $invalidPost = $post;
        $invalidPost['redirect_uri'] = 'https://unregistered.example.test/callback';
        $invalidResponse = $RestServer->getSlim()->handle(
            (new ServerRequest('POST', '/api/oauth/authorize'))->withParsedBody($invalidPost)
        );
        self::assertSame(400, $invalidResponse->getStatusCode());
        self::assertFalse($invalidResponse->hasHeader('Location'));
        self::assertStringContainsString('redirect_uri_mismatch', (string)$invalidResponse->getBody());
        self::assertStringNotContainsString('http-equiv="refresh"', (string)$invalidResponse->getBody());

        $postResponse = $RestServer->getSlim()->handle(
            (new ServerRequest('POST', '/api/oauth/authorize'))->withParsedBody($post)
        );
        $callback = self::getContinuationUrl($postResponse);
        self::assertStringStartsWith(self::REDIRECT_URI . '?', $callback);
        parse_str((string)parse_url($callback, PHP_URL_QUERY), $redirectQuery);
        self::assertSame($query['state'], $redirectQuery['state'] ?? null);
        self::assertNotEmpty($redirectQuery['code']);

        $replayResponse = $RestServer->getSlim()->handle(
            (new ServerRequest('POST', '/api/oauth/authorize'))->withParsedBody($post)
        );
        self::assertSame(400, $replayResponse->getStatusCode());
        self::assertSame(
            'text/html; charset=utf-8',
            $replayResponse->getHeaderLine('Content-Type')
        );
        self::assertStringContainsString(
            'id="oauth-expired-title"',
            (string)$replayResponse->getBody()
        );
        self::assertStringContainsString(
            '/api/oauth/authorize?',
            (string)$replayResponse->getBody()
        );
        self::assertStringNotContainsString(
            '"error":"invalid_request"',
            (string)$replayResponse->getBody()
        );
    }

    #[DataProvider('consentCallbacks')]
    public function testConsentReturnsToRegisteredClient(
        string $redirectUri,
        bool $publicClient,
        string $decision
    ): void {
        $RestServer = RestServer::getCurrentInstance();
        $resource = Metadata::resource($RestServer);
        $clientId = $this->createAuthorizationClient(
            $resource,
            null,
            $redirectUri,
            $publicClient
        );
        $query = [
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'scope' => '/quiqqer_oauth_test',
            'state' => 'consent-state',
            'code_challenge' => self::challenge(str_repeat('d', 64)),
            'code_challenge_method' => 'S256',
            'resource' => $resource
        ];

        Handler::setSessionUser(QUI::getUsers()->getSystemUser());
        $getResponse = $RestServer->getSlim()->handle(
            (new ServerRequest('GET', '/api/oauth/authorize'))->withQueryParams($query)
        );
        $body = (string)$getResponse->getBody();
        self::assertStringContainsString(
            "form-action 'self';",
            $getResponse->getHeaderLine('Content-Security-Policy')
        );
        preg_match('/name="_oauth_consent_token" value="([a-f0-9]{64})"/', $body, $matches);
        self::assertArrayHasKey(1, $matches);

        $postResponse = $RestServer->getSlim()->handle(
            (new ServerRequest('POST', '/api/oauth/authorize'))->withParsedBody($query + [
                '_oauth_consent_token' => $matches[1],
                'decision' => $decision
            ])
        );

        $callback = self::getContinuationUrl($postResponse);
        self::assertStringStartsWith($redirectUri . '?', $callback);
        parse_str((string)parse_url($callback, PHP_URL_QUERY), $redirectQuery);
        self::assertSame('consent-state', $redirectQuery['state'] ?? null);

        if ($decision === 'approve') {
            self::assertNotEmpty($redirectQuery['code']);
        } else {
            self::assertSame('access_denied', $redirectQuery['error'] ?? null);
        }
    }

    public static function consentCallbacks(): array
    {
        return [
            'IPv4 loopback denial' => ['http://127.0.0.1:43123/callback/codex', false, 'deny'],
            'native app approval' => ['com.pcsg.ibantest:/oauth', true, 'approve'],
            'native app denial' => ['com.pcsg.ibantest:/oauth', true, 'deny']
        ];
    }

    public function testConsentPresentationCanBeExtendedByModules(): void
    {
        $RestServer = RestServer::getCurrentInstance();
        $resource = Metadata::resource($RestServer);
        $clientId = $this->createAuthorizationClient($resource);
        $query = [
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => '/quiqqer_oauth_test',
            'state' => 'custom-consent-state',
            'code_challenge' => self::challenge(str_repeat('e', 64)),
            'code_challenge_method' => 'S256',
            'resource' => $resource
        ];
        $capturedContext = null;
        $listener = static function (
            Context $Context,
            Presentation $Presentation
        ) use (&$capturedContext): void {
            $capturedContext = $Context;
            $Presentation
                ->setTitle('Customized MCP consent')
                ->setDescription('User-specific MCP functions')
                ->addSection('Available MCP functions', [
                    [
                        'type' => 'Resource',
                        'name' => 'project_<information>'
                    ],
                    [
                        'type' => 'Tool',
                        'name' => 'project_update'
                    ]
                ]);
        };

        Handler::setSessionUser(QUI::getUsers()->getSystemUser());
        QUI::getEvents()->addEvent(
            'onQuiqqerOAuthConsentPresentation',
            $listener
        );

        try {
            $Response = $RestServer->getSlim()->handle(
                (new ServerRequest(
                    'GET',
                    '/api/oauth/authorize'
                ))->withQueryParams($query)
            );
        } finally {
            QUI::getEvents()->removeEvent(
                'onQuiqqerOAuthConsentPresentation',
                $listener
            );
        }

        $body = (string)$Response->getBody();
        self::assertSame(200, $Response->getStatusCode());
        self::assertInstanceOf(Context::class, $capturedContext);
        self::assertSame(
            QUI::getUsers()->getSystemUser()->getUUID(),
            $capturedContext->getUser()->getUUID()
        );
        self::assertSame($clientId, $capturedContext->getClientId());
        self::assertSame($resource, $capturedContext->getResource());
        self::assertSame(
            ['/quiqqer_oauth_test'],
            $capturedContext->getRequestedScopes()
        );
        self::assertStringContainsString('Customized MCP consent', $body);
        self::assertStringContainsString('User-specific MCP functions', $body);
        self::assertStringContainsString('Available MCP functions', $body);
        self::assertStringContainsString(
            'quiqqer-oauth-authorization-permissionType">Resource</span> <code>',
            $body
        );
        self::assertStringContainsString('project_&lt;information&gt;', $body);
        self::assertStringContainsString('project_update', $body);
    }

    public static function uiLocalePreferences(): array
    {
        return [
            'no preference' => [null, null],
            'no available language' => ['ja-JP', null],
            'malformed tags' => ['fr_FR fr--FR fr-0', null],
            'non-string query value' => [['fr'], null],
            'first available language' => ['ja-JP FR-fr en', 'fr'],
            'order is respected' => ['en fr-FR', 'en'],
            'script and region are reduced to the language' => ['fr-Latn-CA', 'fr'],
            'malformed first tag is skipped' => ['fr--FR en', 'en']
        ];
    }

    #[DataProvider('uiLocalePreferences')]
    public function testConsentSelectsLanguageAndRestoresPreviousLanguage(
        string|array|null $preferences,
        ?string $preferredLanguage
    ): void {
        $Project = QUI::getRewrite()->getProject();

        if (!$Project) {
            self::markTestSkipped('The integration test has no rewrite project.');
        }

        $expectedLanguage = $preferredLanguage ?? $Project->getLang();
        $Locale = QUI::getLocale();
        $previousLanguage = $Locale->getCurrent();
        $sessionLanguage = $expectedLanguage === 'de' ? 'en' : 'de';
        $capturedLanguage = null;
        $listener = static function () use (&$capturedLanguage): void {
            $capturedLanguage = QUI::getLocale()->getCurrent();
        };
        $RestServer = RestServer::getCurrentInstance();
        $resource = Metadata::resource($RestServer);
        $clientId = $this->createAuthorizationClient($resource);
        $query = [
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => '/quiqqer_oauth_test',
            'state' => 'project-language-state',
            'code_challenge' => self::challenge(str_repeat('f', 64)),
            'code_challenge_method' => 'S256',
            'resource' => $resource
        ];

        if ($preferences !== null) {
            $query['ui_locales'] = $preferences;
        }

        $Languages = new \ReflectionProperty(QUI\Translator::class, 'availableLanguages');
        $previousLanguages = $Languages->getValue();
        $Languages->setValue(null, ['de', 'en', 'fr']);

        Handler::setSessionUser(QUI::getUsers()->getSystemUser());
        $Locale->setCurrent($sessionLanguage);
        QUI::getEvents()->addEvent(
            'onQuiqqerOAuthConsentPresentation',
            $listener
        );

        try {
            $Response = $RestServer->getSlim()->handle(
                (new ServerRequest(
                    'GET',
                    '/api/oauth/authorize'
                ))->withQueryParams($query)
            );

            self::assertSame(200, $Response->getStatusCode());
            self::assertSame($expectedLanguage, $capturedLanguage);
            self::assertSame($sessionLanguage, $Locale->getCurrent());
            $body = (string)$Response->getBody();
            self::assertStringContainsString('<html lang="' . $expectedLanguage . '">', $body);

            if ($preferredLanguage === null) {
                self::assertStringNotContainsString('name="ui_locales"', $body);
            } else {
                self::assertStringContainsString('name="ui_locales" value="' . $preferredLanguage . '"', $body);
            }
        } finally {
            QUI::getEvents()->removeEvent(
                'onQuiqqerOAuthConsentPresentation',
                $listener
            );
            $Locale->setCurrent($previousLanguage);
            $Languages->setValue(null, $previousLanguages);
        }
    }

    public function testPreferredLanguageSurvivesLoginConsentAndRetry(): void
    {
        $RestServer = RestServer::getCurrentInstance();
        $resource = Metadata::resource($RestServer);
        $query = [
            'response_type' => 'code',
            'client_id' => $this->createAuthorizationClient($resource),
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => '/quiqqer_oauth_test',
            'state' => 'preferred-language-state',
            'code_challenge' => self::challenge(str_repeat('f', 64)),
            'code_challenge_method' => 'S256',
            'resource' => $resource,
            'ui_locales' => 'fr-FR en'
        ];
        $path = '/api/oauth/authorize';
        $App = $RestServer->getSlim();
        $Languages = new \ReflectionProperty(QUI\Translator::class, 'availableLanguages');
        $previousLanguages = $Languages->getValue();
        $Translations = new \ReflectionProperty(QUI\LocaleRuntimeCache::class, 'languages');
        $previousTranslations = $Translations->getValue();
        $Languages->setValue(null, ['en', 'fr']);
        QUI\LocaleRuntimeCache::set('fr', 'quiqqer/oauth-server', [
            'oauth.authorize.login.title' => 'Connexion requise',
            'oauth.authorize.consent.title' => 'Autoriser l’accès',
            'oauth.authorize.expired.title' => 'Autorisation expirée'
        ]);

        try {
            Handler::setSessionUser(QUI::getUsers()->getNobody());
            $LoginRequest = new ServerRequest('GET', self::TEST_BASE_HOST . $path . '?' . http_build_query($query));
            $LoginResponse = $App->handle($LoginRequest->withQueryParams($query));
            self::assertSame(200, $LoginResponse->getStatusCode());
            $login = (string)$LoginResponse->getBody();
            self::assertStringContainsString('<html lang="fr">', $login);
            self::assertStringContainsString('Connexion requise', $login);
            self::assertStringContainsString('data-language="fr"', $login);
            self::assertSame(1, preg_match('/data-return-uri="([^"]+)"/', $login, $returnUri));
            $returnUri = html_entity_decode($returnUri[1]);
            self::assertSame((string)$LoginRequest->getUri(), $returnUri);

            Handler::setSessionUser(QUI::getUsers()->getSystemUser());
            $ConsentResponse = $App->handle((new ServerRequest('GET', $returnUri))->withQueryParams($query));
            self::assertSame(200, $ConsentResponse->getStatusCode());
            $consent = (string)$ConsentResponse->getBody();
            self::assertStringContainsString('<html lang="fr">', $consent);
            self::assertStringContainsString('Autoriser l’accès', $consent);
            self::assertSame(1, preg_match('/name="ui_locales" value="([^"]+)"/', $consent, $uiLocales));
            self::assertSame('fr', $uiLocales[1]);
            self::assertSame(
                1,
                preg_match('/name="_oauth_consent_token" value="([a-f0-9]{64})"/', $consent, $token)
            );

            $post = array_replace($query, [
                'ui_locales' => $uiLocales[1],
                '_oauth_consent_token' => $token[1],
                'decision' => 'deny'
            ]);
            $ConsentPost = (new ServerRequest('POST', $path))->withParsedBody($post);
            $ResultResponse = $App->handle($ConsentPost);
            self::assertSame(200, $ResultResponse->getStatusCode());
            self::assertStringContainsString('<html lang="fr">', (string)$ResultResponse->getBody());
            self::assertStringContainsString('error=access_denied', (string)$ResultResponse->getBody());

            $ExpiredResponse = $App->handle($ConsentPost);
            self::assertSame(400, $ExpiredResponse->getStatusCode());
            $expired = (string)$ExpiredResponse->getBody();
            self::assertStringContainsString('<html lang="fr">', $expired);
            self::assertStringContainsString('Autorisation expirée', $expired);
            self::assertStringContainsString('ui_locales=fr', $expired);

            Handler::setSessionUser(QUI::getUsers()->getNobody());
            $ReloginResponse = $App->handle($ConsentPost);
            self::assertSame(200, $ReloginResponse->getStatusCode());
            $relogin = (string)$ReloginResponse->getBody();
            self::assertStringContainsString('data-language="fr"', $relogin);
            self::assertStringContainsString('ui_locales=fr', $relogin);
        } finally {
            $Languages->setValue(null, $previousLanguages);
            $Translations->setValue(null, $previousTranslations);
        }
    }

    private function createAuthorizationClient(
        string $resource,
        ?string $name = null,
        string $redirectUri = self::REDIRECT_URI,
        bool $publicClient = false
    ): string {
        return Handler::createAuthorizationClient(
            QUI::getUsers()->getSystemUser(),
            [
                '/quiqqer_oauth_test' => [
                    'active' => true,
                    'unlimitedCalls' => true,
                    'maxCalls' => 0,
                    'maxCallsType' => 'absolute'
                ]
            ],
            $name ?? self::TEST_PREFIX . bin2hex(random_bytes(6)),
            [$redirectUri],
            [$resource],
            $publicClient
        );
    }

    /**
     * @param array<string, mixed> $parameters
     * @return array<array-key, mixed>
     */
    private function callClientAdminAjax(string $action, array $parameters): array
    {
        require_once __DIR__ . '/../../ajax/client/' . $action . '.php';

        $Admin = QUI::getUsers()->get(QUI::conf('globals', 'rootuser'));

        return Permission::withUser(
            $Admin,
            static fn(): array => (new QUI\Ajax())->callRequestFunction(
                'package_quiqqer_oauth-server_ajax_client_' . $action,
                $parameters + ['_csrf' => CsrfToken::get()]
            )
        );
    }

    private function authorizationRequest(
        string $clientId,
        ?string $challenge,
        string $state,
        string $resource,
        ?string $scope = '/quiqqer_oauth_test'
    ): OAuth2\Request {
        $query = [
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => self::REDIRECT_URI,
            'state' => $state,
            'code_challenge_method' => 'S256',
            'resource' => $resource
        ];

        if ($scope !== null) {
            $query['scope'] = $scope;
        }

        if ($challenge !== null) {
            $query['code_challenge'] = $challenge;
        }

        return new OAuth2\Request($query);
    }

    /**
     * @param array<string, mixed> $body
     */
    private function tokenRequest(
        string $clientId,
        string $clientSecret,
        array $body,
        bool $redirectedAuthorization = false
    ): ServerRequest {
        $authorization = 'Basic ' . base64_encode($clientId . ':' . $clientSecret);
        $headers = ['Content-Type' => 'application/x-www-form-urlencoded'];
        $server = [];

        if ($redirectedAuthorization) {
            $server['REDIRECT_HTTP_AUTHORIZATION'] = $authorization;
        } else {
            $headers['Authorization'] = $authorization;
        }

        return (new ServerRequest(
            'POST',
            '/api/oauth/token',
            $headers,
            null,
            '1.1',
            $server
        ))->withParsedBody($body);
    }

    private static function challenge(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    private static function getContinuationUrl(ResponseInterface $Response): string
    {
        self::assertSame(200, $Response->getStatusCode());
        self::assertFalse($Response->hasHeader('Location'));
        self::assertSame('text/html; charset=utf-8', $Response->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $Response->getHeaderLine('Cache-Control'));
        self::assertSame('no-referrer', $Response->getHeaderLine('Referrer-Policy'));
        self::assertStringContainsString(
            "form-action 'self';",
            $Response->getHeaderLine('Content-Security-Policy')
        );

        $body = (string)$Response->getBody();
        self::assertSame(1, preg_match('/http-equiv="refresh" content="0;url=([^"]+)"/', $body, $matches));
        self::assertStringContainsString('href="' . $matches[1] . '"', $body);

        return html_entity_decode($matches[1], ENT_QUOTES, 'UTF-8');
    }

    private static function redirectError(OAuth2\Response $Response): ?string
    {
        $location = $Response->getHttpHeader('Location');
        parse_str((string)parse_url((string)$location, PHP_URL_QUERY), $query);

        return isset($query['error']) && is_string($query['error']) ? $query['error'] : null;
    }
}
