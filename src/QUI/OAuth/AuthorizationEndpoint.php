<?php

namespace QUI\OAuth;

use OAuth2;
use Psr\Http\Message\ServerRequestInterface;
use QUI;
use QUI\OAuth\Clients\Handler;
use QUI\OAuth\Consent\Context;
use QUI\OAuth\Consent\Presentation;
use QUI\REST\Response;
use QUI\Users\Auth\Handler as AuthHandler;

final class AuthorizationEndpoint
{
    private const SESSION_KEY = 'quiqqer/oauth-server/authorization-consents';
    private const CONSENT_LIFETIME = 600;

    public function handle(ServerRequestInterface $Request): Response
    {
        $OAuthRequest = RequestFactory::fromPsr($Request);
        $preferredLanguage = $this->getPreferredLanguage($OAuthRequest);
        $Locale = QUI::getLocale();
        $previousLanguage = $Locale->getCurrent();
        $language = $preferredLanguage ?? $this->getProjectLanguage() ?? $previousLanguage;
        $restoreLanguage = $language !== $previousLanguage;

        if ($restoreLanguage) {
            $Locale->setCurrent($language);
        }

        try {
            $OAuthResponse = new OAuth2\Response();
            $OAuthServer = Server::getInstance()->getOAuth2Server();
            $isPost = strtoupper($Request->getMethod()) === 'POST';

            if (!$OAuthServer->validateAuthorizeRequest($OAuthRequest, $OAuthResponse)) {
                if ($isPost && is_string($OAuthRequest->request('_oauth_consent_token'))) {
                    return $this->renderAuthorizationResult($OAuthResponse);
                }

                return RestProvider::fromOAuthResponse($OAuthResponse);
            }

            $User = Handler::getSessionUser();

            if (!QUI::getUsers()->isAuth($User)) {
                $returnUri = $isPost
                    ? $this->getAuthorizationRetryUri($Request, $OAuthRequest, $preferredLanguage)
                    : (string)$Request->getUri();

                return $this->renderLoginRequired($Request, $returnUri);
            }

            if ($isPost) {
                if (!$this->consumeConsentToken($OAuthRequest, (string)$User->getUUID())) {
                    return $this->renderExpiredConsent($Request, $OAuthRequest, $preferredLanguage);
                }

                $decision = $OAuthRequest->request('decision');
                $OAuthServer->handleAuthorizeRequest(
                    $OAuthRequest,
                    $OAuthResponse,
                    $decision === 'approve',
                    (string)$User->getUUID()
                );

                return $this->renderAuthorizationResult($OAuthResponse);
            }

            return $this->renderConsent(
                $Request,
                $OAuthRequest,
                $this->createConsentToken($OAuthRequest, (string)$User->getUUID()),
                $preferredLanguage
            );
        } finally {
            if ($restoreLanguage) {
                $Locale->setCurrent($previousLanguage);
            }
        }
    }

    private function renderLoginRequired(ServerRequestInterface $Request, string $returnUri): Response
    {
        $Locale = QUI::getLocale();
        $project = $this->getProjectIdentity($Request);
        $title = $Locale->get('quiqqer/oauth-server', 'oauth.authorize.login.title');
        $body = $this->renderDocumentStart($title . ' – ' . $project['name'], head: $this->renderLoginHeader())
            . '<body class="quiqqer-oauth-authorization">'
            . '<main class="quiqqer-oauth-authorization-main">'
            . '<article class="quiqqer-oauth-authorization-card" aria-labelledby="oauth-login-title">'
            . $this->renderProjectIdentity($project)
            . '<section class="quiqqer-oauth-authorization-content">'
            . '<h1 id="oauth-login-title">'
            . self::escape($title)
            . '</h1><p class="quiqqer-oauth-authorization-description">'
            . self::escape($Locale->get('quiqqer/oauth-server', 'oauth.authorize.login.description'))
            . '</p><div class="quiqqer-oauth-authorization-login" '
            . 'id="quiqqer-oauth-login-control" aria-live="polite"></div>'
            . $this->renderLoginRegistration()
            . '</section></article></main>'
            . $this->renderLoginScripts($returnUri)
            . '</body></html>';

        return $this->htmlResponse(200, $body, true);
    }

    private function renderLoginHeader(): string
    {
        $Template = new QUI\Template();

        try {
            QUI::getEvents()->fireEvent('quiqqerOAuthLoginHeader', [$Template]);
        } catch (\Exception $Exception) {
            QUI\System\Log::writeException($Exception);
        }

        try {
            $iconStylesheets = QUI\Icons\Handler::getInstance()?->getCSSFiles() ?? [];

            foreach ($iconStylesheets as $stylesheet) {
                $Template->extendHeaderWithCSSFile(self::escape($stylesheet));
            }
        } catch (\Exception $Exception) {
            QUI\System\Log::writeException($Exception);
        }

        return implode('', $Template->getExtendHeader());
    }

    private function renderLoginRegistration(): string
    {
        $Project = null;
        $registrationUrl = '';

        try {
            $Project = QUI::getRewrite()->getProject();

            if ($Project !== null) {
                $registrationUrl = $this->getRegistrationUrl($Project);
            }
        } catch (QUI\Exception $Exception) {
            QUI\System\Log::writeException($Exception);
        }

        try {
            return QUI::getTemplateManager()->fetchTemplate(
                __DIR__ . '/AuthorizationEndpoint.Registration.html',
                [
                    'Project' => $Project,
                    'registrationUrl' => $registrationUrl
                ]
            );
        } catch (\Exception $Exception) {
            QUI\System\Log::writeException($Exception);

            return '';
        }
    }

    private function getRegistrationUrl(QUI\Projects\Project $Project): string
    {
        $registrationTypes = [
            'quiqqer/frontend-users:types/registration',
            'quiqqer/frontend-users:types/registrationSignUp'
        ];

        foreach ($registrationTypes as $type) {
            $sites = $Project->getSites([
                'where' => [
                    'type' => $type
                ],
                'limit' => 1
            ]);

            if (is_array($sites) && $sites !== []) {
                $Site = reset($sites);

                if ($Site instanceof QUI\Interfaces\Projects\Site) {
                    return $Site->getUrlRewritten();
                }
            }
        }

        return '';
    }

    private function renderConsent(
        ServerRequestInterface $Request,
        OAuth2\Request $OAuthRequest,
        string $consentToken,
        ?string $preferredLanguage
    ): Response {
        $clientId = (string)$OAuthRequest->query('client_id', $OAuthRequest->request('client_id'));
        $client = StorageFactory::create()->getClientDetails($clientId);
        $clientName = is_array($client) && !empty($client['name'])
            ? (string)$client['name']
            : $clientId;
        $scope = (string)$OAuthRequest->query('scope', $OAuthRequest->request('scope'));
        $scopes = array_values(array_filter(explode(' ', $scope)));
        $Locale = QUI::getLocale();
        $project = $this->getProjectIdentity($Request);
        $title = $Locale->get('quiqqer/oauth-server', 'oauth.authorize.consent.title');
        $Presentation = new Presentation(
            $title,
            $Locale->get('quiqqer/oauth-server', 'oauth.authorize.consent.description', [
                'client' => $clientName
            ])
        );

        $Presentation->addSection(
            $Locale->get(
                'quiqqer/oauth-server',
                'oauth.authorize.consent.scopes'
            ),
            $scopes
        );

        $Context = new Context(
            Handler::getSessionUser(),
            $clientId,
            $clientName,
            (string)$OAuthRequest->query(
                'resource',
                $OAuthRequest->request('resource')
            ),
            $scopes
        );

        try {
            QUI::getEvents()->fireEvent(
                'quiqqerOAuthConsentPresentation',
                [$Context, $Presentation]
            );
        } catch (\Throwable $Exception) {
            QUI\System\Log::writeException($Exception);
        }

        $hiddenFields = '';

        foreach ($this->getAuthorizationParameters($OAuthRequest, $preferredLanguage) as $name => $value) {
            $hiddenFields .= '<input type="hidden" name="' . self::escape($name)
                . '" value="' . self::escape($value) . '">';
        }

        $form = '<form class="quiqqer-oauth-authorization-actions" method="post" action="'
            . self::escape($Request->getUri()->getPath()) . '">'
            . $hiddenFields
            . '<input type="hidden" name="_oauth_consent_token" value="' . self::escape($consentToken) . '">'
            . '<button class="quiqqer-oauth-authorization-button quiqqer-oauth-authorization-button--secondary" '
            . 'type="submit" name="decision" value="deny">'
            . self::escape($Locale->get('quiqqer/oauth-server', 'oauth.authorize.consent.deny'))
            . '</button>'
            . '<button class="quiqqer-oauth-authorization-button quiqqer-oauth-authorization-button--primary" '
            . 'type="submit" name="decision" value="approve">'
            . self::escape($Locale->get('quiqqer/oauth-server', 'oauth.authorize.consent.approve'))
            . '</button></form>';

        $body = $this->renderDocumentStart(
            $Presentation->getTitle() . ' – ' . $project['name']
        )
            . '<body class="quiqqer-oauth-authorization quiqqer-oauth-authorization--consent">'
            . '<main class="quiqqer-oauth-authorization-main">'
            . '<article class="quiqqer-oauth-authorization-card '
            . 'quiqqer-oauth-authorization-card--consent" aria-labelledby="oauth-consent-title">'
            . $this->renderProjectIdentity($project)
            . '<section class="quiqqer-oauth-authorization-content '
            . 'quiqqer-oauth-authorization-content--consent">'
            . '<h1 id="oauth-consent-title">'
            . self::escape($Presentation->getTitle())
            . '</h1><p class="quiqqer-oauth-authorization-description">'
            . self::escape($Presentation->getDescription())
            . '</p><div class="quiqqer-oauth-authorization-permissionList">'
            . $this->renderConsentSections($Presentation)
            . '</div>'
            . (new QUI\Output())->parse($form)
            . '</section></article></main></body></html>';

        return $this->htmlResponse(200, $body);
    }

    private function renderAuthorizationResult(OAuth2\Response $OAuthResponse): Response
    {
        $location = $OAuthResponse->getHttpHeader('Location');

        if (!$OAuthResponse->isRedirection() || !is_string($location)) {
            return RestProvider::fromOAuthResponse($OAuthResponse);
        }

        try {
            [$callback] = ClientConfiguration::validateRedirectUris([$location], allowPrivateUse: true);
        } catch (\InvalidArgumentException) {
            return RestProvider::fromOAuthResponse($OAuthResponse);
        }

        $title = QUI::getLocale()->get('quiqqer/oauth-server', 'oauth.authorize.continue');
        $body = $this->renderDocumentStart($title, $callback)
            . '<body class="quiqqer-oauth-authorization">'
            . '<main class="quiqqer-oauth-authorization-main">'
            . '<div class="quiqqer-oauth-authorization-card quiqqer-oauth-authorization-content">'
            . '<a class="quiqqer-oauth-authorization-button quiqqer-oauth-authorization-button--primary" href="'
            . self::escape($callback) . '">'
            . self::escape($title) . '</a></div></main></body></html>';

        // Start a new navigation so the client's redirects are outside the form submission.
        return $this->htmlResponse(200, $body)->withHeader('Referrer-Policy', 'no-referrer');
    }

    private function renderConsentSections(
        Presentation $Presentation
    ): string {
        $result = '';

        foreach ($Presentation->getSections() as $index => $section) {
            $headingId = 'oauth-consent-section-' . $index;
            $items = '';

            foreach ($section['items'] as $item) {
                $type = '';

                if ($item['type'] !== '') {
                    $type = '<span class="quiqqer-oauth-authorization-permissionType">'
                        . self::escape($item['type'])
                        . '</span> ';
                }

                $items .= '<li><span class="quiqqer-oauth-authorization-permission">'
                    . $type
                    . '<code>' . self::escape($item['name']) . '</code>'
                    . '</span></li>';
            }

            $result .= '<section class="quiqqer-oauth-authorization-permissions" '
                . 'aria-labelledby="' . $headingId . '">'
                . '<h2 id="' . $headingId . '">'
                . self::escape($section['title'])
                . '</h2><ul>' . $items . '</ul></section>';
        }

        return $result;
    }

    private function renderExpiredConsent(
        ServerRequestInterface $Request,
        OAuth2\Request $OAuthRequest,
        ?string $preferredLanguage
    ): Response {
        $Locale = QUI::getLocale();
        $project = $this->getProjectIdentity($Request);
        $title = $Locale->get(
            'quiqqer/oauth-server',
            'oauth.authorize.expired.title'
        );
        $retryUri = $this->getAuthorizationRetryUri($Request, $OAuthRequest, $preferredLanguage);
        $body = $this->renderDocumentStart($title . ' – ' . $project['name'])
            . '<body class="quiqqer-oauth-authorization">'
            . '<main class="quiqqer-oauth-authorization-main">'
            . '<article class="quiqqer-oauth-authorization-card" aria-labelledby="oauth-expired-title">'
            . $this->renderProjectIdentity($project)
            . '<section class="quiqqer-oauth-authorization-content">'
            . '<h1 id="oauth-expired-title">' . self::escape($title) . '</h1>'
            . '<p class="quiqqer-oauth-authorization-description">'
            . self::escape($Locale->get(
                'quiqqer/oauth-server',
                'oauth.authorize.expired.description'
            ))
            . '</p><div class="quiqqer-oauth-authorization-actions">'
            . '<a class="quiqqer-oauth-authorization-button '
            . 'quiqqer-oauth-authorization-button--primary" href="'
            . self::escape($retryUri) . '">'
            . self::escape($Locale->get(
                'quiqqer/oauth-server',
                'oauth.authorize.expired.action'
            ))
            . '</a></div></section></article></main></body></html>';

        return $this->htmlResponse(400, $body);
    }

    private function htmlResponse(
        int $status,
        string $body,
        bool $loginControl = false
    ): Response {
        $Response = new Response($status);
        $Response->getBody()->write($body);

        return $Response
            ->withHeader('Content-Type', 'text/html; charset=utf-8')
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('Pragma', 'no-cache')
            ->withHeader(
                'Content-Security-Policy',
                $this->getContentSecurityPolicy($loginControl)
            );
    }

    private function getContentSecurityPolicy(bool $loginControl): string
    {
        $directives = [
            'default-src' => ["'none'"],
            'base-uri' => ["'none'"],
            'form-action' => ["'self'"],
            'frame-ancestors' => ["'none'"],
            'img-src' => ["'self'", 'data:'],
            'style-src' => ["'self'"]
        ];

        if ($loginControl) {
            $directives['style-src'][] = "'unsafe-inline'";
            $directives['script-src'] = ["'self'"];
            $directives['connect-src'] = ["'self'"];
            $directives['font-src'] = ["'self'", 'data:'];

            foreach (AuthHandler::getInstance()->getFrontendLoginContentSecurityPolicySources() as $name => $sources) {
                $directives[$name] = array_merge($directives[$name] ?? [], $sources);
            }
        }

        $serializedDirectives = [];

        foreach ($directives as $name => $sources) {
            $serializedDirectives[] = $name . ' ' . implode(' ', $sources);
        }

        return implode('; ', $serializedDirectives);
    }

    private function getAuthorizationRetryUri(
        ServerRequestInterface $Request,
        OAuth2\Request $OAuthRequest,
        ?string $preferredLanguage
    ): string {
        $query = $this->getAuthorizationParameters($OAuthRequest, $preferredLanguage);

        return $Request->getUri()->getPath() . '?' . http_build_query($query);
    }

    /** @return array<string, string> */
    private function getAuthorizationParameters(OAuth2\Request $Request, ?string $preferredLanguage): array
    {
        $query = [];

        foreach (
            [
                'response_type',
                'client_id',
                'redirect_uri',
                'scope',
                'state',
                'code_challenge',
                'code_challenge_method',
                'resource'
            ] as $name
        ) {
            $value = $Request->query($name, $Request->request($name));

            if (is_string($value) && $value !== '') {
                $query[$name] = $value;
            }
        }

        if ($preferredLanguage !== null) {
            $query['ui_locales'] = $preferredLanguage;
        }

        return $query;
    }

    private function renderLoginScripts(string $returnUri): string
    {
        $language = QUI::getLocale()->getCurrent();
        $scriptAttributes = [
            'data-return-uri' => $returnUri,
            'data-language' => $language,
            'data-locale' => $this->getLoginLocaleConfiguration($language),
            'data-url-dir' => URL_DIR,
            'data-url-bin-dir' => URL_BIN_DIR,
            'data-url-opt-dir' => URL_OPT_DIR,
            'data-url-sys-dir' => URL_SYS_DIR,
            'data-url-var-dir' => URL_VAR_DIR
        ];
        $attributes = '';

        foreach ($scriptAttributes as $name => $value) {
            $attributes .= ' ' . $name . '="' . self::escape($value) . '"';
        }

        return '<script src="'
            . self::escape(
                URL_OPT_DIR
                . 'bin/quiqqer-asset/requirejs/requirejs/require.js'
            )
            . '"></script><script src="'
            . self::escape(URL_OPT_DIR . 'bin/qui/qui/lib/mootools-core.js')
            . '"></script><script src="'
            . self::escape(URL_OPT_DIR . 'bin/qui/qui/lib/mootools-more.js')
            . '"></script><script src="'
            . self::escape(URL_OPT_DIR . 'bin/qui/qui/lib/moofx.js')
            . '"></script><script src="'
            . self::escape(
                URL_OPT_DIR
                . 'quiqqer/oauth-server/bin/js/authorization-login.js'
            )
            . '"' . $attributes . '></script>';
    }

    private function getLoginLocaleConfiguration(string $language): string
    {
        $manifest = [];
        $files = [];

        try {
            // Older supported installations publish legacy language files only.
            if ((new \ReflectionClass(QUI\Translator::class))->hasMethod('getJSContextManifest')) {
                $manifest = QUI\Translator::getJSContextManifest();

                if (in_array('frontend', $manifest['contexts'], true)) {
                    $files = QUI\Translator::getJSContextTranslationFiles($language, 'frontend', $manifest);
                }
            }

            if ($files === []) {
                $files = QUI\Translator::getJSTranslationFiles($language);
            }
        } catch (\Exception $Exception) {
            QUI\System\Log::writeException($Exception);
        }

        $modules = array_map(
            static fn (string $prefix): string => $prefix . '/' . $language,
            $files === [] ? ['locale/quiqqer/core'] : array_keys($files)
        );

        return json_encode([
            'manifest' => $manifest,
            'modules' => $modules
        ], JSON_THROW_ON_ERROR);
    }

    private function renderDocumentStart(string $title, ?string $callback = null, string $head = ''): string
    {
        $refresh = $callback === null
            ? ''
            : '<meta http-equiv="refresh" content="0;url=' . self::escape($callback) . '">';

        return '<!doctype html><html lang="' . self::escape(QUI::getLocale()->getCurrent()) . '">'
            . '<head><meta charset="utf-8">'
            . $refresh
            . '<meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>' . self::escape($title) . '</title>'
            . '<link rel="stylesheet" href="'
            . self::escape(URL_OPT_DIR . 'quiqqer/core/bin/css/variables.css')
            . '"><link rel="stylesheet" href="'
            . self::escape(URL_OPT_DIR . 'quiqqer/oauth-server/bin/css/authorization.css')
            . '">' . $head . '</head>';
    }

    /**
     * The rewrite resolves the project from the current request domain.
     *
     * @return array{name: string, logo: string|null}
     */
    private function getProjectIdentity(ServerRequestInterface $Request): array
    {
        $projectName = $Request->getUri()->getHost();
        $logo = null;

        if ($projectName === '') {
            $projectName = 'QUIQQER';
        }

        try {
            $Project = QUI::getRewrite()->getProject();

            if (!$Project) {
                return [
                    'name' => $projectName,
                    'logo' => null
                ];
            }

            $projectName = trim($Project->getTitle());

            if ($projectName === '') {
                $projectName = trim($Project->getName());
            }

            if ($projectName === '') {
                $projectName = $Request->getUri()->getHost() ?: 'QUIQQER';
            }

            if ($Project->getConfig('logo')) {
                $Logo = $Project->getMedia()->getLogoImage();
                $logo = $Logo?->getSizeCacheUrl(320, 120);
            }
        } catch (QUI\Exception) {
        }

        return [
            'name' => $projectName,
            'logo' => $logo
        ];
    }

    private function getPreferredLanguage(OAuth2\Request $Request): ?string
    {
        $preferences = $Request->query('ui_locales', $Request->request('ui_locales'));

        if (!is_string($preferences) || $preferences === '') {
            return null;
        }

        $availableLanguages = QUI::availableLanguages();
        // Match BCP 47 language tags before reducing them to a QUIQQER language code.
        $languageTagPattern = '/\A(?:[a-z]{2,3}(?:-[a-z]{3}){0,3}|[a-z]{4,8})'
            . '(?:-[a-z]{4})?(?:-(?:[a-z]{2}|[0-9]{3}))?'
            . '(?:-(?:[a-z0-9]{5,8}|[0-9][a-z0-9]{3}))*'
            . '(?:-[0-9a-wy-z](?:-[a-z0-9]{2,8})+)*'
            . '(?:-x(?:-[a-z0-9]{1,8})+)?\z/i';

        foreach (explode(' ', $preferences) as $tag) {
            if (preg_match($languageTagPattern, $tag) !== 1) {
                continue;
            }

            $language = strtolower(explode('-', $tag, 2)[0]);

            if (in_array($language, $availableLanguages, true)) {
                return $language;
            }
        }

        return null;
    }

    private function getProjectLanguage(): ?string
    {
        try {
            $Project = QUI::getRewrite()->getProject();

            if (!$Project) {
                return null;
            }

            $language = trim($Project->getLang());

            return $language !== '' ? $language : null;
        } catch (QUI\Exception) {
            return null;
        }
    }

    /**
     * @param array{name: string, logo: string|null} $project
     */
    private function renderProjectIdentity(array $project): string
    {
        if ($project['logo'] !== null) {
            return '<header class="quiqqer-oauth-authorization-brand">'
                . '<img class="quiqqer-oauth-authorization-logo" src="'
                . self::escape($project['logo'])
                . '" alt="' . self::escape($project['name']) . '">'
                . '</header>';
        }

        return '<header class="quiqqer-oauth-authorization-brand">'
            . '<p class="quiqqer-oauth-authorization-brandName">'
            . self::escape($project['name'])
            . '</p>'
            . '</header>';
    }

    private function createConsentToken(OAuth2\Request $Request, string $userUuid): string
    {
        $token = bin2hex(random_bytes(32));
        $consents = QUI::getSession()->get(self::SESSION_KEY);
        $consents = is_array($consents) ? $consents : [];
        $now = time();

        foreach ($consents as $key => $consent) {
            if (!is_array($consent) || (int)($consent['expires'] ?? 0) < $now) {
                unset($consents[$key]);
            }
        }

        $consents[$token] = [
            'fingerprint' => $this->fingerprint($Request),
            'user_uuid' => $userUuid,
            'expires' => $now + self::CONSENT_LIFETIME
        ];
        QUI::getSession()->set(self::SESSION_KEY, array_slice($consents, -10, null, true));

        return $token;
    }

    private function consumeConsentToken(OAuth2\Request $Request, string $userUuid): bool
    {
        $token = $Request->request('_oauth_consent_token');

        if (!is_string($token) || $token === '') {
            return false;
        }

        $consents = QUI::getSession()->get(self::SESSION_KEY);

        if (!is_array($consents) || !isset($consents[$token]) || !is_array($consents[$token])) {
            return false;
        }

        $consent = $consents[$token];
        unset($consents[$token]);
        QUI::getSession()->set(self::SESSION_KEY, $consents);

        return (int)($consent['expires'] ?? 0) >= time()
            && hash_equals((string)($consent['user_uuid'] ?? ''), $userUuid)
            && hash_equals((string)($consent['fingerprint'] ?? ''), $this->fingerprint($Request));
    }

    private function fingerprint(OAuth2\Request $Request): string
    {
        $parameters = [];

        foreach (
            [
                'response_type',
                'client_id',
                'redirect_uri',
                'scope',
                'state',
                'code_challenge',
                'code_challenge_method',
                'resource'
            ] as $name
        ) {
            $parameters[$name] = (string)$Request->query($name, $Request->request($name));
        }

        return hash('sha256', json_encode($parameters, JSON_THROW_ON_ERROR));
    }

    private static function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
