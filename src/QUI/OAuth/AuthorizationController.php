<?php

namespace QUI\OAuth;

use Doctrine\DBAL\Connection;
use OAuth2\Controller\AuthorizeController;
use OAuth2\RequestInterface;
use OAuth2\ResponseInterface;
use QUI;
use QUI\OAuth\Clients\ClientLock;
use QUI\OAuth\Clients\Handler;
use QUI\REST\Server as RestServer;

final class AuthorizationController extends AuthorizeController
{
    private ?string $codeChallenge = null;
    private ?string $codeChallengeMethod = null;
    private ?string $resource = null;

    public function validateAuthorizeRequest(RequestInterface $request, ResponseInterface $response): bool
    {
        if (!parent::validateAuthorizeRequest($request, $response)) {
            return false;
        }

        $clientId = $this->getClientId();
        $client = $this->clientStorage->getClientDetails($clientId);
        $redirectUri = $this->getRedirectUri();

        if (
            is_string($redirectUri)
            && ClientConfiguration::isPrivateUseRedirectUri($redirectUri)
            && (
                ($client['token_endpoint_auth_method'] ?? null) !== 'none'
                || !in_array($redirectUri, explode(' ', (string)($client['redirect_uri'] ?? '')), true)
            )
        ) {
            $response->setError(
                400,
                'redirect_uri_mismatch',
                'The app redirect URI is not registered for this client.'
            );

            return false;
        }

        $codeChallenge = $request->query('code_challenge', $request->request('code_challenge'));
        $codeChallengeMethod = $request->query(
            'code_challenge_method',
            $request->request('code_challenge_method')
        );

        if (
            !is_string($codeChallenge)
            || preg_match('/^[A-Za-z0-9_-]{43}$/', $codeChallenge) !== 1
        ) {
            return $this->setRedirectError(
                $response,
                'invalid_request',
                'A valid PKCE code challenge is required.'
            );
        }

        if ($codeChallengeMethod !== 'S256') {
            return $this->setRedirectError(
                $response,
                'invalid_request',
                'Only the PKCE S256 code challenge method is supported.'
            );
        }

        $allowedResources = ClientConfiguration::decodeResources(
            $client['allowed_resources'] ?? null
        );
        $requestedResource = $request->query('resource', $request->request('resource'));
        $isDynamicRegistration = ClientConfiguration::isDynamicRegistration(
            $client['allowed_resources'] ?? null
        );
        $issuer = Metadata::resource(RestServer::getCurrentInstance());

        if ($isDynamicRegistration && $allowedResources === []) {
            if (!is_string($requestedResource) || $requestedResource === '') {
                return $this->setRedirectError(
                    $response,
                    'invalid_target',
                    'The resource parameter is required for dynamically registered clients.'
                );
            }

            try {
                $bound = Handler::bindDynamicAuthorizationClientResource(
                    $clientId,
                    $requestedResource,
                    $issuer
                );
            } catch (\InvalidArgumentException) {
                $bound = false;
            } catch (\Throwable $Exception) {
                \QUI\System\Log::writeException($Exception);
                $bound = false;
            }

            if (!$bound) {
                return $this->setRedirectError(
                    $response,
                    'invalid_target',
                    'The requested resource cannot be registered for this client.'
                );
            }

            $allowedResources = [$requestedResource];
        }

        if ($requestedResource === null || $requestedResource === '') {
            if (count($allowedResources) !== 1) {
                return $this->setRedirectError(
                    $response,
                    'invalid_target',
                    'The resource parameter is required for this client.'
                );
            }

            $requestedResource = $allowedResources[0];
        }

        if (
            !is_string($requestedResource)
            || !in_array($requestedResource, $allowedResources, true)
        ) {
            return $this->setRedirectError(
                $response,
                'invalid_target',
                'The requested resource is not registered for this client.'
            );
        }

        if ($isDynamicRegistration) {
            try {
                DynamicResourceTrustPolicy::validate(
                    $requestedResource,
                    $issuer
                );
            } catch (\InvalidArgumentException) {
                return $this->setRedirectError(
                    $response,
                    'invalid_target',
                    'The requested resource is no longer trusted for dynamic clients.'
                );
            }
        }

        $this->codeChallenge = $codeChallenge;
        $this->codeChallengeMethod = $codeChallengeMethod;
        $this->resource = $requestedResource;

        return true;
    }

    public function handleAuthorizeRequest(
        RequestInterface $request,
        ResponseInterface $response,
        $is_authorized,
        $user_id = null
    ): void {
        $clientId = $request->query('client_id', $request->request('client_id'));

        if ($is_authorized === true && is_string($clientId)) {
            $client = $this->clientStorage->getClientDetails($clientId);

            if (ClientConfiguration::isDynamicRegistration($client['allowed_resources'] ?? null)) {
                QUI::getDataBaseConnection()->transactional(function (Connection $Connection) use (
                    $clientId,
                    $request,
                    $response,
                    $user_id
                ): void {
                    if (!ClientLock::acquire($Connection, $clientId)) {
                        $response->setError(400, 'invalid_client', 'The client id supplied is invalid.');
                        return;
                    }

                    $this->respondToAuthorization($request, $response, true, $user_id);
                });

                return;
            }
        }

        $this->respondToAuthorization($request, $response, $is_authorized, $user_id);
    }

    private function respondToAuthorization(
        RequestInterface $request,
        ResponseInterface $response,
        mixed $is_authorized,
        mixed $user_id
    ): void {
        $redirectUri = $request->query('redirect_uri', $request->request('redirect_uri'));

        if (
            $is_authorized !== true
            || !is_string($redirectUri)
            || !ClientConfiguration::isPrivateUseRedirectUri($redirectUri)
        ) {
            parent::handleAuthorizeRequest($request, $response, $is_authorized, $user_id);
            return;
        }

        if (!$this->validateAuthorizeRequest($request, $response)) {
            return;
        }

        $parameters = $this->buildAuthorizeParameters($request, $response, $user_id);
        [, $responseParameters] = $this->responseTypes['code']->getAuthorizeResponse($parameters, $user_id);

        // The library inserts an authority separator when it rebuilds a successful redirect.
        $registeredQuery = parse_url($redirectUri, PHP_URL_QUERY);
        $separator = match ($registeredQuery) {
            null => '?',
            '' => '',
            default => '&'
        };
        $callback = $redirectUri . $separator . http_build_query($responseParameters['query'], '', '&');

        $response->setRedirect($this->config['redirect_status_code'], $callback);
    }

    /**
     * @param RequestInterface $request
     * @param ResponseInterface $response
     * @param mixed $user_id
     * @return array<string, mixed>
     */
    protected function buildAuthorizeParameters($request, $response, $user_id): array
    {
        $parameters = parent::buildAuthorizeParameters($request, $response, $user_id);
        $parameters['code_challenge'] = $this->codeChallenge;
        $parameters['code_challenge_method'] = $this->codeChallengeMethod;
        $parameters['resource'] = $this->resource;

        return $parameters;
    }

    private function setRedirectError(
        ResponseInterface $response,
        string $error,
        string $description
    ): false {
        $response->setRedirect(
            302,
            $this->getRedirectUri(),
            (string)$this->getState(),
            $error,
            $description
        );

        return false;
    }
}
