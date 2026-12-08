<?php

namespace QUI\OAuth;

use Doctrine\DBAL\Connection;
use OAuth2;
use Psr\Http\Message\ServerRequestInterface;
use QUI;
use QUI\OAuth\Clients\ClientLock;
use QUI\REST\Response;
use QUI\REST\Server as RestServer;

final class TokenEndpoint
{
    public function handle(ServerRequestInterface $Request): Response
    {
        $Storage = StorageFactory::create();
        $OAuthRequest = RequestFactory::fromPsr($Request, $Storage);
        $OAuthResponse = new OAuth2\Response();
        // Use the same credential source as the OAuth library's token controller.
        $headerClientId = $OAuthRequest->headers('PHP_AUTH_USER');
        $clientId = $headerClientId !== null && $OAuthRequest->headers('PHP_AUTH_PW') !== null
            ? $headerClientId
            : $OAuthRequest->request('client_id');
        $client = is_string($clientId) && $clientId !== '' ? $Storage->getClientDetails($clientId) : false;

        if (is_string($clientId) && ClientConfiguration::isDynamicRegistration($client['allowed_resources'] ?? null)) {
            return QUI::getDataBaseConnection()->transactional(function (Connection $Connection) use (
                $clientId,
                $OAuthRequest,
                $OAuthResponse,
                $Storage
            ): Response {
                if (!ClientLock::acquire($Connection, $clientId)) {
                    $OAuthResponse->setError(400, 'invalid_client', 'The client id supplied is invalid.');

                    return RestProvider::fromOAuthResponse($OAuthResponse);
                }

                return $this->issueTokens($OAuthRequest, $OAuthResponse, $Storage);
            });
        }

        return $this->issueTokens($OAuthRequest, $OAuthResponse, $Storage);
    }

    private function issueTokens(OAuth2\Request $OAuthRequest, OAuth2\Response $OAuthResponse, Storage $Storage): Response
    {
        try {
            $resource = $this->resolveResource($OAuthRequest, $Storage);
        } catch (\InvalidArgumentException $Exception) {
            $OAuthResponse->setError(400, 'invalid_target', $Exception->getMessage());

            return RestProvider::fromOAuthResponse($OAuthResponse);
        }

        Server::getInstance()->getOAuth2Server()->handleTokenRequest(
            $OAuthRequest,
            $OAuthResponse
        );

        if ($OAuthResponse->getStatusCode() === 200) {
            $parameters = $OAuthResponse->getParameters();

            if (array_key_exists('scope', $parameters) && $parameters['scope'] === null) {
                unset($parameters['scope']);
                $OAuthResponse->setParameters($parameters);
            }
        }

        if ($OAuthResponse->getStatusCode() === 200 && is_string($resource) && $resource !== '') {
            $parameters = $OAuthResponse->getParameters();
            $accessToken = $parameters['access_token'] ?? null;
            $refreshToken = $parameters['refresh_token'] ?? null;

            if (is_string($accessToken) && $accessToken !== '') {
                $Storage->setAccessTokenResource($accessToken, $resource);
            }

            if (is_string($refreshToken) && $refreshToken !== '') {
                $Storage->setRefreshTokenResource($refreshToken, $resource);
            }
        }

        return RestProvider::fromOAuthResponse($OAuthResponse);
    }

    public function revoke(ServerRequestInterface $Request): Response
    {
        $Storage = StorageFactory::create();
        $OAuthRequest = RequestFactory::fromPsr($Request, $Storage);
        $OAuthResponse = new OAuth2\Response();
        $clientId = $this->getClientId($OAuthRequest);

        if (!$this->isAuthenticatedClient($OAuthRequest, $Storage, $clientId)) {
            $OAuthResponse->setError(401, 'invalid_client', 'Valid client authentication is required.');

            return RestProvider::fromOAuthResponse($OAuthResponse);
        }

        $token = $OAuthRequest->request('token');
        $hint = $OAuthRequest->request('token_type_hint');
        $tokenData = null;
        $tokenType = null;

        if (is_string($token) && $token !== '') {
            if ($hint === 'refresh_token') {
                $tokenData = $Storage->getRefreshToken($token);
                $tokenType = $tokenData === false ? null : 'refresh_token';
            } elseif ($hint === 'access_token') {
                $tokenData = $Storage->getAccessToken($token);
                $tokenType = $tokenData === false ? null : 'access_token';
            } else {
                $tokenData = $Storage->getAccessToken($token);
                $tokenType = $tokenData === false
                    ? 'refresh_token'
                    : 'access_token';
                $tokenData = $tokenData === false
                    ? $Storage->getRefreshToken($token)
                    : $tokenData;

                if ($tokenData === false) {
                    $tokenType = null;
                }
            }
        }

        if (is_array($tokenData) && !hash_equals((string)$tokenData['client_id'], $clientId)) {
            $OAuthResponse->setStatusCode(200);

            return RestProvider::fromOAuthResponse($OAuthResponse);
        }

        if (
            $tokenType === 'refresh_token'
            && is_string($token)
            && is_array($tokenData)
        ) {
            $Storage->revokeRefreshTokenFamily(
                (string)($tokenData['token_family_id'] ?? ''),
                $token
            );
            $OAuthResponse->setStatusCode(200);

            return RestProvider::fromOAuthResponse($OAuthResponse);
        }

        Server::getInstance()->getOAuth2Server()->handleRevokeRequest(
            $OAuthRequest,
            $OAuthResponse
        );

        return RestProvider::fromOAuthResponse($OAuthResponse);
    }

    private function resolveResource(OAuth2\Request $Request, Storage $Storage): ?string
    {
        $grantType = $Request->request('grant_type');
        $requestedResource = $Request->request('resource');
        $resource = null;
        $clientId = '';
        $client = null;

        if ($grantType === 'authorization_code') {
            $code = $Request->request('code');
            $data = is_string($code) ? $Storage->getAuthorizationCode($code) : false;

            if (is_array($data)) {
                $resource = $data['resource'] ?? null;
                $clientId = (string)$data['client_id'];
            }
        } elseif ($grantType === 'refresh_token') {
            $refreshToken = $Request->request('refresh_token');
            $data = is_string($refreshToken) ? $Storage->getRefreshToken($refreshToken) : false;

            if (is_array($data)) {
                $resource = $data['resource'] ?? null;
                $clientId = (string)$data['client_id'];
            }
        } elseif ($grantType === 'client_credentials') {
            $clientId = $this->getClientId($Request);
        }

        if ($clientId !== '' && ($resource === null || $resource === '')) {
            $client = $Storage->getClientDetails($clientId);
            $resources = is_array($client)
                ? ClientConfiguration::decodeResources($client['allowed_resources'] ?? null)
                : [];

            if (count($resources) === 1) {
                $resource = $resources[0];
            }
        }

        if ($requestedResource !== null && !is_string($requestedResource)) {
            throw new \InvalidArgumentException('The resource parameter must be a URI string.');
        }

        if (
            is_string($requestedResource)
            && $requestedResource !== ''
            && (!is_string($resource) || !hash_equals($resource, $requestedResource))
        ) {
            throw new \InvalidArgumentException('The requested resource does not match the authorization grant.');
        }

        if (
            $clientId !== ''
            && is_string($resource)
            && $resource !== ''
        ) {
            $client ??= $Storage->getClientDetails($clientId);

            if (
                is_array($client)
                && ClientConfiguration::isDynamicRegistration(
                    $client['allowed_resources'] ?? null
                )
            ) {
                DynamicResourceTrustPolicy::validate(
                    $resource,
                    Metadata::resource(RestServer::getCurrentInstance())
                );
            }
        }

        return is_string($resource) && $resource !== '' ? $resource : null;
    }

    private function isAuthenticatedClient(
        OAuth2\Request $Request,
        Storage $Storage,
        string $clientId
    ): bool {
        if ($clientId === '') {
            return false;
        }

        $clientSecret = $Request->headers('PHP_AUTH_PW');

        if (!is_string($clientSecret)) {
            $clientSecret = $Request->request('client_secret');
        }

        if (is_string($clientSecret) && $clientSecret !== '') {
            return $Storage->checkClientCredentials($clientId, $clientSecret);
        }

        return $Storage->isPublicClient($clientId);
    }

    private function getClientId(OAuth2\Request $Request): string
    {
        $clientId = $Request->headers('PHP_AUTH_USER');

        if (!is_string($clientId) || $clientId === '') {
            $clientId = $Request->request('client_id');
        }

        return is_string($clientId) ? $clientId : '';
    }
}
