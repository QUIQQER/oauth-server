<?php

declare(strict_types=1);

namespace QUITest\QUI\OAuth\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use QUI;
use QUI\CSRF\Events\FormCsrfValidationEvent;
use QUI\OAuth\EventHandler;
use QUI\REST\Settings;
use Symfony\Component\HttpFoundation\Request;

final class FormCsrfValidationTest extends TestCase
{
    #[DataProvider('oauthRequests')]
    public function testOnlyOAuthProtocolRequestsAreExempt(
        string $method,
        string $path,
        string $basePath,
        string $requestHost,
        bool $expected
    ): void {
        $Config = Settings::getConfig();
        $previousBasePath = $Config->getValue('general', 'basePath');
        $previousBaseHost = $Config->getValue('general', 'baseHost');
        $PreviousRequest = QUI::$Request;
        $Config->setValue('general', 'basePath', $basePath);
        $Config->setValue('general', 'baseHost', 'https://oauth.example.test');
        QUI::$Request = Request::create('https://' . $requestHost . $path, $method);

        try {
            $Event = new FormCsrfValidationEvent($method, $path);
            EventHandler::onFormCsrfValidation($Event);

            self::assertSame($expected, $Event->isExempt());
        } finally {
            $Config->setValue('general', 'basePath', $previousBasePath);
            $Config->setValue('general', 'baseHost', $previousBaseHost);
            QUI::$Request = $PreviousRequest;
        }
    }

    /** @return iterable<string, array{string, string, string, string, bool}> */
    public static function oauthRequests(): iterable
    {
        $host = 'oauth.example.test';

        yield 'registration' => ['POST', '/api/oauth/register', '/api', $host, true];
        yield 'token exchange' => ['POST', '/api/oauth/token', '/api', $host, true];
        yield 'custom REST base path' => ['POST', '/services/v1/oauth/register', '/services/v1/', $host, true];
        yield 'OAuth consent form' => ['POST', '/api/oauth/authorize', '/api', $host, false];
        yield 'different host' => ['POST', '/api/oauth/register', '/api', 'other.example.test', false];
        yield 'different REST base path' => ['POST', '/other/oauth/register', '/api', $host, false];
        yield 'different method' => ['PUT', '/api/oauth/register', '/api', $host, false];
        yield 'different endpoint' => ['POST', '/api/oauth/register/example', '/api', $host, false];
    }
}
