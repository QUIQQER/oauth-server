<?php

if (!defined('QUIQQER_SYSTEM')) {
    define('QUIQQER_SYSTEM', true);
}

if (!defined('QUIQQER_AJAX')) {
    define('QUIQQER_AJAX', true);
}

putenv("QUIQQER_OTHER_AUTOLOADERS=KEEP");

require_once __DIR__ . '/../../../../bootstrap.php';

if (!class_exists(QUI\FrontendUsers\Controls\Profile\AbstractProfileControl::class)) {
    require_once __DIR__ . '/phpstan-shims/AbstractProfileControl.php';
}

if (!class_exists(QUI\CSRF\Events\FormCsrfValidationEvent::class)) {
    require_once __DIR__ . '/phpstan-shims/FormCsrfValidationEvent.php';
}
