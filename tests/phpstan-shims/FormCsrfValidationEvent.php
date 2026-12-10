<?php

declare(strict_types=1);

namespace QUI\CSRF\Events;

final class FormCsrfValidationEvent
{
    private bool $exempt = false;

    public function __construct(
        public readonly string $method,
        public readonly string $path
    ) {
    }

    public function exempt(): void
    {
        $this->exempt = true;
    }

    public function isExempt(): bool
    {
        return $this->exempt;
    }
}
