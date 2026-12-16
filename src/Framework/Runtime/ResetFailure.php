<?php

declare(strict_types=1);

namespace MonkeysLegion\Framework\Runtime;

/** The handler must be retired once cleanup fails. */
final class ResetFailure extends \RuntimeException
{
    /** @param non-empty-list<\Throwable> $cleanupErrors */
    public function __construct(
        public readonly array $cleanupErrors,
        ?\Throwable $requestError = null,
    ) {
        parent::__construct('Request cleanup failed; retire this handler.', 0, $requestError ?? $cleanupErrors[0]);
    }
}
