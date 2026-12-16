<?php

declare(strict_types=1);

namespace MonkeysLegion\Framework\Runtime;

use MonkeysLegion\Contracts\ResetInterface;
use PDO;

/** Checks only connections explicitly enlisted by the application; never opens connections. */
final class TransactionGuard implements ResetInterface
{
    /** @var array<int, PDO> */
    private array $connections = [];

    public function enlist(PDO $pdo): void
    {
        $this->connections[spl_object_id($pdo)] = $pdo;
    }

    public function reset(): void
    {
        $connections = $this->connections;
        $this->connections = [];
        $leaked = 0;
        $failure = null;
        foreach ($connections as $pdo) {
            try {
                if ($pdo->inTransaction()) {
                    ++$leaked;
                    if (!$pdo->rollBack()) {
                        throw new \RuntimeException('Could not roll back an unfinished transaction.');
                    }
                }
            } catch (\Throwable $error) {
                $failure ??= $error;
            }
        }

        if ($failure !== null || $leaked > 0) {
            throw new \RuntimeException('Request ended with unfinished or unverifiable database transactions.', 0, $failure);
        }
    }
}
