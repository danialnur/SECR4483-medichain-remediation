<?php
/**
 * env_loader.php - Minimal .env parser
 * -------------------------------------------------------------
 * Decouples secrets from source code. In production this role is
 * normally filled by vlucas/phpdotenv; a tiny hand-rolled parser is
 * shown here for transparency/auditability in the assessment context.
 */

declare(strict_types=1);

$envPath = __DIR__ . '/.env';

if (is_readable($envPath)) {
    foreach (file($envPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#')) {
            continue;
        }
        [$name, $value] = array_pad(explode('=', $line, 2), 2, '');
        $name  = trim($name);
        $value = trim($value, " \t\n\r\0\x0B\"'");

        if ($name !== '' && getenv($name) === false) {
            putenv("{$name}={$value}");
        }
    }
}
