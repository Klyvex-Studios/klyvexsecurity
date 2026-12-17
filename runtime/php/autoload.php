<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

spl_autoload_register(static function (string $class): void {
    $prefix = 'Klyvex\\Shield\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    if ($relative === '' || str_contains($relative, "\0") || str_contains($relative, '..')) {
        return;
    }

    $file = __DIR__ . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR
        . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';

    if (is_file($file)) {
        require_once $file;
    }
});
