<?php
// SPDX-License-Identifier: MPL-2.0
// Synthetic false-positive regression fixture: all patterns here use safe controls.

declare(strict_types=1);

// Commented-out examples must never trigger findings:
// echo $_GET['display_name'];
// $pdo->query("SELECT * FROM items WHERE id = " . $_GET['id']);

// Dev-environment guarded cookie configuration must not flag production KLY-SESSION-001.
if (getenv('APP_ENV') === 'local') {
    ini_set('session.cookie_secure', '0');
}

// Parameterized SQL query (safe against KLY-SQL-001).
function fetchItem(\PDO $pdo, string $itemId): array
{
    $stmt = $pdo->prepare('SELECT id, title FROM items WHERE id = :id');
    $stmt->execute([':id' => $itemId]);
    return $stmt->fetchAll(\PDO::FETCH_ASSOC);
}

// Escaped HTML output (safe against KLY-XSS-001).
function renderGreeting(): void
{
    $name = $_GET['name'] ?? 'guest';
    echo htmlspecialchars($name, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// Canonicalized path containment (safe against KLY-FILE-002).
function readExportedDoc(string $baseDir): string
{
    $requested = $_GET['doc'] ?? 'readme.txt';
    $resolvedBase = realpath($baseDir);
    $candidate = realpath($resolvedBase . DIRECTORY_SEPARATOR . basename($requested));
    if ($candidate === false || !str_starts_with($candidate, $resolvedBase . DIRECTORY_SEPARATOR)) {
        return '';
    }
    return file_get_contents($candidate) ?: '';
}

// Static non-user-controlled utility call (safe against KLY-CODE-001).
function checkSystemDate(): string
{
    $output = [];
    exec('date -u', $output);
    return implode("\n", $output);
}
