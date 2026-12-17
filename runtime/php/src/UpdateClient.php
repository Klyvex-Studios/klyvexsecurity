<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield;

use Klyvex\Shield\Exception\ShieldException;

/**
 * Local-first HTTPS update checker and safe Composer upgrade helper for
 * klyvex-studios/klyvex-security with semantic parity to the Node.js updater.
 */
final class UpdateClient
{
    public const PACKAGE_NAME = 'klyvex-studios/klyvex-security';
    public const PACKAGE_VERSION = '0.1.0';
    public const DEFAULT_UPDATE_ENDPOINT =
        'https://github.com/Klyvex-Studios/klyvexsecurity/releases/latest/download/manifest.json';
    public const PACKAGIST_ENDPOINT =
        'https://repo.packagist.org/p2/klyvex-studios/klyvex-security.json';
    public const MAX_RESPONSE_BYTES = 262144;
    public const DEFAULT_TIMEOUT_SECONDS = 5;

    private const SEMVER_REGEX = '/^([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?$/';
    private const SHA256_REGEX = '/^[0-9a-f]{64}$/';
    private const LOOPBACK_HOSTS = ['127.0.0.1', 'localhost', '::1', '[::1]'];

    private string $packageName;
    private string $currentVersion;
    private string $endpoint;
    private ?string $fallbackEndpoint;
    private int $timeoutSeconds;
    private bool $allowInsecureLocalhost;

    /** @var callable|null */
    private $fetcher;

    /**
     * @param array<string, mixed> $options
     */
    public function __construct(array $options = [])
    {
        $this->packageName = self::PACKAGE_NAME;
        $this->allowInsecureLocalhost = (bool) ($options['allow_insecure_localhost'] ?? false);

        $rawVersion = isset($options['current_version']) && is_string($options['current_version'])
            ? $options['current_version']
            : self::PACKAGE_VERSION;
        $this->currentVersion = self::parseSemver($rawVersion)['raw'];

        $envEndpoint = getenv('KLYVEX_UPDATE_ENDPOINT');
        $rawEndpoint = isset($options['endpoint']) && is_string($options['endpoint']) && $options['endpoint'] !== ''
            ? $options['endpoint']
            : (is_string($envEndpoint) && $envEndpoint !== '' ? $envEndpoint : self::DEFAULT_UPDATE_ENDPOINT);
        $this->endpoint = self::validateEndpointUrl($rawEndpoint, $this->allowInsecureLocalhost);

        if (array_key_exists('fallback_endpoint', $options)) {
            $rawFallback = $options['fallback_endpoint'];
            $this->fallbackEndpoint = is_string($rawFallback) && $rawFallback !== ''
                ? self::validateEndpointUrl($rawFallback, $this->allowInsecureLocalhost)
                : null;
        } else {
            $this->fallbackEndpoint = self::validateEndpointUrl(
                self::PACKAGIST_ENDPOINT,
                $this->allowInsecureLocalhost
            );
        }

        $timeout = (int) ($options['timeout_seconds'] ?? self::DEFAULT_TIMEOUT_SECONDS);
        $this->timeoutSeconds = max(1, min(30, $timeout));
        $this->fetcher = isset($options['fetcher']) && is_callable($options['fetcher'])
            ? $options['fetcher']
            : null;
    }

    /**
     * @return array{raw: string, major: int, minor: int, patch: int, prerelease: list<string>}
     */
    public static function parseSemver(string $version): array
    {
        $trimmed = ltrim(trim($version), 'v');
        if (preg_match(self::SEMVER_REGEX, $trimmed, $m) !== 1) {
            throw new ShieldException('Invalid SemVer string: ' . $version);
        }
        return [
            'raw' => $trimmed,
            'major' => (int) $m[1],
            'minor' => (int) $m[2],
            'patch' => (int) $m[3],
            'prerelease' => isset($m[4]) && $m[4] !== '' ? explode('.', $m[4]) : [],
        ];
    }

    public static function compareSemver(string $a, string $b): int
    {
        $pa = self::parseSemver($a);
        $pb = self::parseSemver($b);
        foreach (['major', 'minor', 'patch'] as $part) {
            if ($pa[$part] !== $pb[$part]) {
                return $pa[$part] > $pb[$part] ? 1 : -1;
            }
        }
        $preA = $pa['prerelease'];
        $preB = $pb['prerelease'];
        if ($preA === [] && $preB === []) {
            return 0;
        }
        if ($preA === []) {
            return 1;
        }
        if ($preB === []) {
            return -1;
        }
        $len = max(count($preA), count($preB));
        for ($i = 0; $i < $len; $i++) {
            if (!isset($preA[$i])) {
                return -1;
            }
            if (!isset($preB[$i])) {
                return 1;
            }
            if ($preA[$i] === $preB[$i]) {
                continue;
            }
            $aNum = ctype_digit($preA[$i]);
            $bNum = ctype_digit($preB[$i]);
            if ($aNum && $bNum) {
                return (int) $preA[$i] > (int) $preB[$i] ? 1 : -1;
            }
            if ($aNum !== $bNum) {
                return $aNum ? -1 : 1;
            }
            return strcmp($preA[$i], $preB[$i]) > 0 ? 1 : -1;
        }
        return 0;
    }

    public static function validateEndpointUrl(string $url, bool $allowInsecureLocalhost = false): string
    {
        $trimmed = trim($url);
        if ($trimmed === '') {
            throw new ShieldException('Update endpoint URL must be a non-empty string.');
        }
        $parts = parse_url($trimmed);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            throw new ShieldException('Invalid update endpoint URL.');
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new ShieldException('Update endpoint URL must not embed credentials.');
        }
        $scheme = strtolower((string) $parts['scheme']);
        $host = strtolower((string) $parts['host']);
        $isHttps = $scheme === 'https';
        $isLoopbackHttp = $allowInsecureLocalhost
            && $scheme === 'http'
            && in_array($host, self::LOOPBACK_HOSTS, true);

        if (!$isHttps && !$isLoopbackHttp) {
            throw new ShieldException('Update endpoint must use HTTPS.');
        }
        return $trimmed;
    }

    /**
     * @return list<string>
     */
    public function buildUpdateCommand(string $targetVersion): array
    {
        $clean = self::parseSemver($targetVersion)['raw'];
        return ['composer', 'require', $this->packageName . ':^' . $clean];
    }

    /**
     * @return array<string, mixed>
     */
    public function checkUpdate(): array
    {
        $checkedAt = gmdate('Y-m-d\TH:i:s\Z');
        $parsed = null;
        $source = 'manifest';
        $usedEndpoint = $this->endpoint;
        $primaryError = null;

        try {
            $payload = $this->fetchJson($this->endpoint);
            $parsed = self::extractFromManifest($payload);
        } catch (\Throwable $e) {
            $primaryError = $e;
        }

        if ($parsed === null && $this->fallbackEndpoint !== null) {
            try {
                $payload = $this->fetchJson($this->fallbackEndpoint);
                $parsed = self::extractFromPackagist($payload, $this->packageName);
                $source = 'packagist';
                $usedEndpoint = $this->fallbackEndpoint;
            } catch (\Throwable $fallbackErr) {
                $primaryMsg = $primaryError !== null ? $primaryError->getMessage() : 'unknown';
                throw new ShieldException(
                    sprintf('Update check failed (primary: %s; fallback: %s)', $primaryMsg, $fallbackErr->getMessage())
                );
            }
        } elseif ($parsed === null) {
            throw new ShieldException($primaryError !== null ? $primaryError->getMessage() : 'Update check failed.');
        }

        $updateAvailable = self::compareSemver($parsed['latest_version'], $this->currentVersion) > 0;
        $cmdParts = $this->buildUpdateCommand($parsed['latest_version']);

        return [
            'status' => $updateAvailable ? 'update_available' : 'up_to_date',
            'package' => $this->packageName,
            'current_version' => $this->currentVersion,
            'latest_version' => $parsed['latest_version'],
            'source' => $source,
            'endpoint' => $usedEndpoint,
            'intelligence' => $parsed['intelligence'],
            'release_notes_url' => $parsed['release_notes_url'],
            'update_command' => $updateAvailable ? implode(' ', $cmdParts) : null,
            'checked_at' => $checkedAt,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function applyUpdate(bool $dryRun = true, ?string $cwd = null, ?string $targetVersion = null): array
    {
        $target = $targetVersion;
        if ($target === null) {
            $check = $this->checkUpdate();
            if ($check['status'] !== 'update_available') {
                return [
                    'applied' => false,
                    'dry_run' => $dryRun,
                    'status' => 'up_to_date',
                    'current_version' => $this->currentVersion,
                    'target_version' => $check['latest_version'],
                    'command' => null,
                ];
            }
            $target = (string) $check['latest_version'];
        }

        $cleanTarget = self::parseSemver($target)['raw'];
        $argv = $this->buildUpdateCommand($cleanTarget);
        $commandString = implode(' ', $argv);

        if ($dryRun) {
            return [
                'applied' => false,
                'dry_run' => true,
                'status' => 'update_available',
                'current_version' => $this->currentVersion,
                'target_version' => $cleanTarget,
                'command' => $commandString,
                'argv' => $argv,
            ];
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = @proc_open($argv, $descriptors, $pipes, $cwd ?? getcwd() ?: null);
        if (!is_resource($proc)) {
            throw new ShieldException('Failed to execute Composer update command.');
        }
        fclose($pipes[0]);
        stream_get_contents($pipes[1]);
        stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($proc);
        if ($exitCode !== 0) {
            throw new ShieldException('Composer update exited with code ' . $exitCode);
        }

        return [
            'applied' => true,
            'dry_run' => false,
            'status' => 'updated',
            'current_version' => $this->currentVersion,
            'target_version' => $cleanTarget,
            'command' => $commandString,
            'argv' => $argv,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function fetchJson(string $url): array
    {
        if ($this->fetcher !== null) {
            $result = ($this->fetcher)($url);
            if (!is_array($result)) {
                throw new ShieldException('Custom fetcher did not return an associative array.');
            }
            return $result;
        }

        $validated = self::validateEndpointUrl($url, $this->allowInsecureLocalhost);
        $context = stream_context_create([
            'http' => [
                'method' => 'GET',
                'timeout' => $this->timeoutSeconds,
                'max_redirects' => 3,
                'ignore_errors' => true,
                'header' => implode("\r\n", [
                    'Accept: application/json',
                    'User-Agent: ' . self::PACKAGE_NAME . '/' . self::PACKAGE_VERSION,
                ]),
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);

        $stream = @fopen($validated, 'rb', false, $context);
        if (!is_resource($stream)) {
            throw new ShieldException('Unable to reach update endpoint.');
        }

        $meta = stream_get_meta_data($stream);
        $raw = stream_get_contents($stream, self::MAX_RESPONSE_BYTES + 1);
        fclose($stream);

        if (!is_string($raw)) {
            throw new ShieldException('Unable to read update endpoint response.');
        }
        if (strlen($raw) > self::MAX_RESPONSE_BYTES) {
            throw new ShieldException('Update endpoint response exceeded size limit.');
        }

        $headers = isset($meta['wrapper_data']) && is_array($meta['wrapper_data']) ? $meta['wrapper_data'] : [];
        $statusCode = 0;
        foreach ($headers as $headerLine) {
            if (is_string($headerLine) && preg_match('/^HTTP\/[0-9.]+\s+([0-9]{3})\b/', $headerLine, $hm) === 1) {
                $statusCode = (int) $hm[1];
            }
        }
        if ($statusCode < 200 || $statusCode >= 300) {
            throw new ShieldException('Update endpoint returned HTTP ' . $statusCode . '.');
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new ShieldException('Update endpoint returned malformed JSON.');
        }
        return $decoded;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{latest_version: string, release_notes_url: ?string, intelligence: ?array<string, mixed>}
     */
    private static function extractFromManifest(array $payload): array
    {
        $composerEntry = $payload['packages']['composer'] ?? null;
        if (!is_array($composerEntry) || !isset($composerEntry['version']) || !is_string($composerEntry['version'])) {
            throw new ShieldException('Update manifest missing packages.composer.version.');
        }
        $latest = self::parseSemver($composerEntry['version'])['raw'];

        $intelligence = null;
        if (isset($payload['intelligence']) && is_array($payload['intelligence'])) {
            $sha = isset($payload['intelligence']['sha256']) && is_string($payload['intelligence']['sha256'])
                ? $payload['intelligence']['sha256']
                : null;
            if ($sha !== null && preg_match(self::SHA256_REGEX, $sha) !== 1) {
                throw new ShieldException('Update manifest contains invalid intelligence SHA-256.');
            }
            $intelligence = [
                'version' => isset($payload['intelligence']['version']) && is_string($payload['intelligence']['version'])
                    ? $payload['intelligence']['version']
                    : null,
                'sha256' => $sha,
                'advisory_count' => isset($payload['intelligence']['advisory_count']) && is_int($payload['intelligence']['advisory_count'])
                    ? $payload['intelligence']['advisory_count']
                    : null,
            ];
        }

        return [
            'latest_version' => $latest,
            'release_notes_url' => isset($payload['release_notes_url']) && is_string($payload['release_notes_url'])
                ? $payload['release_notes_url']
                : null,
            'intelligence' => $intelligence,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{latest_version: string, release_notes_url: ?string, intelligence: null}
     */
    private static function extractFromPackagist(array $payload, string $packageName): array
    {
        $entries = $payload['packages'][$packageName] ?? null;
        if (!is_array($entries) || $entries === []) {
            throw new ShieldException('Packagist response missing package entries.');
        }
        $best = null;
        foreach ($entries as $entry) {
            if (!is_array($entry) || !isset($entry['version']) || !is_string($entry['version'])) {
                continue;
            }
            try {
                $clean = self::parseSemver($entry['version'])['raw'];
            } catch (ShieldException) {
                continue;
            }
            if ($best === null || self::compareSemver($clean, $best) > 0) {
                $best = $clean;
            }
        }
        if ($best === null) {
            throw new ShieldException('Packagist response contained no valid SemVer releases.');
        }
        return [
            'latest_version' => $best,
            'release_notes_url' => 'https://packagist.org/packages/' . $packageName,
            'intelligence' => null,
        ];
    }
}
