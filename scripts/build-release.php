<?php

/**
 * Release archive builder for the Paymos Crypto Payments GLPI plugin.
 *
 * Produces `dist/paymos-<version>.tar.gz` with a single top-level `paymos/`
 * directory containing ONLY runtime plugin files, matching `paymos.xml`.
 *
 * Usage:
 *   php scripts/build-release.php
 *   php scripts/build-release.php --output /path/to/paymos-1.0.0.tar.gz
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

require_once dirname(__DIR__) . '/setup.php';

/**
 * Collect runtime files to package inside `paymos/` in deterministic sorted order.
 *
 * @return array<string, string> Map of POSIX archive path (relative to `paymos/`) => absolute filesystem path.
 */
function paymos_collect_release_files(string $pluginRoot): array
{
    $files = [];

    $rootFiles = [
        'setup.php',
        'hook.php',
        'paymos.xml',
        'paymos.png',
        'README.md',
        'CHANGELOG.md',
        'LICENSE',
    ];

    foreach ($rootFiles as $name) {
        $fullPath = $pluginRoot . DIRECTORY_SEPARATOR . $name;
        if (!is_file($fullPath)) {
            throw new RuntimeException('Missing required runtime file: ' . $name);
        }
        $files[$name] = $fullPath;
    }

    foreach (['src', 'front'] as $dir) {
        $dirPath = $pluginRoot . DIRECTORY_SEPARATOR . $dir;
        if (!is_dir($dirPath)) {
            throw new RuntimeException('Missing required runtime directory: ' . $dir);
        }
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dirPath, FilesystemIterator::SKIP_DOTS)
        );
        /** @var SplFileInfo $entry */
        foreach ($iterator as $entry) {
            if (!$entry->isFile()) {
                continue;
            }
            if (strtolower($entry->getExtension()) !== 'php') {
                continue;
            }
            $absolute = $entry->getPathname();
            $relative = substr($absolute, strlen($pluginRoot) + 1);
            $posix = str_replace('\\', '/', $relative);
            $files[$posix] = $absolute;
        }
    }

    ksort($files, SORT_STRING);

    return $files;
}

/**
 * Build a clean `.tar.gz` release archive with top-level `paymos/` directory.
 *
 * @return array{archive:string, file_count:int, entries:list<string>}
 */
function paymos_build_release_archive(string $pluginRoot, string $outputGzPath): array
{
    if (!class_exists('PharData') || !extension_loaded('zlib')) {
        throw new RuntimeException('PHP Phar and zlib extensions are required to build release archives.');
    }

    if (!str_ends_with($outputGzPath, '.tar.gz')) {
        throw new RuntimeException('Output archive path must end with .tar.gz');
    }

    $outputDir = dirname($outputGzPath);
    if (!is_dir($outputDir) && !mkdir($outputDir, 0775, true) && !is_dir($outputDir)) {
        throw new RuntimeException('Unable to create output directory: ' . $outputDir);
    }

    $tarPath = substr($outputGzPath, 0, -3); // strip .gz -> .tar
    if (is_file($tarPath)) {
        unlink($tarPath);
    }
    if (is_file($outputGzPath)) {
        unlink($outputGzPath);
    }

    $files = paymos_collect_release_files($pluginRoot);
    $entries = [];

    $tar = new PharData($tarPath);
    foreach ($files as $posixRel => $absPath) {
        $archiveEntry = 'paymos/' . $posixRel;
        $tar->addFile($absPath, $archiveEntry);
        $tar[$archiveEntry]->chmod(0644);
        $entries[] = $archiveEntry;
    }

    $tar->compress(Phar::GZ);
    unset($tar);

    if (is_file($tarPath)) {
        unlink($tarPath);
    }

    if (!is_file($outputGzPath) || filesize($outputGzPath) === 0) {
        throw new RuntimeException('Failed to create compressed release archive: ' . $outputGzPath);
    }

    return [
        'archive'    => $outputGzPath,
        'file_count' => count($entries),
        'entries'    => $entries,
    ];
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === realpath(__FILE__)) {
    $pluginRoot = dirname(__DIR__);
    $version = defined('PLUGIN_PAYMOS_VERSION') ? (string) PLUGIN_PAYMOS_VERSION : '1.0.0';
    $outputPath = $pluginRoot . DIRECTORY_SEPARATOR . 'dist' . DIRECTORY_SEPARATOR . 'paymos-' . $version . '.tar.gz';

    $args = $_SERVER['argv'] ?? [];
    for ($i = 1, $count = count($args); $i < $count; $i++) {
        if ($args[$i] === '--output' && isset($args[$i + 1])) {
            $outputPath = (string) $args[$i + 1];
            $i++;
        }
    }

    try {
        $result = paymos_build_release_archive($pluginRoot, $outputPath);
        echo 'Built ' . $result['archive'] . ' (' . $result['file_count'] . " runtime files)\n";
        exit(0);
    } catch (Throwable $e) {
        fwrite(STDERR, 'Release build failed: ' . $e->getMessage() . "\n");
        exit(1);
    }
}
