<?php

/**
 * Paymos Crypto Payments GLPI Plugin — Standalone PHPUnit Bootstrap & GLPI Stubs.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace {
    require_once dirname(__DIR__) . '/setup.php';
    plugin_paymos_register_autoloader();

    spl_autoload_register(static function (string $class): void {
        $prefix = 'GlpiPlugin\\Paymos\\Tests\\';
        if (!str_starts_with($class, $prefix)) {
            return;
        }
        $relative = substr($class, strlen($prefix));
        $file = __DIR__ . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
        if (is_file($file)) {
            require_once $file;
        }
    });

    if (!defined('UPDATE')) {
        define('UPDATE', 2);
    }

    if (!class_exists('GLPIKey')) {
        class GLPIKey
        {
            /** @var array<string, list<string>> */
            public static array $securedMap = [];

            public static bool $simulateReadError = false;
            public static bool $simulateNullKey = false;

            public static function resetTestState(): void
            {
                self::$securedMap = [];
                self::$simulateReadError = false;
                self::$simulateNullKey = false;
            }

            public function hasReadErrors(): bool
            {
                return self::$simulateReadError;
            }

            public function get(): ?string
            {
                if (self::$simulateReadError || self::$simulateNullKey) {
                    return null;
                }

                return 'stub-glpi-sodium-key';
            }

            public function isConfigSecured(string $context, string $name): bool
            {
                global $PLUGIN_HOOKS;
                if (str_starts_with($context, 'plugin:')) {
                    $pluginKey = substr($context, 7);
                    $hooked = $PLUGIN_HOOKS['secured_configs'][$pluginKey] ?? [];
                    if (is_array($hooked) && in_array($name, $hooked, true)) {
                        return true;
                    }
                }

                return isset(self::$securedMap[$context]) && in_array($name, self::$securedMap[$context], true);
            }

            public function encrypt(string $string): string
            {
                if ($string === '' || $this->get() === null) {
                    return $string;
                }

                return 'enc:' . base64_encode(strrev($string));
            }

            public function decrypt(?string $string): ?string
            {
                if ($string === null || $string === '') {
                    return $string;
                }
                if ($this->get() === null) {
                    return $string;
                }
                if (str_starts_with($string, 'enc:')) {
                    $decoded = base64_decode(substr($string, 4), true);

                    return is_string($decoded) ? strrev($decoded) : '';
                }

                return $string;
            }
        }
    }

    if (!class_exists('Config')) {
        class Config
        {
            /** @var array<string, array<string, string>> */
            public static array $store = [];

            public static function resetTestState(): void
            {
                self::$store = [];
            }

            /**
             * @param list<string> $names
             * @return array<string, string>
             */
            public static function getConfigurationValues(string $context, array $names = []): array
            {
                $bucket = self::$store[$context] ?? [];
                if ($names === []) {
                    return $bucket;
                }
                $filtered = [];
                foreach ($names as $name) {
                    if (array_key_exists($name, $bucket)) {
                        $filtered[$name] = $bucket[$name];
                    }
                }

                return $filtered;
            }

            /**
             * @param array<string, mixed> $values
             */
            public static function setConfigurationValues(string $context, array $values = []): void
            {
                $glpiKey = new \GLPIKey();
                if (!isset(self::$store[$context])) {
                    self::$store[$context] = [];
                }
                foreach ($values as $name => $value) {
                    $strVal = is_scalar($value) ? (string) $value : '';
                    if ($strVal !== '' && $glpiKey->isConfigSecured($context, (string) $name)) {
                        $strVal = $glpiKey->encrypt($strVal);
                    }
                    self::$store[$context][(string) $name] = $strVal;
                }
            }

            /**
             * @param list<string> $values
             */
            public static function deleteConfigurationValues(string $context, array $values = []): void
            {
                if (!isset(self::$store[$context])) {
                    return;
                }
                foreach ($values as $name) {
                    unset(self::$store[$context][$name]);
                }
            }
        }
    }

    if (!class_exists('Session')) {
        class Session
        {
            public static bool $allowConfigUpdate = true;

            /** @var list<array{module:string, right:int}> */
            public static array $checkedRights = [];

            public static int $csrfCheckCount = 0;

            public static function resetTestState(): void
            {
                self::$allowConfigUpdate = true;
                self::$checkedRights = [];
                self::$csrfCheckCount = 0;
            }

            public static function haveRight(string $module, int $right): bool
            {
                return $module === 'config' && $right === UPDATE && self::$allowConfigUpdate;
            }

            public static function checkRight(string $module, int $right): void
            {
                self::$checkedRights[] = ['module' => $module, 'right' => $right];
                if (!self::haveRight($module, $right)) {
                    throw new \RuntimeException('GLPI access denied');
                }
            }

            /**
             * @param array<string, mixed> $data
             */
            public static function checkCSRF(array $data): void
            {
                self::$csrfCheckCount++;
                if (!isset($data['_glpi_csrf_token'])) {
                    throw new \RuntimeException('Invalid CSRF token');
                }
            }

            public static function getNewCSRFToken(): string
            {
                return 'stub-csrf-token-12345';
            }
        }
    }

    if (!class_exists('Plugin')) {
        class Plugin
        {
            /** @var list<array{hook:string, payload:mixed}> */
            public static array $dispatchedHooks = [];

            public static string $webDirRelative = '/marketplace/paymos';
            public static string $webDirFull = 'https://glpi.example/marketplace/paymos';

            public static function resetTestState(): void
            {
                self::$dispatchedHooks = [];
                self::$webDirRelative = '/marketplace/paymos';
                self::$webDirFull = 'https://glpi.example/marketplace/paymos';
            }

            public static function doHook(string $hook, mixed $payload = null): void
            {
                self::$dispatchedHooks[] = ['hook' => $hook, 'payload' => $payload];
            }

            public static function getWebDir(string $plugin, bool $full = true, bool $useUrlBase = false): string
            {
                return $useUrlBase ? self::$webDirFull : self::$webDirRelative;
            }
        }
    }
}

namespace Glpi\Http {
    if (!class_exists(Firewall::class)) {
        class Firewall
        {
            public const STRATEGY_NO_CHECK = 'no_check';

            /** @var array<string, array<string, string>> */
            public static array $registeredStrategies = [];

            public static function resetTestState(): void
            {
                self::$registeredStrategies = [];
            }

            public static function addPluginStrategyForLegacyScripts(
                string $pluginKey,
                string $pattern,
                string $strategy
            ): void {
                self::$registeredStrategies[$pluginKey][$pattern] = $strategy;
            }
        }
    }

    if (!class_exists(SessionManager::class)) {
        class SessionManager
        {
            /** @var array<string, list<string>> */
            public static array $statelessPaths = [];

            public static function resetTestState(): void
            {
                self::$statelessPaths = [];
            }

            public static function registerPluginStatelessPath(string $pluginKey, string $pattern): void
            {
                self::$statelessPaths[$pluginKey][] = $pattern;
            }
        }
    }
}

namespace Glpi\Toolbox {
    if (!class_exists(Sanitizer::class)) {
        class Sanitizer
        {
            public static function dbEscape(string $value): string
            {
                return addslashes($value);
            }

            public static function unsanitize(mixed $value): mixed
            {
                if (is_array($value)) {
                    $out = [];
                    foreach ($value as $k => $v) {
                        $out[$k] = self::unsanitize($v);
                    }

                    return $out;
                }
                if (is_string($value)) {
                    return html_entity_decode(stripslashes($value), ENT_QUOTES | ENT_HTML5, 'UTF-8');
                }

                return $value;
            }
        }
    }
}

// Lightweight PHPUnit TestCase fallback ONLY for offline `php tests/run.php` runs when Composer/PHPUnit is absent.
namespace PHPUnit\Framework {
    if (!class_exists(TestCase::class)) {
        class AssertionFailedError extends \RuntimeException
        {
        }

        abstract class TestCase
        {
            private ?string $expectedExceptionClass = null;

            public static function setUpBeforeClass(): void
            {
            }

            protected function setUp(): void
            {
            }

            protected function tearDown(): void
            {
            }

            public function runTestMethod(string $methodName): void
            {
                $this->expectedExceptionClass = null;
                $this->setUp();
                try {
                    $this->{$methodName}();
                    if ($this->expectedExceptionClass !== null) {
                        throw new AssertionFailedError(
                            'Failed asserting that exception of type "' . $this->expectedExceptionClass . '" is thrown.'
                        );
                    }
                } catch (\Throwable $e) {
                    if ($this->expectedExceptionClass !== null && $e instanceof $this->expectedExceptionClass) {
                        return;
                    }
                    throw $e;
                } finally {
                    $this->tearDown();
                }
            }

            protected function expectException(string $exceptionClass): void
            {
                $this->expectedExceptionClass = $exceptionClass;
            }

            public static function assertSame(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected !== $actual) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ' — ' : '')
                        . 'Expected ' . var_export($expected, true)
                        . ', got ' . var_export($actual, true)
                    );
                }
            }

            public static function assertNotSame(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected === $actual) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Expected values not to be identical.');
                }
            }

            public static function assertTrue(mixed $condition, string $message = ''): void
            {
                if ($condition !== true) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is true.');
                }
            }

            public static function assertFalse(mixed $condition, string $message = ''): void
            {
                if ($condition !== false) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is false.');
                }
            }

            public static function assertNull(mixed $actual, string $message = ''): void
            {
                if ($actual !== null) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is null.');
                }
            }

            public static function assertNotNull(mixed $actual, string $message = ''): void
            {
                if ($actual === null) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is not null.');
                }
            }

            public static function assertIsString(mixed $actual, string $message = ''): void
            {
                if (!is_string($actual)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is a string.');
                }
            }

            public static function assertIsInt(mixed $actual, string $message = ''): void
            {
                if (!is_int($actual)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is an int.');
                }
            }

            public static function assertIsArray(mixed $actual, string $message = ''): void
            {
                if (!is_array($actual)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is an array.');
                }
            }

            public static function assertCount(int $expectedCount, array $haystack, string $message = ''): void
            {
                if (count($haystack) !== $expectedCount) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ' — ' : '')
                        . 'Expected count ' . $expectedCount . ', got ' . count($haystack)
                    );
                }
            }

            public static function assertArrayHasKey(int|string $key, array $array, string $message = ''): void
            {
                if (!array_key_exists($key, $array)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that array has key ' . $key);
                }
            }

            public static function assertArrayNotHasKey(int|string $key, array $array, string $message = ''): void
            {
                if (array_key_exists($key, $array)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that array lacks key ' . $key);
                }
            }

            public static function assertStringContainsString(string $needle, string $haystack, string $message = ''): void
            {
                if (!str_contains($haystack, $needle)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ' — ' : '')
                        . 'Failed asserting that "' . $haystack . '" contains "' . $needle . '"'
                    );
                }
            }

            public static function assertStringNotContainsString(string $needle, string $haystack, string $message = ''): void
            {
                if (str_contains($haystack, $needle)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ' — ' : '')
                        . 'Failed asserting that string does not contain "' . $needle . '"'
                    );
                }
            }

            public static function assertContains(mixed $needle, array $haystack, string $message = ''): void
            {
                if (!in_array($needle, $haystack, true)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that array contains value.');
                }
            }

            public static function assertNotContains(mixed $needle, array $haystack, string $message = ''): void
            {
                if (in_array($needle, $haystack, true)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that array does not contain value.');
                }
            }

            public static function assertGreaterThan(int|float $expected, int|float $actual, string $message = ''): void
            {
                if (!($actual > $expected)) {
                    throw new AssertionFailedError($message !== '' ? $message : "Expected {$actual} > {$expected}");
                }
            }

            public static function fail(string $message = ''): never
            {
                throw new AssertionFailedError($message !== '' ? $message : 'Test failed.');
            }
        }
    }
}
