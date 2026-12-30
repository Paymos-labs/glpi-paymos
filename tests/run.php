<?php

/**
 * Zero-dependency standalone test runner for Paymos Crypto Payments GLPI plugin.
 * Executes all PHPUnit-compatible `tests/*Test.php` classes offline when Composer is unavailable.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

$testFiles = glob(__DIR__ . '/*Test.php') ?: [];
sort($testFiles);

$passed = 0;
$failed = 0;
$executedSuites = [];

foreach ($testFiles as $file) {
    require_once $file;
    $className = 'GlpiPlugin\\Paymos\\Tests\\' . basename($file, '.php');
    if (!class_exists($className)) {
        fwrite(STDERR, "FAIL: Expected test class {$className} in {$file}\n");
        $failed++;
        continue;
    }

    $executedSuites[] = basename($file, '.php');

    $ref = new ReflectionClass($className);
    if ($ref->hasMethod('setUpBeforeClass')) {
        $className::setUpBeforeClass();
    }

    foreach ($ref->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
        if (!str_starts_with($method->getName(), 'test') || $method->getDeclaringClass()->getName() !== $className) {
            continue;
        }

        $label = $ref->getShortName() . '::' . $method->getName();
        try {
            $instance = $ref->newInstance();
            if (method_exists($instance, 'runTestMethod')) {
                $instance->runTestMethod($method->getName());
            } else {
                $instance->{$method->getName()}();
            }
            $passed++;
            echo "PASS {$label}\n";
        } catch (Throwable $e) {
            $failed++;
            fwrite(STDERR, "FAIL {$label}: {$e->getMessage()}\n");
            fwrite(STDERR, "     at {$e->getFile()}:{$e->getLine()}\n");
        }
    }
}

foreach (['ConfigHandlerTest', 'ConformanceVectorsTest', 'WebhookHandlerTest', 'WebhookVerifierTest'] as $requiredSuite) {
    if (!in_array($requiredSuite, $executedSuites, true)) {
        fwrite(STDERR, "FAIL: Required test suite did not execute: {$requiredSuite}\n");
        $failed++;
    }
}

echo "\nSummary: {$passed} passed, {$failed} failed (" . ($passed + $failed) . " total)\n";
exit($failed === 0 ? 0 : 1);
