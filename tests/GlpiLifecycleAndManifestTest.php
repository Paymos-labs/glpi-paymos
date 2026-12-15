<?php

/**
 * Paymos Crypto Payments GLPI Plugin — Lifecycle, Manifest XML, Icon, and Release Archive Tests.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos\Tests;

use GlpiPlugin\Paymos\ConfigHandler;
use GlpiPlugin\Paymos\Constants;
use GlpiPlugin\Paymos\GlpiConfigStore;
use GlpiPlugin\Paymos\PaymosException;
use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__) . '/hook.php';
require_once dirname(__DIR__) . '/scripts/build-release.php';

final class GlpiLifecycleAndManifestTest extends TestCase
{
    protected function setUp(): void
    {
        global $PLUGIN_HOOKS;
        $PLUGIN_HOOKS = [];
        \Config::resetTestState();
        \Session::resetTestState();
        \GLPIKey::resetTestState();
        \Glpi\Http\Firewall::resetTestState();
        \Glpi\Http\SessionManager::resetTestState();
    }

    public function testSetupConstantsVersionAndHooks(): void
    {
        self::assertSame('1.0.0', PLUGIN_PAYMOS_VERSION);
        self::assertSame('10.0.0', PLUGIN_PAYMOS_MIN_GLPI_VERSION);
        self::assertSame('11.0.99', PLUGIN_PAYMOS_MAX_GLPI_VERSION);

        $info = plugin_version_paymos();
        self::assertSame('Paymos Crypto Payments', $info['name']);
        self::assertSame('1.0.0', $info['version']);
        self::assertSame('Paymos Labs', $info['author']);
        self::assertSame('MIT', $info['license']);
        self::assertSame('https://paymos.io/docs/overview', $info['homepage']);
        self::assertSame('10.0.0', $info['requirements']['glpi']['min']);
        self::assertSame('11.0.99', $info['requirements']['glpi']['max']);
        self::assertSame('8.1', $info['requirements']['php']['min']);

        self::assertTrue(plugin_paymos_check_prerequisites());
        self::assertTrue(plugin_paymos_check_config());

        global $PLUGIN_HOOKS;
        \Session::$allowConfigUpdate = true;
        plugin_init_paymos();

        self::assertTrue($PLUGIN_HOOKS['csrf_compliant']['paymos']);
        self::assertSame('front/config.form.php', $PLUGIN_HOOKS['config_page']['paymos']);
        self::assertSame(
            ['api_secret', 'webhook_secret', 'webhook_secret_secondary'],
            $PLUGIN_HOOKS['secured_configs']['paymos']
        );
        self::assertSame(
            \Glpi\Http\Firewall::STRATEGY_NO_CHECK,
            \Glpi\Http\Firewall::$registeredStrategies['paymos']['#^/front/webhook\.php$#'] ?? null
        );
        self::assertContains(
            '#^/front/webhook\.php$#',
            \Glpi\Http\SessionManager::$statelessPaths['paymos'] ?? []
        );
    }

    public function testHookInstallUpgradePreservationUninstallAndGlpiKeyEncryption(): void
    {
        plugin_init_paymos();
        self::assertTrue(plugin_paymos_install());

        $rawStored = \Config::getConfigurationValues(Constants::CONFIG_CONTEXT);
        self::assertSame('USD', $rawStored['default_currency']);
        self::assertSame('300', $rawStored['webhook_tolerance_seconds']);
        self::assertSame('1.0.0', $rawStored['plugin_version']);

        // Store secret via GlpiConfigStore -> encrypted at rest via GLPIKey, decrypted on read
        $store = new GlpiConfigStore();
        $store->setValues([
            'api_key'        => 'pk_test_glpi123',
            'api_secret'     => 'sk_test_glpi_secret_xyz',
            'webhook_secret' => 'whsec_glpi_secret_xyz',
        ]);

        $rawAfterSave = \Config::getConfigurationValues(Constants::CONFIG_CONTEXT);
        self::assertStringContainsString('enc:', $rawAfterSave['api_secret']);
        self::assertStringNotContainsString('sk_test_glpi_secret_xyz', $rawAfterSave['api_secret']);

        $decrypted = $store->getValues();
        self::assertSame('sk_test_glpi_secret_xyz', $decrypted['api_secret']);
        self::assertSame('whsec_glpi_secret_xyz', $decrypted['webhook_secret']);

        // Re-running install must NOT overwrite already-saved settings
        self::assertTrue(plugin_paymos_install());
        self::assertSame('pk_test_glpi123', $store->getValues()['api_key']);
        self::assertSame('sk_test_glpi_secret_xyz', $store->getValues()['api_secret']);

        // Uninstall cleans up every stored key
        self::assertTrue(plugin_paymos_uninstall());
        self::assertSame([], \Config::getConfigurationValues(Constants::CONFIG_CONTEXT));
    }

    public function testGlpi10DbEscapeAppliedToNonSecretsOnly(): void
    {
        plugin_init_paymos();
        $glpi10Store = new GlpiConfigStore('10.0.18');
        $glpi10Store->setValues([
            'processed_webhook_events' => '["evt_1","evt_2"]',
            'api_secret'               => "sk_test_a'b\"c",
        ]);

        $raw = \Config::getConfigurationValues(Constants::CONFIG_CONTEXT);
        // Non-secured value escaped for GLPI 10 DBmysql::quoteValue()
        self::assertSame('[\"evt_1\",\"evt_2\"]', $raw['processed_webhook_events']);
        // Secured value encrypted from exact unescaped plaintext
        self::assertSame("sk_test_a'b\"c", $glpi10Store->getValues()['api_secret']);

        // On GLPI 11, dbEscape is NOT applied
        \Config::resetTestState();
        $glpi11Store = new GlpiConfigStore('11.0.0');
        $glpi11Store->setValues(['processed_webhook_events' => '["evt_1"]']);
        self::assertSame('["evt_1"]', \Config::getConfigurationValues(Constants::CONFIG_CONTEXT)['processed_webhook_events']);
    }

    public function testGlpiKeyUnreadableFailsClosedOnReadAndRefusesSecretWrite(): void
    {
        plugin_init_paymos();
        $store = new GlpiConfigStore();
        $store->setValues([
            'api_key'        => 'pk_test_key1234',
            'api_secret'     => 'sk_test_original_secret',
            'webhook_secret' => 'whsec_original_secret',
        ]);

        // Simulate missing/unreadable glpicrypt.key
        \GLPIKey::$simulateReadError = true;

        // Read must fail closed: return '' for secrets, never raw ciphertext
        $values = $store->getValues();
        self::assertSame('pk_test_key1234', $values['api_key']);
        self::assertSame('', $values['api_secret']);
        self::assertSame('', $values['webhook_secret']);

        // Direct secret write must refuse and throw PaymosException (500 glpi_key_unavailable)
        try {
            $store->setValues(['api_secret' => 'sk_test_new_plaintext']);
            self::fail('Expected glpi_key_unavailable');
        } catch (PaymosException $e) {
            self::assertSame(500, $e->problem->status);
            self::assertSame('glpi_key_unavailable', $e->problem->code);
        }

        // ConfigHandler catches PaymosException cleanly and renders a danger flash without leaking internals
        $handler = new ConfigHandler($store);
        $res = $handler->handlePost([
            'update'                    => '1',
            'api_key'                   => 'pk_test_key1234',
            'api_secret'                => 'sk_test_new_plaintext',
            'default_currency'          => 'USD',
            'webhook_tolerance_seconds' => '300',
            'http_timeout_seconds'      => '15',
            'customer_fee_percent'      => '0',
        ]);
        self::assertFalse($res['saved']);
        self::assertSame('danger', $res['flash']['level']);
        self::assertStringContainsString('glpi_key_unavailable', $res['flash']['message']);
        self::assertStringNotContainsString('sk_test_new_plaintext', $res['flash']['message']);

        // Also check simulateNullKey branch
        \GLPIKey::$simulateReadError = false;
        \GLPIKey::$simulateNullKey = true;
        self::assertSame('', $store->getValues()['api_secret']);
    }

    public function testPrerequisitesMaxGlpiVersionIsExclusive(): void
    {
        $setupPath = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'setup.php';
        $tmpFail = tempnam(sys_get_temp_dir(), 'paymos_glpi_max_');
        $tmpOk = tempnam(sys_get_temp_dir(), 'paymos_glpi_ok_');
        self::assertIsString($tmpFail);
        self::assertIsString($tmpOk);

        try {
            // Exact max boundary 11.0.99 must FAIL (exclusive max)
            file_put_contents(
                $tmpFail,
                "<?php\ndefine('GLPI_VERSION', '11.0.99');\nrequire " . var_export($setupPath, true) . ";\nexit(plugin_paymos_check_prerequisites() ? 0 : 2);\n"
            );
            $outFail = [];
            $rcFail = 0;
            exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($tmpFail), $outFail, $rcFail);
            self::assertSame(2, $rcFail);
            self::assertStringContainsString('and < 11.0.99', implode("\n", $outFail));

            // 11.0.98 must PASS
            file_put_contents(
                $tmpOk,
                "<?php\ndefine('GLPI_VERSION', '11.0.98');\nrequire " . var_export($setupPath, true) . ";\nexit(plugin_paymos_check_prerequisites() ? 0 : 2);\n"
            );
            $outOk = [];
            $rcOk = 0;
            exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($tmpOk), $outOk, $rcOk);
            self::assertSame(0, $rcOk);
        } finally {
            @unlink($tmpFail);
            @unlink($tmpOk);
        }
    }

    public function testFrontEntrypointsSecurityGuards(): void
    {
        $rootDir = dirname(__DIR__);

        // HIGH-5: front/webhook.php clears $_POST and $_FILES before GLPI 10 includes.php
        $webhookSrc = file_get_contents($rootDir . '/front/webhook.php');
        self::assertIsString($webhookSrc);
        $clearPos = strpos($webhookSrc, '$_POST = [];');
        $filesPos = strpos($webhookSrc, '$_FILES = [];');
        $includePos = strpos($webhookSrc, 'require_once $glpiIncludes;');
        self::assertIsInt($clearPos);
        self::assertIsInt($filesPos);
        self::assertIsInt($includePos);
        self::assertTrue($clearPos < $includePos && $filesPos < $includePos);

        // CRITICAL-2 & LOW-1: front/config.form.php guards empty POST CSRF and passes $formAction to Html::header
        $configSrc = file_get_contents($rootDir . '/front/config.form.php');
        self::assertIsString($configSrc);
        self::assertStringContainsString('if ($_POST === []', $configSrc);
        self::assertStringContainsString('\\Session::checkCSRF($_POST);', $configSrc);
        self::assertStringContainsString('\\Html::header(Constants::PLUGIN_NAME, $formAction,', $configSrc);
        self::assertStringNotContainsString('PHP_SELF', $configSrc);

        // LOW-5: CI workflow enforces least-privilege permissions, standalone runner, and 0644 checks
        $ciSrc = file_get_contents($rootDir . '/.github/workflows/ci.yml');
        self::assertIsString($ciSrc);
        self::assertStringContainsString('contents: read', $ciSrc);
        self::assertStringContainsString('php tests/run.php', $ciSrc);
        self::assertStringContainsString('0644', $ciSrc);
        self::assertStringContainsString('compatibility[1]', $ciSrc);
        self::assertStringContainsString('download_url', $ciSrc);
    }

    public function testPaymosXmlManifestSchemaAnd40x40Icon(): void
    {
        $rootDir = dirname(__DIR__);
        $xmlPath = $rootDir . '/paymos.xml';
        self::assertTrue(is_file($xmlPath));

        libxml_use_internal_errors(true);
        $dom = new \DOMDocument();
        $loaded = $dom->load($xmlPath);
        $xmlErrors = libxml_get_errors();
        libxml_clear_errors();
        self::assertTrue($loaded, 'paymos.xml must be valid well-formed XML');
        self::assertSame([], $xmlErrors);

        self::assertSame('root', $dom->documentElement?->nodeName);
        $xpath = new \DOMXPath($dom);

        self::assertSame('Paymos Crypto Payments', trim((string) $xpath->evaluate('string(/root/name)')));
        self::assertSame('paymos', trim((string) $xpath->evaluate('string(/root/key)')));
        self::assertSame('stable', trim((string) $xpath->evaluate('string(/root/state)')));
        self::assertSame(
            'https://raw.githubusercontent.com/Paymos-labs/glpi-paymos/main/paymos.png',
            trim((string) $xpath->evaluate('string(/root/logo)'))
        );
        self::assertSame('https://paymos.io/docs/overview', trim((string) $xpath->evaluate('string(/root/homepage)')));
        self::assertSame('https://github.com/Paymos-labs/glpi-paymos/releases', trim((string) $xpath->evaluate('string(/root/download)')));
        self::assertSame('https://github.com/Paymos-labs/glpi-paymos/issues', trim((string) $xpath->evaluate('string(/root/issues)')));
        self::assertSame('https://raw.githubusercontent.com/Paymos-labs/glpi-paymos/main/README.md', trim((string) $xpath->evaluate('string(/root/readme)')));
        self::assertSame('https://raw.githubusercontent.com/Paymos-labs/glpi-paymos/main/CHANGELOG.md', trim((string) $xpath->evaluate('string(/root/changelog)')));
        self::assertSame('Paymos Labs', trim((string) $xpath->evaluate('string(/root/authors/author[1])')));
        self::assertSame('1.0.0', trim((string) $xpath->evaluate('string(/root/versions/version[1]/num)')));
        self::assertSame('~10.0.0', trim((string) $xpath->evaluate('string(/root/versions/version[1]/compatibility[1])')));
        self::assertSame('~11.0.0', trim((string) $xpath->evaluate('string(/root/versions/version[1]/compatibility[2])')));
        self::assertSame(
            'https://github.com/Paymos-labs/glpi-paymos/releases/download/v1.0.0/paymos-1.0.0.tar.gz',
            trim((string) $xpath->evaluate('string(/root/versions/version[1]/download_url)'))
        );
        self::assertSame('en_GB', trim((string) $xpath->evaluate('string(/root/langs/lang[1])')));
        self::assertSame('MIT', trim((string) $xpath->evaluate('string(/root/license)')));

        $tags = [];
        $tagNodes = $xpath->query('/root/tags/en/tag');
        self::assertNotNull($tagNodes);
        foreach ($tagNodes as $node) {
            $tags[] = trim($node->textContent);
        }
        self::assertSame(['payments', 'crypto', 'stablecoins', 'invoices', 'webhooks'], $tags);

        // Verify paymos.png exact 40x40 PNG header
        $pngPath = $rootDir . '/paymos.png';
        $hdr = file_get_contents($pngPath, false, null, 0, 24);
        self::assertIsString($hdr);
        self::assertSame("\x89PNG\r\n\x1a\n", substr($hdr, 0, 8));
        $dims = unpack('Nwidth/Nheight', substr($hdr, 16, 8));
        self::assertIsArray($dims);
        self::assertSame(40, $dims['width']);
        self::assertSame(40, $dims['height']);
    }

    public function testReleaseArchiveBuilderPackagesRuntimeFilesOnlyWith0644Modes(): void
    {
        $rootDir = dirname(__DIR__);
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'paymos_glpi_rel_' . bin2hex(random_bytes(4));
        $archivePath = $tmpDir . DIRECTORY_SEPARATOR . 'paymos-1.0.0.tar.gz';

        try {
            $result = paymos_build_release_archive($rootDir, $archivePath);
            self::assertTrue(is_file($archivePath));
            self::assertGreaterThan(10, $result['file_count']);

            // Inspect built tar.gz directly via PharData (paths + strict 0644 modes)
            $phar = new \PharData($archivePath);
            $actualEntries = [];
            $iterator = new \RecursiveIteratorIterator($phar);
            $prefix = 'phar://' . str_replace('\\', '/', $archivePath) . '/';
            foreach ($iterator as $fileInfo) {
                $full = str_replace('\\', '/', $fileInfo->getPathname());
                $rel = str_starts_with($full, $prefix) ? substr($full, strlen($prefix)) : $full;
                $actualEntries[] = $rel;
                self::assertSame(
                    0644,
                    $fileInfo->getPerms() & 0777,
                    sprintf('Expected 0644 mode for %s, got %04o', $rel, $fileInfo->getPerms() & 0777)
                );
            }
            unset($phar);

            self::assertContains('paymos/setup.php', $actualEntries);
            self::assertContains('paymos/hook.php', $actualEntries);
            self::assertContains('paymos/paymos.xml', $actualEntries);
            self::assertContains('paymos/paymos.png', $actualEntries);
            self::assertContains('paymos/README.md', $actualEntries);
            self::assertContains('paymos/CHANGELOG.md', $actualEntries);
            self::assertContains('paymos/LICENSE', $actualEntries);
            self::assertContains('paymos/src/PaymosClient.php', $actualEntries);
            self::assertContains('paymos/src/PaymosSigner.php', $actualEntries);
            self::assertContains('paymos/src/WebhookVerifier.php', $actualEntries);
            self::assertContains('paymos/src/ProblemDetails.php', $actualEntries);
            self::assertContains('paymos/src/WebhookHandler.php', $actualEntries);
            self::assertContains('paymos/src/ConfigHandler.php', $actualEntries);
            self::assertContains('paymos/front/webhook.php', $actualEntries);
            self::assertContains('paymos/front/config.form.php', $actualEntries);

            foreach ($actualEntries as $entry) {
                self::assertTrue(str_starts_with($entry, 'paymos/'), "Archive entry outside paymos/: {$entry}");
                self::assertFalse(str_starts_with($entry, 'paymos/tests/'), "Dev test file leaked into archive: {$entry}");
                self::assertFalse(str_starts_with($entry, 'paymos/scripts/'), "Dev script leaked into archive: {$entry}");
                self::assertFalse(str_starts_with($entry, 'paymos/.github/'), "CI workflow leaked into archive: {$entry}");
                self::assertNotSame('paymos/composer.json', $entry);
                self::assertNotSame('paymos/phpunit.xml.dist', $entry);
            }
        } finally {
            if (is_file($archivePath)) {
                @unlink($archivePath);
            }
            if (is_dir($tmpDir)) {
                @rmdir($tmpDir);
            }
        }
    }
}
