<?php

/**
 * Paymos Crypto Payments GLPI Plugin — ConfigHandler Unit Tests.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos\Tests;

use GlpiPlugin\Paymos\ConfigHandler;
use GlpiPlugin\Paymos\InMemoryConfigStore;
use GlpiPlugin\Paymos\PaymosClient;
use PHPUnit\Framework\TestCase;

final class ConfigHandlerTest extends TestCase
{
    protected function setUp(): void
    {
        \Session::resetTestState();
        \Plugin::resetTestState();
    }

    public function testEnforcesGlpiConfigUpdateRightBeforeSaving(): void
    {
        \Session::$allowConfigUpdate = false;
        $store = new InMemoryConfigStore(['api_key' => 'pk_test_original']);
        $handler = new ConfigHandler($store);

        try {
            $handler->handlePost(['update' => '1', 'api_key' => 'pk_live_hijack']);
            self::fail('Expected Session::checkRight denial');
        } catch (\RuntimeException) {
            self::assertCount(1, \Session::$checkedRights);
            self::assertSame('config', \Session::$checkedRights[0]['module']);
            self::assertSame(UPDATE, \Session::$checkedRights[0]['right']);
            self::assertSame('pk_test_original', $store->getValues()['api_key']);
        }
    }

    public function testEmptyPostAndMissingActionDoNotWipeStoredConfig(): void
    {
        $store = new InMemoryConfigStore([
            'api_key'          => 'pk_live_keep_me_123',
            'project_id'       => 'prj_keep_1',
            'default_currency' => 'EUR',
        ]);
        $handler = new ConfigHandler($store);

        $emptyResult = $handler->handlePost([]);
        self::assertFalse($emptyResult['saved']);
        self::assertSame('warning', $emptyResult['flash']['level']);
        self::assertSame('pk_live_keep_me_123', $store->getValues()['api_key']);
        self::assertSame('prj_keep_1', $store->getValues()['project_id']);

        $noActionResult = $handler->handlePost(['api_key' => '', 'project_id' => '']);
        self::assertFalse($noActionResult['saved']);
        self::assertSame('warning', $noActionResult['flash']['level']);
        self::assertSame('pk_live_keep_me_123', $store->getValues()['api_key']);
        self::assertSame('prj_keep_1', $store->getValues()['project_id']);
    }

    public function testPreservesStoredSecretsWhenSubmittedBlankAndClearsWhenChecked(): void
    {
        $store = new InMemoryConfigStore([
            'api_key'                  => 'pk_test_initial123',
            'api_secret'               => 'sk_test_existing_secret_999',
            'webhook_secret'           => 'whsec_existing_primary_999',
            'webhook_secret_secondary' => 'whsec_existing_secondary_999',
            'project_id'               => 'prj_old1',
        ]);
        $handler = new ConfigHandler($store);

        // Save with blank password inputs -> existing secrets MUST be preserved
        $result = $handler->handlePost([
            'update'                    => '1',
            'api_key'                   => 'pk_live_updated123',
            'api_secret'                => '',
            'project_id'                => 'prj_new1',
            'webhook_secret'            => '',
            'webhook_secret_secondary'  => '',
            'default_currency'          => 'EUR',
            'webhook_tolerance_seconds' => '180',
            'http_timeout_seconds'      => '20',
            'customer_fee_percent'      => '50',
        ]);

        self::assertTrue($result['saved']);
        self::assertSame([], $result['validation_errors']);
        $persisted = $store->getValues();
        self::assertSame('pk_live_updated123', $persisted['api_key']);
        self::assertSame('sk_test_existing_secret_999', $persisted['api_secret']);
        self::assertSame('whsec_existing_primary_999', $persisted['webhook_secret']);
        self::assertSame('whsec_existing_secondary_999', $persisted['webhook_secret_secondary']);
        self::assertSame('live', $result['view']['api_key_mode']);
        self::assertTrue($result['view']['has_api_secret']);

        // Clear secondary secret explicitly while replacing primary
        $cleared = $handler->handlePost([
            'update'                         => '1',
            'api_key'                        => 'pk_live_updated123',
            'project_id'                     => 'prj_new1',
            'default_currency'               => 'XAUT',
            'webhook_tolerance_seconds'      => '300',
            'http_timeout_seconds'           => '15',
            'customer_fee_percent'           => '0',
            'webhook_secret'                 => 'whsec_rotated_new',
            'clear_webhook_secret_secondary' => '1',
        ]);

        self::assertTrue($cleared['saved']);
        self::assertSame('whsec_rotated_new', $store->getValues()['webhook_secret']);
        self::assertSame('', $store->getValues()['webhook_secret_secondary']);
        self::assertFalse($cleared['view']['has_webhook_secret_secondary']);
    }

    public function testRejectsInvalidFieldsWithoutMutatingStore(): void
    {
        $store = new InMemoryConfigStore(['api_key' => 'pk_test_keep123', 'default_currency' => 'USD']);
        $handler = new ConfigHandler($store);

        $result = $handler->handlePost([
            'update'                    => '1',
            'api_key'                   => 'invalid_prefix_key',
            'project_id'                => 'bad id!',
            'default_currency'          => 'BTC',
            'webhook_tolerance_seconds' => '999999',
            'http_timeout_seconds'      => '2',
            'customer_fee_percent'      => '150',
            'api_secret'                => 'secret with spaces',
        ]);

        self::assertFalse($result['saved']);
        self::assertCount(7, $result['validation_errors']);
        self::assertSame('pk_test_keep123', $store->getValues()['api_key']);
        self::assertSame('USD', $store->getValues()['default_currency']);
    }

    public function testRenderFormHtmlNeverEchoesSecretsAndEscapesAllAttributes(): void
    {
        $store = new InMemoryConfigStore([
            'api_key'                  => 'pk_test_demo1234',
            'api_secret'               => 'sk_test_NEVER_ECHO_THIS_SECRET',
            'webhook_secret'           => 'whsec_NEVER_ECHO_PRIMARY',
            'webhook_secret_secondary' => 'whsec_NEVER_ECHO_SECONDARY',
            'project_id'               => 'prj_demo',
        ]);
        $handler = new ConfigHandler($store);
        $view = $handler->getViewModel();

        // View model must not expose any secret values
        $serializedView = json_encode($view, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('sk_test_NEVER_ECHO_THIS_SECRET', $serializedView);
        self::assertStringNotContainsString('whsec_NEVER_ECHO_PRIMARY', $serializedView);
        self::assertStringNotContainsString('whsec_NEVER_ECHO_SECONDARY', $serializedView);

        // Inject XSS payloads into rendered view/flash/action/webhook URL
        $view['api_key'] = '"><script>alert(1)</script>';
        $html = ConfigHandler::renderFormHtml(
            $view,
            '/front/config.form.php?x="><img src=x>',
            'csrf"token<1>',
            'https://glpi.example/plugins/paymos/front/webhook.php?a=<script>',
            ['level' => 'warning', 'message' => 'Flash <b>"alert"</b>'],
            ['Err <script>x</script>']
        );

        self::assertStringNotContainsString('sk_test_NEVER_ECHO_THIS_SECRET', $html);
        self::assertStringNotContainsString('whsec_NEVER_ECHO_PRIMARY', $html);
        self::assertStringNotContainsString('whsec_NEVER_ECHO_SECONDARY', $html);
        self::assertStringNotContainsString('<script>alert(1)</script>', $html);
        self::assertStringNotContainsString('<img src=x>', $html);
        self::assertStringContainsString('&lt;script&gt;alert(1)&lt;/script&gt;', $html);
        self::assertStringContainsString('autocomplete="new-password"', $html);
        self::assertStringContainsString('Gold-Backed Asset (1)', $html);
        self::assertStringContainsString('Stablecoins (4)', $html);
    }

    public function testConnectivityProbeUsesServerTimeFieldFirstAndHidesRawExceptions(): void
    {
        $store = new InMemoryConfigStore();
        $okHandler = new ConfigHandler(
            $store,
            null,
            static fn(): PaymosClient => new PaymosClient(
                '',
                '',
                '',
                15,
                static fn(): array => ['status' => 200, 'body' => '{"server_time":1700000456,"unix":1700000123}']
            )
        );
        $ok = $okHandler->handlePost(['test_connection' => '1']);
        self::assertSame('success', $ok['flash']['level']);
        self::assertStringContainsString('1700000456', $ok['flash']['message']);

        $failHandler = new ConfigHandler(
            $store,
            null,
            static fn(): PaymosClient => new PaymosClient(
                '',
                '',
                '',
                15,
                static function (): array {
                    throw new \RuntimeException('RAW_SOCKET_SECRET_DETAIL');
                }
            )
        );
        $fail = $failHandler->handlePost(['test_connection' => '1']);
        self::assertSame('danger', $fail['flash']['level']);
        self::assertStringNotContainsString('RAW_SOCKET_SECRET_DETAIL', $fail['flash']['message']);
    }

    public function testGlpi10RawPostExtractionPreservesSecretSpecialChars(): void
    {
        $sanitizedPost = [
            'update'     => '1',
            'api_secret' => 'sk_test_a&amp;b&lt;c&gt;\\\'d',
        ];
        $rawUpost = [
            'update'     => '1',
            'api_secret' => "sk_test_a&b<c>'d",
        ];

        // On GLPI 10 with $_UPOST available -> returns exact $_UPOST
        $fromUpost = ConfigHandler::extractRawPost($sanitizedPost, $rawUpost, '10.0.18');
        self::assertSame("sk_test_a&b<c>'d", $fromUpost['api_secret']);

        // On GLPI 10 without $_UPOST -> falls back to Sanitizer::unsanitize($_POST)
        $fromSanitizer = ConfigHandler::extractRawPost($sanitizedPost, null, '10.0.18');
        self::assertSame("sk_test_a&b<c>'d", $fromSanitizer['api_secret']);

        // On GLPI 11 -> returns $_POST untouched
        $glpi11 = ConfigHandler::extractRawPost($rawUpost, null, '11.0.0');
        self::assertSame("sk_test_a&b<c>'d", $glpi11['api_secret']);
    }

    public function testResolvePluginUrlsSupportsGlpi10MarketplaceAndGlpi11(): void
    {
        \Plugin::$webDirRelative = '/glpi/marketplace/paymos';
        \Plugin::$webDirFull = 'https://glpi.example/glpi/marketplace/paymos';

        $glpi10 = ConfigHandler::resolvePluginUrls('/glpi', 'https://glpi.example/glpi', '10.0.18');
        self::assertSame('/glpi/marketplace/paymos/front/config.form.php', $glpi10['form_action']);
        self::assertSame('https://glpi.example/glpi/marketplace/paymos/front/webhook.php', $glpi10['webhook_url']);

        $glpi11 = ConfigHandler::resolvePluginUrls('/glpi', 'https://glpi.example/glpi', '11.0.0');
        self::assertSame('/glpi/plugins/paymos/front/config.form.php', $glpi11['form_action']);
        self::assertSame('https://glpi.example/glpi/plugins/paymos/front/webhook.php', $glpi11['webhook_url']);
    }

    public function testFrontConfigFormFailsClosedWithoutGlpiContext(): void
    {
        $script = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'front' . DIRECTORY_SEPARATOR . 'config.form.php';
        $cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script);
        $output = [];
        $exitCode = 0;
        exec($cmd, $output, $exitCode);

        $joined = implode("\n", $output);
        self::assertSame('Forbidden', trim($joined));
        self::assertStringNotContainsString('<form', $joined);
    }

    public function testRejectsConflictingApiKeyAndWebhookSecretEnvironmentPrefixesAtomically(): void
    {
        $store = new InMemoryConfigStore([
            'api_key'        => 'pk_test_existing_1234',
            'webhook_secret' => 'whsec_test_existing_1234',
        ]);
        $handler = new ConfigHandler($store);

        // 1. Switching api_key to live while existing stored webhook_secret is whsec_test_* fails closed
        $switchConflict = $handler->handlePost([
            'update'                    => '1',
            'api_key'                   => 'pk_live_switch_1234',
            'webhook_secret'            => '',
            'default_currency'          => 'USD',
            'webhook_tolerance_seconds' => '300',
            'http_timeout_seconds'      => '15',
            'customer_fee_percent'      => '0',
        ]);
        self::assertFalse($switchConflict['saved']);
        self::assertTrue($switchConflict['validation_errors'] !== []);
        self::assertSame('pk_test_existing_1234', $store->getValues()['api_key']);
        self::assertSame('whsec_test_existing_1234', $store->getValues()['webhook_secret']);

        // 2. Submitting pk_live_* with whsec_test_* secondary secret fails closed
        $secondaryConflict = $handler->handlePost([
            'update'                    => '1',
            'api_key'                   => 'pk_live_switch_1234',
            'webhook_secret'            => 'whsec_live_new_1234',
            'webhook_secret_secondary'  => 'whsec_test_old_5678',
            'default_currency'          => 'USD',
            'webhook_tolerance_seconds' => '300',
            'http_timeout_seconds'      => '15',
            'customer_fee_percent'      => '0',
        ]);
        self::assertFalse($secondaryConflict['saved']);
        self::assertTrue($secondaryConflict['validation_errors'] !== []);
        self::assertSame('pk_test_existing_1234', $store->getValues()['api_key']);

        // 3. Clearing or aligning whsec_live_* alongside pk_live_* succeeds
        $aligned = $handler->handlePost([
            'update'                    => '1',
            'api_key'                   => 'pk_live_switch_1234',
            'webhook_secret'            => 'whsec_live_new_1234',
            'webhook_secret_secondary'  => 'whsec_live_prev_5678',
            'default_currency'          => 'USD',
            'webhook_tolerance_seconds' => '300',
            'http_timeout_seconds'      => '15',
            'customer_fee_percent'      => '0',
        ]);
        self::assertTrue($aligned['saved']);
        self::assertSame([], $aligned['validation_errors']);
        self::assertSame('pk_live_switch_1234', $store->getValues()['api_key']);
        self::assertSame('whsec_live_new_1234', $store->getValues()['webhook_secret']);

        // 4. Switching back to sandbox while explicitly clearing webhook_secret succeeds
        $clearedSwitch = $handler->handlePost([
            'update'                         => '1',
            'api_key'                        => 'pk_test_back_1234',
            'clear_webhook_secret'           => '1',
            'clear_webhook_secret_secondary' => '1',
            'default_currency'               => 'USD',
            'webhook_tolerance_seconds'      => '300',
            'http_timeout_seconds'           => '15',
            'customer_fee_percent'           => '0',
        ]);
        self::assertTrue($clearedSwitch['saved']);
        self::assertSame('pk_test_back_1234', $store->getValues()['api_key']);
        self::assertSame('', $store->getValues()['webhook_secret']);
    }
}
