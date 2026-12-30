<?php

/**
 * Paymos Crypto Payments GLPI Plugin — WebhookHandler Unit Tests.
 *
 * @link    https://paymos.io/docs/webhooks/verify
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos\Tests;

use GlpiPlugin\Paymos\Constants;
use GlpiPlugin\Paymos\InMemoryConfigStore;
use GlpiPlugin\Paymos\WebhookHandler;
use GlpiPlugin\Paymos\WebhookVerifier;
use PHPUnit\Framework\TestCase;

final class WebhookHandlerTest extends TestCase
{
    protected function setUp(): void
    {
        \Plugin::resetTestState();
    }

    public function testRejectsNonPostWithRfc9457MethodNotAllowed(): void
    {
        $handler = new WebhookHandler(new InMemoryConfigStore());
        $response = $handler->handle('GET', [], '');

        self::assertSame(405, $response['status']);
        self::assertSame('POST', $response['headers']['Allow']);
        self::assertSame('application/problem+json; charset=utf-8', $response['headers']['Content-Type']);
        self::assertSame('nosniff', $response['headers']['X-Content-Type-Options']);
        self::assertSame('no-store', $response['headers']['Cache-Control']);

        $decoded = json_decode($response['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('https://paymos.io/docs/errors/codes#method_not_allowed', $decoded['type']);
        self::assertSame('method_not_allowed', $decoded['code']);
    }

    public function testBoundedStreamAndPayloadTooLarge(): void
    {
        $tmpFile = tempnam(sys_get_temp_dir(), 'paymos_glpi_stream_');
        self::assertIsString($tmpFile);

        try {
            file_put_contents($tmpFile, str_repeat('A', 256));
            self::assertSame(str_repeat('A', 256), WebhookHandler::readBoundedStream($tmpFile, 256));
            self::assertNull(WebhookHandler::readBoundedStream($tmpFile, 255));
        } finally {
            @unlink($tmpFile);
        }

        $handler = new WebhookHandler(new InMemoryConfigStore(['webhook_secret' => 'whsec_test']));
        $respNull = $handler->handle('POST', [], null);
        self::assertSame(413, $respNull['status']);
        self::assertSame('application/problem+json; charset=utf-8', $respNull['headers']['Content-Type']);

        $oversized = str_repeat('B', Constants::MAX_WEBHOOK_BODY_BYTES + 1);
        $respBig = $handler->handle('POST', [], $oversized);
        self::assertSame(413, $respBig['status']);
    }

    public function testZeroSecretPresenceOracleAcrossAllAuthFailureModes(): void
    {
        $now = 1700000000;
        $secret = 'whsec_configured_secret';
        $body = '{"event_id":"evt_oracle","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $validSig = WebhookVerifier::sign($body, $secret, $now);
        $expiredSig = WebhookVerifier::sign($body, $secret, $now - 600);
        $futureSig = WebhookVerifier::sign($body, $secret, $now + 600);
        $upperSig = strtoupper($validSig);

        $unconfiguredHandler = new WebhookHandler(new InMemoryConfigStore([]), null, static fn(): int => $now);
        $configuredHandler = new WebhookHandler(
            new InMemoryConfigStore(['webhook_secret' => $secret, 'webhook_tolerance_seconds' => '300']),
            null,
            static fn(): int => $now
        );

        $responses = [
            'unconfigured_valid_header' => $unconfiguredHandler->handle('POST', ['X-Webhook-Signature' => $validSig], $body, $now),
            'unconfigured_no_header'    => $unconfiguredHandler->handle('POST', [], $body, $now),
            'wrong_secret'              => $configuredHandler->handle('POST', ['X-Webhook-Signature' => WebhookVerifier::sign($body, 'whsec_wrong', $now)], $body, $now),
            'expired_timestamp'         => $configuredHandler->handle('POST', ['X-Webhook-Signature' => $expiredSig], $body, $now),
            'future_timestamp'          => $configuredHandler->handle('POST', ['X-Webhook-Signature' => $futureSig], $body, $now),
            'missing_header'            => $configuredHandler->handle('POST', [], $body, $now),
            'malformed_header'          => $configuredHandler->handle('POST', ['X-Webhook-Signature' => 'not-valid'], $body, $now),
            'uppercase_digest'          => $configuredHandler->handle('POST', ['X-Webhook-Signature' => $upperSig], $body, $now),
        ];

        $baseline = $responses['wrong_secret'];
        self::assertSame(401, $baseline['status']);
        self::assertSame('application/problem+json; charset=utf-8', $baseline['headers']['Content-Type']);
        self::assertSame('nosniff', $baseline['headers']['X-Content-Type-Options']);
        self::assertSame('no-store', $baseline['headers']['Cache-Control']);

        foreach ($responses as $label => $resp) {
            self::assertSame($baseline['status'], $resp['status'], "Status mismatch for {$label}");
            self::assertSame($baseline['headers'], $resp['headers'], "Headers mismatch for {$label}");
            self::assertSame($baseline['body'], $resp['body'], "Body oracle leak detected for {$label}");
        }
    }

    public function testValidDeliveryDeduplicationProjectGuardAndZeroExceptionLeak(): void
    {
        $now = 1700000000;
        $secret = 'whsec_live_handler';
        $store = new InMemoryConfigStore([
            'webhook_secret'            => $secret,
            'project_id'                => 'prj_glpi_1',
            'webhook_tolerance_seconds' => '300',
        ]);

        $received = [];
        $handler = new WebhookHandler(
            $store,
            static function (array $event) use (&$received): void {
                $received[] = $event;
            },
            static fn(): int => $now
        );

        $body = '{"event_id":"evt_dup_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","project_id":"prj_glpi_1","is_test":false}}';
        $sig = WebhookVerifier::sign($body, $secret, $now);

        // First delivery accepted
        $first = $handler->handle('POST', ['X-Webhook-Signature' => $sig], $body, $now);
        self::assertSame(200, $first['status']);
        self::assertSame('accepted', json_decode($first['body'], true, 16, JSON_THROW_ON_ERROR)['status']);
        self::assertCount(1, $received);

        // Replay deduplicated cleanly without invoking callback a second time
        $second = $handler->handle('POST', ['X-Webhook-Signature' => $sig], $body, $now);
        self::assertSame(200, $second['status']);
        self::assertSame('duplicate', json_decode($second['body'], true, 16, JSON_THROW_ON_ERROR)['status']);
        self::assertCount(1, $received);

        // Mismatched project_id rejected with 403 RFC 9457
        $wrongProjBody = '{"event_id":"evt_proj_bad","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_2","project_id":"prj_other","is_test":false}}';
        $wrongProjResp = $handler->handle(
            'POST',
            ['X-Webhook-Signature' => WebhookVerifier::sign($wrongProjBody, $secret, $now)],
            $wrongProjBody,
            $now
        );
        self::assertSame(403, $wrongProjResp['status']);
        self::assertSame('project_mismatch', json_decode($wrongProjResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);

        // Default GLPI Plugin::doHook dispatch when no custom callback is passed
        $glpiHandler = new WebhookHandler($store, null, static fn(): int => $now);
        $hookBody = '{"event_id":"evt_hook_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_3","project_id":"prj_glpi_1","is_test":false}}';
        $hookResp = $glpiHandler->handle(
            'POST',
            ['X-Webhook-Signature' => WebhookVerifier::sign($hookBody, $secret, $now)],
            $hookBody,
            $now
        );
        self::assertSame(200, $hookResp['status']);
        self::assertCount(1, \Plugin::$dispatchedHooks);
        self::assertSame('paymos_webhook_received', \Plugin::$dispatchedHooks[0]['hook']);

        // Internal callback exception NEVER leaks $e->getMessage()
        $crashingHandler = new WebhookHandler(
            $store,
            static function (): void {
                throw new \RuntimeException('INTERNAL_DB_FAILURE_SECRET_LEAK_XYZ');
            },
            static fn(): int => $now
        );
        $crashBody = '{"event_id":"evt_crash_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_4","project_id":"prj_glpi_1","is_test":false}}';
        $crashResp = $crashingHandler->handle(
            'POST',
            ['X-Webhook-Signature' => WebhookVerifier::sign($crashBody, $secret, $now)],
            $crashBody,
            $now
        );
        self::assertSame(500, $crashResp['status']);
        self::assertSame('application/problem+json; charset=utf-8', $crashResp['headers']['Content-Type']);
        self::assertStringNotContainsString('INTERNAL_DB_FAILURE_SECRET_LEAK_XYZ', $crashResp['body']);
        self::assertSame('internal_webhook_error', json_decode($crashResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
    }

    public function testCollectRequestHeadersPreservesDuplicateHeaderDetection(): void
    {
        $fromServer = WebhookHandler::collectRequestHeaders([
            'HTTP_X_WEBHOOK_SIGNATURE' => 't=1700000000,v1=' . str_repeat('a', 64),
            'CONTENT_TYPE'             => 'application/json',
        ]);
        self::assertArrayHasKey('x-webhook-signature', $fromServer);
        self::assertSame('application/json', $fromServer['content-type']);

        $dups = WebhookHandler::collectRequestHeaders([], [
            'X-Webhook-Signature' => 't=1,v1=' . str_repeat('a', 64),
            'x-webhook-signature' => 't=2,v1=' . str_repeat('b', 64),
        ]);
        self::assertIsArray($dups['x-webhook-signature']);
        self::assertCount(2, $dups['x-webhook-signature']);
    }

    public function testTransientHookFailureIsNotMarkedAsDuplicateAndCanRetry(): void
    {
        $now = 1700000000;
        $secret = 'whsec_retry_test';
        $store = new InMemoryConfigStore(['webhook_secret' => $secret]);

        $attempts = 0;
        $handler = new WebhookHandler(
            $store,
            static function () use (&$attempts): void {
                $attempts++;
                if ($attempts === 1) {
                    throw new \RuntimeException('Transient DB outage');
                }
            },
            static fn(): int => $now
        );

        $body = '{"event_id":"evt_retry_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_9"}}';
        $sig = WebhookVerifier::sign($body, $secret, $now);

        // Attempt 1 fails -> HTTP 500, event MUST NOT be marked as processed
        $first = $handler->handle('POST', ['X-Webhook-Signature' => $sig], $body, $now);
        self::assertSame(500, $first['status']);
        self::assertSame(1, $attempts);

        // Attempt 2 retries and succeeds -> HTTP 200 accepted
        $second = $handler->handle('POST', ['X-Webhook-Signature' => $sig], $body, $now);
        self::assertSame(200, $second['status']);
        self::assertSame('accepted', json_decode($second['body'], true, 16, JSON_THROW_ON_ERROR)['status']);
        self::assertSame(2, $attempts);

        // Attempt 3 is now deduplicated -> HTTP 200 duplicate
        $third = $handler->handle('POST', ['X-Webhook-Signature' => $sig], $body, $now);
        self::assertSame(200, $third['status']);
        self::assertSame('duplicate', json_decode($third['body'], true, 16, JSON_THROW_ON_ERROR)['status']);
        self::assertSame(2, $attempts);
    }

    public function testReadBoundedStreamGuardsAgainstEmptyReadSpin(): void
    {
        $scheme = 'paymosspin';
        if (!in_array($scheme, stream_get_wrappers(), true)) {
            stream_wrapper_register($scheme, EmptySpinStreamWrapper::class);
        }

        try {
            EmptySpinStreamWrapper::$reads = 0;
            $data = WebhookHandler::readBoundedStream($scheme . '://stall', 1024);
            self::assertSame('', $data);
            self::assertSame(16, EmptySpinStreamWrapper::$reads);
        } finally {
            stream_wrapper_unregister($scheme);
        }
    }

    public function testEnforcesEnvironmentParityBeforeDedupAndCallbackDispatch(): void
    {
        $now = 1700000000;
        $received = [];
        $store = new InMemoryConfigStore([
            'api_key'                  => 'pk_live_glpi_prod',
            'webhook_secret'           => 'whsec_live_glpi_primary',
            'webhook_secret_secondary' => 'whsec_test_glpi_conflict',
            'webhook_tolerance_seconds' => '300',
        ]);
        $handler = new WebhookHandler(
            $store,
            static function (array $event) use (&$received): void {
                $received[] = $event;
            },
            static fn(): int => $now
        );

        $badBodies = [
            'sandbox_bool' => '{"event_id":"evt_genv_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}',
            'missing_flag' => '{"event_id":"evt_genv_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_2"}}',
            'null_flag'    => '{"event_id":"evt_genv_3","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_3","is_test":null}}',
            'string_flag'  => '{"event_id":"evt_genv_4","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_4","is_test":"false"}}',
            'int_flag'     => '{"event_id":"evt_genv_5","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_5","is_test":0}}',
        ];

        foreach ($badBodies as $case => $body) {
            $resp = $handler->handle(
                'POST',
                ['X-Webhook-Signature' => WebhookVerifier::sign($body, 'whsec_live_glpi_primary', $now)],
                $body,
                $now
            );
            self::assertSame(403, $resp['status'], 'Expected 403 for case: ' . $case);
            self::assertSame('application/problem+json; charset=utf-8', $resp['headers']['Content-Type']);
            self::assertSame('nosniff', $resp['headers']['X-Content-Type-Options']);
            self::assertSame('no-store', $resp['headers']['Cache-Control']);
            self::assertSame('environment_mismatch', json_decode($resp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
        }

        // Conflicting matched secret prefix whsec_test_glpi_conflict against pk_live_* -> 403 even with is_test=false
        $liveBody = '{"event_id":"evt_genv_6","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_6","is_test":false}}';
        $conflictResp = $handler->handle(
            'POST',
            ['X-Webhook-Signature' => WebhookVerifier::sign($liveBody, 'whsec_test_glpi_conflict', $now)],
            $liveBody,
            $now
        );
        self::assertSame(403, $conflictResp['status']);
        self::assertSame('environment_mismatch', json_decode($conflictResp['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
        self::assertCount(0, $received);
        self::assertSame('', $store->getValues()['processed_webhook_events'] ?? '');

        // Valid live delivery (pk_live_* + whsec_live_glpi_primary + is_test=false) succeeds -> 200
        $okResp = $handler->handle(
            'POST',
            ['X-Webhook-Signature' => WebhookVerifier::sign($liveBody, 'whsec_live_glpi_primary', $now)],
            $liveBody,
            $now
        );
        self::assertSame(200, $okResp['status']);
        self::assertCount(1, $received);

        // Standalone whsec_test_* without api_key rejects is_test=false and accepts is_test=true
        $sandboxStore = new InMemoryConfigStore(['webhook_secret' => 'whsec_test_only']);
        $sandboxHandler = new WebhookHandler($sandboxStore, static function () {}, static fn(): int => $now);
        $wrongSandbox = $sandboxHandler->handle(
            'POST',
            ['X-Webhook-Signature' => WebhookVerifier::sign($liveBody, 'whsec_test_only', $now)],
            $liveBody,
            $now
        );
        self::assertSame(403, $wrongSandbox['status']);

        $sandboxBody = '{"event_id":"evt_genv_7","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_7","is_test":true}}';
        $okSandbox = $sandboxHandler->handle(
            'POST',
            ['X-Webhook-Signature' => WebhookVerifier::sign($sandboxBody, 'whsec_test_only', $now)],
            $sandboxBody,
            $now
        );
        self::assertSame(200, $okSandbox['status']);
    }
}

final class EmptySpinStreamWrapper
{
    public static int $reads = 0;
    public mixed $context = null;

    public function stream_open(string $path, string $mode, int $options, ?string &$openedPath): bool
    {
        return true;
    }

    public function stream_read(int $count): string
    {
        self::$reads++;

        return '';
    }

    public function stream_eof(): bool
    {
        return false;
    }

    public function stream_close(): void
    {
    }
}
