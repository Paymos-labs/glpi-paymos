<?php

/**
 * Paymos Crypto Payments GLPI Plugin — WebhookVerifier Unit Tests.
 *
 * @link    https://paymos.io/docs/webhooks/verify
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos\Tests;

use GlpiPlugin\Paymos\Constants;
use GlpiPlugin\Paymos\PaymosException;
use GlpiPlugin\Paymos\WebhookVerifier;
use PHPUnit\Framework\TestCase;

final class WebhookVerifierTest extends TestCase
{
    public function testDualSecretAndDualV1RotationVerification(): void
    {
        $body = '{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $primary = 'whsec_primary_key';
        $secondary = 'whsec_secondary_key';
        $now = 1700000000;

        $verifier = new WebhookVerifier([$primary, $secondary], 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => $now);

        $sigSecondary = hash_hmac('sha256', $now . '.' . $body, $secondary);
        $badSig = str_repeat('a', 64);
        $header = "t={$now},v1={$badSig},v1={$sigSecondary}";

        $parsed = $verifier->verifyAndParse($body, $header, $now);
        self::assertSame('evt_rot_1', $parsed['event_id']);
        self::assertTrue($verifier->verify($body, $header, $now));
    }

    public function testEnforcesReplayToleranceForExpiredAndFutureTimestamps(): void
    {
        $secret = 'whsec_window_test';
        $body = '{"event_id":"evt_win","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
        $now = 1700000000;
        $verifier = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => $now);

        // Exact edges accepted
        self::assertTrue($verifier->verify($body, WebhookVerifier::sign($body, $secret, $now - 300), $now));
        self::assertTrue($verifier->verify($body, WebhookVerifier::sign($body, $secret, $now + 300), $now));

        // 1 second past either edge rejected with uniform 401
        foreach ([$now - 301, $now + 301] as $badTs) {
            try {
                $verifier->verifyStrict($body, WebhookVerifier::sign($body, $secret, $badTs), $now);
                self::fail("Expected timestamp {$badTs} to be rejected");
            } catch (PaymosException $e) {
                self::assertSame(401, $e->problem->status);
                self::assertSame('invalid_webhook_signature', $e->problem->code);
            }
        }
    }

    public function testRejectsMalformedDuplicateUppercaseAndNonCanonicalHeaders(): void
    {
        $secret = 'whsec_strict_parse';
        $body = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
        $now = 1700000000;
        $validDigest = hash_hmac('sha256', $now . '.' . $body, $secret);
        $verifier = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => $now);

        $badHeaders = [
            '',
            't=1700000000',
            'v1=' . $validDigest,
            't=1700000000,t=1700000000,v1=' . $validDigest,
            't=-1,v1=' . $validDigest,
            't=notanumber,v1=' . $validDigest,
            't=1700000000,v1=' . strtoupper($validDigest),
            't=1700000000,v1=' . substr($validDigest, 0, 63),
            't=1700000000,v1=' . $validDigest . 'a',
            "t=1700000000,v1={$validDigest}\n",
            't=1700000000,' . implode(',', array_fill(0, 9, 'v1=' . $validDigest)),
        ];

        foreach ($badHeaders as $idx => $hdr) {
            self::assertFalse($verifier->verify($body, $hdr, $now), "Bad header #{$idx} should fail");
        }

        // Duplicate X-Webhook-Signature headers rejected
        try {
            WebhookVerifier::extractSignatureHeader([
                'X-Webhook-Signature' => 't=1700000000,v1=' . $validDigest,
                'x-webhook-signature' => 't=1700000000,v1=' . $validDigest,
            ]);
            self::fail('Expected duplicate header rejection');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
            self::assertSame('invalid_webhook_signature', $e->problem->code);
        }

        // Array-valued duplicate header rejected
        try {
            WebhookVerifier::extractSignatureHeader([
                'X-Webhook-Signature' => ['t=1700000000,v1=' . $validDigest, 't=1700000000,v1=' . $validDigest],
            ]);
            self::fail('Expected duplicate array header rejection');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
        }

        // Missing canonical header rejected (non-canonical custom header ignored)
        try {
            WebhookVerifier::extractSignatureHeader(['X-Custom-Signature' => 't=1700000000,v1=' . $validDigest]);
            self::fail('Expected missing canonical header rejection');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
        }
    }

    public function testUnconfiguredSecretReturnsUniform401WithZeroOracle(): void
    {
        $body = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
        $now = 1700000000;
        $header = WebhookVerifier::sign($body, 'whsec_some_secret', $now);

        $unconfigured = new WebhookVerifier([], 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => $now);
        $wrongSecret = new WebhookVerifier('whsec_different_secret', 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => $now);

        try {
            $unconfigured->verifyStrict($body, $header, $now);
            self::fail('Expected unconfigured verifier to throw');
        } catch (PaymosException $e1) {
            try {
                $wrongSecret->verifyStrict($body, $header, $now);
                self::fail('Expected wrong-secret verifier to throw');
            } catch (PaymosException $e2) {
                self::assertSame(401, $e1->problem->status);
                self::assertSame($e2->problem->toJson(), $e1->problem->toJson());
            }
        }
    }

    public function testRejectsOversizedBodyAndInvalidJsonEnvelope(): void
    {
        $secret = 'whsec_payload_test';
        $now = 1700000000;
        $verifier = new WebhookVerifier($secret, 300, 128, static fn(): int => $now);

        $tooBig = str_repeat('x', 129);
        try {
            $verifier->verifyStrict($tooBig, WebhookVerifier::sign($tooBig, $secret, $now), $now);
            self::fail('Expected 413 payload_too_large');
        } catch (PaymosException $e) {
            self::assertSame(413, $e->problem->status);
            self::assertSame('payload_too_large', $e->problem->code);
        }

        $normalVerifier = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => $now);
        $badJson = '{not-json';
        try {
            $normalVerifier->verifyAndParse($badJson, WebhookVerifier::sign($badJson, $secret, $now), $now);
            self::fail('Expected 400 invalid_webhook_json');
        } catch (PaymosException $e) {
            self::assertSame(400, $e->problem->status);
            self::assertSame('invalid_webhook_json', $e->problem->code);
        }
    }

    public function testRejectsNonCanonicalEventIdCharacters(): void
    {
        $secret = 'whsec_event_id_check';
        $now = 1700000000;
        $verifier = new WebhookVerifier($secret, 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => $now);

        // Valid strict event_id charset [A-Za-z0-9._:-]{1,128}
        $goodBody = '{"event_id":"evt_1:sub-2.ok","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $parsed = $verifier->verifyAndParse($goodBody, WebhookVerifier::sign($goodBody, $secret, $now), $now);
        self::assertSame('evt_1:sub-2.ok', $parsed['event_id']);

        foreach (["evt'sqli", 'evt"quote', 'evt/slash', 'evt<tag>', str_repeat('a', 129)] as $badId) {
            $body = json_encode([
                'event_id'    => $badId,
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => $now,
                'data'        => ['invoice_id' => 'inv_1'],
            ], JSON_THROW_ON_ERROR);
            try {
                $verifier->verifyAndParse($body, WebhookVerifier::sign($body, $secret, $now), $now);
                self::fail("Expected rejection for event_id: {$badId}");
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
                self::assertSame('invalid_webhook_envelope', $e->problem->code);
            }
        }
    }

    public function testMatchedSecretTrackingAndEnvironmentParityHelperPreserveConformance(): void
    {
        $now = 1700000000;
        self::assertFalse(WebhookVerifier::inferApiKeyIsTest('pk_live_1'));
        self::assertFalse(WebhookVerifier::inferApiKeyIsTest('rk_live_1'));
        self::assertTrue(WebhookVerifier::inferApiKeyIsTest('pk_test_1'));
        self::assertTrue(WebhookVerifier::inferApiKeyIsTest('rk_test_1'));
        self::assertNull(WebhookVerifier::inferApiKeyIsTest(''));

        self::assertFalse(WebhookVerifier::inferWebhookSecretIsTest('whsec_live_1'));
        self::assertTrue(WebhookVerifier::inferWebhookSecretIsTest('whsec_test_1'));
        self::assertNull(WebhookVerifier::inferWebhookSecretIsTest('whsec_generic_1'));

        $verifier = new WebhookVerifier(['whsec_live_p', 'whsec_test_s'], 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => $now);
        $bodyNoFlag = '{"event_id":"evt_compat_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $sigTest = WebhookVerifier::sign($bodyNoFlag, 'whsec_test_s', $now);

        // Standalone verifyAndParse stays backwards compatible for contract.json conformance (PC-06)
        $compat = $verifier->verifyAndParse($bodyNoFlag, $sigTest, $now);
        self::assertSame('evt_compat_1', $compat['event_id']);

        $withMatched = $verifier->verifyAndParseWithMatchedSecrets($bodyNoFlag, $sigTest, $now);
        self::assertSame(['whsec_test_s'], $withMatched['matched_secrets']);

        try {
            WebhookVerifier::assertEnvironmentParity($withMatched['payload'], $withMatched['matched_secrets']);
            self::fail('Expected 403 environment_mismatch when data.is_test is missing.');
        } catch (PaymosException $e) {
            self::assertSame(403, $e->problem->status);
            self::assertSame('environment_mismatch', $e->problem->code);
        }

        $sandboxBody = '{"event_id":"evt_sbx_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}';
        $sigSbx = WebhookVerifier::sign($sandboxBody, 'whsec_test_s', $now);
        $parsedSbx = $verifier->verifyAndParseWithMatchedSecrets($sandboxBody, $sigSbx, $now);
        WebhookVerifier::assertEnvironmentParity($parsedSbx['payload'], $parsedSbx['matched_secrets'], 'pk_test_key');
        self::assertSame(['whsec_test_s'], $parsedSbx['matched_secrets']);
    }
}
