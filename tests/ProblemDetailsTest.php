<?php

/**
 * Paymos Crypto Payments GLPI Plugin — RFC 9457 ProblemDetails Unit Tests.
 *
 * @link    https://paymos.io/docs/errors/codes
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos\Tests;

use GlpiPlugin\Paymos\ProblemDetails;
use PHPUnit\Framework\TestCase;

final class ProblemDetailsTest extends TestCase
{
    public function testRfc9457EnvelopeAndHardenedResponseHeaders(): void
    {
        $problem = ProblemDetails::fromCode(
            400,
            'invalid_amount',
            'Invalid Amount',
            'Amount must be positive.',
            '/v1/invoices',
            'amount'
        );

        $response = $problem->toHttpResponse([
            'Allow'                  => 'POST',
            'Content-Type'           => 'text/html',
            'X-Content-Type-Options' => 'evil',
            'Cache-Control'          => 'public, max-age=3600',
            "Bad\r\nHeader"          => 'x',
        ]);

        self::assertSame(400, $response['status']);
        self::assertSame('application/problem+json; charset=utf-8', $response['headers']['Content-Type']);
        self::assertSame('nosniff', $response['headers']['X-Content-Type-Options']);
        self::assertSame('no-store', $response['headers']['Cache-Control']);
        self::assertSame('POST', $response['headers']['Allow']);
        self::assertArrayNotHasKey("Bad\r\nHeader", $response['headers']);

        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($response['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('https://paymos.io/docs/errors/codes#invalid_amount', $decoded['type']);
        self::assertSame('Invalid Amount', $decoded['title']);
        self::assertSame(400, $decoded['status']);
        self::assertSame('Amount must be positive.', $decoded['detail']);
        self::assertSame('invalid_amount', $decoded['code']);
        self::assertSame('/v1/invoices', $decoded['instance']);
        self::assertSame('amount', $decoded['field']);
    }

    public function testAutomaticSecretRedaction(): void
    {
        $raw = 'Auth failed with pk_live_abc123. sk_test_xyz-789_! rk_live_pay999- "whsec_supersecret-1_" '
            . 'HMAC-SHA256 pk_live_abc:base64sig== v1=' . str_repeat('a', 64) . ' api_secret=topsecret';

        $problem = ProblemDetails::fromCode(500, 'server', 'Error', $raw);
        $json = $problem->toJson();

        self::assertStringNotContainsString('pk_live_abc123', $json);
        self::assertStringNotContainsString('sk_test_xyz-789_', $json);
        self::assertStringNotContainsString('rk_live_pay999', $json);
        self::assertStringNotContainsString('whsec_supersecret-1_', $json);
        self::assertStringNotContainsString('base64sig==', $json);
        self::assertStringNotContainsString(str_repeat('a', 64), $json);
        self::assertStringNotContainsString('topsecret', $json);
        self::assertStringContainsString('[REDACTED_CREDENTIAL]', $json);
        self::assertStringContainsString('[REDACTED_WEBHOOK_SECRET]', $json);
    }

    public function testFromApiResponseHandlesNonJsonAndAboutBlank(): void
    {
        $html = ProblemDetails::fromApiResponse(503, '<html>Service Unavailable</html>', '/v1/time');
        self::assertSame(503, $html->status);
        self::assertSame('unavailable', $html->code);
        self::assertSame('https://paymos.io/docs/errors/codes#unavailable', $html->type);

        $blank = ProblemDetails::fromApiResponse(
            409,
            '{"type":"about:blank","title":"Conflict","status":409,"detail":"Duplicate.","code":"conflict"}'
        );
        self::assertSame('about:blank', $blank->type);
        self::assertSame('conflict', $blank->code);
    }
}
