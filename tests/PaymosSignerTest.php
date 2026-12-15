<?php

/**
 * Paymos Crypto Payments GLPI Plugin — PaymosSigner Unit Tests.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos\Tests;

use GlpiPlugin\Paymos\PaymosException;
use GlpiPlugin\Paymos\PaymosSigner;
use PHPUnit\Framework\TestCase;

final class PaymosSignerTest extends TestCase
{
    public function testCanonicalQuerySortingEncodingAndFiltering(): void
    {
        self::assertSame('', PaymosSigner::buildCanonicalQuery([]));
        self::assertSame('', PaymosSigner::buildCanonicalQuery(['a' => null, 'b' => [null]]));

        $query = PaymosSigner::buildCanonicalQuery([
            'z_flag'     => true,
            'a_flag'     => false,
            'status'     => ['paid_over', 'paid'],
            'project_id' => 'prj/a b',
            'empty_skip' => null,
        ]);

        self::assertSame(
            '?a_flag=false&project_id=prj%2Fa%20b&status=paid&status=paid_over&z_flag=true',
            $query
        );
    }

    public function testEmptyBodyHashesToEmptyStringAndNotSha256OfEmpty(): void
    {
        self::assertSame('', PaymosSigner::hashBody(''));
        self::assertNotSame(hash('sha256', ''), PaymosSigner::hashBody(''));

        $canonical = PaymosSigner::canonicalString('1700000000', 'post', '/v1/invoices/inv_1/cancel');
        self::assertSame("1700000000\nPOST\n/v1/invoices/inv_1/cancel\n\n", $canonical);
    }

    public function testBuildSignedHeadersProducesCanonicalHeaders(): void
    {
        $headers = PaymosSigner::buildSignedHeaders(
            'pk_test_key',
            'sk_test_secret',
            '1700000000',
            'POST',
            '/v1/invoices',
            '',
            '{"amount":"10.00"}'
        );

        self::assertSame('1700000000', $headers['X-Request-Timestamp']);
        self::assertSame(
            'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
            $headers['Authorization']
        );
    }

    public function testRejectsInvalidTimestampMethodPathQueryKeyAndSecret(): void
    {
        $cases = [
            static fn() => PaymosSigner::canonicalString('abc', 'GET', '/v1/time'),
            static fn() => PaymosSigner::canonicalString("1700000000\n", 'GET', '/v1/time'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET POST', '/v1/time'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', 'v1/time'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', '/v1/time?limit=1'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', '/v1/time#frag'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', '/v1\\time'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', '/v1/../time'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', '/v1/./time'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', '/v1/%2e%2e/time'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', '/v1/%2f/time'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', '/v1/%5c/time'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', '/v1/%00/time'),
            static fn() => PaymosSigner::canonicalString('1700000000', 'GET', '/v1/time', 'limit=10'),
            static fn() => PaymosSigner::sign('', '1700000000', 'GET', '/v1/time'),
            static fn() => PaymosSigner::sign("sk_test_\n", '1700000000', 'GET', '/v1/time'),
            static fn() => PaymosSigner::buildAuthorizationHeader('', 'sk_test_secret', '1700000000', 'GET', '/v1/time'),
            static fn() => PaymosSigner::buildAuthorizationHeader('pk_test:bad', 'sk_test_secret', '1700000000', 'GET', '/v1/time'),
            static fn() => PaymosSigner::buildAuthorizationHeader('pk_test bad', 'sk_test_secret', '1700000000', 'GET', '/v1/time'),
        ];

        foreach ($cases as $idx => $callable) {
            try {
                $callable();
                self::fail("Case #{$idx} should have thrown PaymosException.");
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
            }
        }
    }
}
