<?php

/**
 * Paymos Crypto Payments GLPI Plugin — PaymosClient & Constants Unit Tests.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos\Tests;

use GlpiPlugin\Paymos\Constants;
use GlpiPlugin\Paymos\PaymosClient;
use GlpiPlugin\Paymos\PaymosException;
use PHPUnit\Framework\TestCase;

final class PaymosClientTest extends TestCase
{
    public function testCanonicalAssetsNetworksAndFortyFiveFiatCurrencies(): void
    {
        self::assertSame('https://api.paymos.io', (new PaymosClient())->getBaseUrl());

        // 4 stablecoins + 1 gold-backed asset (XAUT strictly separated from stablecoins)
        self::assertCount(4, Constants::STABLECOIN_ASSETS);
        self::assertCount(1, Constants::GOLD_BACKED_ASSETS);
        self::assertCount(5, Constants::SUPPORTED_ASSETS);
        self::assertTrue(Constants::isStablecoin('USDT'));
        self::assertTrue(Constants::isStablecoin('USDC'));
        self::assertTrue(Constants::isStablecoin('USD1'));
        self::assertTrue(Constants::isStablecoin('DAI'));
        self::assertFalse(Constants::isStablecoin('XAUT'));
        self::assertTrue(Constants::isGoldBackedAsset('XAUT'));
        self::assertSame(2, Constants::getCurrencyMaxDecimals('USDT'));
        self::assertSame(6, Constants::getCurrencyMaxDecimals('XAUT'));

        // 13 mainnet deposit networks / 11 withdrawal networks (NEAR and SUI deposit-only)
        self::assertCount(13, Constants::DEPOSIT_NETWORKS);
        self::assertCount(11, Constants::WITHDRAWAL_NETWORKS);
        self::assertSame(['NEAR', 'SUI'], Constants::DEPOSIT_ONLY_NETWORKS);
        self::assertTrue(Constants::isSupportedDepositNetwork('NEAR'));
        self::assertTrue(Constants::isSupportedDepositNetwork('SUI'));
        self::assertFalse(Constants::isSupportedWithdrawalNetwork('NEAR'));
        self::assertFalse(Constants::isSupportedWithdrawalNetwork('SUI'));

        // Exact 45 ISO 4217 currencies with exact 0/2/3 minor units
        self::assertCount(45, Constants::FIAT_CURRENCY_MINOR_UNITS);
        $zero = array_keys(array_filter(Constants::FIAT_CURRENCY_MINOR_UNITS, static fn(int $d): bool => $d === 0));
        $three = array_keys(array_filter(Constants::FIAT_CURRENCY_MINOR_UNITS, static fn(int $d): bool => $d === 3));
        $two = array_keys(array_filter(Constants::FIAT_CURRENCY_MINOR_UNITS, static fn(int $d): bool => $d === 2));
        self::assertSame(['JPY', 'KRW', 'VND', 'CLP'], $zero);
        self::assertSame(['BHD', 'KWD'], $three);
        self::assertCount(39, $two);
    }

    public function testHardenedCurlOptionsAndTimeoutBounds(): void
    {
        $lowClient = new PaymosClient('pk_test_1', 'sk_test_1', 'prj_1', 1);
        self::assertSame(5, $lowClient->getTimeoutSeconds());

        $highClient = new PaymosClient('pk_test_1', 'sk_test_1', 'prj_1', 999);
        self::assertSame(60, $highClient->getTimeoutSeconds());

        $options = $lowClient->buildCurlOptions(
            'POST',
            'https://api.paymos.io/v1/invoices',
            ['Accept' => 'application/json'],
            '{"amount":"10.00"}'
        );

        self::assertFalse($options[CURLOPT_FOLLOWLOCATION]);
        self::assertSame(0, $options[CURLOPT_MAXREDIRS]);
        self::assertTrue($options[CURLOPT_SSL_VERIFYPEER]);
        self::assertSame(2, $options[CURLOPT_SSL_VERIFYHOST]);
        self::assertSame(5, $options[CURLOPT_TIMEOUT]);
        if (defined('CURL_SSLVERSION_TLSv1_2')) {
            self::assertSame(CURL_SSLVERSION_TLSv1_2, $options[CURLOPT_SSLVERSION]);
        }
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            self::assertSame('https', $options[CURLOPT_PROTOCOLS_STR]);
        }
        if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
            self::assertSame('https', $options[CURLOPT_REDIR_PROTOCOLS_STR]);
        }
        if (defined('CURLPROTO_HTTPS')) {
            self::assertSame(CURLPROTO_HTTPS, $options[CURLOPT_PROTOCOLS]);
        }
    }

    public function testGetTimeUsesUnauthenticatedCanonicalRoute(): void
    {
        $captured = null;
        $client = new PaymosClient(
            '',
            '',
            '',
            15,
            static function (string $method, string $url, array $headers, string $body) use (&$captured): array {
                $captured = compact('method', 'url', 'headers', 'body');

                return ['status' => 200, 'body' => '{"unix":1700000000}'];
            }
        );

        $result = $client->getTime();
        self::assertSame(1700000000, $result['unix']);
        self::assertIsArray($captured);
        self::assertSame('GET', $captured['method']);
        self::assertSame('https://api.paymos.io/v1/time', $captured['url']);
        self::assertArrayNotHasKey('Authorization', $captured['headers']);
        self::assertSame('', $captured['body']);
    }

    public function testGetBalancesAndGetInvoiceAndCancelInvoiceEmptyBody(): void
    {
        $calls = [];
        $client = new PaymosClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            static function (string $method, string $url, array $headers, string $body) use (&$calls): array {
                $calls[] = compact('method', 'url', 'headers', 'body');
                if ($url === 'https://api.paymos.io/v1/balances') {
                    return ['status' => 200, 'body' => '{"balances":[{"currency":"USDT","available":"125.50"}]}'];
                }
                if (str_ends_with($url, '/cancel')) {
                    return ['status' => 200, 'body' => '{"invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","status":"cancelled"}'];
                }

                return [
                    'status' => 200,
                    'body'   => '{"invoice_id":"inv_1234","status":"awaiting_client","payment_url":"https://checkout.paymos.io/invoice/inv_1234"}',
                ];
            },
            static fn(): int => 1700000000
        );

        $balances = $client->getBalances();
        self::assertSame('USDT', $balances['balances'][0]['currency']);
        self::assertSame('https://api.paymos.io/v1/balances', $calls[0]['url']);

        $invoice = $client->getInvoice('inv_1234');
        self::assertSame('https://checkout.paymos.io/invoice/inv_1234', $invoice['payment_url']);

        // Cancel with null reason -> empty body matching contract vector post_empty_body_signing
        $cancelled = $client->cancelInvoice('inv_74BPZFhr9qy9Uz2fbRkdJX');
        self::assertSame('cancelled', $cancelled['status']);
        self::assertSame('', $calls[2]['body']);
        self::assertSame(
            'HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=',
            $calls[2]['headers']['Authorization']
        );
    }

    public function testCreateInvoiceEnforcesExactDecimalPrecisionForAllCurrenciesAndAssets(): void
    {
        $client = new PaymosClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            static fn(): array => [
                'status' => 201,
                'body'   => '{"invoice_id":"inv_ok","status":"awaiting_client","payment_url":"https://checkout.paymos.io/invoice/inv_ok"}',
            ],
            static fn(): int => 1700000000
        );

        // Zero-decimal fiat (JPY, KRW, VND, CLP): integer accepted, fractional rejected
        foreach (['JPY', 'KRW', 'VND', 'CLP'] as $zeroFiat) {
            $ok = $client->createInvoice([
                'amount'            => '1500',
                'currency'          => $zeroFiat,
                'external_order_id' => 'ord-' . $zeroFiat,
            ]);
            self::assertSame('inv_ok', $ok['invoice_id']);

            try {
                $client->createInvoice([
                    'amount'            => '1500.50',
                    'currency'          => $zeroFiat,
                    'external_order_id' => 'ord-bad-' . $zeroFiat,
                ]);
                self::fail("Expected precision failure for {$zeroFiat}");
            } catch (PaymosException $e) {
                self::assertSame('invalid_amount_precision', $e->problem->code);
            }
        }

        // Three-decimal fiat (BHD, KWD): 3 decimals accepted, 4 rejected
        foreach (['BHD', 'KWD'] as $threeFiat) {
            $ok = $client->createInvoice([
                'amount'            => '10.125',
                'currency'          => $threeFiat,
                'external_order_id' => 'ord-' . $threeFiat,
            ]);
            self::assertSame('inv_ok', $ok['invoice_id']);

            try {
                $client->createInvoice([
                    'amount'            => '10.1255',
                    'currency'          => $threeFiat,
                    'external_order_id' => 'ord-bad-' . $threeFiat,
                ]);
                self::fail("Expected precision failure for {$threeFiat}");
            } catch (PaymosException $e) {
                self::assertSame('invalid_amount_precision', $e->problem->code);
            }
        }

        // Two-decimal stablecoin USDT vs six-decimal gold-backed XAUT
        $usdt = $client->createInvoice([
            'amount'            => '25.50',
            'currency'          => 'USDT',
            'network'           => 'NEAR',
            'external_order_id' => 'ord-usdt-near',
        ]);
        self::assertSame('inv_ok', $usdt['invoice_id']);

        $xaut = $client->createInvoice([
            'amount'            => '0.012500',
            'currency'          => 'XAUT',
            'network'           => 'ERC20',
            'external_order_id' => 'ord-xaut-6',
        ]);
        self::assertSame('inv_ok', $xaut['invoice_id']);

        try {
            $client->createInvoice([
                'amount'            => '0.0125001',
                'currency'          => 'XAUT',
                'external_order_id' => 'ord-xaut-7',
            ]);
            self::fail('Expected 7-decimal XAUT amount to fail');
        } catch (PaymosException $e) {
            self::assertSame('invalid_amount_precision', $e->problem->code);
        }

        // Fiat invoice must reject network override
        try {
            $client->createInvoice([
                'amount'            => '10.00',
                'currency'          => 'USD',
                'network'           => 'TRC20',
                'external_order_id' => 'ord-fiat-net',
            ]);
            self::fail('Expected network on fiat invoice to fail');
        } catch (PaymosException $e) {
            self::assertSame('network_not_allowed_for_fiat', $e->problem->code);
        }
    }

    public function testPaymentUrlAllowlistValidation(): void
    {
        self::assertTrue(Constants::isAllowedPaymentUrl('https://checkout.paymos.io/invoice/inv_1'));
        self::assertTrue(Constants::isAllowedPaymentUrl('https://pay.paymos.io/i/inv_1'));
        self::assertTrue(Constants::isAllowedPaymentUrl('https://paymos.io'));

        $rejected = [
            '',
            'http://checkout.paymos.io/invoice/inv_1',
            'https://evilpaymos.io/invoice/inv_1',
            'https://paymos.io.evil.example/invoice/inv_1',
            'https://user:pass@checkout.paymos.io/invoice/inv_1',
            'https://checkout.paymos.io:8443/invoice/inv_1',
            'https://checkout.paymos.io/invoice/../secret',
            'https://checkout.paymos.io/invoice/%2e%2e/secret',
            'https://checkout.paymos.io/invoice/%2525252e%2525252e/secret',
            'https://checkout.paymos.io/invoice/%25252525252520/secret',
            'https://checkout.paymos.io/invoice/inv_1?x=%250a',
            'https://checkout.paymos.io/invoice/inv_1?token=sk_live_abc',
            'https://checkout.paymos.io/invoice/inv_1?secret=whsec_123',
        ];

        foreach ($rejected as $url) {
            self::assertFalse(Constants::isAllowedPaymentUrl($url), "URL should be rejected: {$url}");
        }

        // Client rejects untrusted payment_url returned by upstream
        $client = new PaymosClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            static fn(): array => [
                'status' => 201,
                'body'   => '{"invoice_id":"inv_bad","payment_url":"https://evil.example/phish"}',
            ],
            static fn(): int => 1700000000
        );

        try {
            $client->createInvoice([
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'ord-phish',
            ]);
            self::fail('Expected untrusted payment_url to fail');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('untrusted_payment_url', $e->problem->code);
        }
    }

    public function testRejectsMissingCredentialsAndOversizedUpstreamResponse(): void
    {
        $unauth = new PaymosClient();
        try {
            $unauth->getBalances();
            self::fail('Expected missing_api_credentials');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
            self::assertSame('missing_api_credentials', $e->problem->code);
        }

        $hugeClient = new PaymosClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            static fn(): array => [
                'status' => 200,
                'body'   => str_repeat('a', Constants::MAX_API_RESPONSE_BYTES + 1),
            ],
            static fn(): int => 1700000000
        );

        try {
            $hugeClient->getTime();
            self::fail('Expected response_too_large');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('response_too_large', $e->problem->code);
        }
    }

    public function testParsePositiveDecimalExactFloatFormatting(): void
    {
        self::assertSame('0.1', PaymosClient::parsePositiveDecimal(0.1));
        self::assertSame('19.99', PaymosClient::parsePositiveDecimal(19.99));
        self::assertSame('49.99', PaymosClient::parsePositiveDecimal(49.99));
        self::assertSame('0.000005', PaymosClient::parsePositiveDecimal(0.000005));
        self::assertSame('0.000001', PaymosClient::parsePositiveDecimal(1e-6));

        $capturedBodies = [];
        $client = new PaymosClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            static function (string $method, string $url, array $headers, string $body) use (&$capturedBodies): array {
                $capturedBodies[] = $body;

                return [
                    'status' => 201,
                    'body'   => '{"invoice_id":"inv_flt","status":"awaiting_client","payment_url":"https://checkout.paymos.io/invoice/inv_flt"}',
                ];
            },
            static fn(): int => 1700000000
        );

        $client->createInvoice(['amount' => 19.99, 'currency' => 'USD', 'external_order_id' => 'ord-f1']);
        $client->createInvoice(['amount' => 49.99, 'currency' => 'USD', 'external_order_id' => 'ord-f2']);
        $client->createInvoice(['amount' => 0.000005, 'currency' => 'XAUT', 'external_order_id' => 'ord-f3']);

        self::assertSame('19.99', json_decode($capturedBodies[0], true, 16, JSON_THROW_ON_ERROR)['amount']);
        self::assertSame('49.99', json_decode($capturedBodies[1], true, 16, JSON_THROW_ON_ERROR)['amount']);
        self::assertSame('0.000005', json_decode($capturedBodies[2], true, 16, JSON_THROW_ON_ERROR)['amount']);
    }

    public function testListInvoicesValidatesPaymentUrlAndStrictCreateValidation(): void
    {
        // listInvoices() rejects untrusted payment_url inside items
        $badListClient = new PaymosClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            static fn(): array => [
                'status' => 200,
                'body'   => '{"items":[{"invoice_id":"inv_1","payment_url":"https://evil.example/i/1"}]}',
            ],
            static fn(): int => 1700000000
        );
        try {
            $badListClient->listInvoices();
            self::fail('Expected untrusted_payment_url in listInvoices');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('untrusted_payment_url', $e->problem->code);
        }

        $client = new PaymosClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            static fn(): array => [
                'status' => 201,
                'body'   => '{"invoice_id":"inv_ok","payment_url":"https://checkout.paymos.io/invoice/inv_ok"}',
            ],
            static fn(): int => 1700000000
        );

        $invalidPayloads = [
            'non_string_project_id' => ['project_id' => ['arr'], 'amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'ord-1'],
            'non_string_currency'   => ['amount' => '10.00', 'currency' => true, 'external_order_id' => 'ord-1'],
            'non_string_order_id'   => ['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 12345],
            'non_string_network'    => ['amount' => '10.00', 'currency' => 'USDT', 'network' => ['TRC20'], 'external_order_id' => 'ord-1'],
            'non_string_client_id'  => ['amount' => '10.00', 'currency' => 'USD', 'client_id' => ['bad'], 'external_order_id' => 'ord-1'],
            'empty_products_array'  => ['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'ord-1', 'products' => []],
            'non_array_products'    => ['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'ord-1', 'products' => 'bad'],
            'overflow_quantity'     => [
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'ord-1',
                'products'          => [['title' => 'Item', 'quantity' => 2147483648, 'unit_amount' => '10.00']],
            ],
            'bool_unit_amount'      => [
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'ord-1',
                'products'          => [['title' => 'Item', 'quantity' => 1, 'unit_amount' => true]],
            ],
            'invalid_utf8_payload'  => [
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => "ord-\xFF\xFE",
            ],
        ];

        foreach ($invalidPayloads as $label => $payload) {
            try {
                /** @phpstan-ignore-next-line */
                $client->createInvoice($payload);
                self::fail("Expected PaymosException for case: {$label}");
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status, "Expected HTTP 400 for case: {$label}");
            }
        }
    }
}
