<?php

/**
 * Paymos Crypto Payments plugin for GLPI 10.0 and 11.0.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos;

/**
 * Canonical Paymos protocol constants, settlement assets, mainnet networks,
 * ISO 4217 fiat currency minor units, and GLPI configuration metadata.
 */
final class Constants
{
    public const PLUGIN_KEY = 'paymos';
    public const PLUGIN_NAME = 'Paymos Crypto Payments';
    public const PLUGIN_VERSION = '1.0.0';
    public const CONFIG_CONTEXT = 'plugin:paymos';

    /**
     * Single canonical API origin shared by both Production (pk_live_* / rk_live_*)
     * and Sandbox (pk_test_* / rk_test_*) credentials.
     */
    public const API_BASE_URL = 'https://api.paymos.io';

    public const USER_AGENT_PREFIX = 'paymos-glpi/';

    public const PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#';

    public const DEFAULT_CURRENCY = 'USD';
    public const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
    public const MAX_WEBHOOK_TOLERANCE_SECONDS = 86400;

    /** Maximum accepted incoming webhook body size (256 KiB). */
    public const MAX_WEBHOOK_BODY_BYTES = 262144;

    /** Maximum accepted upstream API response size (4 MiB). */
    public const MAX_API_RESPONSE_BYTES = 4194304;

    /** Maximum JSON nesting depth to prevent stack/CPU exhaustion. */
    public const MAX_JSON_DEPTH = 32;

    /** Maximum v1 signatures parsed per X-Webhook-Signature header. */
    public const MAX_WEBHOOK_SIGNATURES_PER_HEADER = 8;

    /** Maximum number of recent webhook event IDs tracked in the GLPI config ring buffer. */
    public const MAX_DEDUP_EVENT_IDS = 500;

    public const DEFAULT_HTTP_TIMEOUT_SECONDS = 15;
    public const MIN_HTTP_TIMEOUT_SECONDS = 5;
    public const MAX_HTTP_TIMEOUT_SECONDS = 60;

    /**
     * Configuration keys encrypted at rest via GLPI's GLPIKey service.
     *
     * @var list<string>
     */
    public const SECRET_CONFIG_KEYS = [
        'api_secret',
        'webhook_secret',
        'webhook_secret_secondary',
    ];

    /**
     * All keys persisted in GLPI's glpi_configs table under context `plugin:paymos`.
     *
     * @var list<string>
     */
    public const ALL_STORED_CONFIG_KEYS = [
        'api_key',
        'api_secret',
        'project_id',
        'webhook_secret',
        'webhook_secret_secondary',
        'default_currency',
        'webhook_tolerance_seconds',
        'http_timeout_seconds',
        'customer_fee_percent',
        'plugin_version',
        'processed_webhook_events',
    ];

    /**
     * 4 supported stablecoins (2 invoice decimal places).
     *
     * @var list<string>
     */
    public const STABLECOIN_ASSETS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
    ];

    /**
     * 1 supported gold-backed asset (6 invoice decimal places; kept distinct from stablecoins).
     *
     * @var list<string>
     */
    public const GOLD_BACKED_ASSETS = [
        'XAUT',
    ];

    /**
     * All 5 supported settlement assets: 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT.
     *
     * @var list<string>
     */
    public const SUPPORTED_ASSETS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
        'XAUT',
    ];

    /**
     * Invoice decimal precision per supported crypto asset.
     *
     * @var array<string, int>
     */
    public const ASSET_INVOICE_DECIMALS = [
        'USDT' => 2,
        'USDC' => 2,
        'USD1' => 2,
        'DAI'  => 2,
        'XAUT' => 6,
    ];

    /**
     * 13 mainnet networks supported for incoming deposits.
     *
     * @var list<string>
     */
    public const DEPOSIT_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'NEAR',
        'SUI',
        'PLASMA',
    ];

    /**
     * 11 mainnet networks supported for outgoing withdrawals (NEAR and SUI are deposit-only).
     *
     * @var list<string>
     */
    public const WITHDRAWAL_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'PLASMA',
    ];

    /**
     * Deposit-only mainnet networks (not permitted for withdrawals).
     *
     * @var list<string>
     */
    public const DEPOSIT_ONLY_NETWORKS = [
        'NEAR',
        'SUI',
    ];

    /**
     * Exact 45 ISO 4217 fiat currencies supported by Paymos, mapped to their decimal minor units.
     *
     * @var array<string, int>
     */
    public const FIAT_CURRENCY_MINOR_UNITS = [
        // Zero-decimal currencies (4)
        'JPY' => 0,
        'KRW' => 0,
        'VND' => 0,
        'CLP' => 0,
        // Three-decimal currencies (2)
        'BHD' => 3,
        'KWD' => 3,
        // Two-decimal currencies (39)
        'USD' => 2,
        'EUR' => 2,
        'GBP' => 2,
        'CHF' => 2,
        'CAD' => 2,
        'AUD' => 2,
        'NZD' => 2,
        'PLN' => 2,
        'CZK' => 2,
        'DKK' => 2,
        'SEK' => 2,
        'NOK' => 2,
        'HUF' => 2,
        'RUB' => 2,
        'UAH' => 2,
        'GEL' => 2,
        'CNY' => 2,
        'HKD' => 2,
        'INR' => 2,
        'IDR' => 2,
        'MYR' => 2,
        'PHP' => 2,
        'THB' => 2,
        'PKR' => 2,
        'SGD' => 2,
        'BRL' => 2,
        'MXN' => 2,
        'ARS' => 2,
        'TRY' => 2,
        'AED' => 2,
        'ILS' => 2,
        'NGN' => 2,
        'ZAR' => 2,
        'BDT' => 2,
        'BMD' => 2,
        'LKR' => 2,
        'MMK' => 2,
        'SAR' => 2,
        'TWD' => 2,
    ];

    /**
     * All 18 canonical Paymos webhook event types.
     *
     * @var list<string>
     */
    public const WEBHOOK_EVENT_TYPES = [
        // Invoice events (9)
        'invoice.awaiting_payment',
        'invoice.confirming',
        'invoice.underpaid_waiting',
        'invoice.paid',
        'invoice.paid_over',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
        // Withdrawal events (6; invoice refunds emit withdrawal.* with data.type = "refund")
        'withdrawal.created',
        'withdrawal.processing',
        'withdrawal.completed',
        'withdrawal.failed',
        'withdrawal.cancelled',
        'withdrawal.completion_rewound',
        // Payment channel events (3)
        'payment_channel.deposit.confirming',
        'payment_channel.deposit.reorged',
        'payment_channel.deposit.confirmed',
    ];

    public static function userAgent(): string
    {
        return self::USER_AGENT_PREFIX . self::PLUGIN_VERSION;
    }

    public static function isStablecoin(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::STABLECOIN_ASSETS, true);
    }

    public static function isGoldBackedAsset(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::GOLD_BACKED_ASSETS, true);
    }

    public static function isSupportedAsset(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::SUPPORTED_ASSETS, true);
    }

    public static function isSupportedDepositNetwork(string $network): bool
    {
        return in_array(strtoupper(trim($network)), self::DEPOSIT_NETWORKS, true);
    }

    public static function isSupportedWithdrawalNetwork(string $network): bool
    {
        return in_array(strtoupper(trim($network)), self::WITHDRAWAL_NETWORKS, true);
    }

    public static function isSupportedFiatCurrency(string $currency): bool
    {
        return array_key_exists(strtoupper(trim($currency)), self::FIAT_CURRENCY_MINOR_UNITS);
    }

    public static function isSupportedPricingCurrency(string $currency): bool
    {
        return self::isSupportedFiatCurrency($currency) || self::isSupportedAsset($currency);
    }

    public static function getCurrencyMaxDecimals(string $currency): ?int
    {
        $upper = strtoupper(trim($currency));
        if (array_key_exists($upper, self::FIAT_CURRENCY_MINOR_UNITS)) {
            return self::FIAT_CURRENCY_MINOR_UNITS[$upper];
        }
        if (array_key_exists($upper, self::ASSET_INVOICE_DECIMALS)) {
            return self::ASSET_INVOICE_DECIMALS[$upper];
        }

        return null;
    }

    public static function isCanonicalWebhookEventType(string $eventType): bool
    {
        return in_array(trim($eventType), self::WEBHOOK_EVENT_TYPES, true);
    }

    /**
     * Validate that a Paymos payment_url targets HTTPS on paymos.io or a strict *.paymos.io subdomain,
     * with no userinfo, explicit ports, path traversal, control characters, or leaked secret material.
     */
    public static function isAllowedPaymentUrl(string $url): bool
    {
        $trimmed = trim($url);
        if ($trimmed === '' || strlen($trimmed) > 2048 || preg_match('/[\x00-\x1F\x7F\s\\\\]/', $trimmed) === 1) {
            return false;
        }

        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            return false;
        }

        if (strtolower((string) ($parsed['scheme'] ?? '')) !== 'https') {
            return false;
        }

        if (isset($parsed['user']) || isset($parsed['pass']) || isset($parsed['port'])) {
            return false;
        }

        $host = strtolower((string) ($parsed['host'] ?? ''));
        if (preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*paymos\.io$/', $host) !== 1) {
            return false;
        }

        $path = (string) ($parsed['path'] ?? '');
        if (
            preg_match('#(?:^|/)\.\.?(?:/|$)#', $path) === 1
            || preg_match('/%(?:2e|2f|5c|00|0a|0d)/i', $path) === 1
        ) {
            return false;
        }

        // Run up to 5 percent-decode passes on path and full URL, rejecting traversal,
        // backslashes, control bytes, leaked secrets, and residual nested percent-encoding.
        $decodedPath = $path;
        for ($i = 0; $i < 5; $i++) {
            if (
                preg_match('#(?:^|/)\.\.?(?:/|$)#', $decodedPath) === 1
                || preg_match('/[\x00-\x1F\x7F\\\\]/', $decodedPath) === 1
            ) {
                return false;
            }
            $nextPath = rawurldecode($decodedPath);
            if ($nextPath === $decodedPath) {
                break;
            }
            $decodedPath = $nextPath;
        }
        if (
            preg_match('#(?:^|/)\.\.?(?:/|$)#', $decodedPath) === 1
            || preg_match('/[\x00-\x1F\x7F\\\\]/', $decodedPath) === 1
            || preg_match('/%[0-9a-f]{2}/i', $decodedPath) === 1
        ) {
            return false;
        }

        $decoded = $trimmed;
        for ($i = 0; $i < 5; $i++) {
            if (preg_match('/[\x00-\x1F\x7F\\\\]/', $decoded) === 1) {
                return false;
            }
            $lower = strtolower($decoded);
            foreach (['sk_live_', 'sk_test_', 'whsec_', 'rk_live_', 'rk_test_', 'rs_live_', 'rs_test_'] as $pattern) {
                if (str_contains($lower, $pattern)) {
                    return false;
                }
            }
            $next = rawurldecode($decoded);
            if ($next === $decoded) {
                break;
            }
            $decoded = $next;
        }
        if (
            preg_match('/[\x00-\x1F\x7F\\\\]/', $decoded) === 1
            || preg_match('/%[0-9a-f]{2}/i', $decoded) === 1
        ) {
            return false;
        }
        $finalLower = strtolower($decoded);
        foreach (['sk_live_', 'sk_test_', 'whsec_', 'rk_live_', 'rk_test_', 'rs_live_', 'rs_test_'] as $pattern) {
            if (str_contains($finalLower, $pattern)) {
                return false;
            }
        }

        return true;
    }

    public static function safeSubstr(string $value, int $maxLength): string
    {
        if ($maxLength <= 0 || $value === '') {
            return '';
        }

        if (function_exists('mb_substr')) {
            return mb_substr($value, 0, $maxLength, 'UTF-8');
        }

        if ($maxLength <= 65535 && preg_match('/^.{0,' . $maxLength . '}/us', $value, $matches) === 1) {
            return $matches[0];
        }

        return substr($value, 0, $maxLength);
    }

    public static function utf16Length(string $value): int
    {
        $characters = preg_match_all('/./us', $value);
        $surrogatePairs = preg_match_all('/[\x{10000}-\x{10FFFF}]/u', $value);
        if ($characters === false || $surrogatePairs === false) {
            return strlen($value);
        }

        return $characters + $surrogatePairs;
    }
}
