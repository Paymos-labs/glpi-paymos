# Paymos Crypto Payments for GLPI 10.0 & 11.0

Official zero-runtime-dependency GLPI plugin for [Paymos](https://paymos.io), a custodial crypto payment processor with unified double-entry merchant balances per asset.

## Features

- **GLPI 10.0 & 11.0 native compatibility** (`>=10.0.0 <=11.0.99`, PHP `>=8.1`, zero third-party runtime dependencies).
- **5 supported settlement assets**: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI` — 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals), plus 45 ISO 4217 fiat pricing currencies with exact 0/2/3 decimal minor-unit validation ([Supported Currencies](https://paymos.io/docs/supported-currencies)).
- **13 mainnet deposit networks / 11 withdrawal networks**: `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR` (deposit-only), `SUI` (deposit-only), and `PLASMA`.
- **Transparent pricing**: 1.0% standard incoming processing fee (configurable 0-100% payer pass-through; reduced down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed subsidised network fee only) ([Pricing](https://paymos.io/pricing)). Self-serve onboarding has no KYC/KYB gating Sandbox or Production at sign-up.
- **Single shared API host**: Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) operate on `https://api.paymos.io` ([Overview](https://paymos.io/docs/overview), [Testing](https://paymos.io/docs/testing)).
- **Canonical HMAC-SHA256 request signing**: `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp` with empty-string `""` body hashing on body-less requests.
- **Hardened webhook receiver (`front/webhook.php`)**:
  - Canonical `X-Webhook-Signature` verification (`t={unix},v1={64-lower-hex}[,v1=...]`) over exact raw UTF-8 bytes `{t}.{raw_utf8_body}` BEFORE JSON decoding.
  - Constant-time `hash_equals()` across primary and secondary signing secrets (for 24-hour key rotation) and multi-`v1=` headers.
  - Configurable replay-skew tolerance window (default 300s), 256 KiB bounded stream read, and bounded event deduplication.
  - Strictly RFC 9457 `ProblemDetails` (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with zero exception leaks and zero secret-presence oracle ([Webhooks](https://paymos.io/docs/webhooks), [Webhook Verification](https://paymos.io/docs/webhooks/verify), [Error Codes](https://paymos.io/docs/errors/codes)).
- **GLPI-native security**:
  - Uses GLPI's `Config` API (`plugin:paymos`) and registers secret keys (`api_secret`, `webhook_secret`, `webhook_secret_secondary`) with GLPI's `secured_configs` hook for native `GLPIKey` encryption at rest.
  - Enforces `Session::checkRight('config', UPDATE)` on `front/config.form.php`, never echoes stored secrets back into HTML inputs, preserves stored secrets when inputs are submitted blank, and escapes all rendered output with `ENT_QUOTES | ENT_SUBSTITUTE`.
  - Registers GLPI 11 `Firewall::STRATEGY_NO_CHECK` exclusively for `/front/webhook.php`, where HMAC-SHA256 signature verification acts as the authentication gate.

## Requirements

- GLPI `10.0.0` through `11.0.99`
- PHP `8.1+` with `ext-curl`, `ext-hash`, and `ext-json`

## Installation

### From Release Archive (Recommended)

1. Download `paymos-1.0.0.tar.gz` from [GitHub Releases](https://github.com/Paymos-labs/glpi-paymos/releases).
2. Extract the archive into your GLPI `plugins/` directory so the plugin resides at `plugins/paymos/`:
   ```bash
   tar -xzf paymos-1.0.0.tar.gz -C /path/to/glpi/plugins/
   ```
3. In GLPI, navigate to **Setup → Plugins**, install **Paymos Crypto Payments**, and enable it.

### Configuration

1. Open **Setup → Plugins → Paymos Crypto Payments → Configure** (`front/config.form.php`).
2. Enter your Paymos credentials from the [Paymos Merchant Dashboard](https://app.paymos.io):
   - **API Key**: Payment key (`pk_live_*` or `pk_test_*`) for invoices, or Payout key (`rk_live_*` or `rk_test_*`) for balances.
   - **API Secret**: Stored encrypted via GLPI's `GLPIKey` and never echoed back in HTML forms.
   - **Project ID**: Default Paymos project identifier (`prj_*`).
   - **Primary / Secondary Webhook Secrets**: Copy from your Paymos webhook endpoint settings (`whsec_*`).
3. Click **Test API Connection (GET /v1/time)** to verify HTTPS connectivity to `https://api.paymos.io/v1/time`.
4. Register your GLPI webhook URL in Paymos:
   ```text
   https://<your-glpi-host>/plugins/paymos/front/webhook.php
   ```

## Programmatic Usage Inside GLPI

```php
<?php

use GlpiPlugin\Paymos\ConfigHandler;

$client = (new ConfigHandler())->buildClientFromConfig();

// 1. Check server time (unauthenticated GET /v1/time)
$serverTime = $client->getTime();

// 2. Create an invoice priced in USD (or any of the 45 supported ISO 4217 currencies / 5 assets)
$invoice = $client->createInvoice([
    'amount'            => '49.00',
    'currency'          => 'USD',
    'external_order_id' => 'glpi-ticket-1042',
    'products'          => [
        [
            'title'       => 'Managed IT Support Retainer',
            'quantity'    => 1,
            'unit_amount' => '49.00',
        ],
    ],
]);

// Hosted checkout URL is verified against https://*.paymos.io / https://paymos.io
$checkoutUrl = $invoice['payment_url'];

// 3. Fetch or cancel an invoice
$snapshot = $client->getInvoice($invoice['invoice_id']);
$cancelled = $client->cancelInvoice($invoice['invoice_id']);
```

### Handling Verified Webhooks

When `front/webhook.php` verifies and accepts a Paymos event, it dispatches the GLPI plugin hook `paymos_webhook_received` with the parsed webhook payload array (`event_id`, `event_type`, `version`, `occurred_at`, `data`) before updating the recent-events ring buffer.

> **Idempotency note:** Built-in deduplication (`processed_webhook_events`) is a best-effort single-row read-modify-write ring buffer stored via GLPI's `Config` API. Under concurrent retries or transient failures, duplicate deliveries remain possible, so downstream `paymos_webhook_received` listeners should always be implemented idempotently (keyed by `event_id`).

## Supported Currencies & Assets

- **4 Stablecoins (2 invoice decimals)**: `USDT`, `USDC`, `USD1`, `DAI`
- **1 Gold-Backed Asset (6 invoice decimals)**: `XAUT`
- **45 ISO 4217 Fiat Currencies**:
  - **0 decimals (4)**: `JPY`, `KRW`, `VND`, `CLP`
  - **3 decimals (2)**: `BHD`, `KWD`
  - **2 decimals (39)**: `USD`, `EUR`, `GBP`, `CHF`, `CAD`, `AUD`, `NZD`, `PLN`, `CZK`, `DKK`, `SEK`, `NOK`, `HUF`, `RUB`, `UAH`, `GEL`, `CNY`, `HKD`, `INR`, `IDR`, `MYR`, `PHP`, `THB`, `PKR`, `SGD`, `BRL`, `MXN`, `ARS`, `TRY`, `AED`, `ILS`, `NGN`, `ZAR`, `BDT`, `BMD`, `LKR`, `MMK`, `SAR`, `TWD`

## Development & Testing

```bash
# Install dev-only PHPUnit dependency
composer install

# Run full PHPUnit suite (includes all 20/20 Paymos conformance vectors)
composer test

# Run zero-dependency standalone test runner
php tests/run.php

# Build clean GLPI release archive (dist/paymos-1.0.0.tar.gz)
php scripts/build-release.php
```

## Links & Support

- [Paymos Documentation](https://paymos.io/docs/overview)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Paymos Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy) & [Terms of Service](https://paymos.io/terms)
- Support: [support@paymos.io](mailto:support@paymos.io) | Security: [security@paymos.io](mailto:security@paymos.io)

## License

MIT License — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
