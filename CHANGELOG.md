# Changelog

All notable changes to the **Paymos Crypto Payments** GLPI plugin will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-14

### Added

- Initial stable release for GLPI `10.0.0` through `11.0.99` on PHP `8.1+` with zero third-party runtime dependencies.
- GLPI plugin lifecycle files (`setup.php`, `hook.php`, `paymos.xml`, and 40x40 `paymos.png`) using GLPI's `Config` API and `secured_configs` (`GLPIKey`) encryption at rest.
- Canonical HMAC-SHA256 request signer (`GlpiPlugin\Paymos\PaymosSigner`) and locked HTTPS API client (`GlpiPlugin\Paymos\PaymosClient`) targeting `https://api.paymos.io` (`GET /v1/time`, `POST /v1/invoices`, `GET /v1/invoices/{id}`, `GET /v1/invoices`, `POST /v1/invoices/{id}/cancel`, `GET /v1/balances`).
- Exact validation for 45 ISO 4217 fiat currencies (0/2/3 decimal minor units), 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) plus gold-backed `XAUT`, 13 mainnet deposit networks / 11 withdrawal networks (`NEAR` and `SUI` deposit-only), and `*.paymos.io` / `paymos.io` `payment_url` allowlisting.
- Constant-time `X-Webhook-Signature` verifier (`GlpiPlugin\Paymos\WebhookVerifier`) and bounded 256 KiB webhook handler (`GlpiPlugin\Paymos\WebhookHandler`, `front/webhook.php`) with dual-`v1=` rotation, replay tolerance enforcement, event deduplication, zero secret-presence oracle, and strict RFC 9457 `ProblemDetails` error responses.
- GLPI admin configuration controller (`GlpiPlugin\Paymos\ConfigHandler`, `front/config.form.php`) enforcing `Session::checkRight('config', UPDATE)`, zero secret echoing in HTML inputs, blank-input secret preservation, and strict output escaping.
- Pure-PHP release tarball builder (`scripts/build-release.php`) producing `dist/paymos-1.0.0.tar.gz` with top-level `paymos/` runtime directory.
- Self-contained PHPUnit test suite covering all 20/20 Paymos SDK conformance vectors.
