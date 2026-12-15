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
 * Hardened zero-dependency PHP 8.1+ Paymos Merchant API client.
 *
 * Security invariants:
 * - Strictly locked to the single canonical API origin https://api.paymos.io (no host override).
 * - HTTPS-only cURL transport with TLS peer/host verification, redirects disabled,
 *   bounded timeouts, and a 4 MiB response cap.
 * - Canonical HMAC-SHA256 signing via PaymosSigner (empty body hashes to "").
 * - Validates all 45 ISO 4217 currencies (0/2/3 minor units), 5 crypto assets
 *   (4 stablecoins + gold-backed XAUT), 13 deposit networks, and payment_url allowlist.
 * - Strictly RFC 9457 ProblemDetails errors with automatic secret redaction.
 */
final class PaymosClient
{
    private string $apiKey;
    private string $apiSecret;
    private string $defaultProjectId;
    private int $timeoutSeconds;

    /** @var callable(string, string, array<string, string>, string, array<int, mixed>): array{status:int, body:string}|null */
    private $transport;

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(string, string, array<string, string>, string, array<int, mixed>): array{status:int, body:string}|null $transport
     * @param callable(): int|null $clock
     */
    public function __construct(
        string $apiKey = '',
        string $apiSecret = '',
        string $defaultProjectId = '',
        int $timeoutSeconds = Constants::DEFAULT_HTTP_TIMEOUT_SECONDS,
        ?callable $transport = null,
        ?callable $clock = null
    ) {
        if (preg_match('/[\x00-\x1F\x7F\s:]/', $apiKey) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_key',
                'Invalid API Key',
                'Paymos API key must not contain whitespace, colons, or control characters.'
            );
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $apiSecret) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_secret',
                'Invalid API Secret',
                'Paymos API secret must not contain control characters.'
            );
        }

        $this->apiKey = trim($apiKey);
        $this->apiSecret = trim($apiSecret);
        $this->defaultProjectId = trim($defaultProjectId);
        $this->timeoutSeconds = max(
            Constants::MIN_HTTP_TIMEOUT_SECONDS,
            min(Constants::MAX_HTTP_TIMEOUT_SECONDS, $timeoutSeconds)
        );
        $this->transport = $transport;
        $this->clock = $clock ?? static fn(): int => time();
    }

    /**
     * Always returns the single shared canonical Paymos API host.
     */
    public function getBaseUrl(): string
    {
        return Constants::API_BASE_URL;
    }

    public function hasCredentials(): bool
    {
        return $this->apiKey !== '' && $this->apiSecret !== '';
    }

    public function getTimeoutSeconds(): int
    {
        return $this->timeoutSeconds;
    }

    /**
     * Query canonical unauthenticated Paymos server time via GET /v1/time.
     *
     * @return array<string, mixed>
     */
    public function getTime(): array
    {
        return $this->send('GET', '/v1/time', null, [], false);
    }

    /**
     * Create a Paymos invoice via POST /v1/invoices.
     *
     * @param array{
     *     amount: string|int|float,
     *     currency: string,
     *     external_order_id: string,
     *     project_id?: string,
     *     network?: string|null,
     *     client_id?: string|null,
     *     customer_fee_percent?: int|string|null,
     *     products?: list<array<string, mixed>>|null
     * } $params
     * @return array<string, mixed>
     */
    public function createInvoice(array $params): array
    {
        $rawProjectId = array_key_exists('project_id', $params) ? $params['project_id'] : $this->defaultProjectId;
        if (!is_string($rawProjectId)) {
            throw PaymosException::fromCode(
                400,
                'invalid_project_id',
                'Invalid Project ID',
                'project_id must be a valid string.',
                null,
                'project_id'
            );
        }
        $projectId = trim($rawProjectId);
        if ($projectId === '' || preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $projectId) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_project_id',
                'Invalid Project ID',
                'A valid Paymos project_id is required to create an invoice.',
                null,
                'project_id'
            );
        }

        $amount = self::parsePositiveDecimal($params['amount'] ?? null);
        $rawCurrency = $params['currency'] ?? null;
        if (!is_string($rawCurrency)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_currency',
                'Unsupported Currency',
                'Invoice currency must be a string matching one of the 45 supported ISO 4217 fiat currencies or 5 supported Paymos settlement assets.',
                null,
                'currency'
            );
        }
        $currency = strtoupper(trim($rawCurrency));
        $maxDecimals = Constants::getCurrencyMaxDecimals($currency);
        if ($maxDecimals === null) {
            throw PaymosException::fromCode(
                400,
                'unsupported_currency',
                'Unsupported Currency',
                'Invoice currency must be one of the 45 supported ISO 4217 fiat currencies or 5 supported Paymos settlement assets.',
                null,
                'currency'
            );
        }

        if (str_contains($amount, '.')) {
            $frac = substr($amount, strpos($amount, '.') + 1);
            if ($maxDecimals === 0 || strlen($frac) > $maxDecimals) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_amount_precision',
                    'Invalid Amount Precision',
                    'Invoice amount exceeds the decimal places permitted for ' . $currency . '.',
                    null,
                    'amount'
                );
            }
        }

        $rawExternalOrderId = $params['external_order_id'] ?? null;
        if (!is_string($rawExternalOrderId)) {
            throw PaymosException::fromCode(
                400,
                'invalid_external_order_id',
                'Invalid External Order ID',
                'external_order_id must be a non-empty string.',
                null,
                'external_order_id'
            );
        }
        $externalOrderId = trim($rawExternalOrderId);
        if (
            $externalOrderId === ''
            || preg_match('/[\x00-\x1F\x7F]/', $externalOrderId) === 1
            || Constants::utf16Length($externalOrderId) > 128
            || str_starts_with($externalOrderId, 'wgt_')
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_external_order_id',
                'Invalid External Order ID',
                'external_order_id is required (1-128 UTF-16 code units, no control characters, and cannot start with "wgt_").',
                null,
                'external_order_id'
            );
        }

        $payload = [
            'project_id'        => $projectId,
            'amount'            => $amount,
            'currency'          => $currency,
            'external_order_id' => $externalOrderId,
        ];

        if (array_key_exists('network', $params) && $params['network'] !== null) {
            if (!is_string($params['network'])) {
                throw PaymosException::fromCode(
                    400,
                    'unsupported_network',
                    'Unsupported Deposit Network',
                    'network must be a string matching one of the 13 supported Paymos mainnet deposit networks.',
                    null,
                    'network'
                );
            }
            if (trim($params['network']) !== '') {
                if (!Constants::isSupportedAsset($currency)) {
                    throw PaymosException::fromCode(
                        400,
                        'network_not_allowed_for_fiat',
                        'Invalid Network Parameter',
                        'network may only be specified for crypto-priced invoices.',
                        null,
                        'network'
                    );
                }
                $network = strtoupper(trim($params['network']));
                if (!Constants::isSupportedDepositNetwork($network)) {
                    throw PaymosException::fromCode(
                        400,
                        'unsupported_network',
                        'Unsupported Deposit Network',
                        'network must be one of the 13 supported Paymos mainnet deposit networks.',
                        null,
                        'network'
                    );
                }
                $payload['network'] = $network;
            }
        }

        if (array_key_exists('client_id', $params) && $params['client_id'] !== null) {
            if (!is_string($params['client_id'])) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_client_id',
                    'Invalid Client ID',
                    'client_id must be a string.',
                    null,
                    'client_id'
                );
            }
            if (trim($params['client_id']) !== '') {
                $payload['client_id'] = Constants::safeSubstr(trim($params['client_id']), 200);
            }
        }

        if (array_key_exists('customer_fee_percent', $params) && $params['customer_fee_percent'] !== null && $params['customer_fee_percent'] !== '') {
            if (is_bool($params['customer_fee_percent']) || is_array($params['customer_fee_percent']) || is_object($params['customer_fee_percent'])) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_customer_fee_percent',
                    'Invalid Fee Pass-Through',
                    'customer_fee_percent must be an integer between 0 and 100.',
                    null,
                    'customer_fee_percent'
                );
            }
            $feePercent = filter_var(
                $params['customer_fee_percent'],
                FILTER_VALIDATE_INT,
                ['options' => ['min_range' => 0, 'max_range' => 100]]
            );
            if (!is_int($feePercent)) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_customer_fee_percent',
                    'Invalid Fee Pass-Through',
                    'customer_fee_percent must be an integer between 0 and 100.',
                    null,
                    'customer_fee_percent'
                );
            }
            $payload['customer_fee_percent'] = $feePercent;
        }

        if (array_key_exists('products', $params) && $params['products'] !== null) {
            if (!is_array($params['products']) || !array_is_list($params['products']) || $params['products'] === []) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_products',
                    'Invalid Products',
                    'products must be null or a non-empty list of 1 to 50 product items.',
                    null,
                    'products'
                );
            }
            if (count($params['products']) > 50) {
                throw PaymosException::fromCode(
                    400,
                    'too_many_products',
                    'Too Many Products',
                    'Invoice products list cannot exceed 50 items.',
                    null,
                    'products'
                );
            }
            $sanitizedProducts = [];
            foreach ($params['products'] as $item) {
                if (!is_array($item)) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_item',
                        'Invalid Product Item',
                        'Each product item must be an object.',
                        null,
                        'products'
                    );
                }
                if (!isset($item['title']) || !is_string($item['title']) || trim($item['title']) === '') {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_title',
                        'Invalid Product Title',
                        'Each product item requires a non-empty string title.',
                        null,
                        'products'
                    );
                }
                $title = trim($item['title']);
                $rawQty = $item['quantity'] ?? null;
                $quantity = (is_bool($rawQty) || is_array($rawQty) || is_object($rawQty)) ? false : filter_var(
                    $rawQty,
                    FILTER_VALIDATE_INT,
                    ['options' => ['min_range' => 1, 'max_range' => 2147483647]]
                );
                if (!is_int($quantity)) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_quantity',
                        'Invalid Product Quantity',
                        'Each product item requires a positive 32-bit integer quantity (1..2147483647).',
                        null,
                        'products'
                    );
                }
                $unitAmountRaw = self::parseNonNegativeDecimal($item['unit_amount'] ?? null);

                $cleanItem = [
                    'title'       => Constants::safeSubstr($title, 200),
                    'quantity'    => $quantity,
                    'unit_amount' => $unitAmountRaw,
                ];
                if (array_key_exists('description', $item) && $item['description'] !== null) {
                    if (!is_string($item['description'])) {
                        throw PaymosException::fromCode(
                            400,
                            'invalid_product_description',
                            'Invalid Product Description',
                            'Product description must be a string when supplied.',
                            null,
                            'products'
                        );
                    }
                    if (trim($item['description']) !== '') {
                        $cleanItem['description'] = Constants::safeSubstr(trim($item['description']), 2000);
                    }
                }
                $sanitizedProducts[] = $cleanItem;
            }
            $payload['products'] = $sanitizedProducts;
        }

        $response = $this->send('POST', '/v1/invoices', $payload, [], true);
        self::assertAllowedPaymentUrl($response);

        return $response;
    }

    /**
     * Fetch a single invoice via GET /v1/invoices/{id}.
     *
     * @return array<string, mixed>
     */
    public function getInvoice(string $invoiceId): array
    {
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        $response = $this->send('GET', '/v1/invoices/' . rawurlencode($cleanId), null, [], true);
        self::assertAllowedPaymentUrl($response);

        return $response;
    }

    /**
     * List invoices via GET /v1/invoices with canonical RFC 3986 sorted query parameters.
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listInvoices(array $filters = []): array
    {
        $response = $this->send('GET', '/v1/invoices', null, $filters, true);
        foreach (['items', 'data'] as $listKey) {
            if (isset($response[$listKey]) && is_array($response[$listKey])) {
                foreach ($response[$listKey] as $entry) {
                    if (is_array($entry)) {
                        self::assertAllowedPaymentUrl($entry);
                    }
                }
            }
        }

        return $response;
    }

    /**
     * Cancel an open invoice via POST /v1/invoices/{id}/cancel.
     *
     * When $reason is null, sends an empty body whose canonical body_hash is "".
     *
     * @return array<string, mixed>
     */
    public function cancelInvoice(string $invoiceId, ?string $reason = null): array
    {
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        $payload = null;
        if ($reason !== null) {
            $cleanReason = Constants::safeSubstr(trim($reason), 500);
            if ($cleanReason === '') {
                throw PaymosException::fromCode(
                    400,
                    'invalid_cancel_reason',
                    'Invalid Cancellation Reason',
                    'Cancellation reason cannot be empty when supplied.',
                    null,
                    'reason'
                );
            }
            $payload = ['reason' => $cleanReason];
        }

        return $this->send(
            'POST',
            '/v1/invoices/' . rawurlencode($cleanId) . '/cancel',
            $payload,
            [],
            true
        );
    }

    /**
     * Fetch unified merchant ledger balances via GET /v1/balances (requires payout key rk_live_* / rk_test_*).
     *
     * @return array<string, mixed>
     */
    public function getBalances(): array
    {
        return $this->send('GET', '/v1/balances', null, [], true);
    }

    /**
     * Parse and validate a strictly positive finite decimal amount.
     */
    public static function parsePositiveDecimal(mixed $value): string
    {
        if (is_bool($value) || $value === null || is_array($value) || is_object($value)) {
            throw PaymosException::fromCode(
                400,
                'invalid_amount',
                'Invalid Amount',
                'Amount must be a positive decimal string or number.',
                null,
                'amount'
            );
        }

        if (is_int($value)) {
            $raw = (string) $value;
        } elseif (is_float($value)) {
            if (!is_finite($value) || $value <= 0.0) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_amount',
                    'Invalid Amount',
                    'Amount must be a finite positive decimal value.',
                    null,
                    'amount'
                );
            }
            $raw = self::formatFiniteFloat($value);
        } elseif (is_string($value)) {
            $raw = trim($value);
        } else {
            throw PaymosException::fromCode(
                400,
                'invalid_amount',
                'Invalid Amount',
                'Amount must be a positive decimal string or number.',
                null,
                'amount'
            );
        }

        if (
            preg_match('/^\d{1,20}(?:\.\d{1,18})?$/', $raw) !== 1
            || preg_match('/[1-9]/', $raw) !== 1
            || !is_finite((float) $raw)
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_amount',
                'Invalid Amount',
                'Amount must be a strictly positive decimal string.',
                null,
                'amount'
            );
        }

        return $raw;
    }

    /**
     * Parse and validate a non-negative finite decimal amount (for product unit_amount).
     */
    private static function parseNonNegativeDecimal(mixed $value): string
    {
        if (is_int($value)) {
            $raw = (string) $value;
        } elseif (is_float($value)) {
            if (!is_finite($value) || $value < 0.0) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_product_amount',
                    'Invalid Product Unit Amount',
                    'Each product item requires a non-negative finite decimal unit_amount.',
                    null,
                    'products'
                );
            }
            $raw = self::formatFiniteFloat($value);
        } elseif (is_string($value)) {
            $raw = trim($value);
        } else {
            throw PaymosException::fromCode(
                400,
                'invalid_product_amount',
                'Invalid Product Unit Amount',
                'Each product item requires a non-negative decimal string unit_amount.',
                null,
                'products'
            );
        }

        if (preg_match('/^\d{1,20}(?:\.\d{1,18})?$/', $raw) !== 1 || !is_finite((float) $raw)) {
            throw PaymosException::fromCode(
                400,
                'invalid_product_amount',
                'Invalid Product Unit Amount',
                'Each product item requires a non-negative decimal string unit_amount.',
                null,
                'products'
            );
        }

        return $raw;
    }

    /**
     * Format a finite non-negative float using shortest-exact decimal representation
     * via json_encode(), expanding scientific notation cleanly via exact decimal shifting.
     */
    private static function formatFiniteFloat(float $value): string
    {
        if ($value === 0.0) {
            return '0';
        }

        $encoded = json_encode($value, JSON_THROW_ON_ERROR);
        if (!str_contains($encoded, 'e') && !str_contains($encoded, 'E')) {
            return $encoded;
        }

        $parts = preg_split('/[eE]/', $encoded, 2);
        $mantissa = $parts[0] ?? $encoded;
        $exponent = (int) ($parts[1] ?? '0');

        $dotPos = strpos($mantissa, '.');
        if ($dotPos === false) {
            $digits = $mantissa;
            $fracLen = 0;
        } else {
            $digits = substr($mantissa, 0, $dotPos) . substr($mantissa, $dotPos + 1);
            $fracLen = strlen($mantissa) - $dotPos - 1;
        }

        $digits = ltrim($digits, '0');
        if ($digits === '') {
            return '0';
        }

        $decimalPos = strlen($digits) - $fracLen + $exponent;
        if ($decimalPos <= 0) {
            $trimmed = rtrim($digits, '0');

            return $trimmed === '' ? '0' : ('0.' . str_repeat('0', -$decimalPos) . $trimmed);
        }
        if ($decimalPos >= strlen($digits)) {
            return $digits . str_repeat('0', $decimalPos - strlen($digits));
        }

        $intPart = substr($digits, 0, $decimalPos);
        $fracPart = rtrim(substr($digits, $decimalPos), '0');

        return $fracPart === '' ? $intPart : ($intPart . '.' . $fracPart);
    }

    /**
     * Construct the hardened cURL option map used for all outbound requests to https://api.paymos.io.
     *
     * @param array<string, string> $headers
     * @return array<int, mixed>
     */
    public function buildCurlOptions(string $method, string $url, array $headers, string $body): array
    {
        $headerLines = [];
        foreach ($headers as $name => $value) {
            $headerLines[] = $name . ': ' . $value;
        }

        $options = [
            CURLOPT_URL            => $url,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT        => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => min(10, $this->timeoutSeconds),
        ];

        if (defined('CURL_SSLVERSION_TLSv1_2')) {
            $options[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2;
        }

        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = 'https';
        }
        if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
            $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
        }

        if (defined('CURLPROTO_HTTPS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
            if (defined('CURLOPT_REDIR_PROTOCOLS')) {
                $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
            }
        }

        if ($body !== '') {
            $options[CURLOPT_POSTFIELDS] = $body;
        }

        return $options;
    }

    /**
     * @param array<string, mixed>|null $payload
     * @param array<string, scalar|list<scalar>|null> $queryParams
     * @return array<string, mixed>
     */
    private function send(
        string $method,
        string $path,
        ?array $payload,
        array $queryParams,
        bool $authenticated
    ): array {
        $upperMethod = strtoupper($method);
        $query = PaymosSigner::buildCanonicalQuery($queryParams);
        $body = '';
        if ($payload !== null) {
            try {
                $body = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            } catch (\JsonException) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_request_payload',
                    'Invalid Request Payload',
                    'Request payload could not be encoded as valid UTF-8 JSON.'
                );
            }
        }

        $headers = [
            'Accept'     => 'application/json',
            'User-Agent' => Constants::userAgent(),
        ];

        if ($body !== '') {
            $headers['Content-Type'] = 'application/json; charset=utf-8';
        }

        if ($authenticated) {
            if (!$this->hasCredentials()) {
                throw PaymosException::fromCode(
                    401,
                    'missing_api_credentials',
                    'Unauthorized',
                    'Paymos API key and API secret must be configured.'
                );
            }
            $timestamp = (string) ($this->clock)();
            $signedHeaders = PaymosSigner::buildSignedHeaders(
                $this->apiKey,
                $this->apiSecret,
                $timestamp,
                $upperMethod,
                $path,
                $query,
                $body
            );
            $headers['Authorization'] = $signedHeaders['Authorization'];
            $headers['X-Request-Timestamp'] = $signedHeaders['X-Request-Timestamp'];
        }

        $url = Constants::API_BASE_URL . $path . $query;
        $curlOptions = $this->buildCurlOptions($upperMethod, $url, $headers, $body);

        if ($this->transport !== null) {
            /** @var array{status:int, body:string} $result */
            $result = ($this->transport)($upperMethod, $url, $headers, $body, $curlOptions);
            $status = (int) ($result['status'] ?? 0);
            $rawBody = (string) ($result['body'] ?? '');
            if (strlen($rawBody) > Constants::MAX_API_RESPONSE_BYTES) {
                throw PaymosException::fromCode(
                    502,
                    'response_too_large',
                    'Bad Gateway',
                    'Paymos API response exceeded the 4 MiB safety limit.',
                    $path
                );
            }
        } else {
            [$status, $rawBody] = $this->executeCurl($curlOptions, $path);
        }

        if ($status < 200 || $status >= 300) {
            throw new PaymosException(ProblemDetails::fromApiResponse($status, $rawBody, $path));
        }

        if (trim($rawBody) === '') {
            throw PaymosException::fromCode(
                502,
                'empty_upstream_response',
                'Bad Gateway',
                'Paymos API returned an empty response body.',
                $path
            );
        }

        try {
            $decoded = json_decode($rawBody, true, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw PaymosException::fromCode(
                502,
                'invalid_upstream_json',
                'Bad Gateway',
                'Paymos API returned malformed JSON or exceeded nesting limits.',
                $path
            );
        }

        if (!is_array($decoded) || ($decoded !== [] && array_is_list($decoded))) {
            throw PaymosException::fromCode(
                502,
                'invalid_upstream_payload',
                'Bad Gateway',
                'Paymos API returned an unexpected non-object JSON payload.',
                $path
            );
        }

        return $decoded;
    }

    /**
     * Execute an HTTPS cURL request enforcing the 4 MiB response size cap via CURLOPT_WRITEFUNCTION.
     *
     * @param array<int, mixed> $options
     * @return array{0:int, 1:string}
     */
    private function executeCurl(array $options, string $instancePath): array
    {
        if (!function_exists('curl_init')) {
            throw PaymosException::fromCode(
                503,
                'curl_extension_missing',
                'Service Unavailable',
                'PHP ext-curl is required to communicate with https://api.paymos.io.',
                $instancePath
            );
        }

        $ch = curl_init();
        if ($ch === false) {
            throw PaymosException::fromCode(
                502,
                'curl_init_failed',
                'Bad Gateway',
                'Failed to initialize HTTPS cURL handle.',
                $instancePath
            );
        }

        $buffer = '';
        $bytesReceived = 0;
        $overflowed = false;

        $options[CURLOPT_WRITEFUNCTION] = static function ($handle, string $chunk) use (&$buffer, &$bytesReceived, &$overflowed): int {
            $chunkLen = strlen($chunk);
            if ($bytesReceived + $chunkLen > Constants::MAX_API_RESPONSE_BYTES) {
                $overflowed = true;

                return 0;
            }
            $buffer .= $chunk;
            $bytesReceived += $chunkLen;

            return $chunkLen;
        };

        curl_setopt_array($ch, $options);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $curlErrno = curl_errno($ch);
        curl_close($ch);

        if ($overflowed) {
            throw PaymosException::fromCode(
                502,
                'response_too_large',
                'Bad Gateway',
                'Paymos API response exceeded the 4 MiB safety limit.',
                $instancePath
            );
        }

        if ($ok === false || $curlErrno !== 0) {
            throw PaymosException::fromCode(
                502,
                'upstream_transport_error',
                'Bad Gateway',
                'HTTPS transport failure while contacting https://api.paymos.io.',
                $instancePath
            );
        }

        return [$status, $buffer];
    }

    /**
     * @param array<string, mixed> $response
     */
    private static function assertAllowedPaymentUrl(array $response): void
    {
        if (isset($response['payment_url']) && is_string($response['payment_url']) && $response['payment_url'] !== '') {
            if (!Constants::isAllowedPaymentUrl($response['payment_url'])) {
                throw PaymosException::fromCode(
                    502,
                    'untrusted_payment_url',
                    'Bad Gateway',
                    'Paymos API returned an untrusted payment_url host.'
                );
            }
        }
    }

    private static function validateResourceId(string $id, string $field): string
    {
        $clean = trim($id);
        if (preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $clean) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_resource_id',
                'Invalid Identifier',
                'Resource identifier must be 4-128 alphanumeric, underscore, or hyphen characters.',
                null,
                $field
            );
        }

        return $clean;
    }
}
