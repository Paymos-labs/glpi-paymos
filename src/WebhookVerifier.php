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
 * Fail-closed verifier for Paymos X-Webhook-Signature deliveries.
 *
 * Security invariants:
 * - Accepts ONLY canonical header X-Webhook-Signature (`t={unix},v1={64-lower-hex}[,v1=...]`).
 * - Verifies `{t}.{raw_utf8_body}` using constant-time hash_equals() across all configured
 *   secrets (primary + secondary for 24h rotation) and all v1 signatures without early exit.
 * - Enforces replay skew tolerance window (rejects expired and future timestamps).
 * - Rejects malformed, duplicate, uppercase, or missing signatures.
 * - Zero secret-presence oracle: unconfigured secrets perform constant-time dummy verification
 *   and return the same 401 invalid_webhook_signature ProblemDetails as a mismatched signature.
 */
final class WebhookVerifier
{
    /** @var list<string> */
    private array $secrets;
    private int $toleranceSeconds;
    private int $maxBodyBytes;

    /** @var callable(): int */
    private $clock;

    /**
     * @param string|list<string> $secrets Primary webhook secret or list of active secrets (e.g. primary + secondary).
     * @param callable(): int|null $clock  Optional Unix-seconds clock for deterministic tests.
     */
    public function __construct(
        string|array $secrets,
        int $toleranceSeconds = Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        int $maxBodyBytes = Constants::MAX_WEBHOOK_BODY_BYTES,
        ?callable $clock = null
    ) {
        if ($toleranceSeconds < 0 || $toleranceSeconds > Constants::MAX_WEBHOOK_TOLERANCE_SECONDS) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_tolerance',
                'Invalid Webhook Tolerance',
                'Webhook tolerance must be between 0 and ' . Constants::MAX_WEBHOOK_TOLERANCE_SECONDS . ' seconds.'
            );
        }
        if ($maxBodyBytes < 64 || $maxBodyBytes > Constants::MAX_API_RESPONSE_BYTES) {
            throw PaymosException::fromCode(
                400,
                'invalid_max_body_bytes',
                'Invalid Webhook Body Limit',
                'Webhook body size limit is out of permitted bounds.'
            );
        }

        $rawList = is_array($secrets) ? $secrets : [$secrets];
        $cleanSecrets = [];
        foreach ($rawList as $candidate) {
            if (!is_string($candidate)) {
                continue;
            }
            if (preg_match('/[\x00-\x1F\x7F]/', $candidate) === 1) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_webhook_secret',
                    'Invalid Webhook Secret',
                    'Webhook secret must not contain control characters.'
                );
            }
            $trimmed = trim($candidate);
            if ($trimmed === '') {
                continue;
            }
            if (preg_match('/\s/', $trimmed) === 1) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_webhook_secret',
                    'Invalid Webhook Secret',
                    'Webhook secret must not contain whitespace or control characters.'
                );
            }
            $cleanSecrets[] = $trimmed;
        }

        $this->secrets = array_values(array_unique($cleanSecrets));
        $this->toleranceSeconds = $toleranceSeconds;
        $this->maxBodyBytes = $maxBodyBytes;
        $this->clock = $clock ?? static fn(): int => time();
    }

    public function hasSecrets(): bool
    {
        return $this->secrets !== [];
    }

    public function getToleranceSeconds(): int
    {
        return $this->toleranceSeconds;
    }

    /**
     * Infer expected is_test flag from a Paymos API key prefix (pk_live_/rk_live_ -> false, pk_test_/rk_test_ -> true).
     */
    public static function inferApiKeyIsTest(?string $apiKey): ?bool
    {
        if (!is_string($apiKey)) {
            return null;
        }
        $trimmed = trim($apiKey);
        if (str_starts_with($trimmed, 'pk_live_') || str_starts_with($trimmed, 'rk_live_')) {
            return false;
        }
        if (str_starts_with($trimmed, 'pk_test_') || str_starts_with($trimmed, 'rk_test_')) {
            return true;
        }

        return null;
    }

    /**
     * Infer expected is_test flag from an explicit webhook signing secret prefix (whsec_live_ -> false, whsec_test_ -> true).
     */
    public static function inferWebhookSecretIsTest(?string $secret): ?bool
    {
        if (!is_string($secret)) {
            return null;
        }
        $trimmed = trim($secret);
        if (str_starts_with($trimmed, 'whsec_live_')) {
            return false;
        }
        if (str_starts_with($trimmed, 'whsec_test_')) {
            return true;
        }

        return null;
    }

    /**
     * Extract the single canonical X-Webhook-Signature header from an HTTP header map.
     * Fails closed if missing, empty, or duplicated; never accepts non-canonical aliases.
     *
     * @param array<string, string|list<string>> $headers
     */
    public static function extractSignatureHeader(array $headers): string
    {
        $matches = [];
        foreach ($headers as $name => $value) {
            if (strtolower(trim((string) $name)) !== 'x-webhook-signature') {
                continue;
            }
            if (is_array($value)) {
                if (count($value) !== 1) {
                    throw new PaymosException(ProblemDetails::invalidWebhookSignature());
                }
                $matches[] = (string) reset($value);
            } else {
                $matches[] = (string) $value;
            }
        }

        if (count($matches) !== 1) {
            throw new PaymosException(ProblemDetails::invalidWebhookSignature());
        }

        $header = trim($matches[0]);
        if ($header === '') {
            throw new PaymosException(ProblemDetails::invalidWebhookSignature());
        }

        return $header;
    }

    /**
     * Compute a canonical X-Webhook-Signature header value for tests or diagnostics.
     */
    public static function sign(string $rawBody, string $secret, int $timestamp): string
    {
        $trimmedSecret = trim($secret);
        if ($trimmedSecret === '' || preg_match('/[\x00-\x1F\x7F\s]/', $trimmedSecret) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_secret',
                'Invalid Webhook Secret',
                'Webhook secret is required and must not contain whitespace or control characters.'
            );
        }
        if ($timestamp < 0) {
            throw PaymosException::fromCode(
                400,
                'invalid_timestamp',
                'Invalid Timestamp',
                'Webhook signature timestamp must be a non-negative Unix epoch.'
            );
        }

        $digest = hash_hmac('sha256', $timestamp . '.' . $rawBody, $trimmedSecret);

        return 't=' . $timestamp . ',v1=' . $digest;
    }

    /**
     * Strictly verify raw UTF-8 webhook bytes against X-Webhook-Signature.
     *
     * Throws PaymosException (RFC 9457 ProblemDetails) on any failure without
     * exposing whether a signing secret is configured.
     *
     * @return array{timestamp:int, matched_signatures:int}
     */
    public function verifyStrict(string $rawBody, string $signatureHeader, ?int $now = null): array
    {
        $verified = $this->verifyStrictInternal($rawBody, $signatureHeader, $now);

        return [
            'timestamp'          => $verified['timestamp'],
            'matched_signatures' => $verified['matched_signatures'],
        ];
    }

    /**
     * @return array{timestamp:int, matched_signatures:int, matched_secrets:list<string>}
     */
    private function verifyStrictInternal(string $rawBody, string $signatureHeader, ?int $now = null): array
    {
        if (strlen($rawBody) > $this->maxBodyBytes) {
            throw PaymosException::fromCode(
                413,
                'payload_too_large',
                'Payload Too Large',
                'Webhook payload exceeds maximum permitted size.'
            );
        }

        $parsed = self::parseSignatureHeader($signatureHeader);
        $timestamp = $parsed['timestamp'];
        $signatures = $parsed['signatures'];

        $currentTime = $now ?? ($this->clock)();
        $withinWindow = abs($currentTime - $timestamp) <= $this->toleranceSeconds;

        $signedPayload = $timestamp . '.' . $rawBody;
        $hasConfiguredSecrets = $this->secrets !== [];
        $activeSecrets = $hasConfiguredSecrets ? $this->secrets : [hash('sha256', 'paymos_dummy_constant_time_key')];

        $matchedCount = 0;
        $matchedSecrets = [];
        // Evaluate every secret against every v1 digest without early exit to avoid timing leaks.
        foreach ($activeSecrets as $secret) {
            $expected = hash_hmac('sha256', $signedPayload, $secret);
            $secretMatched = false;
            foreach ($signatures as $candidate) {
                if (hash_equals($expected, $candidate)) {
                    $matchedCount++;
                    $secretMatched = true;
                }
            }
            if ($secretMatched && $hasConfiguredSecrets) {
                $matchedSecrets[] = $secret;
            }
        }

        if (!$hasConfiguredSecrets || !$withinWindow || $matchedCount === 0) {
            throw new PaymosException(ProblemDetails::invalidWebhookSignature());
        }

        return [
            'timestamp'          => $timestamp,
            'matched_signatures' => $matchedCount,
            'matched_secrets'    => $matchedSecrets,
        ];
    }

    /**
     * Boolean convenience wrapper around verifyStrict().
     */
    public function verify(string $rawBody, string $signatureHeader, ?int $now = null): bool
    {
        try {
            $this->verifyStrict($rawBody, $signatureHeader, $now);

            return true;
        } catch (PaymosException) {
            return false;
        }
    }

    /**
     * Verify signature against exact raw bytes FIRST, then depth-bounded JSON decode
     * and validate the Paymos webhook envelope schema.
     *
     * Preserves default backwards-compatible behavior for standalone conformance tests.
     *
     * @param list<int> $allowedVersions Supported envelope schema versions (default: [1, 2]).
     * @return array<string, mixed>
     */
    public function verifyAndParse(
        string $rawBody,
        string $signatureHeader,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        return $this->verifyAndParseWithMatchedSecrets($rawBody, $signatureHeader, $now, $allowedVersions)['payload'];
    }

    /**
     * Verify signature against exact raw bytes FIRST, then depth-bounded JSON decode
     * and validate the Paymos webhook envelope schema, returning matched signing secret(s)
     * for HTTP handler environment parity enforcement.
     *
     * @param list<int> $allowedVersions Supported envelope schema versions (default: [1, 2]).
     * @return array{timestamp:int, matched_signatures:int, matched_secrets:list<string>, payload:array<string, mixed>}
     */
    public function verifyAndParseWithMatchedSecrets(
        string $rawBody,
        string $signatureHeader,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        $verified = $this->verifyStrictInternal($rawBody, $signatureHeader, $now);

        if (trim($rawBody) === '') {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_payload',
                'Bad Request',
                'Webhook body must be a non-empty JSON object.'
            );
        }

        try {
            $decoded = json_decode($rawBody, true, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_json',
                'Bad Request',
                'Webhook body is not valid JSON or exceeds maximum nesting depth.'
            );
        }

        if (!is_array($decoded) || $decoded === [] || array_is_list($decoded)) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_payload',
                'Bad Request',
                'Webhook payload must be a JSON object.'
            );
        }

        $eventId = isset($decoded['event_id']) && is_string($decoded['event_id'])
            ? trim($decoded['event_id'])
            : '';
        if ($eventId === '' || preg_match('/^[A-Za-z0-9._:-]{1,128}$/', $eventId) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires a valid string event_id.'
            );
        }

        $eventType = isset($decoded['event_type']) && is_string($decoded['event_type'])
            ? trim($decoded['event_type'])
            : '';
        if ($eventType === '' || preg_match('/^[a-z0-9._-]{3,128}$/', $eventType) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires a valid string event_type.'
            );
        }

        $version = $decoded['version'] ?? null;
        if (!is_int($version) || !in_array($version, $allowedVersions, true)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_webhook_version',
                'Bad Request',
                'Webhook payload schema version is missing or unsupported.'
            );
        }

        $occurredAt = $decoded['occurred_at'] ?? null;
        if (!is_int($occurredAt) || $occurredAt < 0) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires a non-negative integer occurred_at timestamp.'
            );
        }

        $data = $decoded['data'] ?? null;
        if (!is_array($data) || array_is_list($data)) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires an object data field.'
            );
        }

        return [
            'timestamp'          => $verified['timestamp'],
            'matched_signatures' => $verified['matched_signatures'],
            'matched_secrets'    => $verified['matched_secrets'],
            'payload'            => $decoded,
        ];
    }

    /**
     * Convenience entry point accepting an HTTP header map directly and returning matched secrets.
     *
     * @param array<string, string|list<string>> $headers
     * @param list<int>                          $allowedVersions
     * @return array{timestamp:int, matched_signatures:int, matched_secrets:list<string>, payload:array<string, mixed>}
     */
    public function verifyAndParseFromHeadersWithMatchedSecrets(
        string $rawBody,
        array $headers,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        $signatureHeader = self::extractSignatureHeader($headers);

        return $this->verifyAndParseWithMatchedSecrets($rawBody, $signatureHeader, $now, $allowedVersions);
    }

    /**
     * Enforce fail-closed environment parity across configured API key, matched webhook secret
     * prefix (whsec_live_ / whsec_test_), and strict boolean data.is_test.
     *
     * @param array<string, mixed> $payload
     * @param list<string>         $matchedSecrets
     */
    public static function assertEnvironmentParity(
        array $payload,
        array $matchedSecrets = [],
        ?string $apiKey = null
    ): void {
        /** @var list<bool> $expectations */
        $expectations = [];

        $apiKeyIsTest = self::inferApiKeyIsTest($apiKey);
        if ($apiKeyIsTest !== null) {
            $expectations[] = $apiKeyIsTest;
        }

        foreach ($matchedSecrets as $secret) {
            $secretIsTest = self::inferWebhookSecretIsTest($secret);
            if ($secretIsTest !== null) {
                $expectations[] = $secretIsTest;
            }
        }

        if ($expectations === []) {
            return;
        }

        $expectedIsTest = $expectations[0];
        foreach ($expectations as $item) {
            if ($item !== $expectedIsTest) {
                throw PaymosException::fromCode(
                    403,
                    'environment_mismatch',
                    'Forbidden',
                    'Webhook environment does not match configured Paymos environment.'
                );
            }
        }

        $data = $payload['data'] ?? null;
        if (
            !is_array($data)
            || !array_key_exists('is_test', $data)
            || !is_bool($data['is_test'])
            || $data['is_test'] !== $expectedIsTest
        ) {
            throw PaymosException::fromCode(
                403,
                'environment_mismatch',
                'Forbidden',
                'Webhook payload environment does not match configured Paymos environment.'
            );
        }
    }

    /**
     * Convenience entry point accepting an HTTP header map directly.
     *
     * @param array<string, string|list<string>> $headers
     * @param list<int> $allowedVersions
     * @return array<string, mixed>
     */
    public function verifyAndParseFromHeaders(
        string $rawBody,
        array $headers,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        $signatureHeader = self::extractSignatureHeader($headers);

        return $this->verifyAndParse($rawBody, $signatureHeader, $now, $allowedVersions);
    }

    /**
     * Strictly parse a Paymos X-Webhook-Signature header: t={unix},v1={64-lower-hex}[,v1=...].
     *
     * @return array{timestamp:int, signatures:list<string>}
     */
    public static function parseSignatureHeader(string $signatureHeader): array
    {
        if (preg_match('/[\x00-\x1F\x7F]/', $signatureHeader) === 1) {
            throw new PaymosException(ProblemDetails::invalidWebhookSignature());
        }

        $header = trim($signatureHeader);
        if ($header === '' || strlen($header) > 2048) {
            throw new PaymosException(ProblemDetails::invalidWebhookSignature());
        }

        $timestamp = null;
        $signatures = [];
        $parts = explode(',', $header);

        foreach ($parts as $rawPart) {
            $part = trim($rawPart);
            if ($part === '' || !str_contains($part, '=')) {
                throw new PaymosException(ProblemDetails::invalidWebhookSignature());
            }

            [$rawKey, $rawValue] = explode('=', $part, 2);
            $key = trim($rawKey);
            $value = trim($rawValue);

            if ($key === '' || $value === '') {
                throw new PaymosException(ProblemDetails::invalidWebhookSignature());
            }

            if ($key === 't') {
                if ($timestamp !== null || !ctype_digit($value)) {
                    throw new PaymosException(ProblemDetails::invalidWebhookSignature());
                }
                $parsedTs = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
                if (!is_int($parsedTs)) {
                    throw new PaymosException(ProblemDetails::invalidWebhookSignature());
                }
                $timestamp = $parsedTs;
            } elseif ($key === 'v1') {
                if (
                    preg_match('/^[0-9a-f]{64}$/', $value) !== 1
                    || count($signatures) >= Constants::MAX_WEBHOOK_SIGNATURES_PER_HEADER
                ) {
                    throw new PaymosException(ProblemDetails::invalidWebhookSignature());
                }
                $signatures[] = $value;
            }
            // Unknown future signature scheme keys (e.g. v2) are ignored if key=value is well-formed.
        }

        if ($timestamp === null || $signatures === []) {
            throw new PaymosException(ProblemDetails::invalidWebhookSignature());
        }

        return [
            'timestamp'  => $timestamp,
            'signatures' => $signatures,
        ];
    }
}
