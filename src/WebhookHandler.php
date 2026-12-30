<?php

/**
 * Paymos Crypto Payments plugin for GLPI 10.0 and 11.0.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos;

use Throwable;

/**
 * Core HTTP request handler for GLPI's Paymos webhook endpoint (`front/webhook.php`).
 *
 * Security invariants:
 * - Enforces HTTP POST only (405 RFC 9457 ProblemDetails with Allow: POST otherwise).
 * - Enforces 256 KiB bounded body reads before signature verification or JSON decoding.
 * - Verifies canonical X-Webhook-Signature strictly BEFORE parsing JSON.
 * - Zero secret-presence oracle: every authentication/signature/unconfigured-secret failure
 *   emits the exact same HTTP 401 RFC 9457 ProblemDetails envelope.
 * - Deduplicates verified event_id deliveries in a bounded ring buffer.
 * - Emits strictly RFC 9457 application/problem+json on all errors with zero exception leaks.
 */
final class WebhookHandler
{
    private ConfigStoreInterface $store;

    /** @var callable(array<string, mixed>): void|null */
    private $onEvent;

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(array<string, mixed>): void|null $onEvent
     * @param callable(): int|null $clock
     */
    public function __construct(
        ?ConfigStoreInterface $store = null,
        ?callable $onEvent = null,
        ?callable $clock = null
    ) {
        $this->store = $store ?? new GlpiConfigStore();
        $this->onEvent = $onEvent;
        $this->clock = $clock ?? static fn(): int => time();
    }

    /**
     * Handle a webhook HTTP request and return status, headers, and serialized JSON body.
     *
     * @param array<string, string|list<string>> $headers
     * @param string|null $rawBody Null indicates the input stream exceeded MAX_WEBHOOK_BODY_BYTES.
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    public function handle(
        string $method,
        array $headers,
        ?string $rawBody,
        ?int $now = null
    ): array {
        if (strtoupper(trim($method)) !== 'POST') {
            return ProblemDetails::fromCode(
                405,
                'method_not_allowed',
                'Method Not Allowed',
                'Paymos webhook endpoint accepts HTTP POST requests only.'
            )->toHttpResponse(['Allow' => 'POST']);
        }

        if ($rawBody === null || strlen($rawBody) > Constants::MAX_WEBHOOK_BODY_BYTES) {
            return ProblemDetails::fromCode(
                413,
                'payload_too_large',
                'Payload Too Large',
                'Webhook payload exceeds maximum permitted size.'
            )->toHttpResponse();
        }

        try {
            $config = $this->store->getValues();
            $secrets = self::resolveWebhookSecrets($config);
            $tolerance = self::resolveToleranceSeconds($config);

            $verifier = new WebhookVerifier(
                $secrets,
                $tolerance,
                Constants::MAX_WEBHOOK_BODY_BYTES,
                $this->clock
            );

            $verified = $verifier->verifyAndParseFromHeadersWithMatchedSecrets($rawBody, $headers, $now);
            $event = $verified['payload'];

            WebhookVerifier::assertEnvironmentParity(
                $event,
                $verified['matched_secrets'],
                $config['api_key'] ?? ''
            );

            $eventId = (string) $event['event_id'];
            $eventType = (string) $event['event_type'];

            $expectedProjectId = trim($config['project_id'] ?? '');
            $eventProjectId = isset($event['data']['project_id']) && is_string($event['data']['project_id'])
                ? trim($event['data']['project_id'])
                : '';
            if (
                $expectedProjectId !== ''
                && $eventProjectId !== ''
                && !hash_equals($expectedProjectId, $eventProjectId)
            ) {
                return ProblemDetails::fromCode(
                    403,
                    'project_mismatch',
                    'Forbidden',
                    'Webhook project_id does not match the configured Paymos project.'
                )->toHttpResponse();
            }

            if ($this->isDuplicateEvent($config, $eventId)) {
                return self::buildJsonResponse(200, [
                    'status'     => 'duplicate',
                    'event_id'   => $eventId,
                    'event_type' => $eventType,
                ]);
            }

            // Dispatch listener/hook BEFORE recording deduplication state so transient
            // downstream failures are not marked as processed and can be retried cleanly.
            if ($this->onEvent !== null) {
                ($this->onEvent)($event);
            } elseif (class_exists('Plugin') && method_exists('Plugin', 'doHook')) {
                \Plugin::doHook('paymos_webhook_received', $event);
            }

            $this->recordProcessedEvent($config, $eventId);

            return self::buildJsonResponse(200, [
                'status'     => 'accepted',
                'event_id'   => $eventId,
                'event_type' => $eventType,
            ]);
        } catch (PaymosException $e) {
            if ($e->problem->status === 401) {
                return ProblemDetails::invalidWebhookSignature()->toHttpResponse();
            }

            return $e->problem->toHttpResponse();
        } catch (Throwable) {
            return ProblemDetails::fromCode(
                500,
                'internal_webhook_error',
                'Internal Server Error',
                'Unable to process Paymos webhook delivery.'
            )->toHttpResponse();
        }
    }

    /**
     * Read a PHP input stream up to $maxBytes without buffering unbounded payloads.
     * Returns null when the stream exceeds $maxBytes.
     */
    public static function readBoundedStream(
        string $streamUri = 'php://input',
        int $maxBytes = Constants::MAX_WEBHOOK_BODY_BYTES
    ): ?string {
        $stream = @fopen($streamUri, 'rb');
        if ($stream === false) {
            return '';
        }

        try {
            $buffer = '';
            $remaining = $maxBytes + 1;
            $consecutiveEmptyReads = 0;
            while (!feof($stream) && $remaining > 0) {
                $chunk = fread($stream, min(8192, $remaining));
                if ($chunk === false) {
                    break;
                }
                if ($chunk === '') {
                    $consecutiveEmptyReads++;
                    if ($consecutiveEmptyReads >= 16) {
                        break;
                    }
                    continue;
                }
                $consecutiveEmptyReads = 0;
                $buffer .= $chunk;
                $remaining -= strlen($chunk);
                if (strlen($buffer) > $maxBytes) {
                    return null;
                }
            }

            return $buffer;
        } finally {
            fclose($stream);
        }
    }

    /**
     * Collect HTTP headers safely from $_SERVER (and optional getallheaders() map).
     *
     * @param array<string, mixed> $server
     * @param array<string, string|list<string>>|null $allHeaders
     * @return array<string, string|list<string>>
     */
    public static function collectRequestHeaders(array $server, ?array $allHeaders = null): array
    {
        $headers = [];

        if ($allHeaders !== null) {
            foreach ($allHeaders as $name => $value) {
                $normalized = strtolower(trim((string) $name));
                if ($normalized === '') {
                    continue;
                }
                if (array_key_exists($normalized, $headers)) {
                    $existing = is_array($headers[$normalized]) ? $headers[$normalized] : [$headers[$normalized]];
                    $incoming = is_array($value) ? array_values($value) : [(string) $value];
                    $headers[$normalized] = array_merge($existing, $incoming);
                } else {
                    $headers[$normalized] = is_array($value) ? array_values($value) : (string) $value;
                }
            }

            return $headers;
        }

        foreach ($server as $key => $value) {
            if (!is_string($value)) {
                continue;
            }
            if (str_starts_with($key, 'HTTP_')) {
                $headerName = str_replace('_', '-', strtolower(substr($key, 5)));
                $headers[$headerName] = $value;
            } elseif ($key === 'CONTENT_TYPE' || $key === 'CONTENT_LENGTH') {
                $headerName = str_replace('_', '-', strtolower($key));
                $headers[$headerName] = $value;
            }
        }

        return $headers;
    }

    /**
     * Emit an HTTP response returned by handle().
     *
     * @param array{status:int, headers:array<string, string>, body:string} $response
     */
    public static function emitResponse(array $response): void
    {
        if (!headers_sent()) {
            http_response_code($response['status']);
            foreach ($response['headers'] as $name => $value) {
                header($name . ': ' . $value, true);
            }
        }

        echo $response['body'];
    }

    /**
     * @param array<string, string> $config
     * @return list<string>
     */
    private static function resolveWebhookSecrets(array $config): array
    {
        $secrets = [];
        foreach (['webhook_secret', 'webhook_secret_secondary'] as $key) {
            $candidate = trim($config[$key] ?? '');
            if ($candidate !== '' && preg_match('/[\x00-\x1F\x7F\s]/', $candidate) !== 1) {
                $secrets[] = $candidate;
            }
        }

        return $secrets;
    }

    /**
     * @param array<string, string> $config
     */
    private static function resolveToleranceSeconds(array $config): int
    {
        $raw = $config['webhook_tolerance_seconds'] ?? (string) Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
        $parsed = filter_var(
            $raw,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 0, 'max_range' => Constants::MAX_WEBHOOK_TOLERANCE_SECONDS]]
        );

        return is_int($parsed) ? $parsed : Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    }

    /**
     * @param array<string, string> $config
     */
    private function isDuplicateEvent(array $config, string $eventId): bool
    {
        return in_array($eventId, self::decodeProcessedEvents($config), true);
    }

    /**
     * @param array<string, string> $config
     */
    private function recordProcessedEvent(array $config, string $eventId): void
    {
        $events = self::decodeProcessedEvents($config);
        $events[] = $eventId;
        if (count($events) > Constants::MAX_DEDUP_EVENT_IDS) {
            $events = array_slice($events, -Constants::MAX_DEDUP_EVENT_IDS);
        }

        $encoded = json_encode(array_values($events), JSON_THROW_ON_ERROR);
        $this->store->setValues(['processed_webhook_events' => $encoded]);
    }

    /**
     * @param array<string, string> $config
     * @return list<string>
     */
    private static function decodeProcessedEvents(array $config): array
    {
        $raw = trim($config['processed_webhook_events'] ?? '');
        if ($raw === '') {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 4, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!is_array($decoded)) {
            return [];
        }

        $ids = [];
        foreach ($decoded as $item) {
            if (is_string($item) && $item !== '') {
                $ids[] = $item;
            }
        }

        return $ids;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    private static function buildJsonResponse(int $status, array $payload): array
    {
        return [
            'status'  => $status,
            'headers' => [
                'Content-Type'           => 'application/json; charset=utf-8',
                'X-Content-Type-Options' => 'nosniff',
                'Cache-Control'          => 'no-store',
            ],
            'body'    => json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        ];
    }
}
