<?php

/**
 * Paymos Crypto Payments plugin for GLPI 10.0 and 11.0 — Public Webhook Endpoint.
 *
 * URL: <glpi-root>/plugins/paymos/front/webhook.php
 * Authentication is strictly enforced via canonical X-Webhook-Signature HMAC-SHA256 verification.
 *
 * @link    https://paymos.io/docs/webhooks/verify
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

// GLPI 10 compatibility: allow signed external webhook POST requests without a GLPI user session.
$SECURITY_STRATEGY = 'no_check';
if (!defined('DO_NOT_CHECK_HTTP_REFERER')) {
    define('DO_NOT_CHECK_HTTP_REFERER', 1);
}

if (!defined('GLPI_ROOT')) {
    // Clear form superglobals before GLPI 10's inc/includes.php bootstrap so form-encoded
    // webhook POST probes cannot trigger GLPI's HTML 403 CSRF abort before WebhookHandler runs.
    $_POST = [];
    $_FILES = [];

    $glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
    if (is_file($glpiIncludes)) {
        require_once $glpiIncludes;
    }
}

require_once dirname(__DIR__) . '/setup.php';
plugin_paymos_register_autoloader();

use GlpiPlugin\Paymos\Constants;
use GlpiPlugin\Paymos\WebhookHandler;

$method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
$allHeaders = function_exists('getallheaders') ? getallheaders() : null;
$headers = WebhookHandler::collectRequestHeaders(
    $_SERVER,
    is_array($allHeaders) ? $allHeaders : null
);
$rawBody = WebhookHandler::readBoundedStream('php://input', Constants::MAX_WEBHOOK_BODY_BYTES);

$handler = new WebhookHandler();
$response = $handler->handle($method, $headers, $rawBody);
WebhookHandler::emitResponse($response);
