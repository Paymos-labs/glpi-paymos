<?php

/**
 * Paymos Crypto Payments plugin for GLPI 10.0 and 11.0 — Admin Configuration Page.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

if (!defined('GLPI_ROOT')) {
    $glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
    if (is_file($glpiIncludes)) {
        require_once $glpiIncludes;
    }
}

if (!defined('GLPI_ROOT') || !class_exists('Session') || !defined('UPDATE')) {
    if (!headers_sent()) {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8', true);
        header('X-Content-Type-Options: nosniff', true);
    }
    echo 'Forbidden';
    exit;
}

require_once dirname(__DIR__) . '/setup.php';
plugin_paymos_register_autoloader();

use GlpiPlugin\Paymos\ConfigHandler;
use GlpiPlugin\Paymos\Constants;

\Session::checkRight('config', UPDATE);

$handler = new ConfigHandler();
$flash = null;
$validationErrors = [];
$viewModel = $handler->getViewModel();

if (strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'POST') {
    // On GLPI 10, inc/includes.php skips CSRF validation when $_POST is empty.
    // Call checkCSRF ONLY on empty POST; never double-consume a single-use CSRF token.
    if ($_POST === [] && method_exists('Session', 'checkCSRF')) {
        \Session::checkCSRF($_POST);
    }

    /** @var mixed $rawUpost */
    $rawUpost = $GLOBALS['_UPOST'] ?? null;
    $rawPost = ConfigHandler::extractRawPost(
        $_POST,
        is_array($rawUpost) ? $rawUpost : null
    );

    $result = $handler->handlePost($rawPost);
    $flash = $result['flash'];
    $validationErrors = $result['validation_errors'];
    $viewModel = $result['view'];
}

/** @var array<string, mixed> $CFG_GLPI */
global $CFG_GLPI;
$rootDoc = isset($CFG_GLPI['root_doc']) && is_string($CFG_GLPI['root_doc'])
    ? rtrim($CFG_GLPI['root_doc'], '/')
    : '';
$urlBase = isset($CFG_GLPI['url_base']) && is_string($CFG_GLPI['url_base'])
    ? rtrim($CFG_GLPI['url_base'], '/')
    : $rootDoc;

$urls = ConfigHandler::resolvePluginUrls($rootDoc, $urlBase);
$formAction = $urls['form_action'];
$webhookUrl = $urls['webhook_url'];
$csrfToken = method_exists('Session', 'getNewCSRFToken')
    ? (string) \Session::getNewCSRFToken()
    : '';

if (class_exists('Html') && method_exists('Html', 'header')) {
    \Html::header(Constants::PLUGIN_NAME, $formAction, 'config', 'plugins');
}

echo ConfigHandler::renderFormHtml(
    $viewModel,
    $formAction,
    $csrfToken,
    $webhookUrl,
    $flash,
    $validationErrors
);

if (class_exists('Html') && method_exists('Html', 'footer')) {
    \Html::footer();
}
