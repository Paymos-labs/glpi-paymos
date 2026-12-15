<?php

/**
 * Paymos Crypto Payments plugin for GLPI 10.0 and 11.0.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

if (!defined('PLUGIN_PAYMOS_VERSION')) {
    define('PLUGIN_PAYMOS_VERSION', '1.0.0');
}

if (!defined('PLUGIN_PAYMOS_MIN_GLPI_VERSION')) {
    define('PLUGIN_PAYMOS_MIN_GLPI_VERSION', '10.0.0');
}

if (!defined('PLUGIN_PAYMOS_MAX_GLPI_VERSION')) {
    define('PLUGIN_PAYMOS_MAX_GLPI_VERSION', '11.0.99');
}

/**
 * Register a zero-dependency PSR-4 autoloader for GlpiPlugin\Paymos\
 * so the plugin operates without requiring Composer vendor/ files at runtime.
 */
function plugin_paymos_register_autoloader(): void
{
    static $registered = false;
    if ($registered) {
        return;
    }
    $registered = true;

    spl_autoload_register(static function (string $class): void {
        $prefix = 'GlpiPlugin\\Paymos\\';
        if (!str_starts_with($class, $prefix)) {
            return;
        }

        $relative = substr($class, strlen($prefix));
        $file = __DIR__ . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR
            . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';

        if (is_file($file)) {
            require_once $file;
        }
    });
}

/**
 * Initialize plugin hooks for GLPI 10.0 and 11.0.
 */
function plugin_init_paymos(): void
{
    /** @var array<string, mixed> $PLUGIN_HOOKS */
    global $PLUGIN_HOOKS;

    plugin_paymos_register_autoloader();

    $PLUGIN_HOOKS['csrf_compliant']['paymos'] = true;

    // Declare secret configuration keys for native GLPIKey libsodium encryption at rest.
    $PLUGIN_HOOKS['secured_configs']['paymos'] = [
        'api_secret',
        'webhook_secret',
        'webhook_secret_secondary',
    ];

    // Allow external signed Paymos webhook POST deliveries past GLPI 11's session firewall
    // and CSRF listener. Cryptographic authentication is strictly enforced by X-Webhook-Signature
    // HMAC-SHA256 verification.
    if (class_exists('\\Glpi\\Http\\Firewall') && method_exists('\\Glpi\\Http\\Firewall', 'addPluginStrategyForLegacyScripts')) {
        \Glpi\Http\Firewall::addPluginStrategyForLegacyScripts(
            'paymos',
            '#^/front/webhook\.php$#',
            \Glpi\Http\Firewall::STRATEGY_NO_CHECK
        );
    }

    if (class_exists('\\Glpi\\Http\\SessionManager') && method_exists('\\Glpi\\Http\\SessionManager', 'registerPluginStatelessPath')) {
        \Glpi\Http\SessionManager::registerPluginStatelessPath(
            'paymos',
            '#^/front/webhook\.php$#'
        );
    }

    if (class_exists('Session') && defined('UPDATE') && \Session::haveRight('config', UPDATE)) {
        $PLUGIN_HOOKS['config_page']['paymos'] = 'front/config.form.php';
    }
}

/**
 * Return plugin metadata and GLPI / PHP requirements.
 *
 * @return array<string, mixed>
 */
function plugin_version_paymos(): array
{
    return [
        'name'          => 'Paymos Crypto Payments',
        'version'       => PLUGIN_PAYMOS_VERSION,
        'author'        => 'Paymos Labs',
        'license'       => 'MIT',
        'homepage'      => 'https://paymos.io/docs/overview',
        'csp_compliant' => true,
        'requirements'  => [
            'glpi' => [
                'min' => PLUGIN_PAYMOS_MIN_GLPI_VERSION,
                'max' => PLUGIN_PAYMOS_MAX_GLPI_VERSION,
            ],
            'php' => [
                'min'  => '8.1',
                'exts' => [
                    'curl' => ['required' => true],
                    'hash' => ['required' => true],
                    'json' => ['required' => true],
                ],
            ],
        ],
    ];
}

/**
 * Verify runtime prerequisites before plugin installation or activation.
 */
function plugin_paymos_check_prerequisites(): bool
{
    if (version_compare(PHP_VERSION, '8.1.0', '<')) {
        echo 'This plugin requires PHP >= 8.1.0.';

        return false;
    }

    foreach (['curl', 'hash', 'json'] as $extension) {
        if (!extension_loaded($extension)) {
            echo 'This plugin requires the PHP ' . htmlspecialchars($extension, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . ' extension.';

            return false;
        }
    }

    if (defined('GLPI_VERSION')) {
        $glpiVersion = (string) GLPI_VERSION;
        if (
            version_compare($glpiVersion, PLUGIN_PAYMOS_MIN_GLPI_VERSION, '<')
            || version_compare($glpiVersion, PLUGIN_PAYMOS_MAX_GLPI_VERSION, '>=')
        ) {
            echo 'This plugin requires GLPI >= '
                . PLUGIN_PAYMOS_MIN_GLPI_VERSION
                . ' and < '
                . PLUGIN_PAYMOS_MAX_GLPI_VERSION
                . '.';

            return false;
        }
    }

    return true;
}

/**
 * Verify plugin configuration state.
 */
function plugin_paymos_check_config(bool $verbose = false): bool
{
    $requiredFiles = [
        __DIR__ . '/src/Constants.php',
        __DIR__ . '/src/PaymosSigner.php',
        __DIR__ . '/src/PaymosClient.php',
        __DIR__ . '/src/WebhookVerifier.php',
        __DIR__ . '/src/ProblemDetails.php',
        __DIR__ . '/src/WebhookHandler.php',
        __DIR__ . '/src/ConfigHandler.php',
    ];

    foreach ($requiredFiles as $file) {
        if (!is_readable($file)) {
            if ($verbose) {
                echo 'Missing required Paymos plugin runtime files.';
            }

            return false;
        }
    }

    return true;
}
