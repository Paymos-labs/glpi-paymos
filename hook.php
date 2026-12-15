<?php

/**
 * Paymos Crypto Payments plugin for GLPI 10.0 and 11.0 — Install / Uninstall hooks.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

require_once __DIR__ . '/setup.php';

use GlpiPlugin\Paymos\Constants;

/**
 * Install or upgrade the Paymos plugin configuration defaults using GLPI's Config API.
 * Preserves existing values on upgrades so configured credentials are never overwritten.
 */
function plugin_paymos_install(): bool
{
    plugin_paymos_register_autoloader();

    if (!class_exists('Config')) {
        return false;
    }

    /** @var array<string, mixed> $existing */
    $existing = \Config::getConfigurationValues(Constants::CONFIG_CONTEXT);

    $defaults = [
        'api_key'                   => '',
        'api_secret'                => '',
        'project_id'                => '',
        'webhook_secret'            => '',
        'webhook_secret_secondary'  => '',
        'default_currency'          => Constants::DEFAULT_CURRENCY,
        'webhook_tolerance_seconds' => (string) Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        'http_timeout_seconds'      => (string) Constants::DEFAULT_HTTP_TIMEOUT_SECONDS,
        'customer_fee_percent'      => '0',
    ];

    $toPersist = [];
    foreach ($defaults as $key => $defaultValue) {
        if (!array_key_exists($key, $existing)) {
            $toPersist[$key] = $defaultValue;
        }
    }

    $toPersist['plugin_version'] = defined('PLUGIN_PAYMOS_VERSION')
        ? (string) PLUGIN_PAYMOS_VERSION
        : Constants::PLUGIN_VERSION;

    \Config::setConfigurationValues(Constants::CONFIG_CONTEXT, $toPersist);

    return true;
}

/**
 * Cleanly remove all Paymos plugin configuration values using GLPI's Config API.
 */
function plugin_paymos_uninstall(): bool
{
    plugin_paymos_register_autoloader();

    if (!class_exists('Config')) {
        return false;
    }

    \Config::deleteConfigurationValues(
        Constants::CONFIG_CONTEXT,
        Constants::ALL_STORED_CONFIG_KEYS
    );

    return true;
}
