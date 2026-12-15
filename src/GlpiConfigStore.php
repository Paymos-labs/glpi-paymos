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
 * GLPI-backed configuration store wrapping Config::getConfigurationValues(),
 * Config::setConfigurationValues(), and Config::deleteConfigurationValues()
 * with transparent GLPIKey encryption/decryption and GLPI 10 SQL-escape protection.
 */
final class GlpiConfigStore implements ConfigStoreInterface
{
    private ?string $glpiVersion;

    public function __construct(?string $glpiVersion = null)
    {
        $this->glpiVersion = $glpiVersion;
    }

    /**
     * @return array<string, string>
     */
    public function getValues(): array
    {
        if (!class_exists('Config')) {
            return [];
        }

        /** @var array<string, mixed> $raw */
        $raw = \Config::getConfigurationValues(Constants::CONFIG_CONTEXT);
        $glpiKey = class_exists('GLPIKey') ? new \GLPIKey() : null;
        $keyUnreadable = $glpiKey !== null && self::isKeyUnreadable($glpiKey);

        $values = [];
        foreach ($raw as $key => $val) {
            $strKey = (string) $key;
            $strVal = is_scalar($val) ? (string) $val : '';
            $isSecret = in_array($strKey, Constants::SECRET_CONFIG_KEYS, true);

            if ($isSecret && $keyUnreadable) {
                // Fail closed when glpicrypt.key is missing or unreadable: never return raw ciphertext.
                $values[$strKey] = '';
                continue;
            }

            if (
                $strVal !== ''
                && $isSecret
                && $glpiKey !== null
                && method_exists($glpiKey, 'isConfigSecured')
                && method_exists($glpiKey, 'decrypt')
                && $glpiKey->isConfigSecured(Constants::CONFIG_CONTEXT, $strKey)
            ) {
                $decrypted = $glpiKey->decrypt($strVal);
                $strVal = is_string($decrypted) ? $decrypted : '';
            }
            $values[$strKey] = $strVal;
        }

        return $values;
    }

    /**
     * @param array<string, string> $values
     */
    public function setValues(array $values): void
    {
        if (!class_exists('Config') || $values === []) {
            return;
        }

        $glpiKey = class_exists('GLPIKey') ? new \GLPIKey() : null;
        $keyUnreadable = $glpiKey !== null && self::isKeyUnreadable($glpiKey);

        foreach (Constants::SECRET_CONFIG_KEYS as $secretKey) {
            if (array_key_exists($secretKey, $values) && $values[$secretKey] !== '' && $keyUnreadable) {
                throw PaymosException::fromCode(
                    500,
                    'glpi_key_unavailable',
                    'Encryption Key Unavailable',
                    'GLPI security key is missing or unreadable; secrets were not saved.'
                );
            }
        }

        $effectiveVersion = $this->glpiVersion ?? (defined('GLPI_VERSION') ? (string) GLPI_VERSION : null);
        $needsGlpi10DbEscape = $effectiveVersion !== null
            && version_compare($effectiveVersion, '11.0.0', '<')
            && class_exists('\\Glpi\\Toolbox\\Sanitizer')
            && method_exists('\\Glpi\\Toolbox\\Sanitizer', 'dbEscape');

        $prepared = [];
        foreach ($values as $key => $val) {
            $strKey = (string) $key;
            $isSecret = in_array($strKey, Constants::SECRET_CONFIG_KEYS, true);
            if ($needsGlpi10DbEscape && !$isSecret) {
                // On GLPI 10, DBmysql::quoteValue() does not escape quotes/backslashes.
                // Escape non-secured values only; secured values remain plaintext for GLPIKey::encrypt().
                $prepared[$strKey] = (string) \Glpi\Toolbox\Sanitizer::dbEscape($val);
            } else {
                $prepared[$strKey] = $val;
            }
        }

        \Config::setConfigurationValues(Constants::CONFIG_CONTEXT, $prepared);
    }

    /**
     * @param list<string> $keys
     */
    public function deleteValues(array $keys): void
    {
        if (!class_exists('Config') || $keys === []) {
            return;
        }

        \Config::deleteConfigurationValues(Constants::CONFIG_CONTEXT, $keys);
    }

    private static function isKeyUnreadable(object $glpiKey): bool
    {
        if (method_exists($glpiKey, 'hasReadErrors') && $glpiKey->hasReadErrors()) {
            return true;
        }
        if (method_exists($glpiKey, 'get') && $glpiKey->get() === null) {
            return true;
        }

        return false;
    }
}
