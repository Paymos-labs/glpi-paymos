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
 * Storage contract for `plugin:paymos` configuration values.
 */
interface ConfigStoreInterface
{
    /**
     * Retrieve all stored `plugin:paymos` key-value pairs (with secured secrets decrypted).
     *
     * @return array<string, string>
     */
    public function getValues(): array;

    /**
     * Persist one or more key-value pairs into `plugin:paymos`.
     *
     * @param array<string, string> $values
     */
    public function setValues(array $values): void;

    /**
     * Delete specific keys from `plugin:paymos`.
     *
     * @param list<string> $keys
     */
    public function deleteValues(array $keys): void;
}
