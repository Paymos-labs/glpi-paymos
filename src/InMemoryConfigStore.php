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
 * Deterministic in-memory configuration store for isolated testing.
 */
final class InMemoryConfigStore implements ConfigStoreInterface
{
    /** @var array<string, string> */
    private array $data;

    /**
     * @param array<string, string> $initial
     */
    public function __construct(array $initial = [])
    {
        $this->data = $initial;
    }

    /**
     * @return array<string, string>
     */
    public function getValues(): array
    {
        return $this->data;
    }

    /**
     * @param array<string, string> $values
     */
    public function setValues(array $values): void
    {
        foreach ($values as $key => $val) {
            $this->data[$key] = $val;
        }
    }

    /**
     * @param list<string> $keys
     */
    public function deleteValues(array $keys): void
    {
        foreach ($keys as $key) {
            unset($this->data[$key]);
        }
    }
}
