<?php

/**
 * Paymos Crypto Payments plugin for GLPI 10.0 and 11.0.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT
 */

declare(strict_types=1);

namespace GlpiPlugin\Paymos;

use RuntimeException;
use Throwable;

/**
 * Structured domain exception backed by an RFC 9457 ProblemDetails payload.
 */
final class PaymosException extends RuntimeException
{
    public readonly ProblemDetails $problem;

    public function __construct(ProblemDetails $problem, ?Throwable $previous = null)
    {
        $this->problem = $problem;
        parent::__construct(
            ProblemDetails::redactSecrets($problem->title . ': ' . $problem->detail),
            $problem->status,
            $previous
        );
    }

    public static function fromCode(
        int $status,
        string $code,
        string $title,
        string $detail,
        ?string $instance = null,
        ?string $field = null,
        ?Throwable $previous = null
    ): self {
        return new self(
            ProblemDetails::fromCode($status, $code, $title, $detail, $instance, $field),
            $previous
        );
    }
}
