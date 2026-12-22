<?php

declare(strict_types=1);

namespace Ranetrace\Php\Errors;

use Closure;
use Throwable;

/**
 * The exception handler {@see ErrorReporter} installs in PHP. It hands the
 * throwable to the reporter and then to the handler that was installed before
 * it, so the host's own handling still happens.
 *
 * A handler the host installed after ours can call ours in turn, and a later
 * registration then puts another of these in front of it. Only the first one a
 * throwable reaches reports it.
 */
final class UncaughtExceptionHandler
{
    private static bool $isHandling = false;

    /**
     * @var callable(Throwable): mixed|null
     */
    private $previous = null;

    /**
     * @param  Closure(Throwable): void  $report
     */
    private function __construct(private readonly Closure $report) {}

    public function __invoke(Throwable $throwable): void
    {
        if (self::$isHandling) {
            $this->handOver($throwable);

            return;
        }

        self::$isHandling = true;

        try {
            ($this->report)($throwable);
            $this->handOver($throwable);
        } finally {
            self::$isHandling = false;
        }
    }

    /**
     * Put a handler in front of the installed one, unless that is already one
     * of these: a process that registers again and again keeps one.
     *
     * @param  Closure(Throwable): void  $report
     */
    public static function install(Closure $report): void
    {
        $handler = new self($report);
        $installed = set_exception_handler($handler);

        if ($installed instanceof self) {
            restore_exception_handler();

            return;
        }

        $handler->previous = $installed;
    }

    /**
     * With no previous handler the throwable is thrown again, so PHP still
     * prints its own "Uncaught exception" report and exits non-zero, exactly as
     * it would have without this SDK installed. Merely returning here would
     * swallow that output and turn a crash into a silent exit 0. The rethrow
     * does not loop: PHP does not re-enter the exception handler for a
     * throwable raised inside it.
     */
    private function handOver(Throwable $throwable): void
    {
        if ($this->previous === null) {
            throw $throwable;
        }

        ($this->previous)($throwable);
    }
}
