<?php

declare(strict_types=1);

namespace Ranetrace\Php;

use InvalidArgumentException;
use Monolog\Level;
use Ranetrace\Php\Buffer\FileBuffer;
use Ranetrace\Php\Buffer\PauseStore;
use Ranetrace\Php\Errors\ErrorReporter;
use Ranetrace\Php\Events\EventTracker;
use Ranetrace\Php\Http\AfterResponseHttpClient;
use Ranetrace\Php\Http\ApiClient;
use Ranetrace\Php\Http\CurlHttpClient;
use Ranetrace\Php\Http\HttpClientInterface;
use Ranetrace\Php\JavaScript\Relay;
use Ranetrace\Php\JavaScript\Snippet;
use Ranetrace\Php\Logging\RanetraceHandler;
use Ranetrace\Php\Support\FingerprintGenerator;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\SecretScrubber;
use Ranetrace\Php\Worker\TestReport;
use Ranetrace\Php\Worker\TestRun;
use Ranetrace\Php\Worker\Worker;
use Throwable;

/**
 * The one class a host application touches.
 *
 * Everything below it is constructor-injected and independently testable; this
 * assembles it. Two things about the assembly are deliberate.
 *
 * First, every accessor is lazy. A host that only reports exceptions should
 * never load the Monolog handler, the event tracker or the JavaScript relay, and
 * an SDK that is `require`d into every request of every page has no business
 * autoloading a dozen classes to do nothing. Lazy accessors also keep the object
 * graph honest: nothing is built until something asks for it.
 *
 * Second, `flush_on_shutdown` is on by default. Without a queue there is no
 * background process to hand a batch to, so a host with no cron entry would
 * otherwise buffer until `batch.max_buffer_size` drops the oldest. Draining on
 * shutdown means telemetry leaves the process even in the simplest deployment;
 * `bin/ranetrace-flush` on a schedule is the better arrangement, and the two
 * compose safely because the buffer is locked and drained atomically.
 *
 * That flush runs after every shutdown function registered before the shutdown
 * began, so the process that captured a fatal error, or anything the host
 * captures in a shutdown function of its own, also sends it. When it has
 * something to send it closes the response first: see
 * {@see AfterResponseHttpClient}.
 */
final class Ranetrace
{
    private static ?self $instance = null;

    /**
     * The instances that flush when the process shuts down: the newest one per
     * key, API and buffer, since that flush sends what the ones before it left
     * in the same buffer.
     *
     * @var array<string, self>
     */
    private static array $shutdownFlushes = [];

    private static bool $isShutdownFunctionRegistered = false;

    private readonly Config $config;

    private ?InternalLogger $log = null;

    private ?FileBuffer $buffer = null;

    private ?PauseStore $pauses = null;

    private ?SecretScrubber $scrubber = null;

    private ?FingerprintGenerator $fingerprints = null;

    private ?ErrorReporter $errors = null;

    private ?EventTracker $events = null;

    private ?Relay $relay = null;

    private ?Snippet $snippet = null;

    private ?HttpClientInterface $http = null;

    private bool $shutdownFlushPending = false;

    /**
     * @param  array<string, mixed>  $config
     *
     * @throws InvalidArgumentException When the configuration is malformed.
     */
    public function __construct(array $config = [])
    {
        $this->config = new Config($config);

        if ($this->config->get('flush_on_shutdown') !== true) {
            return;
        }

        $this->flushWhenProcessShutsDown();
    }

    /**
     * A host's shutdown function that calls `exit()` cancels every one after
     * it, the flush included. PHP still runs destructors then, so a flush that
     * has not run by now runs here.
     */
    public function __destruct()
    {
        $this->flushOnShutdown();
    }

    /**
     * Build the SDK and remember it, so framework glue and helper functions can
     * reach the same instance without threading it through every call site.
     *
     * @param  array<string, mixed>  $config
     */
    public static function init(array $config = []): self
    {
        return self::$instance = new self($config);
    }

    public static function instance(): ?self
    {
        return self::$instance;
    }

    public function config(): Config
    {
        return $this->config;
    }

    public function buffer(): FileBuffer
    {
        return $this->buffer ??= new FileBuffer($this->config, $this->log());
    }

    public function pauses(): PauseStore
    {
        return $this->pauses ??= new PauseStore($this->config);
    }

    public function events(): EventTracker
    {
        return $this->events ??= new EventTracker(
            $this->config,
            $this->buffer(),
            $this->scrubber(),
            $this->fingerprints(),
            $this->log(),
        );
    }

    public function relay(): Relay
    {
        return $this->relay ??= new Relay(
            $this->config,
            $this->buffer(),
            $this->scrubber(),
            $this->fingerprints(),
            $this->log(),
        );
    }

    /**
     * A Monolog handler that spools records into the buffer. Add it to the
     * host's logger stack to route application logs to Ranetrace.
     */
    public function monologHandler(int|string|Level|null $level = null): RanetraceHandler
    {
        return new RanetraceHandler(
            $this->config,
            $this->buffer(),
            $this->scrubber(),
            $this->log(),
            $level,
        );
    }

    /**
     * The browser capture script, ready to echo before `</body>`.
     *
     * @param  array<string, mixed>  $options  Supports `nonce` and `endpoint`.
     */
    public function javascriptSnippet(array $options = []): string
    {
        $this->snippet ??= new Snippet($this->config);

        return $this->snippet->render($options);
    }

    /**
     * Install the exception and fatal-shutdown handlers, chaining the exception
     * handler the host already registered. A process has one set of them: the
     * instance that registered last reports. No error handler is installed: see
     * {@see ErrorReporter::register()}.
     */
    public function registerErrorHandlers(): void
    {
        $this->errorReporter()->register();
    }

    public function report(Throwable $exception): void
    {
        $this->errorReporter()->report($exception);
    }

    /**
     * @param  array<string, mixed>  $properties
     */
    public function trackEvent(string $name, array $properties = [], int|string|null $userId = null): void
    {
        $this->events()->track($name, $properties, $userId);
    }

    /**
     * Drain the buffer now: one batch per type, or just the named type.
     */
    public function flush(?string $type = null): void
    {
        $this->worker()->run($type);
    }

    /**
     * Tell Ranetrace that this application's worker ran, so that it can tell
     * a quiet application from one that stopped reporting. At most one
     * heartbeat goes out every five minutes, however often this is called.
     *
     * `vendor/bin/ranetrace-flush` calls it after each flush. A host that
     * flushes from a scheduled job of its own calls it there, after `flush()`.
     * Never call it from a web request: Ranetrace alerts when the heartbeats
     * stop, and a request-driven heartbeat stops whenever the site has no
     * visitors. Never throws.
     */
    public function heartbeat(): void
    {
        try {
            $this->worker()->heartbeat();
        } catch (Throwable) {
            // As in flushQuietly(): the guarantee is restated, not assumed.
        }
    }

    /**
     * Send one test error and one test event straight to the API and report
     * what it answered, with the state of the buffer and the pauses. This is
     * what `vendor/bin/ranetrace-test` runs; a host that configures the SDK in
     * its own bootstrap calls it from its own console instead, because the
     * binary reads the environment only.
     *
     * The test never writes to the buffer and never sets a pause. A 200 lifts
     * the pauses it disproves, see {@see TestRun}.
     */
    public function sendTest(): TestReport
    {
        return new TestRun(
            $this->config,
            $this->buffer(),
            $this->pauses(),
            $this->worker(),
            $this->scrubber(),
            $this->fingerprints(),
            $this->log(),
        )->run();
    }

    /**
     * The flush for a shutdown function of the host's own. The worker is
     * already built not to throw, but a shutdown handler is the one place where
     * an escaping error is unrecoverable for the host, so the guarantee is
     * restated here rather than assumed.
     */
    public function flushQuietly(?string $type = null): void
    {
        try {
            $this->flush($type);
        } catch (Throwable) {
            // A monitoring SDK must never be the reason a response fails to
            // finish.
        }
    }

    /**
     * Replace the transport. Intended for a host that already owns a configured
     * HTTP stack (an outbound proxy, mutual TLS) and for the package suite,
     * which asserts the exact wire shape against a fake.
     */
    public function withHttpClient(HttpClientInterface $http): self
    {
        $this->http = $http;

        return $this;
    }

    /**
     * Take the place of an earlier instance with the same buffer, which then
     * has nothing left to do and can be freed. A process that builds the SDK
     * again for every job it handles keeps one instance and one shutdown
     * function this way.
     */
    private function flushWhenProcessShutsDown(): void
    {
        $target = implode("\0", [$this->config->key(), $this->config->baseUrl(), $this->config->bufferPath()]);

        if (isset(self::$shutdownFlushes[$target])) {
            self::$shutdownFlushes[$target]->shutdownFlushPending = false;
        }

        $this->shutdownFlushPending = true;
        self::$shutdownFlushes[$target] = $this;

        if (self::$isShutdownFunctionRegistered) {
            return;
        }

        self::$isShutdownFunctionRegistered = true;

        // Shutdown functions run in the order they were registered, and this
        // one is registered before the SDK's fatal reporter and most of the
        // host's. One registered during shutdown goes to the end of the line.
        register_shutdown_function(static function (): void {
            register_shutdown_function(static function (): void {
                foreach (self::$shutdownFlushes as $ranetrace) {
                    $ranetrace->flushOnShutdown();
                }
            });
        });
    }

    private function flushOnShutdown(): void
    {
        if (! $this->shutdownFlushPending) {
            return;
        }

        $this->shutdownFlushPending = false;

        try {
            $this->worker(new AfterResponseHttpClient($this->httpClient(), $this->log()))->run();
        } catch (Throwable) {
            // As in flushQuietly(): the guarantee is restated, not assumed.
        }
    }

    private function httpClient(): HttpClientInterface
    {
        return $this->http ??= new CurlHttpClient;
    }

    private function worker(?HttpClientInterface $http = null): Worker
    {
        return new Worker(
            $this->config,
            $this->buffer(),
            $this->pauses(),
            new ApiClient($this->config, $http ?? $this->httpClient(), $this->log()),
            $this->log(),
        );
    }

    private function errorReporter(): ErrorReporter
    {
        return $this->errors ??= new ErrorReporter(
            $this->config,
            $this->buffer(),
            $this->scrubber(),
            $this->log(),
        );
    }

    private function log(): InternalLogger
    {
        return $this->log ??= new InternalLogger($this->config);
    }

    private function scrubber(): SecretScrubber
    {
        return $this->scrubber ??= new SecretScrubber($this->config, $this->log());
    }

    private function fingerprints(): FingerprintGenerator
    {
        return $this->fingerprints ??= new FingerprintGenerator($this->config);
    }
}
