<?php

declare(strict_types=1);

namespace Ranetrace\Php\JavaScript;

use Ranetrace\Php\Buffer\BufferInterface;
use Ranetrace\Php\Config;
use Ranetrace\Php\Support\FingerprintGenerator;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\ItemByteBudget;
use Ranetrace\Php\Support\SecretScrubber;
use Ranetrace\Php\Support\UserId;
use Ranetrace\Php\Support\UserResolver;
use Throwable;

/**
 * The endpoint the browser capture script posts to: validates what the browser
 * sent, replaces the fields a browser must never be trusted to state, and
 * buffers the result.
 *
 * The counterpart of `ranetrace/ranetrace-laravel`'s `JavaScriptErrorController`.
 * Two things that are middleware there are not middleware here, because this
 * SDK mounts nothing:
 *
 * 1. CSRF. The Laravel relay sits behind the `web` group, so a forged
 *    cross-origin POST is stopped by the CSRF token. There is no session and no
 *    token here, so the equivalent protection is a same-origin check: when the
 *    request carries an `Origin` (or failing that a `Referer`), its host must
 *    match the request's own `Host` or appear in
 *    `javascript_errors.allowed_origins`. That is why the capture script sends
 *    no `X-CSRF-TOKEN`. A request with neither header is allowed: those are
 *    same-origin navigations and server-to-server calls, and rejecting them
 *    would drop legitimate reports.
 * 2. Rate limiting. The Laravel relay has a route rate limit. This SDK has no
 *    shared store to count against and will not invent one, so THE HOST MUST
 *    RATE LIMIT THE MOUNTED ENDPOINT. It is a public, unauthenticated POST:
 *    without a limit in front of it, a single browser tab in a crash loop can
 *    fill the buffer.
 *
 * Nothing here throws. The browser cannot act on an exception and a 500 loop is
 * worse than a dropped error report, so the whole body is caught.
 */
final class Relay
{
    /**
     * The buffer type JavaScript errors are spooled under.
     */
    private const string BUFFER_TYPE = 'javascript_errors';

    /**
     * Path segment values to redact from the reported URL. See
     * {@see setSensitivePathValues()}.
     *
     * @var array<int, string>|null
     */
    private ?array $sensitivePathValues = null;

    private readonly ItemByteBudget $budget;

    private readonly ErrorItemBuilder $items;

    public function __construct(
        private readonly Config $config,
        private readonly BufferInterface $buffer,
        SecretScrubber $scrubber,
        private readonly FingerprintGenerator $fingerprints,
        private readonly InternalLogger $log,
    ) {
        $this->budget = new ItemByteBudget($log);
        $this->items = new ErrorItemBuilder($config, $scrubber);
    }

    /**
     * Decide what to do with one posted error report.
     *
     * The order of the steps is part of the contract: gates, then the
     * same-origin check, then the Referer fallback for a blank `url` (BEFORE
     * validation, so the validator stays the single source of truth that `url`
     * is present), then validation, then the ignore filter, then the buffered
     * item.
     *
     * No draw against `javascript_errors.sample_rate` is made here. The
     * browser script draws before it sends a report, so what arrives is the
     * share the rate asked for already, and a second draw here would keep the
     * square of the rate. A rate of zero is the one value honoured here too,
     * see {@see sampleRateIsZero()}.
     *
     * @param  array<string, mixed>  $server  Superglobal-shaped request context. `RANETRACE_SESSION_ID` is read as the caller's per-visit id and is hashed, never stored raw.
     * @param  array<string, mixed>  $payload  The decoded JSON body, entirely untrusted.
     */
    public function handleRequest(array $server, array $payload): RelayResponse
    {
        try {
            return $this->process($server, $payload);
        } catch (Throwable $failure) {
            $this->log->error('Failed to process JavaScript error', [
                'exception' => $failure->getMessage(),
            ]);

            return new RelayResponse(500, [
                'success' => false,
                'message' => 'Failed to process error',
            ]);
        }
    }

    /**
     * Superglobal adapter for hosts without a request abstraction: reads the
     * JSON body and `$_SERVER`, then writes the status, the content type and the
     * JSON body out. Headers are skipped when the host already sent some, so
     * this cannot emit a warning into a half-rendered response.
     */
    public function handle(): void
    {
        $raw = @file_get_contents('php://input');
        $decoded = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;

        $response = $this->handleRequest($_SERVER, is_array($decoded) ? $decoded : []);

        if (! headers_sent()) {
            http_response_code($response->status);
            header('Content-Type: application/json');
        }

        echo $response->toJson();
    }

    /**
     * Declare which URL path segment values hold secrets, so they are redacted
     * from the reported URL. The Laravel relay resolves these from the router;
     * this SDK has no router, so a host that knows (a framework adapter) tells
     * us. Null means query-only URL scrubbing.
     *
     * @param  array<int, string>|null  $values
     */
    public function setSensitivePathValues(?array $values): void
    {
        $this->sensitivePathValues = $values;
    }

    /**
     * @param  array<string, mixed>  $server
     * @param  array<string, mixed>  $payload
     */
    private function process(array $server, array $payload): RelayResponse
    {
        if (! $this->config->enabled()) {
            return new RelayResponse(403, [
                'success' => false,
                'message' => 'Ranetrace is not enabled',
            ]);
        }

        if (! $this->config->enabled('javascript_errors')) {
            return new RelayResponse(403, [
                'success' => false,
                'message' => 'JavaScript error tracking is not enabled',
            ]);
        }

        if (! $this->originAllowed($server)) {
            return new RelayResponse(403, [
                'success' => false,
                'message' => 'Origin not allowed',
            ]);
        }

        if ($this->isBlank($payload['url'] ?? null)) {
            $payload['url'] = $this->headerString($server, 'HTTP_REFERER');
        }

        $errors = $this->validate($payload);

        if ($errors !== []) {
            return new RelayResponse(422, [
                'success' => false,
                'message' => 'Validation failed',
                'errors' => $errors,
            ]);
        }

        $message = (string) $payload['message'];

        if ($this->isIgnored($message)) {
            return new RelayResponse(200, [
                'success' => true,
                'message' => 'Error ignored based on pattern',
            ]);
        }

        if ($this->sampleRateIsZero()) {
            return new RelayResponse(200, [
                'success' => true,
                'message' => 'Error sampled out',
            ]);
        }

        // The per-item byte budget runs on the finished, already scrubbed item,
        // right before it reaches the buffer. A null item was irreducibly over
        // budget and was dropped with a diagnostics entry of its own, so there
        // is nothing left to buffer; the browser is still acknowledged, exactly
        // as it is for a rejected write.
        $item = $this->budget->cap(self::BUFFER_TYPE, $this->items->build(
            $payload,
            $this->headerString($server, 'HTTP_USER_AGENT'),
            $this->resolveUserId(),
            // Hashed, never raw, so a leaked payload cannot be replayed as a
            // session while errors can still be grouped per visit.
            $this->sessionId($server),
            $this->sensitivePathValues,
        ));

        if ($item !== null && ! $this->buffer->addItem(self::BUFFER_TYPE, $item)) {
            // A rejected write is a transient drop (lock contention, unwritable
            // spool), already recorded by the buffer's own diagnostics. The
            // browser can do nothing about it and retrying would only amplify
            // whatever is wrong, so the report is acknowledged and dropped. The
            // built item's message is logged, already repaired and scrubbed.
            $this->log->warning('JavaScript error could not be buffered', ['message' => $item['message']]);
        }

        return new RelayResponse(200, [
            'success' => true,
            'message' => 'Error received',
        ]);
    }

    /**
     * Whether the request's origin is trusted. See the class docblock: this is
     * the replacement for the CSRF token the Laravel relay relies on.
     *
     * @param  array<string, mixed>  $server
     */
    private function originAllowed(array $server): bool
    {
        $origin = $this->headerString($server, 'HTTP_ORIGIN')
            ?? $this->headerString($server, 'HTTP_REFERER');

        if ($origin === null) {
            return true;
        }

        $normalized = $this->normalizeOrigin($origin);

        if ($normalized === null) {
            return false;
        }

        $host = $this->headerString($server, 'HTTP_HOST') ?? $this->headerString($server, 'SERVER_NAME');

        if ($host !== null && $this->normalizeAuthority($host) === $this->authorityOf($normalized)) {
            return true;
        }

        $allowed = $this->config->get('javascript_errors.allowed_origins', []);

        if (! is_array($allowed)) {
            return false;
        }

        foreach ($allowed as $candidate) {
            if (! is_string($candidate) || $candidate === '') {
                continue;
            }

            $candidateOrigin = $this->normalizeOrigin($candidate);

            // An allowlist entry may be a full origin (`https://app.test`) or a
            // bare authority (`app.test:8443`); both spellings are accepted
            // because both are what people actually write in configuration.
            if ($candidateOrigin !== null && $candidateOrigin === $normalized) {
                return true;
            }

            if ($candidateOrigin === null && $this->normalizeAuthority($candidate) === $this->authorityOf($normalized)) {
                return true;
            }
        }

        return false;
    }

    /**
     * `scheme://host[:port]` in lowercase with the scheme's default port
     * dropped, or null when the value carries no scheme and host.
     */
    private function normalizeOrigin(string $value): ?string
    {
        $parts = parse_url($value);

        if (! is_array($parts) || ! isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        $scheme = mb_strtolower((string) $parts['scheme'], encoding: 'UTF-8');
        $origin = $scheme.'://'.mb_strtolower((string) $parts['host'], encoding: 'UTF-8');
        $port = $parts['port'] ?? null;

        if ($port !== null && ! $this->isDefaultPort($scheme, (int) $port)) {
            $origin .= ':'.$port;
        }

        return $origin;
    }

    /**
     * The `host[:port]` part of a normalized origin, for comparison against a
     * `Host` header, which carries no scheme.
     */
    private function authorityOf(string $origin): string
    {
        $position = mb_strpos($origin, '://', encoding: 'UTF-8');

        return $position === false ? $origin : mb_substr($origin, $position + 3, encoding: 'UTF-8');
    }

    /**
     * A `Host`-header-shaped value in lowercase with a default port dropped, so
     * `Example.test:443` and `example.test` compare equal.
     */
    private function normalizeAuthority(string $host): string
    {
        $host = mb_strtolower(mb_rtrim(mb_trim($host, encoding: 'UTF-8'), '/', encoding: 'UTF-8'), encoding: 'UTF-8');
        $position = mb_strrpos($host, ':', encoding: 'UTF-8');

        if ($position === false) {
            return $host;
        }

        $port = mb_substr($host, $position + 1, encoding: 'UTF-8');

        if (! is_numeric($port)) {
            return $host;
        }

        $name = mb_substr($host, 0, $position, encoding: 'UTF-8');

        return $this->isDefaultPort('http', (int) $port) || $this->isDefaultPort('https', (int) $port)
            ? $name
            : $host;
    }

    private function isDefaultPort(string $scheme, int $port): bool
    {
        return ($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443);
    }

    /**
     * The Laravel validator's rule set from spec section 5.3, in plain PHP.
     * Message wording follows Laravel's defaults so a host migrating from the
     * Laravel SDK sees the same bodies; the key set is what the contract fixes.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, array<int, string>>
     */
    private function validate(array $payload): array
    {
        $errors = [];

        $this->assertString($errors, $payload, 'message', true, ErrorItemBuilder::MAX_MESSAGE_LENGTH);
        $this->assertString($errors, $payload, 'stack', false, ErrorItemBuilder::MAX_STACK_LENGTH);
        $this->assertString($errors, $payload, 'type', false, ErrorItemBuilder::MAX_TYPE_LENGTH);
        $this->assertString($errors, $payload, 'filename', false, ErrorItemBuilder::MAX_FILENAME_LENGTH);
        $this->assertInteger($errors, $payload, 'line');
        $this->assertInteger($errors, $payload, 'column');
        $this->assertString($errors, $payload, 'url', true, ErrorItemBuilder::MAX_URL_LENGTH);
        $this->assertString($errors, $payload, 'timestamp', false, 64);
        $this->assertArrayValue($errors, $payload, 'breadcrumbs');
        $this->assertArrayValue($errors, $payload, 'context');
        $this->assertArrayValue($errors, $payload, 'browser_info');

        $breadcrumbs = $payload['breadcrumbs'] ?? null;

        if (is_array($breadcrumbs)) {
            foreach ($breadcrumbs as $index => $breadcrumb) {
                $crumb = is_array($breadcrumb) ? $breadcrumb : [];

                $this->assertString($errors, $crumb, "breadcrumbs.{$index}.timestamp", true, 64, 'timestamp');
                $this->assertString($errors, $crumb, "breadcrumbs.{$index}.category", true, ErrorItemBuilder::MAX_BREADCRUMB_CATEGORY_LENGTH, 'category');
                $this->assertString($errors, $crumb, "breadcrumbs.{$index}.message", true, ErrorItemBuilder::MAX_BREADCRUMB_MESSAGE_LENGTH, 'message');
                $this->assertArrayValue($errors, $crumb, "breadcrumbs.{$index}.data", 'data');
            }
        }

        $browserInfo = $payload['browser_info'] ?? null;

        if (is_array($browserInfo)) {
            foreach (ErrorItemBuilder::BROWSER_INFO_KEYS as $key) {
                if ($key === 'connection_type') {
                    $this->assertString($errors, $browserInfo, 'browser_info.connection_type', false, 50, 'connection_type');

                    continue;
                }

                $this->assertNumeric($errors, $browserInfo, 'browser_info.'.$key, $key);
            }
        }

        return $errors;
    }

    /**
     * @param  array<string, array<int, string>>  $errors
     * @param  array<array-key, mixed>  $container
     */
    private function assertString(array &$errors, array $container, string $key, bool $required, ?int $max, ?string $lookup = null): void
    {
        $lookup ??= $key;
        $value = $container[$lookup] ?? null;

        if ($required && $this->isBlank($value)) {
            $errors[$key][] = "The {$key} field is required.";

            return;
        }

        if ($value === null) {
            return;
        }

        if (! is_string($value)) {
            $errors[$key][] = "The {$key} field must be a string.";

            return;
        }

        if ($max !== null && mb_strlen($value, encoding: 'UTF-8') > $max) {
            $errors[$key][] = "The {$key} field must not be greater than {$max} characters.";
        }
    }

    /**
     * @param  array<string, array<int, string>>  $errors
     * @param  array<array-key, mixed>  $container
     */
    private function assertInteger(array &$errors, array $container, string $key, ?string $lookup = null): void
    {
        $value = $container[$lookup ?? $key] ?? null;

        if ($value === null) {
            return;
        }

        // Booleans are excluded explicitly: filter_var() happily reads true as 1.
        if (is_bool($value) || filter_var($value, FILTER_VALIDATE_INT) === false) {
            $errors[$key][] = "The {$key} field must be an integer.";
        }
    }

    /**
     * @param  array<string, array<int, string>>  $errors
     * @param  array<array-key, mixed>  $container
     */
    private function assertNumeric(array &$errors, array $container, string $key, ?string $lookup = null): void
    {
        $value = $container[$lookup ?? $key] ?? null;

        if ($value === null) {
            return;
        }

        if (! is_numeric($value)) {
            $errors[$key][] = "The {$key} field must be a number.";
        }
    }

    /**
     * @param  array<string, array<int, string>>  $errors
     * @param  array<array-key, mixed>  $container
     */
    private function assertArrayValue(array &$errors, array $container, string $key, ?string $lookup = null): void
    {
        $value = $container[$lookup ?? $key] ?? null;

        if ($value === null) {
            return;
        }

        if (! is_array($value)) {
            $errors[$key][] = "The {$key} field must be an array.";
        }
    }

    /**
     * Laravel's `blank()` for the values a JSON body can hold: null, a string
     * that is only whitespace, and an empty array.
     */
    private function isBlank(mixed $value): bool
    {
        if ($value === null) {
            return true;
        }

        if (is_string($value)) {
            return mb_trim($value, encoding: 'UTF-8') === '';
        }

        return is_array($value) && $value === [];
    }

    private function isIgnored(string $message): bool
    {
        $patterns = IgnoredErrors::patterns(
            $this->config->get('javascript_errors.ignored_errors', Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS),
        );

        return array_any($patterns, static fn (string $pattern): bool => mb_stripos($message, $pattern, encoding: 'UTF-8') !== false);
    }

    /**
     * Whether `javascript_errors.sample_rate` is zero or less, which asks for
     * no JavaScript errors at all. The script sends none at that rate, but it
     * is not the only thing that posts here: a page from a cache carries the
     * rate it was rendered with, and a bot or the host's own code can post
     * straight to the relay. A rate that is not a number switches nothing
     * off.
     */
    private function sampleRateIsZero(): bool
    {
        $rate = $this->config->get('javascript_errors.sample_rate', 1.0);

        return is_numeric($rate) && (float) $rate <= 0.0;
    }

    /**
     * The id the configured resolver reports, or null. A resolver that throws
     * costs the error its `user_id`, not the error: the browser is still
     * answered 200, the error is buffered without a user and the internal log
     * holds the warning (see {@see UserResolver}).
     */
    private function resolveUserId(): int|string|null
    {
        $resolved = UserResolver::resolve($this->config, $this->log);

        return is_array($resolved) ? UserId::accepted($resolved['id'] ?? null) : null;
    }

    /**
     * The caller's per-visit id, hashed. Null when the host supplied none: a
     * hash of an empty string would look like a real session that every
     * anonymous visitor shares.
     *
     * @param  array<string, mixed>  $server
     */
    private function sessionId(array $server): ?string
    {
        $raw = $this->headerString($server, 'RANETRACE_SESSION_ID');

        return $raw === null ? null : $this->fingerprints->hash($raw);
    }

    /**
     * One request-context value as a non-empty string, or null.
     *
     * @param  array<string, mixed>  $server
     */
    private function headerString(array $server, string $key): ?string
    {
        $value = $server[$key] ?? null;

        if (! is_scalar($value)) {
            return null;
        }

        $value = (string) $value;

        return $value === '' ? null : $value;
    }
}
