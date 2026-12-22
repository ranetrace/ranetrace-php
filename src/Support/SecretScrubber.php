<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use Ranetrace\Php\Config;
use Throwable;

/**
 * Redacts values stored under sensitive keys before telemetry leaves the host.
 *
 * Applied to log context/extra, event properties, JS breadcrumbs and exception
 * traces so that a secret a developer accidentally logged never reaches the
 * Ranetrace backend. Matching is a case-insensitive substring test on the key
 * name. The built-in fragment list is always applied and can be extended (never
 * shrunk) via the `scrubbing.extra_keys` config value. A number of tokens under
 * a name such as `max_tokens` is the one value a sensitive name keeps, see
 * {@see SensitiveNames::isTokenCount()} and {@see scrubTokenDetails()}.
 *
 * This is the ONE scrubber both SDKs use. What only a framework knows, which
 * path segments its router calls secret, arrives through the `$sensitiveValues`
 * callable seam described on {@see scrubDeep()}. The redaction semantics are the
 * privacy promise the two SDKs share, so there is deliberately one place for
 * them and nowhere to drift.
 */
final class SecretScrubber implements Scrubber
{
    public const string REDACTION = '[REDACTED]';

    /**
     * Built-in sensitive key fragments (case-insensitive substring match).
     *
     * A fragment matches inside any longer name, so one joins only when the
     * names that hold it are nearly all secret. Measured against every PHP
     * file under both SDKs' `vendor/` (Laravel, Symfony, PHPUnit, Psy and the
     * rest), leaving out `password` and `passwd`:
     *
     * - `pwd` is in: 3 distinct names hold it, `pwd` and cURL's `USERPWD` and
     *   `PROXYUSERPWD`, which hold a `user:password` pair. Monolog's own
     *   redacting formatter lists it too. Its one false positive is the `PWD`
     *   environment variable, the working directory, which the SDK never
     *   collects by itself.
     * - `privatekey` and `private-key` are in: 3 distinct names and 1, all of
     *   them about a private key (`privateKeyPassphrase`, Symfony's
     *   `signPrivateKey`).
     * - `access-key` and `accesskey` are in: a header spells `access_key` the
     *   first way (`X-Access-Key`) and JavaScript the second (`accessKey`).
     *   The 1 name under `vendor/` that holds one is `accesskey`, the HTML
     *   attribute for a keyboard shortcut, and losing that letter costs
     *   nothing.
     * - `pass` is out: 293 distinct names hold it, nearly all of them not
     *   secret (`passed`, `passes`, `passthru`, `bypass`, `compass`,
     *   `passport`, Symfony's `CompilerPass`). As a call name it would also
     *   make `$validator->passes(...)` and `passthru(...)` sensitive calls.
     * - `dsn` is out: 47 distinct names hold it, several across a word
     *   boundary (`recordsNotFound`, `methodsNode`, `assertStringEndsNotWith`),
     *   and a PDO DSN (`mysql:host=db;dbname=app`) usually holds no secret.
     *   The two ways one does are caught without it: `password=` inside it is
     *   a pair, and a password in a URL-shaped DSN is caught by its value, see
     *   {@see SecretShapeRedactor}.
     *
     * `scrubbing.extra_keys` adds a fragment a host knows it needs.
     *
     * @var array<int, string>
     */
    private const array DEFAULT_KEYS = [
        'password',
        'passwd',
        'pwd',
        'secret',
        'token',
        'api_key',
        'apikey',
        'api-key',
        'authorization',
        'credential',
        'private_key',
        'privatekey',
        'private-key',
        'access_key',
        'access-key',
        'accesskey',
        'signature',
    ];

    /**
     * Extra sensitive fragments applied to ROUTE-PARAMETER NAMES only.
     *
     * `hash` belongs here rather than in {@see DEFAULT_KEYS}: a stock
     * `email/verify/{id}/{hash}` route puts a verification hash in the path,
     * but telemetry elsewhere carries deliberately-hashed, non-secret keys such
     * as `user_agent_hash` and `session_id_hash` which must survive scrubbing.
     *
     * @var array<int, string>
     */
    private const array ROUTE_PARAMETER_KEYS = [
        'hash',
    ];

    /**
     * Characters allowed in the path of a relative reference: RFC 3986 pchar
     * (unreserved, percent-encoded, sub-delims, `:` and `@`) plus the separator
     * itself. Deliberately narrower than "anything without whitespace", since
     * it is what keeps prose, JSON and code snippets out of the URL path.
     */
    private const string URL_PATH_CHARS = "A-Za-z0-9._~%!$&'()*+,;=:@/-";

    /**
     * Characters allowed in a query parameter NAME: pchar without `=` (which
     * separates the pair) and without `&` (which separates pairs), plus the
     * brackets of an array parameter, which browsers leave as they are.
     */
    private const string URL_KEY_CHARS = "A-Za-z0-9._~%!$'()*+,;:@\\[\\]-";

    /**
     * Characters allowed in a query parameter VALUE: as the name, plus `=`,
     * `/` and `?`, all legal unencoded in a query.
     */
    private const string URL_VALUE_CHARS = "A-Za-z0-9._~%!$'()*+,;:@=/?\\[\\]-";

    /**
     * Built-in fragments merged with the user-configured extensions, resolved
     * once per instance.
     *
     * @var list<string>|null
     */
    private ?array $fragments = null;

    /**
     * {@see textRedactor()}, built once per instance.
     */
    private ?SecretTextRedactor $textRedactor = null;

    /**
     * {@see names()}, built once per instance.
     */
    private ?SensitiveNames $names = null;

    /**
     * The failures {@see reportFailure()} has written to the internal log,
     * each with the day it was last written on.
     *
     * @var array<string, string>
     */
    private array $reportedFailures = [];

    public function __construct(
        private readonly Config $config,
        private readonly Diagnostics $log,
    ) {}

    /**
     * Recursively redact array values whose key matches a sensitive fragment.
     *
     * Non-array input is returned untouched, so this composes directly with the
     * `mixed` return of {@see DataSanitizer::sanitizeForSerialization()}.
     */
    public function scrub(mixed $data): mixed
    {
        if (! is_array($data)) {
            return $data;
        }

        return $this->scrubArray($data);
    }

    /**
     * Like {@see scrub()} (key-based redaction), but ALSO scrubs secrets inside
     * string VALUES, catching a secret under an innocuous key that key-based
     * scrubbing alone would miss: a breadcrumb `data.endpoint` of
     * `https://api/x?token=…`, or a log context `dsn` of
     * `pgsql://app:secret@db`.
     *
     * Every string value gets the value pass of
     * {@see SecretTextRedactor::redactSecretValues()}: the password of a URL,
     * a token with a known prefix, a Telegram bot token, the secret part of a
     * Slack or Discord webhook URL, a password hash and a PEM private key. It
     * lives here rather than in {@see scrub()}, which stays the key primitive,
     * because every capture path (log context and extra, event properties,
     * breadcrumbs, an exception's context()) comes through this method. It
     * costs one linear pass per pattern of that value pass for each string,
     * over data {@see DataSanitizer} has already bounded. A value whose pass
     * fails becomes the placeholder, for the reason {@see scrubString()} fails
     * closed, and the rest of the data is scrubbed as usual.
     *
     * A key inside a string is read in two cases only, where the string says
     * by itself that it is no ordinary text under a key: one that starts as a
     * pair but is no query string (`user=5 token=abc`), and one that holds a
     * stack trace, since the message of what was thrown stands in front of it.
     * Both are scrubbed as {@see scrubString()} does. In any other string
     * `token: x` stays, because the key it is under says what it is. The text
     * of a throwable itself is scrubbed before it comes here, see
     * {@see DataSanitizer::sanitizeForSerialization()}.
     *
     * Both halves of a URL can carry one. The QUERY is always scrubbed. The
     * PATH is scrubbed only for the segment values the caller declares secret,
     * because a path segment carries no marker saying "this is a token" and
     * this library has no router to ask. Leaving that unanswered means a reset
     * link recorded as a navigation breadcrumb keeps its live token while the
     * top-level `url` field of the same item is path-redacted: the same secret
     * redacted in one field and shipped in another.
     *
     * $sensitiveValues answers the question in one of three ways:
     *
     * - `null`: nobody can say, so the path is left alone (query-only).
     * - a list of strings: those segment values are secret in EVERY URL found.
     *   What a plain-PHP host has, typically from
     *   {@see sensitiveRouteParameterValues()} for the request being handled.
     * - a callable: called with each URL-shaped value in turn, returning the
     *   segment values that are secret in THAT url. This is the seam a host
     *   with a router needs, because free-form data holds URLs from other
     *   requests than the current one (a breadcrumb recorded on the previous
     *   page), and only a per-URL lookup can say what those hold. The Laravel
     *   SDK passes its `RouteSecretResolver`.
     *
     * Intended for free-form, untrusted breadcrumb/context data. Composes with
     * the `mixed` return of {@see DataSanitizer::sanitizeForSerialization()},
     * which has already bounded the recursion depth.
     *
     * @param  array<int, string>|(callable(string): (array<int, string>|null))|null  $sensitiveValues
     */
    public function scrubDeep(mixed $data, array|callable|null $sensitiveValues = null): mixed
    {
        return $this->scrubValues($this->scrub($data), $sensitiveValues);
    }

    /**
     * Redact sensitive query-string parameters within a URL, preserving the
     * scheme, host and path. Non-sensitive params keep their exact encoding;
     * the URL is returned untouched when it carries no sensitive params. Use
     * for `url`/`referrer` fields, which can otherwise carry reset tokens,
     * signed-URL signatures, `?api_key=`, etc.
     *
     * The FRAGMENT is scrubbed too, but only where it is query-shaped: whole,
     * as in the `/callback#access_token=…` an OAuth implicit flow comes back
     * on, or from its first `?` on, as in the hash route `#/reset?token=…` of
     * a single-page app. A fragment of any other shape (an anchor, a hash
     * route without a query) is returned byte-for-byte, since
     * {@see scrubQuery()} would otherwise rewrite prose into pairs.
     */
    public function scrubUrl(?string $url): ?string
    {
        if ($url === null || $url === '') {
            return $url;
        }

        [$withoutFragment, $fragment] = array_pad(explode('#', $url, 2), 2, null);

        return $this->scrubUrlQuery($withoutFragment).($fragment === null ? '' : '#'.$this->scrubFragment($fragment));
    }

    /**
     * Whether a route parameter is secret-bearing, judged by its NAME and, for
     * custom-key binding syntax such as `{invitation:token}`, by its BINDING
     * FIELD. The binding field matters because it is where the sensible name
     * lives in that syntax: the parameter is called `invitation`, and only the
     * field (`token`) says what the segment actually holds.
     *
     * Best-effort by nature: this is a substring test over a fragment list, so
     * a parameter named `{code}` or `{t}` is indistinguishable from any other.
     */
    public function isSensitiveRouteParameter(string $name, ?string $bindingField = null): bool
    {
        $names = new SensitiveNames([...$this->sensitiveFragments(), ...self::ROUTE_PARAMETER_KEYS]);

        return $names->matches($name) || $names->matches($bindingField ?? '');
    }

    /**
     * The values of route parameters that {@see isSensitiveRouteParameter()}
     * judges secret-bearing, e.g. the `{token}` of `password/reset/{token}` or
     * the `{hash}` of `email/verify/{id}/{hash}`.
     *
     * Secrets in a URL PATH cannot be spotted by inspecting the path itself, so
     * the route definition is used as the oracle: the parameter names say which
     * segments are secret, whatever the (localized or custom) route looks like.
     * A framework adapter feeds its router's parameters in here and the result
     * to {@see scrubUrlPath()}. Values that are non-scalar or empty are skipped.
     *
     * @param  array<array-key, mixed>  $parameters  Raw route parameters, before model binding substituted objects.
     * @param  array<array-key, mixed>  $bindingFields  Parameter name => binding field.
     * @return array<int, string>
     */
    public function sensitiveRouteParameterValues(array $parameters, array $bindingFields = []): array
    {
        $values = [];

        foreach ($parameters as $name => $value) {
            if (! is_string($name)) {
                continue;
            }

            $bindingField = $bindingFields[$name] ?? null;

            if (! $this->isSensitiveRouteParameter($name, is_string($bindingField) ? $bindingField : null)) {
                continue;
            }

            if (! is_scalar($value)) {
                continue;
            }

            $value = (string) $value;

            if ($value !== '') {
                $values[] = $value;
            }
        }

        return array_values(array_unique($values));
    }

    /**
     * Replace every path segment that (once rawurldecoded) exactly equals one of
     * the given sensitive values with {@see REDACTION}, leaving all other
     * segments byte-for-byte intact. A value occurring in several segments is
     * redacted in each of them.
     *
     * @param  array<int, string>  $sensitiveValues
     */
    public function scrubPathSegments(string $path, array $sensitiveValues): string
    {
        if ($path === '' || $sensitiveValues === []) {
            return $path;
        }

        $segments = explode('/', $path);

        foreach ($segments as $index => $segment) {
            if ($segment === '') {
                continue;
            }

            if (in_array(rawurldecode($segment), $sensitiveValues, true)) {
                $segments[$index] = self::REDACTION;
            }
        }

        return implode('/', $segments);
    }

    /**
     * Apply {@see scrubPathSegments()} to the PATH component of a URL, leaving
     * the scheme, host, port and query exactly as they were, so it composes
     * with {@see scrubUrl()} (which redacts the query) without re-encoding
     * anything.
     *
     * $sensitiveValues takes the three forms {@see scrubDeep()} documents; a
     * callable is resolved against this URL. Null, an empty list or a callable
     * that answers with neither means "query-only scrubbing", which is the
     * correct behaviour for a host that cannot say which segments are secret.
     *
     * The FRAGMENT is run through {@see scrubPathSegments()} as well, because a
     * single-page app routes in it: `/app#/reset/abc123` puts the token in a
     * path-shaped fragment. Segment matching is an exact whole-segment compare,
     * so this is safe on a fragment of any shape.
     *
     * @param  array<int, string>|(callable(string): (array<int, string>|null))|null  $sensitiveValues
     */
    public function scrubUrlPath(?string $url, array|callable|null $sensitiveValues = null): ?string
    {
        if ($url === null || $url === '') {
            return $url;
        }

        $sensitiveValues = $this->resolveSensitiveValues($url, $sensitiveValues);

        if ($sensitiveValues === []) {
            return $url;
        }

        $fragmentStart = mb_strpos($url, '#', encoding: 'UTF-8');
        $withoutFragment = $fragmentStart === false ? $url : mb_substr($url, 0, $fragmentStart, encoding: 'UTF-8');
        $fragment = $fragmentStart === false ? '' : mb_substr($url, $fragmentStart + 1, encoding: 'UTF-8');

        $pathStart = $this->pathOffset($withoutFragment);
        $pathEnd = mb_strpos($withoutFragment, '?', $pathStart, encoding: 'UTF-8');

        if ($pathEnd === false) {
            $pathEnd = mb_strlen($withoutFragment, encoding: 'UTF-8');
        }

        $path = mb_substr($withoutFragment, $pathStart, $pathEnd - $pathStart, encoding: 'UTF-8');
        $scrubbedPath = $this->scrubPathSegments($path, $sensitiveValues);
        // A segment ends at the query of a hash route as well, `#/reset/abc123?a=1`.
        $scrubbedFragment = implode('?', array_map(
            fn (string $part): string => $this->scrubPathSegments($part, $sensitiveValues),
            explode('?', $fragment),
        ));

        if ($scrubbedPath === $path && $scrubbedFragment === $fragment) {
            return $url;
        }

        return mb_substr($withoutFragment, 0, $pathStart, encoding: 'UTF-8')
            .$scrubbedPath
            .mb_substr($withoutFragment, $pathEnd, encoding: 'UTF-8')
            .($fragmentStart === false ? '' : '#'.$scrubbedFragment);
    }

    /**
     * Redact the secrets in a free-form string: a message, a trace, a log
     * record or a command line. {@see SecretTextRedactor} says what it
     * catches, and what it leaves.
     *
     * It fails closed. PCRE can still give up (a pathological input, a
     * lowered `pcre.backtrack_limit`), and returning the input then would ship
     * the very string we were asked to redact, so the whole value becomes the
     * placeholder instead: losing the string beats leaking it. The failure is
     * written to the internal log so a scrubber that has started swallowing
     * strings is visible rather than silent.
     *
     * Whatever the redactor throws is caught, not only its own give-up. A
     * pattern PCRE cannot compile (an older PCRE2, a list of
     * `scrubbing.extra_keys` too long for one pattern) is reported as a PHP
     * warning, and a host whose error handler turns warnings into exceptions,
     * as Laravel's does, throws it from inside the redactor. Left to escape,
     * it would cost the whole capture where it should cost one string.
     */
    public function scrubString(string $value): string
    {
        if ($value === '') {
            return $value;
        }

        try {
            return $this->textRedactor()->redactString($value);
        } catch (Throwable $failure) {
            $this->reportFailure('Secret scrubbing of a free-form string failed, so the whole string was redacted.', $failure, [
                'length' => mb_strlen($value, encoding: 'UTF-8'),
            ]);

            return self::REDACTION;
        }
    }

    /**
     * Redact the secrets in a window of consecutive source lines, read as a
     * whole so that a secret spanning lines is caught, as
     * {@see SecretTextRedactor::redactSource()} describes.
     *
     * Lines come without their line breaks, and exactly one line comes back
     * per line given, in the same order. When the redactor fails, every line
     * of the window becomes the placeholder and the internal log says so, for
     * the reasons {@see scrubString()} fails closed.
     *
     * @param  list<string>  $lines
     * @return list<string>
     */
    public function scrubSource(array $lines): array
    {
        try {
            return $this->textRedactor()->redactSource($lines);
        } catch (Throwable $failure) {
            $this->reportFailure('Secret scrubbing of a source window failed, so every line of it was redacted.', $failure, [
                'lines' => count($lines),
            ]);

            return array_fill(0, count($lines), self::REDACTION);
        }
    }

    /**
     * Offset at which the path component of a URL starts: after the authority
     * (`scheme://host`, any port, and the protocol-relative `//host` form) for
     * an absolute reference, or 0 for a relative one. Returns the string length
     * when an absolute URL has no path at all.
     *
     * The authority is recognised only at the START of the string. An
     * unanchored search for `://` finds the one inside
     * `/reset-password/TOKEN?next=https://app.test/dashboard` and puts the path
     * window in the middle of the query, which left the live token in the part
     * nothing then inspected.
     */
    private function pathOffset(string $url): int
    {
        if (preg_match('#^(?:[A-Za-z][A-Za-z0-9+.\-]*:)?//[^/?\#]*#', $url, $matches) !== 1) {
            return 0;
        }

        return mb_strlen($matches[0], encoding: 'UTF-8');
    }

    /**
     * Redact the sensitive query parameters of a fragment-free URL, leaving
     * every other byte of it exactly as it was. The query is what follows the
     * first `?`, not what `parse_url()` makes of it: that gives up on a URL
     * with an odd host or port, and the query would ship as it was.
     */
    private function scrubUrlQuery(string $url): string
    {
        [$beforeQuery, $query] = array_pad(explode('?', $url, 2), 2, null);

        return $query === null
            ? $url
            : $beforeQuery.'?'.$this->scrubQuery($query);
    }

    /**
     * Redact the sensitive parameters of a URL fragment that is query-shaped,
     * or of what follows its first `?` when that is. Any other fragment comes
     * back as it was. One whose shape is not known is scrubbed.
     */
    private function scrubFragment(string $fragment): string
    {
        if ($this->isQueryShaped($fragment) !== false) {
            return $this->scrubQuery($fragment);
        }

        [$route, $query] = array_pad(explode('?', $fragment, 2), 2, '');

        return $this->isQueryShaped($query) !== false
            ? $route.'?'.$this->scrubQuery($query)
            : $fragment;
    }

    /**
     * Whether a string is a run of `key=value` pairs, the shape {@see scrubQuery()}
     * is safe to rewrite. One pair is enough: a part beside it can be empty or
     * a key alone, as in `token=x&debug` and `token=x&`. Used for the query of a
     * relative reference and for a fragment, both of which are free-form until
     * proven otherwise. Null when PCRE gives up, which every caller has to
     * read as the answer that redacts the most.
     */
    private function isQueryShaped(string $value): ?bool
    {
        $part = '(?:['.self::URL_KEY_CHARS.']++(?:=['.self::URL_VALUE_CHARS.']*+)?+)?+';

        if (! str_contains($value, '=')) {
            return false;
        }

        $found = preg_match('#^'.$part.'(?:&'.$part.')*+$#D', $value);

        return $found === false ? null : $found === 1;
    }

    /**
     * Redact the values of sensitive keys in a raw query string, leaving every
     * other pair byte-for-byte intact. A pair is read by
     * {@see SecretTextRedactor::redactQueryPair()}, and becomes the placeholder
     * when that fails, for the reason {@see scrubString()} fails closed. A
     * sensitive key without a value gets one, the placeholder.
     */
    private function scrubQuery(string $query): string
    {
        $pairs = explode('&', $query);

        foreach ($pairs as $index => $pair) {
            if ($pair === '') {
                continue;
            }

            try {
                $pairs[$index] = $this->textRedactor()->redactQueryPair($pair);
            } catch (Throwable $failure) {
                $this->reportFailure('Secret scrubbing of a query pair failed, so the whole pair was redacted.', $failure, [
                    'length' => mb_strlen($pair, encoding: 'UTF-8'),
                ]);

                $pairs[$index] = self::REDACTION;
            }

            if ($pairs[$index] === $pair && ! str_contains($pair, '=') && $this->names()->matches(urldecode($pair))) {
                $pairs[$index] = $pair.'='.self::REDACTION;
            }
        }

        return implode('&', $pairs);
    }

    /**
     * A value whose name stands beside it, `['name' => 'password', 'value' =>
     * 'x']`, is redacted as one under that name.
     *
     * @param  array<array-key, mixed>  $data
     * @return array<array-key, mixed>
     */
    private function scrubArray(array $data): array
    {
        $name = array_find($data, fn (mixed $value, int|string $key): bool => is_string($key) && is_string($value)
            && $this->names()->isNameKey($key) && $this->names()->matches($value));

        foreach ($data as $key => $value) {
            if (is_string($key) && $this->names()->matches($key)) {
                if ($this->names()->isTokenCount($key, $value)) {
                    continue;
                }

                $data[$key] = is_array($value) && $this->names()->nameTokenDetails($key)
                    ? $this->scrubTokenDetails($value)
                    : self::REDACTION;

                continue;
            }

            if ($name !== null && is_string($key) && $this->names()->isValueKey($key)) {
                $data[$key] = $this->names()->isTokenCount($name, $value) ? $value : self::REDACTION;
            } elseif (is_array($value)) {
                $data[$key] = $this->scrubArray($value);
            }
        }

        return $data;
    }

    /**
     * The parts of a token count, `['cached_tokens' => 0, 'audio_tokens' => 3]`,
     * with every value redacted that is not a count itself. The name they
     * stand under is sensitive, so what cannot be told is not kept.
     *
     * @param  array<array-key, mixed>  $details
     * @return array<array-key, mixed>
     */
    private function scrubTokenDetails(array $details): array
    {
        foreach ($details as $key => $value) {
            if (is_array($value) && (is_int($key) || ! $this->names()->matches($key) || $this->names()->nameTokenDetails($key))) {
                $details[$key] = $this->scrubTokenDetails($value);
            } elseif (is_int($key) || ! $this->names()->isTokenDetail($key, $value)) {
                $details[$key] = self::REDACTION;
            }
        }

        return $details;
    }

    /**
     * Recursively apply {@see scrubUrlValue()} and then the value pass to
     * every string value, leaving all other values untouched. The lines of a
     * private key that is split over an array go first, since only its
     * markers, in other elements, say what they are.
     *
     * The value pass runs last so that a callable in $sensitiveValues is
     * handed the URL as it was recorded, without a placeholder in it that a
     * router could trip over.
     *
     * @param  array<int, string>|(callable(string): (array<int, string>|null))|null  $sensitiveValues
     */
    private function scrubValues(mixed $data, array|callable|null $sensitiveValues): mixed
    {
        if (is_string($data)) {
            return $this->redactSecretValues($this->scrubUrlValue(
                preg_match('/(?:^|\nStack trace:\r?\n)#0 /', $data) === 0 ? $data : $this->scrubString($data),
                $sensitiveValues,
            ));
        }

        if (is_array($data)) {
            foreach ($this->privateKeyElements($data) as $key) {
                $data[$key] = self::REDACTION;
            }

            foreach ($data as $key => $value) {
                $data[$key] = $this->scrubValues($value, $sensitiveValues);
            }
        }

        return $data;
    }

    /**
     * Write a failed scrub to the internal log, once a day per message and
     * cause for this scrubber.
     *
     * A cause such as a pattern PCRE cannot compile fails every string alike:
     * the message, the trace and each source window of one error, some sixty
     * strings with a deep stack. A line for each fills the daily log file
     * with one fact, so the first failure is written, with the length of the
     * string or the line count of the window it happened on, and the same
     * failure after it is not.
     *
     * Once a day and not once for good, because the log is a file per day and
     * a long-running process keeps one scrubber: every day's file of a
     * process that keeps failing has to name the cause.
     *
     * @param  array<string, mixed>  $context
     */
    private function reportFailure(string $message, Throwable $failure, array $context): void
    {
        $key = $message."\0".$failure->getMessage();
        $today = date('Y-m-d');

        if (($this->reportedFailures[$key] ?? null) === $today) {
            return;
        }

        $this->reportedFailures[$key] = $today;

        $this->log->warning($message, [
            'error' => $failure->getMessage(),
            ...$context,
            'repeats' => 'Not logged again today by this scrubber for the same cause.',
        ]);
    }

    /**
     * {@see SecretTextRedactor::redactSecretValues()} for one string value of
     * {@see scrubDeep()}, failing closed for that value alone.
     */
    private function redactSecretValues(string $value): string
    {
        if ($value === '') {
            return $value;
        }

        try {
            return $this->textRedactor()->redactSecretValues($value);
        } catch (Throwable $failure) {
            $this->reportFailure('Secret scrubbing of a value failed, so the whole value was redacted.', $failure, [
                'length' => mb_strlen($value, encoding: 'UTF-8'),
            ]);

            return self::REDACTION;
        }
    }

    /**
     * {@see SecretPrivateKeyRedactor::privateKeyElements()}, failing closed:
     * every string of the array when it fails.
     *
     * @param  array<array-key, mixed>  $data
     * @return list<array-key>
     */
    private function privateKeyElements(array $data): array
    {
        try {
            return (new SecretPrivateKeyRedactor)->privateKeyElements($data);
        } catch (Throwable $failure) {
            $this->reportFailure('Looking for a private key split over an array failed, so every string in it was redacted.', $failure, [
                'values' => count($data),
            ]);

            return array_keys(array_filter($data, is_string(...)));
        }
    }

    /**
     * Apply {@see scrubUrl()} to a string value that looks like a URL and
     * {@see scrubPairs()} to one that starts as a pair, and return any other
     * value untouched. A relative reference counts: a signed
     * download link recorded as `/exports/42/download?signature=…` carries its
     * secret in exactly the same place an absolute one does.
     *
     * The QUERY is always scrubbed. The PATH is scrubbed only for the segment
     * values $sensitiveValues declares secret-bearing, in whichever of its three
     * forms; a callable is asked about each URL separately.
     *
     * A callable is resolved against the ORIGINAL value rather than the
     * query-scrubbed one, so a host that matches the URL against its routes
     * sees what the browser actually recorded. Redacting the query first cannot
     * change which path segments a route names, but it can change the string a
     * router is handed.
     *
     * Operates on the already-depth-bounded output of {@see DataSanitizer}.
     *
     * @param  array<int, string>|(callable(string): (array<int, string>|null))|null  $sensitiveValues
     */
    private function scrubUrlValue(string $value, array|callable|null $sensitiveValues): string
    {
        if (preg_match('#^['.self::URL_KEY_CHARS.']+(?==)#', $value, $key) === 1) {
            return $this->scrubPairs($value, $key[0], $sensitiveValues);
        }

        return $this->scrubWholeUrl($value, $sensitiveValues);
    }

    /**
     * {@see scrubUrlValue()} for a value that is a URL from its first character.
     *
     * @param  array<int, string>|(callable(string): (array<int, string>|null))|null  $sensitiveValues
     */
    private function scrubWholeUrl(string $value, array|callable|null $sensitiveValues): string
    {
        if (! $this->isScrubbableUrl($value)) {
            return $value;
        }

        $resolved = $this->resolveSensitiveValues($value, $sensitiveValues);
        $scrubbed = $this->scrubUrl($value) ?? $value;

        return $this->scrubUrlPath($scrubbed, $resolved) ?? $scrubbed;
    }

    /**
     * A string value that starts with `$key=`, which is how a pair ends up
     * inside another (`?utm_campaign=password=x`). When all of it is a query
     * string, with or without a fragment, each pair is scrubbed as one.
     * Otherwise everything after the key is its value. A URL there is scrubbed
     * as any other, and then all of it as text, since more pairs can follow in
     * a way of their own (`user=5 token=abc`). When PCRE gives up on the difference, a sensitive
     * key loses everything after it, since its value can hold an `&`, and
     * behind any other key the pairs are scrubbed.
     *
     * @param  array<int, string>|(callable(string): (array<int, string>|null))|null  $sensitiveValues
     */
    private function scrubPairs(string $value, string $key, array|callable|null $sensitiveValues): string
    {
        [$query, $fragment] = array_pad(explode('#', $value, 2), 2, null);
        $isQuery = $this->isQueryShaped($query);

        if (($isQuery !== true || $fragment !== null) && $this->names()->matches(urldecode($key))) {
            return $key.'='.self::REDACTION;
        }

        if ($isQuery === false) {
            return $this->scrubString($key.'='.$this->scrubWholeUrl(mb_substr($value, mb_strlen($key, '8bit') + 1, null, '8bit'), $sensitiveValues));
        }

        $pairs = explode('&', $query);
        $last = array_key_last($pairs);

        foreach ($pairs as $index => $pair) {
            $pairs[$index] = $this->scrubPair($pair, $index === $last ? $fragment : null, $sensitiveValues);
        }

        return implode('&', $pairs);
    }

    /**
     * One pair of {@see scrubPairs()}, with the fragment that follows the last
     * one. Its value can be a URL (`next=/reset/abc123`), whose path is
     * scrubbed as that of any other.
     *
     * @param  array<int, string>|(callable(string): (array<int, string>|null))|null  $sensitiveValues
     */
    private function scrubPair(string $pair, ?string $fragment, array|callable|null $sensitiveValues): string
    {
        $scrubbed = $this->scrubQuery($pair).($fragment === null ? '' : '#'.$this->scrubFragment($fragment));
        $valueStart = strcspn($pair, '=') + 1;
        $url = mb_substr($pair, $valueStart, null, '8bit').($fragment === null ? '' : '#'.$fragment);

        if (! $this->isScrubbableUrl($url)) {
            return $scrubbed;
        }

        return mb_substr($scrubbed, 0, $valueStart, '8bit')
            .$this->scrubUrlPath(mb_substr($scrubbed, $valueStart, null, '8bit'), $this->resolveSensitiveValues($url, $sensitiveValues));
    }

    /**
     * Whether a string value should be treated as a URL and scrubbed.
     *
     * Absolute http(s) URLs always qualify. A relative reference qualifies only
     * on a strict shape, because these values are free-form: it must carry a
     * path separator, a query or a fragment, must not contain a character that
     * only turns up in prose, JSON or code, and its query, when it has one,
     * must be a run of `key=value` pairs. That structure is what keeps a JSON payload or a
     * code snippet with a question mark in it out of {@see scrubUrl()}, whose
     * rewrite would otherwise truncate the value at its first `?`. Only a
     * shape that is known to be another one is refused, so a value PCRE gives
     * up on is scrubbed.
     */
    private function isScrubbableUrl(string $value): bool
    {
        if ($value === '') {
            return false;
        }

        if (str_starts_with($value, 'http://') || str_starts_with($value, 'https://')) {
            return true;
        }

        if (preg_match('/[\s"`{}<>\\\\|^]/', $value) === 1) {
            return false;
        }

        if (strpbrk($value, '/?#') === false) {
            return false;
        }

        [$beforeFragment] = explode('#', $value, 2);
        [$path, $query] = array_pad(explode('?', $beforeFragment, 2), 2, null);

        if (preg_match('#^(?:\.{0,2}/)?['.self::URL_PATH_CHARS.']*$#', $path) === 0) {
            return false;
        }

        if ($query === null) {
            return true;
        }

        return $this->isQueryShaped($query) !== false;
    }

    /**
     * The secret-bearing segment values for one URL, whichever of the three
     * forms of $sensitiveValues the caller supplied.
     *
     * A callable that throws is treated as "cannot say" rather than allowed to
     * escape: it is host code reaching for a router mid-capture, and a capture
     * path must never break the application it is watching. The result is
     * query-only scrubbing for that value, which is what a host with no router
     * gets anyway.
     *
     * @param  array<int, string>|(callable(string): (array<int, string>|null))|null  $sensitiveValues
     * @return array<int, string>
     */
    private function resolveSensitiveValues(string $url, array|callable|null $sensitiveValues): array
    {
        if ($sensitiveValues === null) {
            return [];
        }

        if (is_array($sensitiveValues)) {
            return $sensitiveValues;
        }

        try {
            $resolved = $sensitiveValues($url);
        } catch (Throwable $failure) {
            $this->log->warning('Resolving the sensitive path segments of a URL failed, so its path was left unscrubbed.', [
                'error' => $failure->getMessage(),
            ]);

            return [];
        }

        return is_array($resolved) ? $resolved : [];
    }

    private function names(): SensitiveNames
    {
        return $this->names ??= new SensitiveNames($this->sensitiveFragments());
    }

    private function textRedactor(): SecretTextRedactor
    {
        return $this->textRedactor ??= new SecretTextRedactor($this->names());
    }

    /**
     * @return list<string>
     */
    private function sensitiveFragments(): array
    {
        if ($this->fragments !== null) {
            return $this->fragments;
        }

        $extra = $this->config->get('scrubbing.extra_keys', []);

        if (! is_array($extra)) {
            $extra = [];
        }

        $extra = array_map(
            static fn (mixed $fragment): string => mb_strtolower(is_scalar($fragment) ? (string) $fragment : '', encoding: 'UTF-8'),
            $extra
        );

        $extra = array_filter($extra, static fn (string $fragment): bool => $fragment !== '');

        return $this->fragments = array_values(array_unique([...self::DEFAULT_KEYS, ...$extra]));
    }
}
