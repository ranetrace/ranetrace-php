<?php

declare(strict_types=1);

namespace Ranetrace\Php\Errors;

use DateTimeImmutable;
use InvalidArgumentException;
use Ranetrace\Php\Config;
use Ranetrace\Php\Support\DataSanitizer;
use Ranetrace\Php\Support\Diagnostics;
use Ranetrace\Php\Support\EnvironmentName;
use Ranetrace\Php\Support\ItemByteBudget;
use Ranetrace\Php\Support\ProjectRootStripper;
use Ranetrace\Php\Support\Quietly;
use Ranetrace\Php\Support\Scrubber;
use Ranetrace\Php\Support\SecretScrubber;
use Ranetrace\Php\Support\SensitiveNames;
use Ranetrace\Php\Support\StringLimit;
use Ranetrace\Php\Support\TraceText;
use Ranetrace\Php\Support\UserId;
use Ranetrace\Php\Support\UserResolver;
use Ranetrace\Php\Support\Utf8;
use Ranetrace\Php\Support\Uuid;
use ReflectionMethod;
use Throwable;

/**
 * Shapes a throwable into the error item the Ranetrace API accepts.
 *
 * This is the ONE builder: `ranetrace/ranetrace-laravel` shapes its error items
 * here too, handing over what only a framework can answer through
 * {@see ErrorContext} rather than keeping a second copy of the caps. Every cap,
 * every truncation rule and the header allowlist are part of the wire contract:
 * the backend does strict field-set matching, so an item with an extra key, a
 * missing key or a wrong type is refused and counted as failed, never sent
 * again, and a builder that gets it wrong loses every error it builds.
 *
 * What a host is told to answer, it answers through {@see Config}: `environment`,
 * `project_root`, `framework`, `framework_version` and `user_resolver`. What it
 * observes per capture, it answers through {@see ErrorContext}. Nothing here
 * reaches for a superglobal or a framework.
 *
 * The item is 24 keys, all always present. The framework identity is a pair,
 * `framework` and `framework_version`, both nullable. The Laravel-only
 * `laravel_version` key is retired and never sent.
 *
 * The `id` is made here, once, when the error is captured. The API holds it
 * for thirty minutes and counts an error item whose id it has already handled
 * as ignored, so a batch that is sent again after its answer was lost does not
 * count its errors a second time, while the same throwable reported twice is
 * two occurrences. That only works when the id belongs to the capture and not
 * to an attempt: it is part of the item, so it stays the same through a queue
 * job that runs twice, a put-back into the spool and every later send. A
 * previous exception is part of its item and carries no id of its own.
 *
 * `frames` is the trace as structured frames, `previous` the chain of previous
 * exceptions, nearest first. Neither a frame nor the text in `trace` carries
 * the values a function was called with ({@see TraceText}): they are live
 * values, objects holding credentials among them.
 * What a frame does carry is a few scrubbed source lines when it is in the
 * application's own code, so source lines leave the host by default; the
 * `errors.capture_source` switch turns every source line off, the item's
 * `context` included. {@see FrameCap} decides which frames a long trace keeps,
 * {@see SourceReader} reads every line, and {@see ErrorItemShedder} sheds
 * sources and frames first when the item is over the byte budget.
 *
 * `exception_context` is read from the throwable itself, not from
 * {@see ErrorContext}: it is what the throwable's own `context()` method
 * returns, the array Laravel's log reporter merges into a log entry, so it
 * travels with the throwable and needs no adapter code in either SDK.
 *
 * Every string taken from the throwable or the host passes through
 * {@see Utf8::repair()} before it is scrubbed or capped, so an invalid byte
 * becomes U+FFFD inside the cap rather than failing the JSON encode of its item.
 *
 * The absolute path of the project never leaves the host: it says how the
 * server is laid out. A field that is a path is made relative by
 * {@see boundFilePath()}, and every free-form text that can name one (a
 * message, the trace, a source line, the command line, the exception context)
 * passes through {@see ProjectRootStripper}, and so does every class name,
 * the `type` among them, since an anonymous class is named by its file.
 */
final class PayloadBuilder
{
    /**
     * The request methods the backend takes, `method` in
     * `contract/items/errors.json`. Any other refuses the whole error.
     *
     * @var list<string>
     */
    public const array REQUEST_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];

    /**
     * Per-field caps bound the size of a SINGLE error item. The batch as a
     * whole is kept under the API's 5MB request limit by the byte limit each
     * SDK holds a batch to. NOT user-tunable: raising any of these
     * widens per-item size and the 413 risk.
     */
    private const int MAX_MESSAGE_LENGTH = 10_000;

    private const int MAX_TRACE_LENGTH = 5_000;

    /**
     * How many frames of a trace are written as text. A line of it takes more
     * than ten characters, so this many always fill {@see MAX_TRACE_LENGTH}.
     * A recursion that ran out of stack leaves tens of thousands of frames,
     * and a copy of them all can take the memory the report needs.
     */
    private const int MAX_TRACE_TEXT_FRAMES = 500;

    private const int MAX_FILE_PATH_LENGTH = 500;

    private const int MAX_URL_LENGTH = 2_000;

    /**
     * A frame's `class` and `function`, as the backend bounds them.
     */
    private const int MAX_CODE_NAME_LENGTH = 1_000;

    /**
     * The error's `type` and a previous exception's, as the backend bounds
     * them.
     */
    private const int MAX_TYPE_LENGTH = 255;

    /**
     * The counter that ends an anonymous class's own name, after its file and
     * line, wherever that name stands in a longer one. See {@see codeName()}.
     */
    private const string ANONYMOUS_CLASS_COUNTER = '/(@anonymous .*?:\d+)\$[0-9a-f]+/s';

    /**
     * How many previous exceptions the item carries, nearest first.
     */
    private const int MAX_PREVIOUS = 5;

    private const int MAX_HEADER_COUNT = 50;

    private const int MAX_HEADER_VALUE_LENGTH = 500;

    private const int MAX_CONSOLE_ARGV_COUNT = 50;

    private const int MAX_CONSOLE_ARGV_LENGTH = 500;

    /**
     * The command line in `console_command`, as the backend bounds it. Free
     * text, so it is cut with {@see StringLimit::SUFFIX}.
     */
    private const int MAX_CONSOLE_COMMAND_LENGTH = 1_000;

    /**
     * `framework` and `framework_version`, as the backend bounds each. Names,
     * so they are cut to their first characters with no suffix: a suffix
     * would make it a different name.
     */
    private const int MAX_FRAMEWORK_LENGTH = 50;

    /**
     * `php_version`, as the backend bounds it, cut like a name.
     */
    private const int MAX_PHP_VERSION_LENGTH = 20;

    /**
     * Bounds on `exception_context`. The backend allows 100 top-level keys, 5
     * levels of nesting and 16,384 bytes JSON-encoded, and a context past any
     * of them refuses its item. The SDK keeps half of each as headroom: a
     * context is host data that can grow without the host noticing, and
     * trimming it here costs part of one context where crossing the backend's
     * line costs the whole error report.
     *
     * The byte cap equals {@see ItemByteBudget::MAX_ITEM_FIELD_BYTES}, so a
     * context that fits here is never replaced wholesale by that budget.
     * String values are held to the header value cap, so one long value cannot
     * crowd out every key after it.
     */
    private const int MAX_EXCEPTION_CONTEXT_KEYS = 50;

    private const int MAX_EXCEPTION_CONTEXT_DEPTH = 3;

    private const int MAX_EXCEPTION_CONTEXT_STRING_LENGTH = 500;

    private const int MAX_EXCEPTION_CONTEXT_BYTES = 8_192;

    /**
     * Request headers considered safe to capture in plaintext. Every other
     * header is masked, so a header carrying a secret that we did not
     * anticipate is masked by default rather than leaked.
     *
     * `x-forwarded-for` is deliberately NOT listed: it carries the client IP
     * chain (PII), and the SDK's posture is that no IP leaves the host. It is
     * masked like any other non-allowlisted header.
     *
     * @var array<int, string>
     */
    private const array SAFE_HEADERS = [
        'accept',
        'accept-charset',
        'accept-encoding',
        'accept-language',
        'cache-control',
        'connection',
        'content-length',
        'content-type',
        'host',
        'referer',
        'user-agent',
        'x-requested-with',
        'x-forwarded-proto',
        'x-forwarded-host',
    ];

    /**
     * @var list<FrameMapper>
     */
    private readonly array $frameMappers;

    private readonly ProjectRootStripper $projectRoot;

    /**
     * Set per build, so a mapper that fails on every frame writes one
     * diagnostics line per item rather than one per frame.
     */
    private bool $frameMapperFailureLogged = false;

    /**
     * @param  list<FrameMapper>  $frameMappers  Tried in order for every frame and previous throw site; the first non-null answer wins.
     *
     * @throws InvalidArgumentException When an entry is not a {@see FrameMapper}: a wiring mistake the developer can still fix.
     */
    public function __construct(
        private readonly Config $config,
        private readonly Scrubber $scrubber,
        private readonly Diagnostics $log,
        array $frameMappers = [],
    ) {
        foreach ($frameMappers as $mapper) {
            if (! $mapper instanceof FrameMapper) {
                throw new InvalidArgumentException('Every frame mapper must implement '.FrameMapper::class.', got '.get_debug_type($mapper).'.');
            }
        }

        $this->frameMappers = array_values($frameMappers);
        $this->projectRoot = new ProjectRootStripper($config, $log);
    }

    /**
     * Build the 24-key error item.
     *
     * @return array{
     *     id: string,
     *     message: string,
     *     file: string,
     *     line: int,
     *     type: string,
     *     environment: string,
     *     trace: string,
     *     headers: array<string, array<int, string>>|null,
     *     context: string|null,
     *     highlight_line: int|null,
     *     user: array{id: mixed, email: mixed}|null,
     *     timestamp: string,
     *     url: string|null,
     *     method: string|null,
     *     php_version: string,
     *     framework: string|null,
     *     framework_version: string|null,
     *     is_console: bool,
     *     console_command: string|null,
     *     console_arguments: array<int, string>|null,
     *     exception_context: array<array-key, mixed>|null,
     *     frames: list<array<string, mixed>>|null,
     *     frames_omitted: int|null,
     *     previous: list<array<string, mixed>>|null,
     * }
     */
    public function build(Throwable $throwable, ErrorContext $context): array
    {
        $this->frameMapperFailureLogged = false;
        $captureSource = $this->config->get('errors.capture_source') === true;
        $reader = new SourceReader($this->scrubber, $this->log, $this->projectRoot);

        // The item's own throw site is NOT passed through the frame mappers:
        // its `file` and `line` decide grouping, so mapping them is a separate
        // decision. To map it, wrap this location in $this->mapped(...).
        $throwSite = new FrameLocation($throwable->getFile(), $throwable->getLine());
        $file = $throwSite->file;
        $line = $throwSite->line;
        $isConsole = $context->isConsole;
        $script = $isConsole ? $this->resolvedScript($context) : null;
        $arguments = $isConsole ? $this->scrubbedArguments($context, $script) : null;

        // Every location is announced to the reader before any is read, so
        // each file is read once however many frames share it.
        [$frames, $framesOmitted] = $this->draftFrames($throwable->getTrace(), $reader, $captureSource);
        $previous = $this->draftPreviousChain($throwable, $reader, $captureSource);

        if ($captureSource && $file !== '') {
            $reader->want($file, $line);
        }

        [$source, $highlightLine] = $captureSource ? $this->sourceContext($reader, $file, $line) : [null, null];

        // The message and the trace are secret-scrubbed BEFORE truncation, so a
        // secret cannot survive by being split across the length boundary. An
        // exception message can embed key=value secrets (PDO connection
        // strings, "invalid api_key=…"), and the trace names files, and
        // classes and functions the host can declare at runtime.
        return [
            'id' => Uuid::v4(),
            'message' => StringLimit::cutWithSuffix($this->freeText($throwable->getMessage()), self::MAX_MESSAGE_LENGTH),
            'file' => $this->boundFilePath($file),
            'line' => $line,
            'type' => (string) $this->codeName($throwable::class, self::MAX_TYPE_LENGTH),
            'environment' => EnvironmentName::fromConfig($this->config->get('environment'), $this->log),
            'trace' => StringLimit::cutWithSuffix($this->freeText(TraceText::of($throwable, self::MAX_TRACE_TEXT_FRAMES)), self::MAX_TRACE_LENGTH),
            'headers' => $isConsole ? null : $this->headers($context),
            'context' => $source,
            'highlight_line' => $highlightLine,
            'user' => $this->user(),
            'timestamp' => Utf8::repairNullable($context->timestamp) ?? (new DateTimeImmutable)->format('c'),
            'url' => $isConsole ? null : $this->url($context),
            'method' => $isConsole ? null : $this->method($context),
            'php_version' => StringLimit::cut((string) phpversion(), self::MAX_PHP_VERSION_LENGTH),
            'framework' => $this->nameConfig('framework', self::MAX_FRAMEWORK_LENGTH),
            'framework_version' => $this->nameConfig('framework_version', self::MAX_FRAMEWORK_LENGTH),
            'is_console' => $isConsole,
            'console_command' => $isConsole ? $this->consoleCommand($context, $script, $arguments) : null,
            'console_arguments' => $arguments === null ? null : $this->consoleArguments($arguments),
            'exception_context' => $this->exceptionContext($throwable, $context),
            'frames' => $this->resolveFrameSources($frames, $reader),
            'frames_omitted' => $framesOmitted,
            'previous' => $previous === null ? null : array_map(
                fn (array $entry): array => $this->resolvePreviousSources($entry, $reader),
                $previous,
            ),
        ];
    }

    /**
     * The console arguments that can be sent, as strings.
     *
     * @return list<string>
     */
    private static function argumentStrings(ErrorContext $context): array
    {
        return array_map(strval(...), array_values(array_filter($context->consoleArguments ?? [], is_scalar(...))));
    }

    /**
     * Whether $argument can only be an option, `-v`, `--force` or
     * `--name=value`, where any other one that starts with a dash can be a
     * credential as well.
     */
    private static function isPlainOption(string $argument): bool
    {
        return preg_match('/^-(?:[a-z]|-(?:[a-z]++(?:[-_.:][a-z]++)*+|[A-Z]++(?:[-_.:][A-Z]++)*+)(?:=.*+)?+)$/Ds', $argument) === 1;
    }

    /**
     * The kept frames of a trace, as draft frames whose `source` is still the
     * location to read, together with how many middle frames were dropped.
     *
     * Only the keys a frame needs are read from each trace frame. `args` is
     * never touched.
     *
     * @param  array<int, array<string, mixed>>  $trace
     * @return array{0: list<array<string, mixed>>, 1: int}
     */
    private function draftFrames(array $trace, SourceReader $reader, bool $captureSource): array
    {
        $trace = array_values($trace);
        $positions = FrameCap::positions(count($trace), FrameCap::MAX_FRAMES);
        $frames = [];

        foreach ($positions as $position) {
            $raw = $trace[$position];

            $file = isset($raw['file']) && is_string($raw['file']) && $raw['file'] !== '' ? $raw['file'] : null;
            $line = isset($raw['line']) && is_int($raw['line']) ? $raw['line'] : null;
            $location = null;

            if ($file !== null && $line !== null) {
                $location = $this->mapped(new FrameLocation($file, $line));
                $file = $location->file;
                $line = $location->line;
            }

            $isVendor = $file !== null && $this->isVendor($file);
            $wantsSource = $captureSource && ! $isVendor && $location !== null && $line >= 1;

            if ($wantsSource) {
                $reader->want($location->file, $location->line);
            }

            $type = $raw['type'] ?? null;

            $frames[] = [
                'index' => $position,
                'file' => $file === null ? null : $this->boundFilePath($file),
                'line' => $line === null ? null : max(0, $line),
                'class' => $this->codeName($raw['class'] ?? null, self::MAX_CODE_NAME_LENGTH),
                'function' => $this->codeName($raw['function'] ?? null, self::MAX_CODE_NAME_LENGTH),
                'type' => $type === '->' || $type === '::' ? $type : null,
                'is_vendor' => $isVendor,
                'source' => $wantsSource ? $location : null,
            ];
        }

        return [$frames, count($trace) - count($frames)];
    }

    /**
     * The previous exceptions, nearest first, at most {@see MAX_PREVIOUS}, as
     * drafts; null when there are none.
     *
     * A chain that loops back on itself (only reflection can build one) stops
     * at the first exception already seen. Anything failing while the chain is
     * read costs the chain, never the error report.
     *
     * @return list<array<string, mixed>>|null
     */
    private function draftPreviousChain(Throwable $throwable, SourceReader $reader, bool $captureSource): ?array
    {
        $chain = [];
        $seen = [spl_object_id($throwable) => true];

        try {
            $current = $throwable->getPrevious();

            while ($current !== null && count($chain) < self::MAX_PREVIOUS && ! isset($seen[spl_object_id($current)])) {
                $seen[spl_object_id($current)] = true;
                $chain[] = $this->draftPrevious($current, $reader, $captureSource);
                $current = $current->getPrevious();
            }
        } catch (Throwable $failure) {
            $this->log->warning('Ranetrace could not read the previous exception chain', [
                'exception' => $failure->getMessage(),
            ]);

            return null;
        }

        return $chain === [] ? null : $chain;
    }

    /**
     * One previous exception, with its own throw site and its own frames. Its
     * throw site always gets a source, vendor or not, like the item's
     * `context`.
     *
     * @return array<string, mixed>
     */
    private function draftPrevious(Throwable $previous, SourceReader $reader, bool $captureSource): array
    {
        $location = new FrameLocation($previous->getFile(), $previous->getLine());

        if ($location->file !== '') {
            $location = $this->mapped($location);
        }

        $wantsSource = $captureSource && $location->file !== '' && $location->line >= 1;

        if ($wantsSource) {
            $reader->want($location->file, $location->line);
        }

        [$frames, $framesOmitted] = $this->draftFrames($previous->getTrace(), $reader, $captureSource);

        return [
            'type' => (string) $this->codeName($previous::class, self::MAX_TYPE_LENGTH),
            'message' => StringLimit::cutWithSuffix($this->freeText($previous->getMessage()), self::MAX_MESSAGE_LENGTH),
            'file' => $this->boundFilePath($location->file),
            'line' => max(0, $location->line),
            'source' => $wantsSource ? $location : null,
            'frames' => $frames,
            'frames_omitted' => $framesOmitted,
        ];
    }

    /**
     * Swap each draft frame's location for the source object read there.
     *
     * @param  list<array<string, mixed>>  $frames
     * @return list<array<string, mixed>>
     */
    private function resolveFrameSources(array $frames, SourceReader $reader): array
    {
        foreach ($frames as $position => $frame) {
            $frames[$position]['source'] = $this->sourceObject($frame['source'], $reader);
        }

        return $frames;
    }

    /**
     * @param  array<string, mixed>  $entry
     * @return array<string, mixed>
     */
    private function resolvePreviousSources(array $entry, SourceReader $reader): array
    {
        $entry['source'] = $this->sourceObject($entry['source'], $reader);
        $entry['frames'] = $this->resolveFrameSources($entry['frames'], $reader);

        return $entry;
    }

    /**
     * @return array{start_line: int, lines: list<string>}|null
     */
    private function sourceObject(mixed $location, SourceReader $reader): ?array
    {
        if (! $location instanceof FrameLocation) {
            return null;
        }

        return $reader->window($location->file, $location->line)?->sourceObject($location->line);
    }

    /**
     * The location the first frame mapper answers for, or the location itself
     * when none does. A mapper that throws, or answers with no file or a line
     * before 1, is passed over.
     */
    private function mapped(FrameLocation $location): FrameLocation
    {
        foreach ($this->frameMappers as $mapper) {
            try {
                $mapped = $mapper->map($location);
            } catch (Throwable $failure) {
                if (! $this->frameMapperFailureLogged) {
                    $this->frameMapperFailureLogged = true;
                    $this->log->warning('Ranetrace frame mapper failed', [
                        'mapper' => $mapper::class,
                        'exception' => $failure->getMessage(),
                    ]);
                }

                continue;
            }

            if ($mapped !== null && $mapped->file !== '' && $mapped->line >= 1) {
                return $mapped;
            }
        }

        return $location;
    }

    /**
     * Whether an absolute path is under the project's vendor directory,
     * `{project_root}/vendor`, with either separator on either side.
     *
     * The vendor directory is not configurable: Composer's own `vendor-dir`
     * setting is rarely changed, and a host that changes it gets its vendor
     * frames counted as its own, which costs extra source lines, never a
     * report.
     */
    private function isVendor(string $file): bool
    {
        $root = $this->config->get('project_root');
        $root = is_scalar($root) ? str_replace('\\', '/', ProjectRootStripper::withoutTrailingSeparators((string) $root)) : '';

        if ($root === '') {
            return false;
        }

        return str_starts_with(str_replace('\\', '/', $file), $root.'/vendor/');
    }

    /**
     * A class or function name as a frame or an exception's `type` carries it,
     * with the absolute paths PHP embeds in some names made relative to the
     * project root: a closure is named `{closure:/abs/app/file.php:12}` and an
     * anonymous class `class@anonymous`, or `RuntimeException@anonymous` for
     * one that extends it, then a NUL and `/abs/app/file.php:12$0`. The NUL
     * becomes a space, so the name still reads as the class and where it is
     * declared. An ordinary class name has no path and no NUL, and comes out
     * as PHP spells it.
     *
     * The `$0` goes: it counts the anonymous classes the process compiled
     * before this one, so it differs from one process or opcache reset to the
     * next, and the `type` is part of how the backend groups errors.
     */
    private function codeName(mixed $name, int $maxLength): ?string
    {
        if (! is_string($name) || $name === '') {
            return null;
        }

        // Stripped from the raw name, like boundFilePath(), so a root holding
        // invalid bytes still matches the name that shares them.
        $name = $this->projectRoot->strip(str_replace("\0", ' ', $name));
        $name = preg_replace(self::ANONYMOUS_CLASS_COUNTER, '$1', $name) ?? $name;

        return StringLimit::cutWithSuffix(Utf8::repair($name), $maxLength);
    }

    /**
     * What the throwable's own public `context()` method returns, flattened,
     * scrubbed and bounded, or null when it has none to give.
     *
     * The method is host code called from inside the capture path, so a
     * `context()` that throws costs the context and nothing else. URL values
     * are scrubbed with the per-URL resolver the Referer uses, because a
     * context holds URLs from requests other than this one.
     *
     * @return array<array-key, mixed>|null
     */
    private function exceptionContext(Throwable $throwable, ErrorContext $context): ?array
    {
        if (! method_exists($throwable, 'context') || ! (new ReflectionMethod($throwable, 'context'))->isPublic()) {
            return null;
        }

        try {
            $raw = $throwable->context();

            if (! is_array($raw) || $raw === []) {
                return null;
            }

            $scrubbed = $this->scrubber->scrubDeep(
                Utf8::repairDeep($this->projectRoot->stripDeep(DataSanitizer::sanitizeForSerialization($raw, $this->freeText(...)))),
                $context->refererPathValues(...),
            );
        } catch (Throwable $failure) {
            $this->log->warning('Ranetrace could not read the exception context', [
                'exception' => $failure->getMessage(),
            ]);

            return null;
        }

        if (! is_array($scrubbed) || $scrubbed === []) {
            return null;
        }

        return $this->fitExceptionContext($this->boundExceptionContextLevel(
            array_slice($scrubbed, 0, self::MAX_EXCEPTION_CONTEXT_KEYS, true),
            1,
        ));
    }

    /**
     * Cut every array nested past the depth cap down to the depth marker, and
     * every string value down to the string cap. `$level` is the nesting level
     * of `$values` itself, counted the way the backend does: a flat array is
     * level 1.
     *
     * @param  array<array-key, mixed>  $values
     * @return array<array-key, mixed>
     */
    private function boundExceptionContextLevel(array $values, int $level): array
    {
        foreach ($values as $key => $value) {
            if (is_array($value)) {
                $values[$key] = $level >= self::MAX_EXCEPTION_CONTEXT_DEPTH
                    ? DataSanitizer::MAX_DEPTH_MARKER
                    : $this->boundExceptionContextLevel($value, $level + 1);

                continue;
            }

            if (is_string($value)) {
                $values[$key] = StringLimit::cutWithSuffix($value, self::MAX_EXCEPTION_CONTEXT_STRING_LENGTH);
            }
        }

        return $values;
    }

    /**
     * Drop trailing top-level keys until the context fits the byte cap, null
     * when not even its first key does.
     *
     * A context JSON cannot encode at all is null too: sent as it is, it would
     * fail to encode the whole batch. Nothing known gets this far, since
     * {@see exceptionContext()} repairs invalid UTF-8 and
     * {@see DataSanitizer::sanitizeForSerialization()} spells INF and NAN as
     * strings, so this is a backstop for whatever else JSON may refuse.
     *
     * @param  array<array-key, mixed>  $bounded
     * @return array<array-key, mixed>|null
     */
    private function fitExceptionContext(array $bounded): ?array
    {
        while ($bounded !== []) {
            $encoded = json_encode($bounded);

            if ($encoded === false) {
                return null;
            }

            if (mb_strlen($encoded, '8bit') <= self::MAX_EXCEPTION_CONTEXT_BYTES) {
                return $bounded;
            }

            array_pop($bounded);
        }

        return null;
    }

    /**
     * The item's `context` and `highlight_line`: the failing line plus five
     * lines either side as one string, and the 1-indexed position of the
     * failing line within it. Both null when the file cannot be read or does
     * not have the line, where lines from elsewhere in the file would be shown
     * as the place it failed.
     *
     * @return array{0: string|null, 1: int|null}
     */
    private function sourceContext(SourceReader $reader, string $file, int $line): array
    {
        if ($file === '') {
            return [null, null];
        }

        $window = $reader->window($file, $line);

        return $window?->sourceObject($line) === null ? [null, null] : [$window->context, $window->highlightLine($line)];
    }

    /**
     * Ship a path relative to the project root rather than the absolute server
     * path, which would leak the deployment layout. A path outside the project
     * root (a PHP built-in, an eval'd file) is kept absolute but LEFT-truncated:
     * when a path is too long it is the tail, not the head, that says which file
     * this is.
     *
     * The root is stripped only at a directory boundary, so a root of `/app`
     * leaves `/application/x.php` alone, and a trailing separator on the root
     * makes no difference. Nor does it matter whether either side is written
     * with `/` or `\`: PHP names a file on Windows with the second, and a root
     * is often configured with the first. A path equal to the root names no
     * file inside it and is kept as it is.
     */
    private function boundFilePath(string $file): string
    {
        if ($file === '') {
            return $file;
        }

        // Compared byte for byte against the raw path, so the root is read
        // unrepaired: a repaired copy would no longer prefix a raw path that
        // shares its invalid bytes. The root is cut off and the separators
        // trimmed byte for byte too, since a multibyte cut or trim that
        // changes a string writes each such byte as `?` before the repair
        // can make it U+FFFD.
        $root = $this->config->get('project_root');
        $root = is_scalar($root) ? (string) $root : '';

        if ($root !== '') {
            $root = ProjectRootStripper::withoutTrailingSeparators($root);

            if (str_starts_with(str_replace('\\', '/', $file), str_replace('\\', '/', $root).'/')) {
                $relative = mb_substr($file, mb_strlen($root, '8bit'), null, '8bit');
                $file = preg_replace('#^[/\\\\]++#', '', $relative) ?? $relative;
            }
        }

        $file = Utf8::repair($file);

        if (mb_strlen($file, encoding: 'UTF-8') > self::MAX_FILE_PATH_LENGTH) {
            $file = mb_substr($file, -self::MAX_FILE_PATH_LENGTH, encoding: 'UTF-8');
        }

        return $file;
    }

    /**
     * The request headers, as `header-name => [values]`, masked and bounded.
     *
     * Null when the host observed none: `json_encode([])` is `[]`, a JSON array,
     * and the field is typed as an object on the wire, so an empty result must
     * travel as the null the contract already allows.
     *
     * @return array<string, array<int, string>>|null
     */
    private function headers(ErrorContext $context): ?array
    {
        $headers = $context->headers;

        if ($headers === null || $headers === []) {
            return null;
        }

        $bounded = [];

        foreach (array_slice($headers, 0, self::MAX_HEADER_COUNT, true) as $name => $values) {
            $name = is_string($name) ? Utf8::repair($name) : $name;

            if (! in_array($name, self::SAFE_HEADERS, true)) {
                $bounded[$name] = ['***'];

                continue;
            }

            // A header bag can hold a null value, so every value is cast the
            // way `(string) $value` always did rather than type-hinted away.
            $bounded[$name] = array_map(
                fn (mixed $value): string => $this->boundHeaderValue($name, is_scalar($value) ? Utf8::repair((string) $value) : '', $context),
                is_array($values) ? array_values($values) : [$values],
            );
        }

        return $bounded;
    }

    /**
     * Scrub the Referer (it can carry reset tokens and signed-URL signatures in
     * its query string AND in its path) and truncate to the per-value cap.
     */
    private function boundHeaderValue(string $name, string $value, ErrorContext $context): string
    {
        if ($name === 'referer') {
            $value = (string) $this->scrubber->scrubUrlPath(
                $this->scrubber->scrubUrl($value),
                $context->refererPathValues($value),
            );
        }

        return StringLimit::cutWithSuffix($value, self::MAX_HEADER_VALUE_LENGTH);
    }

    /**
     * The URL of the request being handled, with sensitive query parameters
     * redacted and, where the host could name them, its secret-bearing path
     * segments too.
     */
    private function url(ErrorContext $context): ?string
    {
        if ($context->url === null || $context->url === '') {
            return null;
        }

        return StringLimit::cutWithSuffix(
            (string) $this->scrubber->scrubUrlPath(
                $this->scrubber->scrubUrl(Utf8::repair($context->url)),
                $context->sensitivePathValues,
            ),
            self::MAX_URL_LENGTH,
        );
    }

    /**
     * The request method in capitals, or null when there is none or the backend
     * would refuse it: a WebDAV or cache purge request keeps its error and
     * loses only the name of its method.
     */
    private function method(ErrorContext $context): ?string
    {
        $method = mb_strtoupper(Utf8::repair($context->method ?? ''), encoding: 'UTF-8');

        return in_array($method, self::REQUEST_METHODS, true) ? $method : null;
    }

    /**
     * The command line the process was started with, scrubbed, then cut to
     * {@see MAX_CONSOLE_COMMAND_LENGTH}.
     *
     * It is put together from the scrubbed arguments, so it shows no value the
     * argument list hides: once the words are joined, nothing tells where the
     * value of an option ends. The joined line is scrubbed once more for a
     * secret written over several arguments, such as `token`, `=` and `x`.
     *
     * A host can state a command line that is not its arguments joined. That
     * one is scrubbed as text, with a script path it starts with replaced by
     * the path it resolves to: see {@see resolvedScript()}.
     *
     * @param  array{typed: string, resolved: string}|null  $script
     * @param  list<string>|null  $arguments
     */
    private function consoleCommand(ErrorContext $context, ?array $script, ?array $arguments): ?string
    {
        $command = $context->consoleCommand;

        if ($command === null) {
            return null;
        }

        if ($arguments !== null && $command === implode(' ', self::argumentStrings($context))) {
            return StringLimit::cutWithSuffix($this->scrubber->scrubString(implode(' ', $arguments)), self::MAX_CONSOLE_COMMAND_LENGTH);
        }

        if ($script !== null && ($command === $script['typed'] || str_starts_with($command, $script['typed'].' '))) {
            $command = $script['resolved'].mb_substr($command, mb_strlen($script['typed'], '8bit'), null, '8bit');
        }

        return StringLimit::cutWithSuffix($this->freeText($command), self::MAX_CONSOLE_COMMAND_LENGTH);
    }

    /**
     * The scrubbed arguments, count- and length-bounded.
     *
     * @param  list<string>  $arguments
     * @return list<string>
     */
    private function consoleArguments(array $arguments): array
    {
        return array_map(
            static fn (string $argument): string => StringLimit::cutWithSuffix($argument, self::MAX_CONSOLE_ARGV_LENGTH),
            array_slice($arguments, 0, self::MAX_CONSOLE_ARGV_COUNT),
        );
    }

    /**
     * The arguments the process was started with, scrubbed but not cut, with
     * the script path, the first one, resolved: see {@see resolvedScript()}.
     * Null when the host stated none.
     *
     * The value of an option is scrubbed under the option's name, both as
     * `--password=x` and as the argument after `--password`, whole either way:
     * an argument that was quoted can hold spaces. The argument after an
     * option is taken for its value unless it starts with a dash, so a flag
     * with a sensitive name and no value, such as `--show-password`, takes the
     * argument after it along. A one-letter option names nothing, so the value
     * of `-p` is sent.
     *
     * A header typed without quotes is several arguments, `Authorization:`,
     * `Bearer` and the token, and so is such a value of an option,
     * `--authorization=Bearer` and the token: see {@see scrubbedHeaderPart()}.
     * Such a part that starts with a dash or is a header itself is also read
     * as any other argument, so that it does not hide what the next one is.
     *
     * Every argument takes at least its separator on the command line, so none
     * past {@see MAX_CONSOLE_COMMAND_LENGTH} can reach either field.
     *
     * @param  array{typed: string, resolved: string}|null  $script
     * @return list<string>|null
     */
    private function scrubbedArguments(ErrorContext $context, ?array $script): ?array
    {
        if ($context->consoleArguments === null) {
            return null;
        }

        $arguments = array_slice(self::argumentStrings($context), 0, self::MAX_CONSOLE_COMMAND_LENGTH);

        if ($script !== null) {
            $arguments[0] = $script['resolved'];
        }

        $scrubbed = [];
        $option = null;
        $headerPart = null;

        foreach ($arguments as $argument) {
            $argument = Utf8::repair($this->projectRoot->strip($argument));
            $isOptionValue = $option !== null && ! str_starts_with($argument, '-') && $this->isSensitiveName($option);
            $header = $isOptionValue ? null : $this->scrubbedHeader($argument);
            $part = $headerPart === null || self::isPlainOption($argument) ? null : $this->scrubbedHeaderPart($argument, $headerPart);
            $headerPart = $header[1] ?? $part[1] ?? null;

            if ($header !== null || ($part !== null && ! str_starts_with($argument, '-'))) {
                $scrubbed[] = $part[0] ?? $header[0];
                $option = null;

                continue;
            }

            if (preg_match('/^(--?([^-=\s][^=\s]*)[=\s]*)(.*)$/su', $argument, $parts) === 1) {
                [, $prefix, $name, $value] = $parts;

                $option = $value === '' ? $name : null;

                if ($value !== '') {
                    [$value, $headerPart] = $this->scrubbedOptionValue($name, $value);
                    $argument = $prefix.$value;
                }
            } elseif ($option !== null) {
                if (! str_starts_with($argument, '-')) {
                    [$argument, $headerPart] = $this->scrubbedOptionValue($option, $argument);
                }

                $option = null;
            }

            $scrubbed[] = $part[0] ?? $this->scrubber->scrubString($argument);
        }

        return $scrubbed;
    }

    /**
     * An argument that ends in a sensitive header, or in one and the first
     * word of its value, as it may leave, with what the argument after it is
     * to {@see scrubbedHeaderPart()}. Null for any other argument.
     *
     * @return array{0: string, 1: string}|null
     */
    private function scrubbedHeader(string $argument): ?array
    {
        if (preg_match('/(?<![\w.\-])([\w.\-]++)["\']?\s*+(?::|=(?=\s*+["\']?[a-z]))(\s*+["\']?([a-z][\w.\-]*+)?+\s*+)$/iD', $argument, $header) !== 1
            || ! $this->isSensitiveName($header[1])) {
            return null;
        }

        $isAuthorization = mb_stripos($header[1], 'authorization', encoding: 'UTF-8') !== false;
        $word = $header[3] ?? '';
        $isScheme = preg_match('/^(?:bearer|basic|digest)$/iD', $word) === 1;

        if ($word !== '' && ! $isScheme && ! $isAuthorization) {
            return null;
        }

        $name = mb_substr($argument, 0, mb_strlen($argument, '8bit') - mb_strlen($header[2], '8bit'), '8bit');

        return [
            $this->scrubber->scrubString($name).($word === '' || $isScheme ? $header[2] : SecretScrubber::REDACTION),
            $word === '' ? ($isAuthorization ? 'authorization' : 'value') : 'credential',
        ];
    }

    /**
     * An argument that follows a sensitive header, as it may leave, and what
     * the argument after it is, or null when it is no part of the header.
     * $expected says what it is:
     *
     * - `value` or `authorization`, the first argument after the header. A
     *   `Bearer`, `Basic` or `Digest` stays and has its credential next. Any
     *   other word is redacted, and after `Authorization:` so is the argument
     *   behind it, since the word can be a scheme with another name.
     * - `credential`, the argument after a scheme.
     * - `parameters`, those after the first `name=value` of a credential, up
     *   to an argument that is no such pair.
     *
     * @return array{0: string, 1: string|null}|null
     */
    private function scrubbedHeaderPart(string $argument, string $expected): ?array
    {
        $isParameter = preg_match('/^[\w\-]++=/', $argument) === 1;

        if ($expected === 'parameters' && ! $isParameter) {
            return null;
        }

        $readsValue = $expected === 'value' || $expected === 'authorization';

        if ($readsValue && preg_match('/^["\']?(?:bearer|basic|digest)(?<credential>\s++\S)?+/i', $argument, $scheme) === 1
            && (isset($scheme['credential']) || $scheme[0] === mb_rtrim($argument, encoding: 'UTF-8'))) {
            return isset($scheme['credential'])
                ? [mb_substr($scheme[0], 0, -1, '8bit').SecretScrubber::REDACTION, null]
                : [$argument, 'credential'];
        }

        return [SecretScrubber::REDACTION, match (true) {
            $isParameter => 'parameters',
            $expected === 'authorization' && preg_match('/^["\']?[a-z][\w.\-]*+$/iD', $argument) === 1 => 'credential',
            default => null,
        }];
    }

    /**
     * The value of an option as it may leave, and what the argument after it
     * is, as {@see scrubbedHeaderPart()} reads it. A sensitive option whose
     * value is only a scheme, or a header up to its scheme, has the credential
     * next.
     *
     * @return array{0: string, 1: string|null}
     */
    private function scrubbedOptionValue(string $name, string $value): array
    {
        if ($this->isSensitiveName($name)) {
            if (preg_match('/^["\']?(?:bearer|basic|digest)\s*+$/iD', $value) === 1) {
                return [$value, 'credential'];
            }

            if (preg_match('/[:=]\s*+["\']?(?:bearer|basic|digest)\s*+$/iD', $value) === 1) {
                return [SecretScrubber::REDACTION, 'credential'];
            }

            if (mb_stripos($name, 'authorization', encoding: 'UTF-8') !== false && preg_match('/^["\']?[a-z][\w.\-]*+$/iD', $value) === 1) {
                return [SecretScrubber::REDACTION, 'credential'];
            }
        }

        return [$this->scrubbedUnder($name, $value), null];
    }

    private function isSensitiveName(string $name): bool
    {
        return $this->scrubbedUnder($name, 'x') === SecretScrubber::REDACTION;
    }

    /**
     * A value as it may leave under the name it belongs to. A number arrives
     * as text here, and is handed over as the number that `--max-tokens 4096`
     * means, for a count of tokens is told by that from a secret.
     */
    private function scrubbedUnder(string $name, string $value): string
    {
        $isCount = preg_match('/^'.SensitiveNames::COUNT.'$/D', $value) === 1;
        $scrubbed = $this->scrubber->scrubDeep([$name => $isCount ? (int) $value : $value]);

        return is_array($scrubbed) && is_string($scrubbed[$name] ?? null) ? $scrubbed[$name] : $value;
    }

    /**
     * The script path, the first console argument, as typed and as it
     * resolves, or null when resolving it changes nothing.
     *
     * PHP names the files it loads by their real path, so `project_root` and
     * every frame name a deployment's release directory. The script path is
     * the exception: it is the path as the cron entry or the shell typed it, so
     * on a deployment reached through a symlink (`/home/forge/site/current`
     * pointing at `releases/123`) it is not under the root and would keep the
     * server's layout through the root strip. Resolving it first lets the strip
     * find it. This lives here rather than in `ErrorContext::fromServer()`
     * because a framework SDK builds its own context with `provided()`.
     *
     * Only an absolute path is resolved: a relative one would be resolved
     * against the working directory, which may have changed since the process
     * started. `realpath()` warns under `open_basedir`, so it runs quietly.
     *
     * @return array{typed: string, resolved: string}|null
     */
    private function resolvedScript(ErrorContext $context): ?array
    {
        $arguments = $context->consoleArguments;
        $typed = $arguments === null || $arguments === [] ? null : $arguments[array_key_first($arguments)];

        if (! is_string($typed) || preg_match('#^(?:/|[A-Za-z]:[/\\\\])#', $typed) !== 1) {
            return null;
        }

        $resolved = Quietly::call(static fn (): string|false => realpath($typed));

        if (! is_string($resolved) || $resolved === $typed) {
            return null;
        }

        return ['typed' => $typed, 'resolved' => $resolved];
    }

    /**
     * The current user, as the host's resolver reports them.
     *
     * The email is PII, so it only travels when `errors.capture_user_email` is
     * on; the key is always present because the field set is strict. A
     * resolver that throws costs the error its user, never the report: see
     * {@see UserResolver}.
     *
     * The backend takes the id only as an int or a string of at most 255
     * characters and the email only as a string of at most 255 characters, and
     * an item of any other shape is refused whole, so a resolver that
     * reports anything else sends no user, or no email, instead.
     *
     * @return array{id: int|string, email: ?string}|null
     */
    private function user(): ?array
    {
        $resolved = UserResolver::resolve($this->config, $this->log);

        if (! is_array($resolved)) {
            return null;
        }

        $id = UserId::accepted($resolved['id'] ?? null);

        if ($id === null) {
            return null;
        }

        $email = $resolved['email'] ?? null;
        $email = is_string($email) ? Utf8::repair($email) : $email;

        return [
            'id' => $id,
            'email' => $this->config->get('errors.capture_user_email') === true
                && is_string($email)
                && mb_strlen($email, encoding: 'UTF-8') <= UserId::MAX_LENGTH
                    ? $email
                    : null,
        ];
    }

    /**
     * A free-form text from the throwable or the host as it may leave: the
     * arguments taken out of a trace PHP wrote into it, the project root taken
     * off the paths in it, made valid UTF-8, then secret-scrubbed. The root
     * goes before the repair, so a root holding invalid bytes still matches
     * the text that shares them, and before the scrub, so nothing the scrubber
     * puts in can come between the root and the path under it.
     */
    private function freeText(string $text): string
    {
        return $this->scrubber->scrubString(Utf8::repair($this->projectRoot->strip(TraceText::withoutArguments($text))));
    }

    private function nameConfig(string $dotKey, int $maxLength): ?string
    {
        $value = $this->config->get($dotKey);

        return is_scalar($value) && (string) $value !== '' ? StringLimit::cut(Utf8::repair((string) $value), $maxLength) : null;
    }
}
