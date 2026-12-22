<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use Ranetrace\Php\Errors\ErrorItemShedder;

/**
 * Holds one captured item to the per-item JSON byte budget, on its way to the
 * buffer.
 *
 * Both SDKs hold their items to the budget through this class,
 * `ranetrace/ranetrace-laravel` from `BaseRanetraceJob`.
 *
 * Why the budget exists at all: each SDK holds a batch to a byte limit, but
 * never to less than one item, because a single item cannot be split. So one
 * item above the budget is sent anyway, draws a 413, and takes the whole batch
 * with it plus a fifteen-minute pause of that type. Each capture path already
 * caps its own free-form fields, but a missing rule on any one of them should
 * not be able to poison a batch of up to a thousand items, so the budget is
 * enforced here as well.
 *
 * This SDK has no base job, and the four capture paths (errors, events, logs,
 * JavaScript relay) each hand their finished item to the buffer themselves, so
 * there is no single call site to hook. The policy therefore lives in this one
 * class and is applied at each of the four buffer handoffs, immediately before
 * `addItem()`. The buffer implementations stay generic on purpose: they are a
 * FIFO spool a host may swap out, and burying wire policy in one of them would
 * lose the policy with it.
 *
 * The handoff is also the right moment because values arriving here have
 * already been scrubbed, so cutting a string cannot expose a secret past a
 * redaction.
 */
final class ItemByteBudget
{
    /**
     * Per-item budget, JSON-encoded. Mirrors `client_item_policy.max_item_bytes`
     * in `contract/envelope.json`, which the contract suite asserts.
     */
    public const int MAX_ITEM_BYTES = 71_680; // 70 KB

    /**
     * Per-field budget, applied only to an item that is already over
     * {@see MAX_ITEM_BYTES}. Free-form strings are where the bulk always is, so
     * shrinking them keeps the item's structure, and its identifying fields,
     * intact.
     */
    public const int MAX_ITEM_FIELD_BYTES = 8_192; // 8 KB

    private const string FIELD_TRUNCATION_REASON = 'Field exceeded the per-item budget and was removed';

    /**
     * The error item's structured frame fields. The backend refuses a
     * `_truncated` marker inside them, so they are shed by
     * {@see ErrorItemShedder} and never handed to the generic per-field cut.
     *
     * @var list<string>
     */
    private const array ERROR_FRAME_FIELDS = ['frames', 'previous'];

    /**
     * The error item's throw-site source: the lines around the line that
     * threw, each ending in a newline but perhaps the last, as one string
     * that {@see ERROR_THROW_SITE_LINE_FIELD} points into. It holds the line
     * that threw, the one a reader looks at first, so a frame's source goes
     * before it: {@see shrunkError()} keeps it whole while shedding from the
     * frames can pay for it, and otherwise cuts it to the lines around that
     * line.
     */
    private const string ERROR_THROW_SITE_FIELD = 'context';

    /**
     * The 1-based position of the line that threw within
     * {@see ERROR_THROW_SITE_FIELD}.
     */
    private const string ERROR_THROW_SITE_LINE_FIELD = 'highlight_line';

    public function __construct(private readonly Diagnostics $log) {}

    /**
     * Return the item as it should be buffered, or null when it must not be
     * buffered at all.
     *
     * Within budget the item is returned untouched, byte for byte. Over budget,
     * an error item is first shrunk by {@see shrunkError()}, which keeps as
     * much of the error as fits, and is returned when that makes it fit; its
     * strings, `frames` and `previous` are exempt from the cut below.
     * {@see shrunkError()} has cut every string it should, and a string cut
     * short of the field budget at a character boundary is over it with its
     * suffix, so a second cut would keep part of that suffix. Then oversize
     * strings of the other item types are cut to the per-field budget, and
     * every array field is held to it by {@see withinFieldBudget()}.
     *
     * An item still over budget after both is dropped outright, and is NOT
     * replaced with a marker payload: a marker payload has none of the
     * type's required fields, so every endpoint would refuse it anyway, out
     * of the SDK's sight. Dropping it here loses the same one item, and the
     * internal log keeps that loss visible. The nested `_truncated` marker
     * inside a free-shape field is a different thing and stays allowed;
     * `contract/envelope.json` records both rules.
     *
     * An item JSON cannot encode is over every budget, never zero bytes, so it
     * takes the same path, past the within-budget return and the return of a
     * shrunk error item that fits: {@see withinFieldBudget()} takes out what
     * cannot be encoded, and an item that still cannot be encoded after that
     * is dropped. Kept, it would fail the encode of the buffer it is written
     * to or of the batch it is sent in.
     *
     * @param  string  $type  Buffer type, for the diagnostics entry.
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>|null Null when the item is irreducibly over budget.
     */
    public function cap(string $type, array $payload): ?array
    {
        $bytes = PayloadSizer::encodedBytes($payload);

        if ($bytes !== null && $bytes <= self::MAX_ITEM_BYTES) {
            return $payload;
        }

        $encodable = $bytes !== null;
        $isError = $type === 'errors';

        if ($isError) {
            $payload = self::shrunkError($payload);

            if ($encodable && self::fits($payload)) {
                $this->log->warning('Captured item exceeded the per-item byte budget and was shrunk', [
                    'type' => $type,
                    'max_bytes' => self::MAX_ITEM_BYTES,
                ]);

                return $payload;
            }
        }

        foreach ($payload as $key => $value) {
            if ($isError && (is_string($value) || in_array($key, self::ERROR_FRAME_FIELDS, true))) {
                continue;
            }

            if (is_string($value)) {
                $payload[$key] = self::cutString($value);

                continue;
            }

            if (is_array($value)) {
                $payload[$key] = self::withinFieldBudget($type, $key, $value);
            }
        }

        $bytes = PayloadSizer::encodedBytes($payload);

        if ($bytes === null) {
            $this->log->warning('Captured item could not be encoded as JSON and was dropped', ['type' => $type]);

            return null;
        }

        if ($bytes > self::MAX_ITEM_BYTES) {
            $this->log->warning('Captured item exceeded the per-item byte budget and was dropped', [
                'type' => $type,
                'max_bytes' => self::MAX_ITEM_BYTES,
            ]);

            return null;
        }

        if (! $encodable) {
            $this->log->warning('Captured item could not be encoded as JSON and a field was removed', ['type' => $type]);

            return $payload;
        }

        $this->log->warning('Captured item exceeded the per-item byte budget and was shrunk', [
            'type' => $type,
            'max_bytes' => self::MAX_ITEM_BYTES,
        ]);

        return $payload;
    }

    /**
     * An array field held to {@see MAX_ITEM_FIELD_BYTES}, in a way the field's
     * own shape allows.
     *
     * A free-shape field (log context and extra, event properties, the context
     * of a JavaScript error or an exception) is replaced wholesale by the
     * `_truncated` marker of {@see PayloadSizer::capBytes()}. A field whose
     * keys or entries the contract holds to a shape never is: the backend
     * would refuse the marker there, and the whole item with it. Such a field
     * loses entries instead, or becomes null where it means something only as
     * a whole. A field that `contract/items` gives a shape needs a line here.
     *
     * @param  array<array-key, mixed>  $value
     * @return array<array-key, mixed>|null
     */
    private static function withinFieldBudget(string $type, string $field, array $value): ?array
    {
        return match ("{$type}.{$field}") {
            'javascript_errors.breadcrumbs' => self::newestBreadcrumbsThatFit($value),
            'errors.headers' => self::entriesThatFit($value) ?: null,
            'errors.console_arguments', 'page_visits.human_probability_reasons' => self::firstEntriesThatFit($value),
            'errors.user', 'events.user', 'javascript_errors.browser_info' => self::fitsField($value) ? $value : null,
            default => PayloadSizer::capBytes($value, self::MAX_ITEM_FIELD_BYTES, self::FIELD_TRUNCATION_REASON),
        };
    }

    /**
     * The breadcrumbs that fit the field budget. The oldest ones first lose
     * their `data`, the one free-shape part of a breadcrumb, to the marker,
     * and when that is not enough they go themselves: the breadcrumbs nearest
     * the error say the most about it.
     *
     * @param  array<array-key, mixed>  $breadcrumbs
     * @return list<mixed>
     */
    private static function newestBreadcrumbsThatFit(array $breadcrumbs): array
    {
        $breadcrumbs = array_values($breadcrumbs);
        $sizes = [];

        foreach ($breadcrumbs as $index => $breadcrumb) {
            $sizes[$index] = PayloadSizer::encodedBytes($breadcrumb);

            if ($sizes[$index] === null && is_array($breadcrumb) && is_array($breadcrumb['data'] ?? null)) {
                $breadcrumbs[$index]['data'] = PayloadSizer::capBytes($breadcrumb['data'], self::MAX_ITEM_FIELD_BYTES, self::FIELD_TRUNCATION_REASON);
                $sizes[$index] = PayloadSizer::encodedBytes($breadcrumbs[$index]);
            }

            if ($sizes[$index] === null) {
                unset($breadcrumbs[$index], $sizes[$index]);
            }
        }

        foreach ($breadcrumbs as $index => $breadcrumb) {
            if (self::listBytes($sizes) <= self::MAX_ITEM_FIELD_BYTES) {
                break;
            }

            if (! is_array($breadcrumb) || ! is_array($breadcrumb['data'] ?? null)) {
                continue;
            }

            $breadcrumb['data'] = ['_truncated' => self::FIELD_TRUNCATION_REASON];
            $bytes = PayloadSizer::encodedBytes($breadcrumb);

            if ($bytes !== null && $bytes < $sizes[$index]) {
                $breadcrumbs[$index] = $breadcrumb;
                $sizes[$index] = $bytes;
            }
        }

        foreach (array_keys($breadcrumbs) as $index) {
            if (self::listBytes($sizes) <= self::MAX_ITEM_FIELD_BYTES) {
                break;
            }

            unset($breadcrumbs[$index], $sizes[$index]);
        }

        return array_values($breadcrumbs);
    }

    /**
     * What a JSON list takes whose entries take these sizes.
     *
     * @param  array<int, int>  $sizes
     */
    private static function listBytes(array $sizes): int
    {
        return 2 + array_sum($sizes) + max(0, count($sizes) - 1);
    }

    /**
     * The entries that fit the field budget together, in their order. One that
     * does not fit is passed over, so it costs none of those after it.
     *
     * @param  array<array-key, mixed>  $entries
     * @return array<array-key, mixed>
     */
    private static function entriesThatFit(array $entries): array
    {
        $kept = [];

        foreach ($entries as $key => $entry) {
            if (self::fitsField($kept + [$key => $entry])) {
                $kept[$key] = $entry;
            }
        }

        return $kept;
    }

    /**
     * The first entries of a list that fit the field budget together. It ends
     * at the first that does not, because a gap in a list does not show.
     *
     * @param  array<array-key, mixed>  $entries
     * @return list<mixed>
     */
    private static function firstEntriesThatFit(array $entries): array
    {
        $kept = [];

        foreach ($entries as $entry) {
            if (! self::fitsField([...$kept, $entry])) {
                break;
            }

            $kept[] = $entry;
        }

        return $kept;
    }

    /**
     * Whether the value encodes as JSON and is within {@see MAX_ITEM_FIELD_BYTES}.
     *
     * @param  array<array-key, mixed>  $value
     */
    private static function fitsField(array $value): bool
    {
        $bytes = PayloadSizer::encodedBytes($value);

        return $bytes !== null && $bytes <= self::MAX_ITEM_FIELD_BYTES;
    }

    /**
     * An over-budget error item after the steps that keep as much of it as
     * fits, tried in this order and stopped at the first that fits:
     *
     * 1. Its long text is cut: every top-level string over the per-field
     *    budget, the throw-site source apart. That is the message, and a
     *    trace made mostly of multibyte characters. The end of a long message
     *    is cheaper to lose than a frame.
     * 2. Frame sources, frames and previous exceptions are shed through
     *    {@see ErrorItemShedder}, with the throw-site source whole.
     * 3. When that does not fit, the throw-site source is itself what is too
     *    large, and no shedding pays for it: eleven lines of 2,000 characters
     *    outside ASCII encode to about 130 KB. The shedding is undone, the
     *    throw-site source is cut to the whole lines around the line that
     *    threw that fit the per-field budget ({@see withThrowSiteCut()}), and
     *    only what then still has to go is shed.
     *
     * What comes back from the last step may still be over budget, because of
     * the item's array fields: the caller's generic cut handles those.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private static function shrunkError(array $payload): array
    {
        foreach ($payload as $key => $value) {
            if (is_string($value) && $key !== self::ERROR_THROW_SITE_FIELD) {
                $payload[$key] = self::cutString($value);
            }
        }

        if (self::fits($payload)) {
            return $payload;
        }

        $shed = ErrorItemShedder::shed($payload, self::MAX_ITEM_BYTES);
        $throwSite = $payload[self::ERROR_THROW_SITE_FIELD] ?? null;

        if (self::fits($shed) || ! is_string($throwSite) || mb_strlen($throwSite, '8bit') <= self::MAX_ITEM_FIELD_BYTES) {
            return $shed;
        }

        $payload = self::withThrowSiteCut($payload, $throwSite);

        return self::fits($payload) ? $payload : ErrorItemShedder::shed($payload, self::MAX_ITEM_BYTES);
    }

    /**
     * The error item with its throw-site source cut to the field budget.
     *
     * The backend splits the source into lines, shows the one the highlight
     * names as the line that threw, and numbers the first line
     * `line - highlight_line + 1`. A highlight outside the lines shows no
     * source at all. So the cut keeps whole lines around the line that threw:
     * one before and one after in turn while both sides have lines, each side
     * stopping at its first line that does not fit. The highlight moves up by
     * the lines dropped above it. The window takes no truncation suffix,
     * which would be shown as a line of source.
     *
     * The line that threw alone over the field budget is kept alone, cut,
     * with a highlight of 1. A highlight that is not the position of one of
     * the lines leaves no line to keep around: the source is cut from its end
     * and the highlight left as it is.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private static function withThrowSiteCut(array $payload, string $throwSite): array
    {
        $lines = self::linesOf($throwSite);
        $highlightLine = $payload[self::ERROR_THROW_SITE_LINE_FIELD] ?? null;

        if (! is_int($highlightLine) || $highlightLine < 1 || $highlightLine > count($lines)) {
            $payload[self::ERROR_THROW_SITE_FIELD] = self::cutString($throwSite);

            return $payload;
        }

        $first = $last = $highlightLine - 1;
        $bytes = mb_strlen($lines[$first], '8bit');

        if ($bytes > self::MAX_ITEM_FIELD_BYTES) {
            $payload[self::ERROR_THROW_SITE_FIELD] = self::cutString($lines[$first]);
            $payload[self::ERROR_THROW_SITE_LINE_FIELD] = 1;

            return $payload;
        }

        $growsBefore = $first > 0;
        $growsAfter = $last < count($lines) - 1;
        $beforesTurn = true;

        while ($growsBefore || $growsAfter) {
            if ($growsBefore && ($beforesTurn || ! $growsAfter)) {
                $lineBytes = mb_strlen($lines[$first - 1], '8bit');
                $growsBefore = $bytes + $lineBytes <= self::MAX_ITEM_FIELD_BYTES;

                if ($growsBefore) {
                    $first--;
                    $bytes += $lineBytes;
                    $growsBefore = $first > 0;
                }

                $beforesTurn = false;

                continue;
            }

            $lineBytes = mb_strlen($lines[$last + 1], '8bit');
            $growsAfter = $bytes + $lineBytes <= self::MAX_ITEM_FIELD_BYTES;

            if ($growsAfter) {
                $last++;
                $bytes += $lineBytes;
                $growsAfter = $last < count($lines) - 1;
            }

            $beforesTurn = true;
        }

        $payload[self::ERROR_THROW_SITE_FIELD] = implode('', array_slice($lines, $first, $last - $first + 1));
        $payload[self::ERROR_THROW_SITE_LINE_FIELD] = $highlightLine - $first;

        return $payload;
    }

    /**
     * The lines of a text, each with the newline that ends it.
     *
     * @return list<string>
     */
    private static function linesOf(string $text): array
    {
        $lines = explode("\n", $text);
        $lastLine = array_pop($lines);
        $lines = array_map(static fn (string $line): string => $line."\n", $lines);

        if ($lastLine !== '') {
            $lines[] = $lastLine;
        }

        return $lines;
    }

    /**
     * Whether the payload encodes as JSON and is within {@see MAX_ITEM_BYTES}.
     *
     * @param  array<string, mixed>  $payload
     */
    private static function fits(array $payload): bool
    {
        $bytes = PayloadSizer::encodedBytes($payload);

        return $bytes !== null && $bytes <= self::MAX_ITEM_BYTES;
    }

    /**
     * The string cut to {@see MAX_ITEM_FIELD_BYTES} bytes and suffixed when it
     * is longer, otherwise unchanged.
     */
    private static function cutString(string $value): string
    {
        if (mb_strlen($value, '8bit') <= self::MAX_ITEM_FIELD_BYTES) {
            return $value;
        }

        return mb_strcut($value, 0, self::MAX_ITEM_FIELD_BYTES, encoding: 'UTF-8').StringLimit::SUFFIX;
    }
}
