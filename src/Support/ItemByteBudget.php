<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use Ranetrace\Php\Errors\ErrorItemShedder;

/**
 * Holds one captured item to the per-item JSON byte budget, on its way to the
 * buffer.
 *
 * Ported from `ranetrace/ranetrace-laravel`
 * (`src/Jobs/BaseRanetraceJob::capItemBytes()`), where every capture path runs
 * through one base job. The budget, the per-field budget, the truncation suffix
 * and the drop decision are shared semantics and must not drift between the two
 * SDKs: the same oversize item has to be shrunk or dropped identically, or the
 * two produce different payloads for the same input and the difference surfaces
 * as a backend rejection rather than as a test failure here.
 *
 * Why the budget exists at all: the worker's batch trimmer always keeps at
 * least one item, because a single item cannot be split. So one item above the
 * budget is sent anyway, draws a 413, and takes the whole batch with it plus a
 * fifteen-minute pause of that type. Each capture path already caps its own
 * free-form fields, but a missing rule on any one of them should not be able to
 * poison a batch of up to a thousand items, so the budget is enforced here as
 * well.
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
     * threw, as one string that `highlight_line` points into. Cut from its
     * end it loses that line, so it is left out of an error item's first cut
     * and is cut only when shedding every frame was not enough.
     */
    private const string ERROR_THROW_SITE_FIELD = 'context';

    public function __construct(private readonly Diagnostics $log) {}

    /**
     * Return the item as it should be buffered, or null when it must not be
     * buffered at all.
     *
     * Within budget the item is returned untouched, byte for byte. Over budget,
     * an error item first has its long text cut: every top-level string over
     * the per-field budget, the throw-site source apart (see
     * {@see ERROR_THROW_SITE_FIELD}). That is the message, and a trace made
     * mostly of multibyte characters. It is returned when that makes it fit:
     * a long message is cheaper to lose the end of than a frame. Still over,
     * it sheds frame sources, frames and previous exceptions through
     * {@see ErrorItemShedder}, and is returned as soon as it fits; its
     * `frames` and `previous` are exempt from the cut below. Then oversize
     * strings are cut to the per-field budget (of an error item only the
     * throw-site source is still whole) and oversize sub-arrays are replaced
     * wholesale by {@see PayloadSizer::capBytes()} (truncating a structure
     * mid-way yields invalid JSON).
     *
     * An item still over budget after both is dropped outright, and is NOT
     * replaced with a marker payload: the wire shape is an allow-list per type,
     * so a top-level marker key belongs to no type and the backend's strict
     * field matching would refuse the item anyway, out of the SDK's sight.
     * Dropping it here loses the same one item, and the internal log keeps
     * that loss visible. The nested `_truncated`
     * marker inside a free-shape field is a different thing and stays allowed;
     * `contract/envelope.json` records both rules.
     *
     * An item JSON cannot encode is over every budget, never zero bytes, so it
     * takes the same path, past both early returns of an error item: an
     * unencodable array field gets the `_truncated` marker from
     * {@see PayloadSizer::capBytes()}, and an item that still
     * cannot be encoded after that is dropped. Kept, it would fail the encode
     * of the buffer it is written to or of the batch it is sent in.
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
            foreach ($payload as $key => $value) {
                if (is_string($value) && $key !== self::ERROR_THROW_SITE_FIELD) {
                    $payload[$key] = self::cutString($value);
                }
            }

            $cutBytes = PayloadSizer::encodedBytes($payload);

            if ($encodable && $cutBytes !== null && $cutBytes <= self::MAX_ITEM_BYTES) {
                $this->log->warning('Captured item exceeded the per-item byte budget and was shrunk', [
                    'type' => $type,
                    'max_bytes' => self::MAX_ITEM_BYTES,
                ]);

                return $payload;
            }

            $payload = ErrorItemShedder::shed($payload, self::MAX_ITEM_BYTES);
            $shedBytes = PayloadSizer::encodedBytes($payload);

            if ($encodable && $shedBytes !== null && $shedBytes <= self::MAX_ITEM_BYTES) {
                $this->log->warning('Captured item exceeded the per-item byte budget and was shrunk', [
                    'type' => $type,
                    'max_bytes' => self::MAX_ITEM_BYTES,
                ]);

                return $payload;
            }
        }

        foreach ($payload as $key => $value) {
            if ($isError && in_array($key, self::ERROR_FRAME_FIELDS, true)) {
                continue;
            }

            if (is_string($value)) {
                $payload[$key] = self::cutString($value);

                continue;
            }

            if (is_array($value)) {
                $payload[$key] = PayloadSizer::capBytes($value, self::MAX_ITEM_FIELD_BYTES, self::FIELD_TRUNCATION_REASON);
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
