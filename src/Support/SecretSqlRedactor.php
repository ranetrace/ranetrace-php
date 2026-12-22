<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use UnexpectedValueException;

/**
 * Redacts the values an SQL statement keeps away from the name of their
 * column: the `values` of an insert, where the names are in a list of their
 * own, and the list of an `in`. So does the detail Postgres adds to a failed
 * constraint, `Key (user_id, token)=(5, abc) already exists.`
 * {@see SecretTextRedactor} reads the `=` of an update or a where itself.
 *
 * The message of a failed query holds its bindings as they are, without quotes
 * (Laravel's `QueryException`), so a value can hold a comma, a bracket or a
 * quote. Nothing in the text says where such a value ends. So a closing
 * bracket ends a list only when what follows it is what follows one in a
 * statement ({@see INSERT_END}, {@see CONDITION_END}), and values are matched
 * to columns by position only when there are as many of one as of the other.
 * In every other case the whole list is redacted.
 *
 * Every scan goes over the text once: a closing bracket that ends nothing is
 * passed over with the ones right after it, and a search that reached the end
 * of the text without a find is not repeated. {@see SecretTextRedactor::matchAt()}
 * says why a pattern read at one offset starts with `(*NO_START_OPT)`. Every
 * method throws UnexpectedValueException when PCRE gives up.
 *
 * @internal
 */
final class SecretSqlRedactor
{
    /**
     * An insert up to the first `(` of its values, its table in group 1 and
     * its columns in group 2, when it names them.
     * `replace into` is one, and so is an insert with a word such as `ignore`
     * before its `into`.
     */
    private const string INSERT = '~(?<!\w)(?:insert|replace)\s++(?:(?!into\b)\w++\s++){0,3}+into\s++([^\s()]++)\s*+(?:\(([^()]*+)\)\s*+)?+values?\s*+(?=\()~i';

    /**
     * What follows the last `)` of an insert's values, brackets of the text
     * around the statement included.
     */
    private const string INSERT_END = '$|;\s*+(?:$|select\b)|returning\b|(?:as\s++\S++\s++)?+on\s++(?:duplicate|conflict)\b|'.self::TEXT_AFTER;

    /** What follows the `)` of an `in` list, as {@see INSERT_END} does. */
    private const string CONDITION_END = '$|;|(?:and|or|order|group|having|limit|offset|union|for|returning|on|fetch)\b|\\\\?["\'`](?:$|[\s,;.)\]}])|'.self::TEXT_AFTER;

    /**
     * What an exception's text goes on with after the message: the place it
     * was thrown (`in /app/Foo.php:12`) or its trace.
     */
    private const string TEXT_AFTER = 'in\s++\S+?:\d|#\d++\s|\[?stack ?trace\b';

    /**
     * The columns of a Postgres detail in group 1, up to the first `(` of
     * their values. Nothing is asked of the words before it, which are in the
     * language of the server. A column can be an expression with calls and
     * casts in it. The brackets in one are read to a bounded depth, so that a
     * run of `(` is not read to its end from every one of them.
     */
    private const string KEY_DETAIL = '~\(('.self::KEY_DETAIL_COLUMNS.')\) ?+= ?+\(~';

    private const string KEY_DETAIL_COLUMNS = '(?:[^()]++|\('.self::NESTED_BRACKETS.'\))++';

    private const string NESTED_BRACKETS = '(?:[^()]++|\((?:[^()]++|\((?:[^()]++|\([^()]*+\))*+\))*+\))*+';

    /** The `)` that ends the values of a Postgres detail, which can hold one themselves. */
    private const string KEY_DETAIL_END = '~\)(?= (?:already exists|is (?:not present|still referenced|duplicated)\b|conflicts with )|\.(?:[\s"\'\\\\]|$))~D';

    public function __construct(
        private readonly SensitiveNames $names,
    ) {}

    /**
     * @param  bool  $readsCode  Whether $text is a line of source, where a variable in a list is code and not a value.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redact(string $text, bool $readsCode): string
    {
        return $this->redactConditions($this->redactInserts($this->redactKeyDetails($text, $readsCode), $readsCode), $readsCode);
    }

    /**
     * The values of a Postgres detail. Postgres puts `, ` between two of them,
     * so they are matched to the columns when that gives as many of one as of
     * the other. Values without an end that is known are redacted up to the
     * end of the line. In source they are left, since there
     * `list($id, $token) = (...)` looks the same.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactKeyDetails(string $text, bool $readsCode): string
    {
        if (! str_contains($text, ')=(') && ! str_contains($text, ') = (')) {
            return $text;
        }

        $redacted = '';
        $offset = 0;
        $end = -1;

        while (($matches = $this->match(self::KEY_DETAIL, $text, $offset)) !== null) {
            $start = $matches[0][1] + mb_strlen($matches[0][0], '8bit');
            $redacted .= mb_substr($text, $offset, $start - $offset, '8bit');
            $offset = $start;
            $columns = $this->keyDetailColumns($matches[1][0]);

            if (! array_any($columns, $this->names->matches(...))) {
                continue;
            }

            if ($end !== null && $end < $start) {
                $end = $this->match(self::KEY_DETAIL_END, $text, $start)[0][1] ?? null;
            }

            if ($end === null && $readsCode) {
                break;
            }

            $offset = $end ?? $start + strcspn($text, "\r\n", $start);
            $values = explode(', ', mb_substr($text, $start, $offset - $start, '8bit'));

            $redacted .= $end !== null && count($values) === count($columns)
                ? implode(', ', array_map(fn (string $value, string $column): string => $this->redactValue($value, $column, $readsCode), $values, $columns))
                : SecretScrubber::REDACTION;
        }

        return $redacted.mb_substr($text, $offset, null, '8bit');
    }

    /**
     * The columns of a Postgres detail, split at the commas outside brackets.
     *
     * @return list<string>
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function keyDetailColumns(string $columns): array
    {
        if (preg_match_all('~(?:[^(),]++|\('.self::NESTED_BRACKETS.'\))++~', $columns, $matches) === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        return array_map(static fn (string $column): string => mb_trim($column, ' "\\', '8bit'), $matches[0]);
    }

    /**
     * The values of an insert, of its sensitive columns. One that names no
     * columns says nothing about its values, so they are all redacted when its
     * table has a sensitive name (`password_reset_tokens`) and left when not.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactInserts(string $text, bool $readsCode): string
    {
        $redacted = '';
        $offset = 0;

        while (($matches = $this->match(self::INSERT, $text, $offset)) !== null) {
            [$statement, $start] = $matches[0];
            $valuesStart = $start + mb_strlen($statement, '8bit');
            $columns = isset($matches[2])
                ? array_map(static fn (string $column): string => mb_trim($column, " \t\r\n\"'`[]\\", '8bit'), explode(',', $matches[2][0]))
                : null;

            // Rows of placeholders hold nothing, whatever the text goes on with.
            $valuesStart += mb_strlen($this->matchAt('/(*NO_START_OPT)\G(?:\((?:\s*+(?:\?|\$\d{1,3}+)\s*+,?+)++\)\s*+(?:,\s*+)?+)++/', $text, $valuesStart), '8bit');

            $redacted .= mb_substr($text, $offset, $valuesStart - $offset, '8bit');
            $offset = $valuesStart;

            if (($text[$offset] ?? '') === '(' && array_any($columns ?? [$matches[1][0]], $this->names->matches(...))) {
                [$values, $offset] = $this->redactRows($text, $valuesStart, $columns, $this->quoteBefore($text, $start), $readsCode);
                $redacted .= $values;
            }
        }

        return $redacted.mb_substr($text, $offset, null, '8bit');
    }

    /**
     * The rows of values that start at $offset, redacted, and the offset just
     * past them. A list that does not end the way one does is redacted up to
     * the end of the text.
     *
     * @param  list<string>|null  $columns  Null when every value is to be redacted.
     * @return array{0: string, 1: int}
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactRows(string $text, int $offset, ?array $columns, string $quote, bool $readsCode): array
    {
        $end = '/(*NO_START_OPT)\G\)++\s*+(?:'.($quote === '' ? '' : preg_quote($quote, '/').'(?:$|[\s,;.)\]}])|').self::INSERT_END.')/iD';
        $length = mb_strlen($text, '8bit');
        $redacted = '(';
        $column = 0;
        $counted = true;
        $start = $offset + 1;
        $position = $this->afterQuoted($text, $start);

        while (true) {
            $position += strcspn($text, ',)', $position);

            if ($position >= $length) {
                return $offset + 1 === $length ? ['(', $length] : ['('.SecretScrubber::REDACTION, $length];
            }

            $endsRow = $text[$position] === ')';
            $nextRow = '';

            if ($endsRow) {
                $nextRow = $this->matchAt('/(*NO_START_OPT)\G\)\s*+,\s*+\(/', $text, $position);

                if ($nextRow === '' && $this->matchAt($end, $text, $position) === '') {
                    $position += strspn($text, ')', $position);

                    continue;
                }
            }

            $redacted .= $this->redactValue(mb_substr($text, $start, $position - $start, '8bit'), $columns === null ? null : ($columns[$column] ?? ''), $readsCode);
            $column++;

            if ($endsRow) {
                $counted = $counted && ($columns === null || $column === count($columns));
                $column = 0;

                if ($nextRow === '') {
                    return [$counted ? $redacted.')' : '('.SecretScrubber::REDACTION.')', $position + 1];
                }
            }

            $separator = $endsRow ? $nextRow : ',';
            $redacted .= $separator;
            $start = $position + mb_strlen($separator, '8bit');
            $position = $this->afterQuoted($text, $start);
        }
    }

    /**
     * One value of a list, redacted when its column is sensitive or when it
     * has none. A placeholder (`?`, `$1`, or the column's name behind a `:` or
     * `@`, any name without a column) holds nothing and stays, and in source
     * so does a variable.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactValue(string $value, ?string $column, bool $readsCode): string
    {
        $bare = mb_trim($value, " \t\r\n", '8bit');

        if ($bare === ''
            || ($column === null
                ? $this->matchAt('/\G[:@][A-Za-z_]\w*+$/D', $bare, 0) !== ''
                : ! $this->names->matches($column) || $this->names->isWrittenTokenCount($column, $bare) || in_array($bare, [':'.$column, '@'.$column], true))
            || $this->matchAt('/\G(?:\?|\$\d{1,3}+)$/D', $bare, 0) !== ''
            || ($readsCode && $this->isVariable($bare))) {
            return $value;
        }

        $quote = in_array($bare[0], ['"', "'"], true) && $this->afterQuoted($bare.',', 0) === mb_strlen($bare, '8bit') ? $bare[0] : '';

        if ($bare === $quote.$quote) {
            return $value;
        }

        $start = strspn($value, " \t\r\n");

        return mb_substr($value, 0, $start, '8bit')
            .$quote.SecretScrubber::REDACTION.$quote
            .mb_substr($value, $start + mb_strlen($bare, '8bit'), null, '8bit');
    }

    /**
     * The offset just past the quoted value at $offset, blanks before it
     * included, or $offset when none starts there. It is one only when a `,`
     * or a `)` follows its closing quote, because a binding without quotes can
     * start with one of its own.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function afterQuoted(string $text, int $offset): int
    {
        $quoted = $this->matchAt('/(*NO_START_OPT)\G\s*+(["\'])(?:[^\\\\"\']++|\\\\.|\1\1|(?!\1)["\'])*+\1(?=\s*+[,)])/s', $text, $offset);

        return $offset + mb_strlen($quoted, '8bit');
    }

    /**
     * The lists of `in (...)` and `not in (...)` behind a sensitive column.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactConditions(string $text, bool $readsCode): string
    {
        $redacted = '';
        $offset = 0;
        $endsAhead = true;

        while (($matches = $this->match('~(?<![\w$])in\s*+\(~i', $text, $offset)) !== null) {
            [$opening, $start] = $matches[0];
            $listStart = $start + mb_strlen($opening, '8bit');
            $redacted .= mb_substr($text, $offset, $listStart - $offset, '8bit');
            $offset = $listStart;

            if (! $this->namesSensitiveColumn($text, $start)) {
                continue;
            }

            $end = $endsAhead ? $this->conditionEnd($text, $listStart) : null;
            $endsAhead = $end !== null;
            $end ??= $listStart + strcspn($text, ')', $listStart);
            $list = mb_substr($text, $listStart, $end - $listStart, '8bit');

            if ($this->holdsNoValue($list, $readsCode)) {
                continue;
            }

            $redacted .= SecretScrubber::REDACTION;
            $offset = $end;
        }

        return $redacted.mb_substr($text, $offset, null, '8bit');
    }

    /**
     * Whether the `in` at $offset follows a sensitive column: a name in the
     * quotes a database puts around one, or a bare one right behind a word of
     * a condition, a bracket or the quote a condition starts with, since
     * `token in (` is ordinary prose as well.
     */
    private function namesSensitiveColumn(string $text, int $offset): bool
    {
        $end = $this->blanksBefore($text, $offset);

        if ($end >= 3 && strcasecmp(mb_substr($text, $end - 3, 3, '8bit'), 'not') === 0) {
            $end = $this->blanksBefore($text, $end - 3);
        }

        $quoted = $end > 0 && str_contains('"`]', $text[$end - 1]);

        if ($quoted) {
            $end--;

            while ($end > 0 && $text[$end - 1] === '\\') {
                $end--;
            }
        }

        $start = $this->wordStart($text, $end);

        if (! $this->names->matches(mb_substr($text, $start, $end - $start, '8bit'))) {
            return false;
        }

        if ($quoted) {
            return true;
        }

        $before = $this->blanksBefore($text, $start);

        if ($before > 0 && str_contains('("\'', $text[$before - 1])) {
            return true;
        }

        $wordStart = $this->wordStart($text, $before);

        return in_array(mb_strtolower(mb_substr($text, $wordStart, $before - $wordStart, '8bit'), '8bit'), ['where', 'and', 'or', 'on'], true);
    }

    /**
     * The offset of the `)` that ends the list of values at $offset, or null
     * when no `)` after it is followed by what ends one.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function conditionEnd(string $text, int $offset): ?int
    {
        $length = mb_strlen($text, '8bit');
        $position = $offset;

        while (true) {
            $position += strcspn($text, ')', $position);

            if ($position >= $length) {
                return null;
            }

            if ($this->matchAt('/(*NO_START_OPT)\G\)++\s*+(?:'.self::CONDITION_END.')/iD', $text, $position) !== '') {
                return $position;
            }

            $position += strspn($text, ')', $position);
        }
    }

    /**
     * Whether an `in` list holds a subquery or only placeholders, or in source
     * a variable.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function holdsNoValue(string $list, bool $readsCode): bool
    {
        $list = mb_trim($list, " \t\r\n", '8bit');

        return $list === ''
            || $this->matchAt('/\G(?:select\b|(?:(?:\?|[$:@]\w++)\s*+(?:,\s*+|$))++$)/iD', $list, 0) !== ''
            || ($readsCode && $this->isVariable($list));
    }

    /**
     * Whether $code is one variable, with a property or subscript of it or
     * without, or the same in the braces of a string.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function isVariable(string $code): bool
    {
        return $this->matchAt('/\G\{?+\$[A-Za-z_]\w*+(?:->\w++|\[["\']?+\w++["\']?+\])*+\}?+$/D', $code, 0) !== '';
    }

    /**
     * The quote right before $offset, with the backslashes that escape it, or
     * `''`: what closes the string a statement is in.
     */
    private function quoteBefore(string $text, int $offset): string
    {
        $end = $this->blanksBefore($text, $offset);

        if ($end === 0 || ! str_contains('"\'`', $text[$end - 1])) {
            return '';
        }

        $start = $end - 1;

        while ($start > 0 && $text[$start - 1] === '\\') {
            $start--;
        }

        return mb_substr($text, $start, $end - $start, '8bit');
    }

    private function blanksBefore(string $text, int $offset): int
    {
        while ($offset > 0 && str_contains(" \t\r\n", $text[$offset - 1])) {
            $offset--;
        }

        return $offset;
    }

    private function wordStart(string $text, int $end): int
    {
        while ($end > 0 && ($text[$end - 1] === '_' || $text[$end - 1] === '.' || $text[$end - 1] === '-' || ctype_alnum($text[$end - 1]))) {
            $end--;
        }

        return $end;
    }

    /**
     * @return array<int|string, array{0: string, 1: int}>|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function match(string $pattern, string $text, int $offset): ?array
    {
        $found = preg_match($pattern, $text, $matches, PREG_OFFSET_CAPTURE, $offset);

        if ($found === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        return $found === 1 ? $matches : null;
    }

    /**
     * What $pattern matches at $offset, where `\G` anchors it, or `''`.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function matchAt(string $pattern, string $text, int $offset): string
    {
        return $this->match($pattern, $text, $offset)[0][0] ?? '';
    }
}
