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
 * Source is read otherwise, see {@see redactLines()}: there the statement is
 * as it was written, with quotes around its strings, so a list ends at the
 * bracket that closes it.
 *
 * Every scan goes over the text once: a closing bracket that ends nothing is
 * passed over with the ones right after it, and a search that reached the end
 * of the text without a find is not repeated. {@see Pcre::matchAt()} says
 * why a pattern read at one offset starts with `(*NO_START_OPT)`. Every
 * method throws UnexpectedValueException when PCRE gives up.
 *
 * @internal
 */
final class SecretSqlRedactor
{
    /**
     * The start of an insert, with its table in group 1. `replace into` is
     * one, and so is an insert with a word such as `ignore` before its `into`.
     */
    private const string INSERT_INTO = '~(?<!\w)(?:insert|replace)\s++(?:(?!into\b)\w++\s++){0,3}+into\s++([^\s()]++)';

    /**
     * An insert up to the first `(` of its values, its table in group 1 and
     * its columns in group 2, when it names them.
     */
    private const string INSERT = self::INSERT_INTO.'\s*+(?:\(([^()]*+)\)\s*+)?+values?\s*+(?=\()~i';

    /**
     * What can stand between two parts of a statement in source: blanks, and
     * the `' . '` that joins two literals. A table name takes the quote right
     * behind it along, so the first one is optional.
     */
    private const string SOURCE_GAP = '\s*+(?:["\']?+\s*+\.\s*+["\']\s*+)?+';

    /** {@see INSERT} in source. */
    private const string SOURCE_INSERT = self::INSERT_INTO.self::SOURCE_GAP
        .'(?:\(([^()]*+)\)'.self::SOURCE_GAP.')?+values?'.self::SOURCE_GAP.'(?=\()~i';

    /**
     * A literal in source, whose quotes can be escaped because the statement
     * is in a literal itself.
     */
    private const string SOURCE_LITERAL = '~(*NO_START_OPT)\G(?:\'(?:[^\'\\\\]++|\\\\.)*+\'|"(?:[^"\\\\]++|\\\\.)*+"'
        .'|\\\\\'(?:[^\\\\]++|\\\\(?!\'))*+\\\\\'|\\\\"(?:[^\\\\]++|\\\\(?!"))*+\\\\")~s';

    /**
     * What follows the last `)` of an insert's values, brackets of the text
     * around the statement included.
     */
    private const string INSERT_END = '$|;\s*+(?:$|select\b)|returning\b|(?:as\s++\S++\s++)?+on\s++(?:duplicate|conflict)\b|'.self::TEXT_AFTER;

    /** What follows the `)` of an `in` list, as {@see INSERT_END} does. */
    private const string CONDITION_END = '$|;|(?:and|or|order|group|having|limit|offset|union|for|returning|on|fetch)\b|\\\\?["\'`](?:$|[\s,;.)\]}])'
        .'|(?<=\s)(?:&&|\|\||xor|then|else|end|as|asc|desc)(?:$|[\s,;)])|'.self::TEXT_AFTER;

    /**
     * The words a condition, or a column that is one, can come right after in
     * a statement.
     */
    private const array CONDITION_WORDS = ['where', 'and', 'or', 'xor', 'on', 'not', 'having', 'when', 'then', 'else', 'select', 'distinct', 'by', 'binary'];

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

    /** A placeholder without a name, `?` or `$1` to `$999`. */
    private const string UNNAMED_PLACEHOLDER = '(?:\?|\$[1-9]\d{0,2}+)';

    /** The `)` that ends the values of a Postgres detail, which can hold one themselves. */
    private const string KEY_DETAIL_END = '~\)(?= (?:already exists|is (?:not present|still referenced|duplicated)\b|conflicts with )|\.(?:[\s"\'\\\\]|$))~D';

    public function __construct(
        private readonly SensitiveNames $names,
    ) {}

    /**
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redact(string $text): string
    {
        return $this->redactConditions($this->redactInserts($this->redactKeyDetails($text, readsCode: false), readsCode: false), readsCode: false);
    }

    /**
     * Lines of source, read as one text because a statement can run over
     * several, and with one line given back for each. A variable in a list is
     * code there and not a value.
     *
     * @param  list<string>  $lines
     * @return list<string>
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redactLines(array $lines): array
    {
        $text = implode("\n", array_map(fn (string $line): string => $this->redactKeyDetails($line, readsCode: true), $lines));
        $redacted = explode("\n", $this->redactConditions($this->redactInserts($text, readsCode: true), readsCode: true));

        return array_map(static function (string $line) use (&$redacted): string {
            return implode("\n", array_splice($redacted, 0, mb_substr_count($line, "\n", '8bit') + 1));
        }, $lines);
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

        while (($matches = Pcre::match(self::KEY_DETAIL, $text, $offset)) !== null) {
            $start = $matches[0][1] + mb_strlen($matches[0][0], '8bit');
            $redacted .= mb_substr($text, $offset, $start - $offset, '8bit');
            $offset = $start;
            $columns = $this->keyDetailColumns($matches[1][0]);

            if (! array_any($columns, $this->names->matches(...))) {
                continue;
            }

            if ($end !== null && $end < $start) {
                $end = Pcre::match(self::KEY_DETAIL_END, $text, $start)[0][1] ?? null;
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
        $matches = Pcre::matchAll('~(?:[^(),]++|\('.self::NESTED_BRACKETS.'\))++~', $columns);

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

        while (($matches = Pcre::match($readsCode ? self::SOURCE_INSERT : self::INSERT, $text, $offset)) !== null) {
            [$statement, $start] = $matches[0];
            $valuesStart = $start + mb_strlen($statement, '8bit');
            $columns = isset($matches[2])
                ? array_map(static fn (string $column): string => mb_trim($column, " \t\r\n\"'`[]\\", '8bit'), explode(',', $matches[2][0]))
                : null;

            // Rows of placeholders hold nothing, whatever the text goes on with.
            $valuesStart += mb_strlen(Pcre::matchAt('/(*NO_START_OPT)\G(?:\((?:\s*+'.self::UNNAMED_PLACEHOLDER.'\s*+,?+)++\)\s*+(?:,\s*+)?+)++/', $text, $valuesStart), '8bit');

            $redacted .= mb_substr($text, $offset, $valuesStart - $offset, '8bit');
            $offset = $valuesStart;

            if (($text[$offset] ?? '') === '(' && array_any($columns ?? [$matches[1][0]], $this->names->matches(...))) {
                [$values, $offset] = $readsCode
                    ? $this->redactSourceRows($text, $valuesStart, $columns)
                    : $this->redactRows($text, $valuesStart, $columns, $this->quoteBefore($text, $start));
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
    private function redactRows(string $text, int $offset, ?array $columns, string $quote): array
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
                $nextRow = Pcre::matchAt('/(*NO_START_OPT)\G\)\s*+,\s*+\(/', $text, $position);

                if ($nextRow === '' && Pcre::matchAt($end, $text, $position) === '') {
                    $position += strspn($text, ')', $position);

                    continue;
                }
            }

            $redacted .= $this->redactValue(mb_substr($text, $start, $position - $start, '8bit'), $columns === null ? null : ($columns[$column] ?? ''), readsCode: false);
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
     * {@see redactRows()} in source.
     *
     * @param  list<string>|null  $columns  Null when every value is to be redacted.
     * @return array{0: string, 1: int}
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactSourceRows(string $text, int $offset, ?array $columns): array
    {
        $redacted = '';
        $counted = true;
        $position = $offset;

        while (true) {
            [$values, $end] = $this->sourceList($text, $position + 1);

            if ($end === null) {
                return ['('.$this->placeholder(mb_substr($text, $offset + 1, null, '8bit'), true), mb_strlen($text, '8bit')];
            }

            $counted = $counted && ($columns === null || count($values) === count($columns));

            foreach ($values as $index => $value) {
                $redacted .= ($index === 0 ? '(' : ',').$this->redactValue($value, $columns === null ? null : ($columns[$index] ?? ''), readsCode: true);
            }

            $nextRow = Pcre::matchAt('/(*NO_START_OPT)\G\)'.self::SOURCE_GAP.','.self::SOURCE_GAP.'(?=\()/', $text, $end);

            if ($nextRow === '') {
                return [
                    $counted ? $redacted.')' : '('.$this->placeholder(mb_substr($text, $offset + 1, $end - $offset - 1, '8bit'), true).')',
                    $end + 1,
                ];
            }

            $redacted .= $nextRow;
            $position = $end + mb_strlen($nextRow, '8bit');
        }
    }

    /**
     * The values of the list in source whose first one starts at $offset, and
     * the offset of the `)` that closes it, or null when nothing does. A
     * comma or a bracket in a literal or in the brackets of a call is part of
     * its value.
     *
     * @return array{0: list<string>, 1: int|null}
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function sourceList(string $text, int $offset): array
    {
        $length = mb_strlen($text, '8bit');
        $values = [];
        $depth = 0;
        $start = $offset;
        $position = $offset;

        while (true) {
            $position += strcspn($text, '(),"\'\\', $position);

            if ($position >= $length) {
                return [$values, null];
            }

            $character = $text[$position];

            if ($depth === 0 && ($character === ',' || $character === ')')) {
                $values[] = mb_substr($text, $start, $position - $start, '8bit');
                $start = $position + 1;

                if ($character === ')') {
                    return [$values, $position];
                }
            }

            $depth += match ($character) {
                '(' => 1,
                ')' => -1,
                default => 0,
            };
            $literal = str_contains('"\'\\', $character) ? Pcre::matchAt(self::SOURCE_LITERAL, $text, $position) : '';
            $position += max(1, mb_strlen($literal, '8bit'));
        }
    }

    /**
     * What $removed becomes. In source that is a placeholder for each line of
     * it that holds something, behind its indentation, so that no line is lost.
     */
    private function placeholder(string $removed, bool $readsCode): string
    {
        if (! $readsCode || ! str_contains($removed, "\n")) {
            return $removed === '' ? '' : SecretScrubber::REDACTION;
        }

        return implode("\n", array_map(static function (string $line): string {
            $indent = strspn($line, " \t\r");

            return $indent === mb_strlen($line, '8bit') ? $line : mb_substr($line, 0, $indent, '8bit').SecretScrubber::REDACTION;
        }, explode("\n", $removed)));
    }

    /**
     * One value of a list, redacted when its column is sensitive or when it
     * has none. A placeholder holds nothing and stays, as
     * {@see holdsOnlyPlaceholders()} says what is one. In source, where no
     * binding is filled in, only the exact name of the column is one behind a
     * `:` or `@`, any name is one without a column, and a variable stays.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactValue(string $value, ?string $column, bool $readsCode): string
    {
        $bare = mb_trim($value, " \t\r\n", '8bit');

        if ($bare === ''
            || ($column === null
                ? $readsCode && Pcre::matchAt('/\G[:@][A-Za-z_]\w*+$/D', $bare, 0) !== ''
                : ! $this->names->matches($column) || $this->names->isWrittenTokenCount($column, $bare))
            || ($readsCode
                ? in_array($bare, [':'.$column, '@'.$column], true) || Pcre::matchAt('/\G(?:\?|\$\d{1,3}+)$/D', $bare, 0) !== '' || $this->isVariable($bare)
                : $this->holdsOnlyPlaceholders($bare, $column))) {
            return $value;
        }

        $quote = in_array($bare[0], ['"', "'"], true) && $this->afterQuoted($bare.',', 0) === mb_strlen($bare, '8bit') ? $bare[0] : '';

        if ($bare === $quote.$quote) {
            return $value;
        }

        $start = strspn($value, " \t\r\n");

        return mb_substr($value, 0, $start, '8bit')
            .$quote.$this->placeholder($quote === '' ? $bare : mb_substr($bare, 1, -1, '8bit'), $readsCode).$quote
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
        $quoted = Pcre::matchAt('/(*NO_START_OPT)\G\s*+(["\'])(?:[^\\\\"\']++|\\\\.|\1\1|(?!\1)["\'])*+\1(?=\s*+[,)])/s', $text, $offset);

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
        $looseBracket = null;

        while (($matches = Pcre::match('~(?<![\w$])in\s*+\(~i', $text, $offset)) !== null) {
            [$opening, $start] = $matches[0];
            $listStart = $start + mb_strlen($opening, '8bit');
            $redacted .= mb_substr($text, $offset, $listStart - $offset, '8bit');
            $offset = $listStart;

            $column = $this->sensitiveColumnBefore($text, $start);

            // A subquery holds no values itself, and its end is not looked for,
            // because one can stand in another to any depth.
            if ($column === null || Pcre::matchAt('/(*NO_START_OPT)\G\s*+select\b/i', $text, $listStart) !== '') {
                continue;
            }

            if ($readsCode) {
                $end = $this->sourceList($text, $listStart)[1] ?? mb_strlen($text, '8bit');
            } else {
                $end = $endsAhead ? $this->conditionEnd($text, $listStart) : null;
                $endsAhead = $end !== null;
                $looseBracket ??= $this->lastLooseBracket($text);
                $end = $end === null ? null : max($end, $looseBracket);
                $end ??= $listStart + strcspn($text, ')', $listStart);
            }

            $list = mb_substr($text, $listStart, $end - $listStart, '8bit');

            if ($this->holdsNoValue($list, $column, $readsCode)) {
                continue;
            }

            $redacted .= $this->placeholder($list, $readsCode);
            $offset = $end;
        }

        return $redacted.mb_substr($text, $offset, null, '8bit');
    }

    /**
     * The sensitive column the `in` at $offset follows, or null when it
     * follows none: a name in the quotes a database puts around one, or a bare
     * one right behind a word or a sign of a condition, a bracket or the quote
     * a condition starts with, since `token in (` is ordinary prose as well.
     */
    private function sensitiveColumnBefore(string $text, int $offset): ?string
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
        $column = mb_substr($text, $start, $end - $start, '8bit');

        if (! $this->names->matches($column)) {
            return null;
        }

        if ($quoted) {
            return $column;
        }

        $before = $this->blanksBefore($text, $start);

        if ($before > 0 && str_contains('("\'&|!', $text[$before - 1])) {
            return $column;
        }

        $wordStart = $this->wordStart($text, $before);
        $word = mb_strtolower(mb_substr($text, $wordStart, $before - $wordStart, '8bit'), '8bit');

        return in_array($word, self::CONDITION_WORDS, true) ? $column : null;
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

            if (Pcre::matchAt('/(*NO_START_OPT)\G\)++\s*+(?:'.self::CONDITION_END.')/iD', $text, $position) !== '') {
                return $position;
            }

            $position += strspn($text, ')', $position);
        }
    }

    /**
     * The offset of the last `)` in $text that no `(` belongs to and that can
     * end a list, or -1 when there is none. It says that a value holds a `)`,
     * `(abc) or def) and id = 1`, and that what looks like the end of a list
     * can be a part of that value. So a list before it goes on up to it.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function lastLooseBracket(string $text): int
    {
        $length = mb_strlen($text, '8bit');
        $last = -1;
        $depth = 0;

        for ($position = strcspn($text, '()'); $position < $length; $position += 1 + strcspn($text, '()', $position + 1)) {
            if ($text[$position] === '(') {
                $depth++;
            } elseif ($depth > 0) {
                $depth--;
            } elseif (Pcre::matchAt('/(*NO_START_OPT)\G\)\s*+(?:,|'.self::CONDITION_END.')/iD', $text, $position) !== '') {
                $last = $position;
            }
        }

        return $last;
    }

    /**
     * Whether the `in` list of $column holds only placeholders, which in
     * source have any name, or in source a variable.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function holdsNoValue(string $list, string $column, bool $readsCode): bool
    {
        $list = mb_trim($list, " \t\r\n", '8bit');

        if ($list === '') {
            return true;
        }

        return $readsCode
            ? Pcre::matchAt('/\G(?:(?:\?|[$:@]\w++)\s*+(?:,\s*+|$))++$/D', $list, 0) !== '' || $this->isVariable($list)
            : $this->holdsOnlyPlaceholders($list, $column);
    }

    /**
     * Whether $list, one value or several, is only placeholders for values of
     * $column outside source. The bindings are filled in there, and one that
     * starts with a `:`, `@` or `$` looks like a placeholder. So a name is one
     * only when it starts with that of the column, `:token_0`, or is what a
     * driver makes up, `@p0`. Without a column it has to be a sensitive word
     * itself, with a number behind it or without.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function holdsOnlyPlaceholders(string $list, ?string $column): bool
    {
        if (Pcre::matchAt('/\G(?:(?:'.self::UNNAMED_PLACEHOLDER.'|[:@]\w++)\s*+(?:,\s*+|$))++$/D', $list, 0) === '') {
            return false;
        }

        if ($column === null) {
            $names = Pcre::matchAll('/[:@](?!p\d++(?!\w))\K(?:(?!_\d++(?!\w))\w)++/i', $list);

            return array_all($names[0], fn (string $name): bool => in_array(mb_strtolower($name, '8bit'), $this->names->fragments, true));
        }

        $names = Pcre::matchAll('/[:@](?!p\d++(?!\w))\K\w++/i', $list);

        // Behind its table, `"t"."token"`, the quotes of the two parts are in it.
        $column = mb_trim(mb_substr($column, (int) mb_strrpos('.'.$column, '.', encoding: '8bit'), null, '8bit'), "\"'`[]\\", '8bit');

        return array_all($names[0], static fn (string $name): bool => $column !== '' && strncasecmp($name, $column, mb_strlen($column, '8bit')) === 0);
    }

    /**
     * Whether $code is one variable, with a property or subscript of it or
     * without, or the same in the braces of a string.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function isVariable(string $code): bool
    {
        return Pcre::matchAt('/\G\{?+\$[A-Za-z_]\w*+(?:->\w++|\[["\']?+\w++["\']?+\])*+\}?+$/D', $code, 0) !== '';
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
}
