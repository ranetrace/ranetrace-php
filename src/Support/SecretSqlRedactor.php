<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use UnexpectedValueException;

/**
 * Redacts the values an SQL statement keeps away from the name of their
 * column: the `values` of an insert, where the names are in a list of their
 * own, the list of an `in`, and what a condition compares a column with other
 * than by a plain `=`. So does the detail Postgres adds to a failed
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
    private const array CONDITION_WORDS = ['where', 'set', 'update', 'and', 'or', 'xor', 'on', 'not', 'having', 'when', 'then', 'else', 'select', 'distinct', 'by', 'binary'];

    /**
     * What a condition compares by, in a statement that has one in front of
     * it ({@see CONDITION}). A sign is none as part of another, `->` or `=>`.
     */
    private const string COMPARISON = '~(?<![\w$])(?:[ir]?like|regexp(?:\s++binary\b)?+|similar\s++to|sounds\s++like|is\s++(?:not\s++)?+distinct\s++from|(?<between>between)|against(?=\s*+\())(?![\w.])'
        .'|(?<![-=<>!:&|?*+/\~%^])(?:<=>|<>|<=|>=|[<>]|&lt;(?:=?&gt;|=)?|&gt;=?|(?<equals>!?=))(?![=>]|&gt;)|(?<=\s)!?\~\~?\*?(?=\s)~i';

    /** The type Postgres reads a value or a column as. */
    private const string CAST = '::\w++(?:\s++varying)?+(?:\(\d++\))?+';

    /** What a statement has before the first condition or assignment in it. */
    private const string CONDITION = '~(?<![\w$])(?:where|having|join|case|'.self::ASSIGNMENT.')(?!\w)~i';

    /** What the list of columns an update sets comes behind. */
    private const string ASSIGNMENT = '(?:update\s++(?:\S++\s++){0,3}?set|duplicate\s++key\s++update)';

    /**
     * A column, bare or in quotes, or a call, with what a condition compares
     * it by. A sign glued to a bare name is more likely part of a value.
     */
    private const string COMPARED = '[\w.`"\[\]\\\\]++(?:\([^()]*+\))?+(?:'.self::CAST.')?+\s*+(?:(?<=[\s"`\])])(?:->>?|[=<>!\~])|(?:not\s++)?+(?:in|[ir]?like|regexp|between|is|similar|sounds)\b)';

    /**
     * How a statement goes on behind a value. A word such as `and` can be part
     * of a value without quotes, so it takes more than the word to tell.
     */
    private const string CLAUSE = '(?:(?:and|or|xor|&&|where|having|on|when)\s++(?:not\s++|\(\s*+)*+(?:exists\s*+\(|select\b|'.self::COMPARED.')'
        .'|(?:(?:order|group)\s++by|returning)\s++(?:["`[*]|(?-i:[a-z_.]++)(?=[\s,();]|$))|(?:limit|offset)\s++(?:\d++(?=[\s,();"\\\\]|$)|[?:$@])|union\s++(?:all\s++)?+\(?+select\b|for\s++(?:update|share|no\s++key)\b'
        .'|fetch\s++(?:first|next)\b|escape\s++[\'"]|then\s++\S++\s++(?:else|end|when)\b'
        .'|(?:(?:inner|left|right|cross)\s++)?+join\s++\S++\s++(?:as\s++)?+(?:\S++\s++)?+on\s)';

    /**
     * What follows a value without quotes: the statement, its end, or the text
     * around it, which can be JSON.
     */
    private const string VALUE_END = '~[ \t]*+(?:$|[\r\n]|;[ \t]*+(?:$|[\r\n]|(?:select|insert|update|delete|set|commit)\s)|,\s++[\w.`"\[\]]++\s++=\s)|(?<=\s)(?:'.self::CLAUSE.'|\(Connection:|in\s++(?:[a-z]:)?+[^\s:]++:\d|\[?stack ?trace\b)'
        .'|\\\\*+"(?:$|,\s*+\\\\*+"[\w.\- ]++\\\\*+"\s*+:|[}\]]++(?:$|[\s,"\\\\]))~iD';

    /**
     * How far before a comparison its column is looked for when that is a
     * call, a tuple or the key of a JSON column.
     */
    private const int COLUMN_REACH = 256;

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
        return $this->redactComparisons(
            $this->redactConditions($this->redactInserts($this->redactKeyDetails($text, readsCode: false), readsCode: false), readsCode: false),
            readsCode: false,
        );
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
        $redacted = explode("\n", $this->redactComparisons(
            $this->redactConditions($this->redactInserts($text, readsCode: true), readsCode: true),
            readsCode: true,
        ));

        return array_map(static function (string $line) use (&$redacted): string {
            return implode("\n", array_splice($redacted, 0, mb_substr_count($line, "\n", '8bit') + 1));
        }, $lines);
    }

    /**
     * Whether the name in quotes at $offset is in the list of columns of an
     * insert, where what follows it is another column and not its value.
     * $lists is null at first and then holds where the lists of $text are, the
     * ones before $offset taken off, so it is asked in the order of the text.
     *
     * @param  list<array{0: int, 1: int}>|null  $lists
     *
     * @param-out list<array{0: int, 1: int}> $lists
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function namesColumnAt(string $text, int $offset, ?array &$lists): bool
    {
        if ($lists === null) {
            $lists = [];
            $search = 0;

            while (($matches = Pcre::match(self::INSERT_INTO.self::SOURCE_GAP.'\(([^()]*+)\)~i', $text, $search)) !== null) {
                [$columns, $start] = $matches[2];
                $search = $start + mb_strlen($columns, '8bit');
                $lists[] = [$start, $search];
            }
        }

        while ($lists !== [] && $lists[0][1] <= $offset) {
            array_shift($lists);
        }

        return $lists !== [] && $lists[0][0] <= $offset;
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
        $brackets = null;

        while (($matches = Pcre::match('~(?<![\w$])in\s*+\(~i', $text, $offset)) !== null) {
            [$opening, $start] = $matches[0];
            $listStart = $start + mb_strlen($opening, '8bit');
            $redacted .= mb_substr($text, $offset, $listStart - $offset, '8bit');
            $offset = $listStart;

            $column = $this->sensitiveColumnBefore($text, $start)[0] ?? null;

            // A subquery holds no values itself, and its end is not looked for,
            // because one can stand in another to any depth.
            if ($column === null || Pcre::matchAt('/(*NO_START_OPT)\G\s*+select\b/i', $text, $listStart) !== '') {
                continue;
            }

            $end = $readsCode
                ? $this->sourceList($text, $listStart)[1] ?? mb_strlen($text, '8bit')
                : $this->listEnd($text, $listStart, $brackets);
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
     * What a condition compares a sensitive column with, or an update sets it
     * to: a value, one joined to
     * it (`'a' || 'b'`), the second one of a `between`, or the list behind a
     * tuple. In source a plain `=` or `!=` behind the bare name of a column is
     * left to {@see SecretTextRedactor}.
     *
     * Outside source nothing is read before the first word that starts a
     * condition. In source only a literal is a value.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactComparisons(string $text, bool $readsCode): string
    {
        $search = $readsCode ? 0 : Pcre::match(self::CONDITION, $text)[0][1] ?? null;

        if ($search === null) {
            return $text;
        }

        $redacted = '';
        $offset = 0;
        $signs = match (true) {
            $readsCode => '"\'',
            Pcre::match('~\b'.self::ASSIGNMENT.'\s~i', $text) !== null => ',',
            default => '',
        };
        $quotes = ['"' => true, "'" => true];
        $brackets = null;
        $name = 0;

        while (($name = $this->sensitiveNameFrom($text, $name, $search - self::COLUMN_REACH)) !== null
            && ($matches = Pcre::match(self::COMPARISON, $text, max($search, $name))) !== null) {
            [$operator, $start] = $matches[0];
            $search = $start + mb_strlen($operator, '8bit');
            $isEquals = ($matches['equals'][1] ?? -1) >= 0;
            [$column, $isPlain] = $this->sensitiveColumnBefore($text, $start, $signs) ?? [null, false];

            if ($column === null || ($isPlain && $isEquals && $readsCode)) {
                continue;
            }

            $joiner = ($matches['between'][1] ?? -1) >= 0 ? '(?:\|\||\+|(?<=\s)and\s)' : '(?:\|\||\+)';

            do {
                $search += strspn($text, " \t\r\n", $search);
                [$valueStart, $valueEnd] = $readsCode
                    ? $this->sourceComparedValue($text, $search, $column)
                    : $this->comparedValue($text, $search, $column, str_contains($joiner, 'and'), $quotes, $brackets);

                if ($valueEnd > $valueStart) {
                    $redacted .= mb_substr($text, $offset, $valueStart - $offset, '8bit')
                        .$this->placeholder(mb_substr($text, $valueStart, $valueEnd - $valueStart, '8bit'), $readsCode);
                    $offset = $valueEnd;
                }

                $joined = Pcre::matchAt('/(*NO_START_OPT)\G[,)\]}"\'\\\\.]*+(?:'.self::CAST.')?+\s*+'.$joiner.'/i', $text, $valueEnd);
                $search = $valueEnd + mb_strlen($joined, '8bit');
                $joiner = $joined !== '' && ctype_space($joined[-1]) ? '(?:\|\||\+)' : $joiner;
            } while ($joined !== '');
        }

        return $redacted.mb_substr($text, $offset, null, '8bit');
    }

    /**
     * The offset of the first sensitive word in $text from $offset on, when
     * the one at $found is before that. Null when there is none, so that a
     * text full of signs is not read sign by sign where no column can be.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function sensitiveNameFrom(string $text, int $found, int $offset): ?int
    {
        if ($found > 0 && $found >= $offset) {
            return $found;
        }

        $fragments = implode('|', array_map(static fn (string $fragment): string => preg_quote($fragment, '~'), $this->names->fragments));

        return Pcre::match("~{$fragments}~i", $text, max(0, $offset))[0][1] ?? null;
    }

    /**
     * Where the value at $offset outside source starts and ends, without the
     * quotes or the brackets around it. Both are the same offset, the one to
     * go on at, when nothing is to be redacted: a placeholder, another column,
     * a subquery, `null` or a number of tokens.
     *
     * A value without quotes can hold a blank, a comma or a bracket, so it
     * goes on to what follows a value in a statement, and it stays only when
     * all of it is no secret. With $isFirstOfTwo the `and` of a `between` ends
     * it too. $quotes says which quotes still end something further on, so that
     * no search to the end of the text is repeated, and $brackets is what
     * {@see listEnd()} keeps.
     *
     * @param  array<string, bool>  $quotes
     * @param  array{endsAhead: bool, loose: int}|null  $brackets
     * @return array{0: int, 1: int}
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function comparedValue(string $text, int $offset, string $column, bool $isFirstOfTwo, array &$quotes, ?array &$brackets): array
    {
        $call = Pcre::matchAt('/(*NO_START_OPT)\G(?:(?:lower|upper|trim|concat|cast|convert|hex|unhex|any|all|some)\s*+)?+\(/i', $text, $offset);

        if ($call !== '') {
            $start = $offset + mb_strlen($call, '8bit');

            if (Pcre::matchAt('/(*NO_START_OPT)\G\s*+select\b/i', $text, $start) !== '') {
                return [$start, $start];
            }

            $end = $this->listEnd($text, $start, $brackets);

            return $this->holdsNoValue(mb_substr($text, $start, $end - $start, '8bit'), $column, readsCode: false) ? [$end, $end] : [$start, $end];
        }

        $quote = Pcre::matchAt('/(*NO_START_OPT)\G\\\\*+["\']/', $text, $offset);

        // Two names in quotes with a dot between them are a column, not a string.
        if ($quote !== '' && $quotes[$quote[-1]] && Pcre::matchAt('/(*NO_START_OPT)\G"[\w\-]++"\."/', $text, $offset) === '') {
            $start = $offset + mb_strlen($quote, '8bit');
            $quotePattern = preg_quote($quote, '/');

            // A binding is not escaped, so a quote right before another one or a letter is part of it.
            $string = Pcre::matchAt("/(*NO_START_OPT)\\G(?:(?!{$quotePattern}).|{$quotePattern}(?:{$quotePattern}|(?=\\w)))*+{$quotePattern}/s", $text, $start);

            if ($string !== '') {
                return [$start, $start + mb_strlen($string, '8bit') - mb_strlen($quote, '8bit')];
            }

            $quotes[$quote[-1]] = false;
        }

        $end = Pcre::match(self::VALUE_END, $text, $offset)[0][1] ?? mb_strlen($text, '8bit');

        $value = mb_substr($text, $offset, $end - $offset, '8bit');

        if ($isFirstOfTwo) {
            $value = mb_substr($value, 0, Pcre::match('/(?<=\s)and\s/i', $value)[0][1] ?? null, '8bit');
        }

        $value = mb_rtrim($value, " \t\r\n,)}\"'\\.".(str_contains($value, '[') ? '' : ']'), '8bit');
        $end = $offset + mb_strlen($value, '8bit');

        if ($value === ''
            || $this->holdsOnlyPlaceholders(Pcre::replace(['/'.self::CAST.'$/D' => ''], $value), $column)
            || $this->names->isWrittenTokenCount($column, $value)
            || Pcre::matchAt('/\G(?:null|true|false|\[REDACTED\]|(?:`[\w\-]++`\.)*+`[\w\-]++`?|(?:"[\w\-]++"\.)++"[\w\-]++|(?:\[\w++\]\.)++\[\w++|(?:\w++\.)++'.preg_quote($column, '/').')$/iD', $value, 0) !== '') {
            return [$end, $end];
        }

        return [$offset, $end];
    }

    /**
     * {@see comparedValue()} in source, where only a literal that holds more
     * than a variable, or the brackets of a call with one in them, is redacted.
     *
     * @return array{0: int, 1: int}
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function sourceComparedValue(string $text, int $offset, string $column): array
    {
        $call = Pcre::matchAt('/(*NO_START_OPT)\G(?:[a-z]\w*+)?+\(/i', $text, $offset);

        if ($call !== '') {
            $start = $offset + mb_strlen($call, '8bit');

            if (Pcre::matchAt('/(*NO_START_OPT)\G\s*+select\b/i', $text, $start) !== '') {
                return [$start, $start];
            }

            $end = $this->sourceList($text, $start)[1] ?? $start;
            $list = mb_substr($text, $start, $end - $start, '8bit');

            return strpbrk($list, '"\'') === false || $this->holdsNoValue($list, $column, readsCode: true) ? [$end, $end] : [$start, $end];
        }

        $literal = Pcre::matchAt(self::SOURCE_LITERAL, $text, $offset);

        if ($literal === '') {
            $end = $offset + mb_strlen(Pcre::matchAt('/(*NO_START_OPT)\G(?:\?|\{\$[^{}\r\n]++\}|[$:@]?+\w++(?:->\w++|\.\w++)*+)/', $text, $offset), '8bit');

            return [$end, $end];
        }

        // A quote that is doubled is part of the literal.
        while (($text[$offset + mb_strlen($literal, '8bit')] ?? '') === $literal[0] && ($more = Pcre::matchAt(self::SOURCE_LITERAL, $text, $offset + mb_strlen($literal, '8bit'))) !== '') {
            $literal .= $more;
        }

        $quote = $literal[0] === '\\' ? 2 : 1;
        $start = $offset + $quote;
        $end = $offset + mb_strlen($literal, '8bit') - $quote;

        if ($end === $start) {
            return [$end, $end];
        }

        $content = mb_substr($text, $start, $end - $start, '8bit');

        // Of a variable joined to the statement, `'" . $token . "'`, the quotes look like a literal.
        $isCode = Pcre::matchAt('/(*NO_START_OPT)\G["\']?\s*+[.+]\s++(?:\$|[\w\\\\]++(?:\(|::))[^"\']*+["\']?$/D', $content, 0) !== ''
            || Pcre::matchAt('/\G[?%_\s]++$/D', $content, 0) !== ''
            || $this->isVariable(mb_trim($content, '%_', '8bit'));

        return [$isCode ? $end : $start, $end];
    }

    /**
     * The sensitive column that ends right before $offset, where a comparison
     * starts, and whether nothing but its name is there. Null when there is
     * none.
     *
     * A name counts in the quotes a database puts around one, as a key of a
     * JSON column (`"meta"->>'token'`), and bare behind a word or a sign of a
     * condition, a bracket or the quote a condition starts with, since
     * `token in (` is ordinary prose as well. A call or a tuple there counts
     * when it holds a sensitive name.
     *
     * $signs is null for a list. Where one value is compared, code
     * (`(token > limit)`) and markup (`type="password">`) look the same, so
     * there a bare name has to be behind a word or one of $signs, such as the
     * comma of what an update sets, and a double quote may not follow a `=`: see {@see isCodeInQuotes()}.
     *
     * @return array{0: string, 1: bool}|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function sensitiveColumnBefore(string $text, int $offset, ?string $signs = null): ?array
    {
        $end = $this->blanksBefore($text, $offset);

        if ($end >= 3 && strcasecmp(mb_substr($text, $end - 3, 3, '8bit'), 'not') === 0) {
            $end = $this->blanksBefore($text, $end - 3);
        }

        if ($end === 0 || Pcre::matchAt('/\G[\w)"\'`\];]/', $text, $end - 1) === '') {
            return null;
        }

        $before = mb_substr($text, max(0, $end - self::COLUMN_REACH), min($end, self::COLUMN_REACH), '8bit');
        $suffix = str_contains($before, '::') || mb_stripos($before, 'collate', encoding: '8bit') !== false
                    ? Pcre::match('/(?:'.self::CAST.'|\scollate\s++["\w.\-]++)$/Di', $before)[0][0] ?? ''
            : '';
        $end = $this->blanksBefore($text, $end - mb_strlen($suffix, '8bit'));

        if ($end > 0 && $text[$end - 1] === ')') {
            return $this->sensitiveCallBefore($text, $end, $signs);
        }

        if ($end > 0 && $text[$end - 1] === "'") {
            $key = Pcre::match('/->>?\s*+\\\\*+\'([^\',\r\n]++)\'\s*+$/D', mb_substr($before, 0, mb_strlen($before, '8bit') - mb_strlen($suffix, '8bit'), '8bit'))[1][0] ?? '';

            return $this->names->matches($key) ? [mb_trim($key, '$."\\', '8bit'), false] : null;
        }

        $entity = $end > 0 && $text[$end - 1] === ';' ? Pcre::match('/&(?:quot|#0*+34|#x0*+22|#0*+96|#x0*+60);\s*+$/Di', $before)[0][0] ?? '' : '';
        $quoted = $entity !== '' || ($end > 0 && str_contains('"`]', $text[$end - 1]));

        if ($quoted) {
            $end -= max(1, mb_strlen(mb_rtrim($entity, " \t\r\n", '8bit'), '8bit'));

            while ($end > 0 && $text[$end - 1] === '\\') {
                $end--;
            }
        }

        $start = $this->wordStart($text, $end);
        $column = mb_substr($text, $start, $end - $start, '8bit');

        if ($signs !== null) {
            $column = mb_substr($column, (int) mb_strrpos('.'.$column, '.', encoding: '8bit'), null, '8bit');
        }

        if (! $this->names->matches($column)
            || ($quoted ? $signs !== null && $this->isCodeInQuotes($text, $start, $offset) : ! $this->isBehindCondition($text, $start, $signs))) {
            return null;
        }

        return [$column, $suffix === ''];
    }

    /**
     * {@see sensitiveColumnBefore()} for a call or a tuple whose `)` is right
     * before $end. A call that counts something gives a number, a subquery
     * holds no column that is compared, and a `Key (token)=(…)` is read by
     * {@see redactKeyDetails()}.
     *
     * @return array{0: string, 1: bool}|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function sensitiveCallBefore(string $text, int $end, ?string $signs): ?array
    {
        // Read backwards, so the bracket that is open last comes first.
        $before = strrev(mb_substr($text, max(0, $end - self::COLUMN_REACH), min($end, self::COLUMN_REACH), '8bit'));
        $brackets = Pcre::matchAt('/(*NO_START_OPT)\G(\)(?:[^()]++|(?1))*+\()/', $before, 0);

        if ($brackets === '') {
            return null;
        }

        $content = mb_substr(strrev($brackets), 1, -1, '8bit');
        $start = $end - mb_strlen($brackets, '8bit');
        $nameEnd = $this->blanksBefore($text, $start);
        $nameStart = $this->wordStart($text, $nameEnd);
        $name = mb_strtolower(mb_substr($text, $nameStart, $nameEnd - $nameStart, '8bit'), '8bit');

        if (Pcre::matchAt('/(*NO_START_OPT)\G\s*+select\b/i', $content, 0) !== ''
            || Pcre::matchAt('/\G(?:count|sum|avg|key|\w*length)$/D', $name, 0) !== ''
            || (! in_array($name, self::CONDITION_WORDS, true) && ! $this->isBehindCondition($text, $nameStart, $signs))) {
            return null;
        }

        $column = array_find(Pcre::matchAll('/\w++(?!\s*+\()/', $content)[0], $this->names->matches(...));

        return $column === null ? null : [$column, false];
    }

    /**
     * Whether what starts at $offset is right behind a word of a condition or
     * one of $signs, as {@see sensitiveColumnBefore()} asks it of a bare name.
     */
    private function isBehindCondition(string $text, int $offset, ?string $signs): bool
    {
        $before = $this->blanksBefore($text, $offset);

        while ($signs !== null && $before > 0 && $text[$before - 1] === '(') {
            $before = $this->blanksBefore($text, $before - 1);
        }

        if ($before > 0 && str_contains($signs ?? '("\'&|!', $text[$before - 1])) {
            return true;
        }

        $wordStart = $this->wordStart($text, $before);

        return in_array(mb_strtolower(mb_substr($text, $wordStart, $before - $wordStart, '8bit'), '8bit'), self::CONDITION_WORDS, true);
    }

    /**
     * Whether the name at $offset, behind its opening quote, is no column but
     * the value of an attribute (`type="password">`) or the variable of a
     * subscript (`$used[$token] < 5`). $comparison is where the comparison
     * starts.
     */
    private function isCodeInQuotes(string $text, int $offset, int $comparison): bool
    {
        $quote = $text[$comparison - 1];

        if (($quote === '"' && $text[$comparison] === '>') || ($offset > 0 && $text[$offset - 1] === '$')) {
            return true;
        }

        while ($offset > 0 && str_contains('"\\', $text[$offset - 1])) {
            $offset--;
        }

        return $offset > 0 && $text[$offset - 1] === '=';
    }

    /**
     * Where the list of values at $offset ends outside source: at the `)`
     * that is followed by what ends one, or else at the first one, unless a
     * loose one comes later. $state is null for the first list of a text and
     * keeps what does not have to be looked for again for the next one.
     *
     * @param  array{endsAhead: bool, loose: int}|null  $state
     *
     * @param-out array{endsAhead: bool, loose: int}  $state
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function listEnd(string $text, int $offset, ?array &$state): int
    {
        $state ??= ['endsAhead' => true, 'loose' => $this->lastLooseBracket($text)];
        $end = $state['endsAhead'] ? $this->conditionEnd($text, $offset) : null;
        $state['endsAhead'] = $end !== null;

        return max($end ?? $offset + strcspn($text, ')', $offset), $state['loose']);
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
     * Whether the list of $column, a list of lists behind a tuple, holds only
     * placeholders, which in source have any name, or in source a variable.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function holdsNoValue(string $list, string $column, bool $readsCode): bool
    {
        $list = mb_trim(strtr($list, '()', '  '), " \t\r\n", '8bit');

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
