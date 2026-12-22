<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use Closure;
use UnexpectedValueException;

/**
 * Redacts a value whose name stands beside it as a value of its own,
 * `{"name":"password","value":"x"}`: a form field, a header or a changed
 * column as an API and an audit log write it. The two can stand in either
 * order, with others between them, in JSON however often it is escaped, in an
 * array of PHP or JavaScript, and in a dump of one.
 *
 * What a value looks like and where it ends is for {@see SecretTextRedactor}
 * to say, which hands over its own reading of one.
 *
 * @internal
 *
 * @phpstan-type Member array{key: string, value: string, start: int, end: int, isPrinted: bool}
 */
final readonly class SecretNamedValueRedactor
{
    /**
     * A key up to where its value starts, with the bracket a dump puts around
     * it in group 1 and its name in group 3. One can follow a line break that
     * is written as `\n`.
     */
    private const string KEY = '~(?:(?<![\w$.\-\\\\])|(?<=\\\\[nrt]))(\[?+)('.SecretTextRedactor::WRITTEN_QUOTE.'|)([\w\-]++)\2\]?+\s*+(?:=>|:(?!:))\s*+~i';

    /** What stands between two members of the same list. */
    private const string SEPARATOR = '~\G(?:[\s,;]|\\\\++[nrt])*+~';

    /** A value that is a list, an object or a call. */
    private const string NESTED = '~(*NO_START_OPT)\G(?!string\(\d)(?:[^\s,;&()\[\]{}"\']*+[\[({]|array\b|object\b|[\w\\\\]++ Object\b)~i';

    /**
     * @param  Closure(string, int, bool): (array{0: string, 1: int, 2: mixed}|null)  $redactValue
     */
    public function __construct(
        private SensitiveNames $names,
        private Closure $redactValue,
    ) {}

    /**
     * Members that follow each other are kept until one does not, and then
     * redacted together when one of them is a sensitive name.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redact(string $text, bool $readsCode): string
    {
        if (strpbrk($text, ':>') === false) {
            return $text;
        }

        $redacted = '';
        $offset = 0;
        $search = 0;
        $members = [];
        $name = null;

        while (($matches = Pcre::match(self::KEY, $text, $search)) !== null) {
            $end = $members === [] ? 0 : $members[array_key_last($members)]['end'];

            if ($end + mb_strlen(Pcre::matchAt(self::SEPARATOR, $text, $end), '8bit') !== $matches[0][1]) {
                $redacted .= $this->redactMembers($text, $offset, $members, $name, $readsCode);
                $members = [];
                $name = null;
            }

            $key = $matches[3][0];
            $search = $matches[0][1] + mb_strlen($matches[0][0], '8bit');

            // `print_r()` puts a key in brackets without quotes, and its value goes on to the end of the line.
            $isPrinted = $matches[1][0] !== '' && $matches[2][0] === '';
            $end = $this->valueEnd($text, $search, $isPrinted, $readsCode, isRedacted: $name !== null && $this->names->isValueKey($key));

            if ($end === $search) {
                continue;
            }

            $value = mb_substr($text, $search, $end - $search, '8bit');
            $members[] = ['key' => $key, 'value' => $value, 'start' => $search, 'end' => $end, 'isPrinted' => $isPrinted];
            $search = $end;

            if ($name === null && $this->names->isNameKey($key) && $this->names->matches($value)) {
                $name = Pcre::replace(['~^string\(\d++\) |'.SecretTextRedactor::WRITTEN_QUOTE.'~i' => ''], $value);
            }
        }

        return $redacted.$this->redactMembers($text, $offset, $members, $name, $readsCode).mb_substr($text, $offset, null, '8bit');
    }

    /**
     * $text from $offset up to the last value of $members that belongs to
     * $name, with those redacted. $offset is moved on to where that ends.
     *
     * @param  list<Member>  $members
     */
    private function redactMembers(string $text, int &$offset, array $members, ?string $name, bool $readsCode): string
    {
        $redacted = '';

        foreach ($name === null ? [] : $members as $member) {
            if (! $this->names->isValueKey($member['key']) || $this->names->isWrittenTokenCount($name, $member['value'])) {
                continue;
            }

            $value = $member['isPrinted'] ? SecretScrubber::REDACTION : ($this->redactValue)($text, $member['start'], $readsCode)[0] ?? $member['value'];
            $redacted .= mb_substr($text, $offset, $member['start'] - $offset, '8bit').$value;
            $offset = $member['end'];
        }

        return $redacted;
    }

    /**
     * Where the value at $offset ends, or $offset itself when it is a list, an
     * object or a call that is not to be redacted, since what it holds can be
     * a name and its value too.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function valueEnd(string $text, int $offset, bool $isPrinted, bool $readsCode, bool $isRedacted): int
    {
        if (! $isRedacted && Pcre::matchAt(self::NESTED, $text, $offset) !== '') {
            return $offset;
        }

        if ($isPrinted) {
            return $offset + mb_strlen(Pcre::matchAt('/\G[^\r\n]++/', $text, $offset), '8bit');
        }

        return ($this->redactValue)($text, $offset, $readsCode)[1]
            ?? $offset + mb_strlen(Pcre::matchAt('~\G(?:'.SecretTextRedactor::WRITTEN_QUOTE.'){2}~i', $text, $offset), '8bit');
    }
}
