<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use UnexpectedValueException;

/**
 * Redacts what an XML or HTML element with a sensitive name holds,
 * `<password>x</password>`, up to the end tag that closes it, elements inside
 * it included, and the `value` of an `<input>` whose `name` is sensitive. An
 * attribute with a sensitive name is a pair that {@see SecretTextRedactor}
 * reads itself.
 *
 * Without an end tag a name in angle brackets is more often a placeholder
 * (`deploy <token>`) or a generic type (`array<Token>`) than an element cut
 * short. So then only the word glued to it is redacted, and not behind a type.
 *
 * The angle brackets can be escaped, as in XML that was put in a page
 * (`&lt;password&gt;`) or in JSON (`\u003Cpassword\u003E`), and the quotes in
 * such a tag as well.
 *
 * Every tag is read once per way to write a bracket, and end tags are matched
 * to the open elements in the same pass, so the scan stays linear however many
 * are never closed.
 *
 * @internal
 */
final readonly class SecretMarkupRedactor
{
    /**
     * The ways an opening and a closing angle bracket are written, as
     * patterns. A run of backslashes is read from its first one only, which
     * keeps a long one from being read again from each.
     */
    private const array ANGLE_BRACKETS = [
        '<' => '>',
        '&lt;' => '&gt;',
        '(?<!\\\\)\\\\++u003c' => '(?<!\\\\)\\\\++u003e',
    ];

    /**
     * An `<input>` up to the `>` that ends it, with its attributes in group 2.
     * A `>` between quotes does not end it, and a quote nothing closes runs to
     * the end of the text. Nothing after the name can make a match fail, so
     * no part of the text is read twice.
     */
    private const string INPUT = '~(<input)(?=[\s/])((?:[^<>"\']++|"[^"]*+(?:"|$)|\'[^\']*+(?:\'|$))*+)~iD';

    /**
     * One attribute: its name in group 1, and its value in group 3 behind the
     * quote in group 2 (with the backslashes that escape it), or in group 4
     * without quotes.
     */
    private const string ATTRIBUTE = '~([^\s"\'<>/=\\\\]++)(?:\s*+=\s*+(?:(\\\\*+["\'])((?:(?!\2).)*+)|([^\s"\'<>\\\\]++)))?+~s';

    /** {@see ATTRIBUTE} in an input whose angle brackets are escaped. */
    private const string ESCAPED_ATTRIBUTE = '~([^\s"\'<>/=\\\\]++)(?:\s*+=\s*+(?:(?<quote>'.SecretTextRedactor::WRITTEN_QUOTE.')('.self::ESCAPED_QUOTED.')\k<quote>?+'
        .'|([^\s"\'<>\\\\]++)))?+~i';

    /**
     * What stands behind the quote in the group `quote`, up to the next one
     * written the same way. A run of backslashes is read as a whole, so that
     * a long one is not compared with that quote from each of its characters.
     */
    private const string ESCAPED_QUOTED = '(?:[^&"\'\\\\]++|(?!\k<quote>)(?:\\\\++|[&"\']))*+';

    /** Text that is only words of letters, none of them long or the scheme of a credential. */
    private const string LABEL = '/^(?:(?!(?:bearer|basic|digest)\b)[a-z\x80-\xff\'\-]{1,15}+[.,:!?]?+(?:\s++|$))++$/iD';

    public function __construct(
        private SensitiveNames $names,
    ) {}

    /**
     * @param  bool  $readsCode  Whether $text is a line of source, where the value of an input can be code.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redact(string $text, bool $readsCode): string
    {
        // Most lines of source hold no input, and one look is cheaper than three.
        if (Pcre::match('~input[\s/]~i', $text) !== null) {
            foreach (self::ANGLE_BRACKETS as $opening => $closing) {
                $text = $this->redactInputs($text, $opening, $closing, $readsCode);
            }
        }

        foreach (self::ANGLE_BRACKETS as $opening => $closing) {
            $text = $this->redactElements($text, $opening, $closing, $readsCode);
        }

        return $text;
    }

    /**
     * {@see redact()} for the inputs whose angle brackets match $opening and
     * $closing.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactInputs(string $text, string $opening, string $closing, bool $readsCode): string
    {
        $isEscaped = $opening !== '<';

        return Pcre::replaceCallback(
            $isEscaped ? $this->escapedInputPattern($opening, $closing) : self::INPUT,
            fn (array $input): string => $input[1].$this->redactInputValue($input[2], $isEscaped ? self::ESCAPED_ATTRIBUTE : self::ATTRIBUTE, $readsCode),
            $text,
        );
    }

    /**
     * {@see INPUT} for escaped angle brackets, where a quote can be escaped as
     * well. Here too nothing after the name can make a match fail.
     */
    private function escapedInputPattern(string $opening, string $closing): string
    {
        return '~('.$opening.'input)(?=[\s/])((?:[^<>"\'&\\\\]++|(?!'.$opening.'|'.$closing.')'
            .'(?:(?<quote>'.SecretTextRedactor::WRITTEN_QUOTE.')'.self::ESCAPED_QUOTED.'(?:\k<quote>|$)|\\\\++|&))*+)~iD';
    }

    /**
     * The attributes of an input, each of which matches $attribute, with its
     * value redacted when its name is sensitive, or its id when it has no
     * name. In source a value can be code, see {@see redactedCode()}.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactInputValue(string $attributes, string $attribute, bool $readsCode): string
    {
        $matches = Pcre::matchAll($attribute, $attributes, PREG_SET_ORDER | PREG_OFFSET_CAPTURE | PREG_UNMATCHED_AS_NULL);
        $names = ['name' => '', 'id' => ''];
        $values = [];

        foreach ($matches as $match) {
            $name = mb_strtolower((string) $match[1][0], '8bit');
            $value = $match[3][0] === null ? $match[4] : $match[3];

            if ((string) $value[0] === '') {
                continue;
            }

            if ($name === 'value') {
                $values[] = $value;
            } elseif (($names[$name] ?? null) === '') {
                $names[$name] = $value[0];
            }
        }

        $name = $names['name'] === '' ? $names['id'] : $names['name'];

        if (! $this->names->matches($name)) {
            return $attributes;
        }

        $redacted = '';
        $end = 0;

        foreach ($values as [$value, $offset]) {
            if (! $this->names->isWrittenTokenCount($name, $value)) {
                $redacted .= mb_substr($attributes, $end, $offset - $end, '8bit')
                    .(($readsCode ? $this->redactedCode($value) : null) ?? SecretScrubber::REDACTION);
                $end = $offset + mb_strlen($value, '8bit');
            }
        }

        return $redacted.mb_substr($attributes, $end, null, '8bit');
    }

    /**
     * $value with its literals redacted when it is a Blade echo, or a call
     * joined to the literals that hold the input (`value="'.csrf_token().'"`),
     * which stays only without a literal of its own. Null for any other value.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactedCode(string $value): ?string
    {
        $code = Pcre::match('/^(?:\{\{[^{}]*+\}\}|\{!![^{}]*!!\}|(["\'])\s*+\.[^"\']*\.\s*+\1)$/D', $value);

        if ($code === null) {
            return null;
        }

        if (isset($code[1])) {
            return $value;
        }

        $redacted = Pcre::replace(['/(["\'])(?:(?!\1)[^\\\\]|\\\\.)++\1/s' => '$1'.SecretScrubber::REDACTION.'$1'], $value, $literals);

        return mb_substr_count($redacted, '"', '8bit') + mb_substr_count($redacted, "'", '8bit') === 2 * $literals ? $redacted : null;
    }

    /**
     * {@see redact()} for the elements whose angle brackets match $opening
     * and $closing. In source the label in a Blade component stays,
     * `<x-app.confirms-password>Turn on`, see {@see LABEL}. The dot in the name
     * tells it from a header, `<x-api-key>`.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactElements(string $text, string $opening, string $closing, bool $readsCode): string
    {
        $redacted = '';
        $offset = 0;

        foreach ($this->elements($text, $opening, $closing) as [$name, $tag, $start, $end]) {
            if ($start < $offset) {
                continue;
            }

            $end ??= $this->wordEnd($text, $tag, $start);
            $content = mb_trim(mb_substr($text, $start, $end - $start, '8bit'), " \t\r\n", '8bit');

            if ($content === ''
                || $this->names->isWrittenTokenCount($name, $content)
                || ($readsCode && Pcre::matchAt('/\Gx-[\w\-]++\./', $name, 0) !== '' && Pcre::match(self::LABEL, $content) !== null)) {
                continue;
            }

            $redacted .= mb_substr($text, $offset, $start - $offset, '8bit').SecretScrubber::REDACTION;
            $offset = $end;
        }

        return $redacted.mb_substr($text, $offset, null, '8bit');
    }

    /**
     * The elements with a sensitive name, in the order they open: the name,
     * where the tag starts, where the content starts and where that ends,
     * which is null when no end tag closes it.
     *
     * @return list<array{0: string, 1: int, 2: int, 3: int|null}>
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function elements(string $text, string $opening, string $closing): array
    {
        $attributes = '\s(?:(?!'.$opening.'|'.$closing.')[^<>])*+';

        $tags = Pcre::matchAll('~'.$opening.'(\\\\?+/)?+([a-z_][\w.\-:]*+)('.$attributes.'|/)?+'.$closing.'~i', $text, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);

        $elements = [];
        $open = [];

        foreach ($tags as $tag) {
            [$written, $start] = $tag[0];
            $name = $tag[2][0];

            if (str_ends_with($tag[3][0] ?? '', '/') || ! $this->names->matches($name)) {
                continue;
            }

            if ($tag[1][0] === '') {
                $open[$name][] = count($elements);
                $elements[] = [$name, $start, $start + mb_strlen($written, '8bit'), null];
            } elseif (($open[$name] ?? []) !== []) {
                $elements[array_pop($open[$name])][3] = $start;
            }
        }

        return $elements;
    }

    /**
     * Where the word ends that is glued at $offset to a tag nothing closes,
     * which starts at $tag, or $offset when none is, or when the tag is the
     * type argument of a generic.
     */
    private function wordEnd(string $text, int $tag, int $offset): int
    {
        $before = $tag === 0 ? '' : $text[$tag - 1];

        if ($before === '_' || ctype_alnum($before) || ! ctype_alnum($text[$offset] ?? '')) {
            return $offset;
        }

        return $offset + strcspn($text, " \t\r\n<\"'", $offset);
    }
}
