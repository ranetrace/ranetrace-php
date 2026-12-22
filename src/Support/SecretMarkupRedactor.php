<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use UnexpectedValueException;

/**
 * Redacts what an XML or HTML element with a sensitive name holds,
 * `<password>x</password>`, up to the end tag that closes it, elements inside
 * it included. An attribute with a sensitive name is a pair that
 * {@see SecretTextRedactor} reads itself.
 *
 * Without an end tag a name in angle brackets is more often a placeholder
 * (`deploy <token>`) or a generic type (`array<Token>`) than an element cut
 * short. So then only the word glued to it is redacted, and not behind a type.
 *
 * The angle brackets can be escaped, as in XML that was put in a page
 * (`&lt;password&gt;`) or in JSON (`\u003Cpassword\u003E`).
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

    public function __construct(
        private SensitiveNames $names,
    ) {}

    /**
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redact(string $text): string
    {
        foreach (self::ANGLE_BRACKETS as $opening => $closing) {
            $text = $this->redactElements($text, $opening, $closing);
        }

        return $text;
    }

    /**
     * {@see redact()} for the elements whose angle brackets match $opening
     * and $closing.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactElements(string $text, string $opening, string $closing): string
    {
        $redacted = '';
        $offset = 0;

        foreach ($this->elements($text, $opening, $closing) as [$name, $tag, $start, $end]) {
            if ($start < $offset) {
                continue;
            }

            $end ??= $this->wordEnd($text, $tag, $start);
            $content = mb_trim(mb_substr($text, $start, $end - $start, '8bit'), " \t\r\n", '8bit');

            if ($content === '' || $this->names->isWrittenTokenCount($name, $content)) {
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

        if (preg_match_all('~'.$opening.'(\\\\?+/)?+([a-z_][\w.\-:]*+)('.$attributes.'|/)?+'.$closing.'~i', $text, $tags, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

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
