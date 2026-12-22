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
 * Every tag is read once, and end tags are matched to the open elements in the
 * same pass, so the scan stays linear however many are never closed.
 *
 * @internal
 */
final readonly class SecretMarkupRedactor
{
    public function __construct(
        private SensitiveNames $names,
    ) {}

    /**
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redact(string $text): string
    {
        $redacted = '';
        $offset = 0;

        foreach ($this->elements($text) as [$name, $start, $end]) {
            if ($start < $offset) {
                continue;
            }

            $end ??= $this->wordEnd($text, $start, $name);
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
     * where the content starts and where it ends, which is null when no end
     * tag closes it.
     *
     * @return list<array{0: string, 1: int, 2: int|null}>
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function elements(string $text): array
    {
        if (preg_match_all('~<(\\\\?+/)?+([A-Za-z_][\w.\-:]*+)(\s[^<>]*+|/)?+>~', $text, $tags, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        $elements = [];
        $open = [];

        foreach ($tags as $tag) {
            [$written, $start] = $tag[0];
            $name = $tag[2][0];

            if (str_ends_with($written, '/>') || ! $this->names->matches($name)) {
                continue;
            }

            if ($tag[1][0] === '') {
                $open[$name][] = count($elements);
                $elements[] = [$name, $start + mb_strlen($written, '8bit'), null];
            } elseif (($open[$name] ?? []) !== []) {
                $elements[array_pop($open[$name])][2] = $start;
            }
        }

        return $elements;
    }

    /**
     * Where the word ends that is glued to a tag nothing closes, or $offset
     * when none is, or when the tag is the type argument of a generic.
     */
    private function wordEnd(string $text, int $offset, string $name): int
    {
        $before = $text[$offset - mb_strlen("<{$name}>", '8bit') - 1] ?? '';

        if ($before === '_' || ctype_alnum($before) || ! ctype_alnum($text[$offset] ?? '')) {
            return $offset;
        }

        return $offset + strcspn($text, " \t\r\n<\"'", $offset);
    }
}
