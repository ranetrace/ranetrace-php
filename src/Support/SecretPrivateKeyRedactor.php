<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use UnexpectedValueException;

/**
 * Redacts PEM private keys, in the three forms captured data holds one: in a
 * string ({@see redactPrivateKeys()}), in a window of source lines
 * ({@see redactPrivateKeyBodies()}) and with its lines as the elements of an
 * array ({@see privateKeyElements()}).
 *
 * @internal
 */
final class SecretPrivateKeyRedactor
{
    /**
     * What follows `-----BEGIN` or `-----END` in the marker of a PEM private
     * key: a space and up to 40 characters more before `PRIVATE KEY`. The
     * label is written as one run of 1 to 41 that has to start with the
     * space, not as a space and a run of 0 to 40: under JIT, PCRE2 10.45 to
     * 10.47 can miss a match where a character class repeated from zero up to
     * a bound follows the start of a pattern, which loses every END marker.
     */
    private const string PRIVATE_KEY_LABEL = '(?= )[A-Z0-9 ]{1,41}PRIVATE KEY(?: BLOCK)?-----';

    /**
     * A PEM private key in a string, from its BEGIN marker to the first END
     * marker of a private key, or to the end of the string when it was cut
     * short. What stands between them is not asked, so the newlines of the
     * body can be real or the `\n` of JSON. A public key or a certificate has
     * another label. The body is read once, by the one match that holds it,
     * so the scan stays linear.
     *
     * Source has {@see redactPrivateKeyBodies()} instead, which reads a window
     * that can start or end inside a key and keeps the code around it.
     */
    private const string PRIVATE_KEY = '~-----BEGIN'.self::PRIVATE_KEY_LABEL
        .'(?:[^-]++|-(?!----END'.self::PRIVATE_KEY_LABEL.'))*+(?:-----END'.self::PRIVATE_KEY_LABEL.')?+~';

    /**
     * The fewest base64 characters a line must hold to be taken for the body
     * of a private key in {@see redactPrivateKeyBodies()}. A PEM body line is
     * 64, and the last one of a block is often shorter.
     */
    private const int MIN_KEY_BODY_LINE = 40;

    /** A run of base64, which the body of a private key is made of. */
    private const string KEY_BODY = '[A-Za-z0-9+\/]++={0,2}+';

    /**
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redactPrivateKeys(string $text): string
    {
        return Pcre::replace([self::PRIVATE_KEY => SecretScrubber::REDACTION], $text);
    }

    /**
     * The keys of the elements that hold the body of a private key whose lines
     * are the elements of an array, as `file()` and a split on newlines give
     * them. An END marker alone stays, and {@see PRIVATE_KEY} matches the
     * string the BEGIN marker is in.
     *
     * Everything between the two markers is the key. An array can also hold
     * one of them alone, among values that have nothing to do with it. Then
     * only the base64 values that follow a BEGIN or come before an END without
     * a gap are.
     *
     * @param  array<array-key, mixed>  $values
     * @return list<array-key>
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function privateKeyElements(array $values): array
    {
        // Hardly any array holds a key, and every array comes through here.
        if (! array_any($values, static fn (mixed $value): bool => is_string($value) && str_contains($value, 'PRIVATE KEY'))) {
            return [];
        }

        $values = array_filter($values, static fn (mixed $value): bool => is_string($value) && mb_trim($value, " \t\r\n", '8bit') !== '');
        $keys = array_keys($values);
        $values = array_values($values);
        $body = [];
        $opened = null;
        $lastMarker = -1;

        foreach ($values as $index => $value) {
            [$first, $last] = $this->privateKeyMarkers($value);

            if ($first === null) {
                continue;
            }

            if ($first === 'END') {
                // A last line glued to its marker, not prose that names one.
                if (Pcre::matchAt('/\G\s*+'.self::KEY_BODY.'-----END/', $value, 0) !== '') {
                    $body[] = $index;
                }

                for ($before = $index - 1; $before > $lastMarker && ($opened !== null || $this->isKeyBodyElement($values[$before])); $before--) {
                    $body[] = $before;
                }
            } elseif ($opened !== null) {
                array_push($body, ...$this->keyBodyRun($values, $opened + 1));
            }

            $lastMarker = $index;
            $opened = $last === 'BEGIN' ? $index : null;
        }

        if ($opened !== null) {
            array_push($body, ...$this->keyBodyRun($values, $opened + 1));
        }

        return array_map(static fn (int $index): int|string => $keys[$index], $body);
    }

    /**
     * Replace the body of every private key in a window with the placeholder,
     * leaving its `-----BEGIN ... PRIVATE KEY-----` and `-----END ...-----`
     * markers, each line's indentation and the quotes, `.` and `\n` around the
     * body as they were, so the code still reads as what it is.
     *
     * A window is a cut from the middle of a file, so it can start inside a
     * key: an END marker with no BEGIN before it means everything before it is
     * body. It can also sit wholly inside a long body, with neither marker, so
     * any line that holds nothing but a base64 run of
     * {@see MIN_KEY_BODY_LINE} or more characters, with digits and both cases
     * among them, is redacted as well. Requiring all three keeps a long path
     * or word alone on a line readable, and a real body line has them all.
     * Certificate markers are not private keys, though their body lines can
     * still be caught by that rule.
     *
     * @param  list<string>  $lines
     * @return list<string>
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redactPrivateKeyBodies(array $lines): array
    {
        $marker = '/-----(?<kind>BEGIN|END)'.self::PRIVATE_KEY_LABEL.'/';
        $markers = [];
        $insideKey = null;

        foreach ($lines as $index => $line) {
            $markers[$index] = Pcre::matchAll($marker, $line, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);

            if ($insideKey === null && $markers[$index] !== []) {
                $insideKey = $markers[$index][0]['kind'][0] === 'END';
            }
        }

        $insideKey ??= false;

        foreach ($lines as $index => $line) {
            if ($markers[$index] === []) {
                if ($insideKey || $this->isKeyBodyLine($line)) {
                    $lines[$index] = $this->redactKeyBody($line);
                }

                continue;
            }

            $rebuilt = '';
            $position = 0;

            foreach ($markers[$index] as $found) {
                [$text, $at] = $found[0];
                $before = mb_substr($line, $position, $at - $position, '8bit');
                $rebuilt .= ($insideKey ? $this->redactKeyBody($before) : $before).$text;
                $position = $at + mb_strlen($text, '8bit');
                $insideKey = $found['kind'][0] === 'BEGIN';
            }

            $rest = mb_substr($line, $position, null, '8bit');
            $lines[$index] = $rebuilt.($insideKey ? $this->redactKeyBody($rest) : $rest);
        }

        return $lines;
    }

    /**
     * The kind of the first private key marker in $value, `BEGIN` or `END`,
     * and `BEGIN` when it ends in one whose key is still to come. Null for
     * either when there is none.
     *
     * @return array{0: string|null, 1: string|null}
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function privateKeyMarkers(string $value): array
    {
        if (! str_contains($value, 'PRIVATE KEY')) {
            return [null, null];
        }

        $markers = Pcre::matchAll('/-----(BEGIN|END)'.self::PRIVATE_KEY_LABEL.'(\s*+$)?+/D', $value, PREG_SET_ORDER);

        if ($markers === []) {
            return [null, null];
        }

        $last = $markers[array_key_last($markers)];

        return [$markers[0][1], $last[1] === 'BEGIN' && isset($last[2]) ? 'BEGIN' : null];
    }

    /**
     * The indexes of the values from $from on that can be lines of a key's
     * body, up to the first that cannot.
     *
     * @param  list<string>  $values
     * @return list<int>
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function keyBodyRun(array $values, int $from): array
    {
        $run = [];

        for ($index = $from; isset($values[$index]) && $this->isKeyBodyElement($values[$index]); $index++) {
            $run[] = $index;
        }

        return $run;
    }

    /**
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function isKeyBodyElement(string $value): bool
    {
        return Pcre::matchAt('/\G\s*+'.self::KEY_BODY.'\s*+$/D', $value, 0) !== '';
    }

    /**
     * Whether $line holds nothing but what a private key body line looks like
     * outside its markers, see {@see redactPrivateKeyBodies()}.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function isKeyBodyLine(string $line): bool
    {
        [, $body] = $this->splitKeyBody($line);

        if (mb_strlen($body, '8bit') < self::MIN_KEY_BODY_LINE) {
            return false;
        }

        return Pcre::matchAt('/\G'.self::KEY_BODY.'$/', $body, 0) !== ''
            && strpbrk($body, '0123456789') !== false
            && strpbrk($body, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ') !== false
            && strpbrk($body, 'abcdefghijklmnopqrstuvwxyz') !== false;
    }

    /**
     * $segment with its key body replaced by the placeholder, or as it was
     * when it holds no body.
     */
    private function redactKeyBody(string $segment): string
    {
        [$before, $body, $after] = $this->splitKeyBody($segment);

        return $body === '' ? $segment : $before.SecretScrubber::REDACTION.$after;
    }

    /**
     * $segment split into what surrounds a key body and the body itself: the
     * whitespace, quotes, `.` concatenation and `\n` or `\r` escapes before it,
     * and those plus a trailing `,`, `;` or `)` after it.
     *
     * @return array{0: string, 1: string, 2: string}
     */
    private function splitKeyBody(string $segment): array
    {
        $length = mb_strlen($segment, '8bit');
        $start = 0;

        while ($start < $length) {
            if (str_contains(" \t.\"'", $segment[$start])) {
                $start++;
            } elseif ($segment[$start] === '\\' && in_array($segment[$start + 1] ?? '', ['n', 'r'], true)) {
                $start += 2;
            } else {
                break;
            }
        }

        $end = $length;

        while ($end > $start) {
            if (str_contains(" \t.\"',;)", $segment[$end - 1])) {
                $end--;
            } elseif ($end - 2 >= $start && $segment[$end - 2] === '\\' && in_array($segment[$end - 1], ['n', 'r'], true)) {
                $end -= 2;
            } else {
                break;
            }
        }

        return [
            mb_substr($segment, 0, $start, '8bit'),
            mb_substr($segment, $start, $end - $start, '8bit'),
            mb_substr($segment, $end, null, '8bit'),
        ];
    }
}
