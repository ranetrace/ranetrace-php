<?php

declare(strict_types=1);

/*
 * An mbstring function called without an encoding uses the host's
 * `mb_internal_encoding()`. On a host that set it to anything but UTF-8 the
 * SDK then counts bytes for characters and cuts inside one, and the error it
 * was shaping cannot be JSON-encoded and is never sent.
 * `tests/Feature/HostInternalEncodingCaptureTest.php` shows that for the
 * capture paths; this holds every call in `src` to it, the ones no capture
 * in that test reaches included. Pint turns `strlen()` into `mb_strlen()`
 * without an encoding, so a new call can arrive without anyone writing it.
 */

/**
 * The mbstring functions that take an encoding, each with the position of
 * that parameter, counted from zero.
 */
const MBSTRING_ENCODING_POSITIONS = [
    'mb_strlen' => 1, 'mb_strtolower' => 1, 'mb_strtoupper' => 1, 'mb_scrub' => 1, 'mb_check_encoding' => 1,
    'mb_ucfirst' => 1, 'mb_lcfirst' => 1, 'mb_strwidth' => 1, 'mb_ord' => 1, 'mb_chr' => 1,
    'mb_trim' => 2, 'mb_rtrim' => 2, 'mb_ltrim' => 2, 'mb_substr_count' => 2, 'mb_str_split' => 2, 'mb_convert_case' => 2,
    'mb_substr' => 3, 'mb_strcut' => 3, 'mb_strpos' => 3, 'mb_strrpos' => 3, 'mb_stripos' => 3, 'mb_strripos' => 3,
    'mb_strstr' => 3, 'mb_strrchr' => 3, 'mb_stristr' => 3,
    'mb_str_pad' => 4, 'mb_strimwidth' => 4,
];

/**
 * Every call of such a function in $source that names no encoding, as
 * `function:line`. A call names one by passing the literal `'UTF-8'` or
 * `'8bit'` as the encoding argument, by name or in its place: the same words
 * as another argument, such as a needle, name nothing, and a null or a
 * variable leaves the choice to the host. A first-class callable
 * (`mb_rtrim(...)`) can name none.
 *
 * @return list<string>
 */
function mbstringCallsWithoutAnEncoding(string $source): array
{
    $tokens = array_values(array_filter(
        token_get_all($source),
        static fn (array|string $token): bool => ! is_array($token) || $token[0] !== T_WHITESPACE,
    ));
    $found = [];

    foreach ($tokens as $index => $token) {
        $name = is_array($token) && in_array($token[0], [T_STRING, T_NAME_FULLY_QUALIFIED], true)
            ? mb_ltrim($token[1], '\\', encoding: 'UTF-8')
            : null;

        if ($name === null || ! isset(MBSTRING_ENCODING_POSITIONS[$name]) || ($tokens[$index + 1] ?? null) !== '(') {
            continue;
        }

        $depth = 0;
        $named = null;
        $arguments = [[]];

        for ($position = $index + 1; isset($tokens[$position]); $position++) {
            $current = $tokens[$position];

            // An interpolation opens with a token of its own and closes with a plain `}`.
            if (in_array($current, ['(', '[', '{'], true) || (is_array($current) && in_array($current[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true))) {
                $depth++;
            } elseif (in_array($current, [')', ']', '}'], true) && --$depth === 0) {
                break;
            }

            if ($depth !== 1 || $position === $index + 1) {
                continue;
            }

            if ($current === ',') {
                $arguments[] = [];

                continue;
            }

            if (is_array($current) && $current[0] === T_STRING && $current[1] === 'encoding' && ($tokens[$position + 1] ?? null) === ':') {
                $named = array_key_last($arguments);
                $position++;

                continue;
            }

            $arguments[array_key_last($arguments)][] = is_array($current) ? $current[1] : $current;
        }

        $encoding = $arguments[$named ?? MBSTRING_ENCODING_POSITIONS[$name]] ?? [];

        if (! (count($encoding) === 1 && in_array(mb_trim($encoding[0], '\'"', encoding: 'UTF-8'), ['UTF-8', '8bit'], true))) {
            $found[] = $token[1].':'.$token[2];
        }
    }

    return $found;
}

test('every mbstring call in src names its encoding', function (): void {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2).'/src', FilesystemIterator::SKIP_DOTS));
    $found = [];

    foreach ($files as $file) {
        foreach (mbstringCallsWithoutAnEncoding((string) file_get_contents($file->getPathname())) as $call) {
            $found[] = $file->getFilename().' '.$call;
        }
    }

    expect($found)->toBe([]);
});

test('the guard reads a call with and without an encoding', function (string $call, array $found): void {
    expect(mbstringCallsWithoutAnEncoding("<?php\n".$call.';'))->toBe($found);
})->with([
    'no encoding' => ['mb_strlen($value)', ['mb_strlen:2']],
    'a named encoding' => ["mb_strlen(\$value, encoding: 'UTF-8')", []],
    'a positional encoding' => ["mb_substr(\$value, 0, 5, 'UTF-8')", []],
    'bytes' => ["mb_strlen(\$value, '8bit')", []],
    'an encoding of an inner call only' => ["mb_strtolower(mb_trim(\$value, encoding: 'UTF-8'))", ['mb_strtolower:2']],
    'a first-class callable' => ['array_map(mb_rtrim(...), $lines)', ['mb_rtrim:2']],
    'a fully qualified call' => ['\mb_strlen($value)', ['\mb_strlen:2']],
    'a function that takes no encoding' => ["mb_substitute_character('none')", []],
    'an encoding name passed as another argument' => ["mb_strpos(\$value, 'UTF-8')", ['mb_strpos:2']],
    'an encoding name one place too early' => ["mb_substr(\$value, 0, 'UTF-8')", ['mb_substr:2']],
    'a space before the bracket' => ['mb_strlen ($value)', ['mb_strlen:2']],
    'a space before the bracket, with an encoding' => ["mb_strlen (\$value, encoding: 'UTF-8')", []],
    'a double-quoted encoding' => ['mb_strlen($value, "UTF-8")', []],
    'a named encoding of null' => ['mb_strlen($value, encoding: null)', ['mb_strlen:2']],
    'a named encoding from a variable' => ['mb_strlen($value, encoding: $encoding)', ['mb_strlen:2']],
    'a named encoding that is not one of the two' => ["mb_strlen(\$value, encoding: 'ASCII')", ['mb_strlen:2']],
    'a named encoding in the place of another argument' => ["mb_substr(\$value, 0, encoding: '8bit')", []],
    'an interpolated argument before an inner encoding' => ["mb_strtolower(htmlspecialchars(\"{\$name}\", encoding: 'UTF-8'))", ['mb_strtolower:2']],
    'an interpolated argument with an encoding' => ["mb_strlen(\"{\$name}\", 'UTF-8')", []],
    'a dollar-brace interpolation before an inner encoding' => ["mb_strtolower(htmlspecialchars(\"\${name}\", encoding: 'UTF-8'))", ['mb_strtolower:2']],
]);
