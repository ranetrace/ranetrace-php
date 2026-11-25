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
 * The mbstring functions that take an encoding.
 */
const MBSTRING_FUNCTIONS_WITH_AN_ENCODING = [
    'mb_strlen', 'mb_substr', 'mb_strcut', 'mb_strtolower', 'mb_strtoupper', 'mb_trim', 'mb_rtrim', 'mb_ltrim',
    'mb_strpos', 'mb_strrpos', 'mb_stripos', 'mb_strripos', 'mb_str_pad', 'mb_scrub', 'mb_check_encoding',
    'mb_substr_count', 'mb_str_split', 'mb_ucfirst', 'mb_lcfirst', 'mb_strwidth', 'mb_strimwidth', 'mb_strstr',
    'mb_strrchr', 'mb_stristr', 'mb_convert_case', 'mb_ord', 'mb_chr',
];

/**
 * Every call of such a function in $source that names no encoding, as
 * `function:line`. A call names one with `encoding:`, or by passing `'UTF-8'`
 * or `'8bit'`. A first-class callable (`mb_rtrim(...)`) can name none.
 *
 * @return list<string>
 */
function mbstringCallsWithoutAnEncoding(string $source): array
{
    $tokens = token_get_all($source);
    $found = [];

    foreach ($tokens as $index => $token) {
        if (! is_array($token)
            || ! in_array($token[0], [T_STRING, T_NAME_FULLY_QUALIFIED], true)
            || ! in_array(mb_ltrim($token[1], '\\', encoding: 'UTF-8'), MBSTRING_FUNCTIONS_WITH_AN_ENCODING, true)
            || ($tokens[$index + 1] ?? null) !== '(') {
            continue;
        }

        $depth = 0;
        $named = false;

        for ($position = $index + 1; isset($tokens[$position]); $position++) {
            $current = $tokens[$position];

            if (in_array($current, ['(', '[', '{'], true)) {
                $depth++;
            } elseif (in_array($current, [')', ']', '}'], true) && --$depth === 0) {
                break;
            } elseif ($depth === 1 && is_array($current)) {
                $named = $named
                    || ($current[0] === T_STRING && $current[1] === 'encoding' && ($tokens[$position + 1] ?? null) === ':')
                    || ($current[0] === T_CONSTANT_ENCAPSED_STRING && in_array($current[1], ["'UTF-8'", "'8bit'"], true));
            }
        }

        if (! $named) {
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
]);
