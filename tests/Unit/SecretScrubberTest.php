<?php

declare(strict_types=1);

use PHPUnit\Framework\ExpectationFailedException;
use Ranetrace\Php\Support\DataSanitizer;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\SecretScrubber;

function scrubber(array $overrides = []): SecretScrubber
{
    $config = testConfig($overrides);

    return new SecretScrubber($config, new InternalLogger($config));
}

/**
 * One source line scrubbed as a window of its own.
 */
function scrubSourceLine(string $line): string
{
    return scrubber()->scrubSource([$line])[0];
}

/**
 * How many times longer the large input of a shape may take to scrub than the
 * small one. The large input is four times the small one, so a linear scrub
 * takes about four times as long and a quadratic one about sixteen times. Eight
 * sits between the two, far enough from both that neither a noisy linear run
 * nor a real quadratic one lands on the wrong side.
 */
const SCRUB_GROWTH_BOUND = 8;

/**
 * Below this time for the large input, in nanoseconds, a shape passes without
 * the ratio check: at a few milliseconds, timer resolution and fixed overhead
 * swamp the ratio. A quadratic scrub of these inputs takes hundreds of
 * milliseconds at the large size, so it cannot hide under this floor.
 */
const SCRUB_GROWTH_FLOOR = 5_000_000;

/**
 * The most rounds measured. A second round runs only when the ratio of the
 * first is over the bound, and each round keeps the fastest time seen for
 * each size, because a context switch can only make a run slower.
 */
const SCRUB_GROWTH_ROUNDS = 5;

/**
 * Whether the fastest times of a quarter-size and a full-size run, in
 * nanoseconds, show a scrub that grows about linearly.
 */
function scrubGrewLinearly(int $small, int $large): bool
{
    return $large < SCRUB_GROWTH_FLOOR || $large <= $small * SCRUB_GROWTH_BOUND;
}

/**
 * Asserts that a scrub gives the expected output for a shape at a quarter of
 * its size and at its full size, and that its time grows about linearly
 * between the two.
 *
 * @param  Closure(int): array{0: mixed, 1: mixed}  $shape  the input and the expected output at a scale, where 4 is the full size and 1 a quarter of it
 * @param  Closure(mixed): mixed  $scrub
 * @return array{small: int, large: int} the fastest time seen for each size, in nanoseconds
 */
function expectScrubStaysLinear(string $label, Closure $shape, Closure $scrub): array
{
    [$smallInput, $smallExpected] = $shape(1);
    [$largeInput, $largeExpected] = $shape(4);

    $small = PHP_INT_MAX;
    $large = PHP_INT_MAX;

    for ($round = 1; $round <= SCRUB_GROWTH_ROUNDS; $round++) {
        $started = hrtime(true);
        $smallResult = $scrub($smallInput);
        $small = min($small, hrtime(true) - $started);

        $started = hrtime(true);
        $largeResult = $scrub($largeInput);
        $large = min($large, hrtime(true) - $started);

        if ($round === 1) {
            expect($smallResult)->toBe($smallExpected, $label.', at a quarter of its size')
                ->and($largeResult)->toBe($largeExpected, $label);
        }

        $grewLinearly = scrubGrewLinearly($small, $large);

        if ($grewLinearly) {
            break;
        }
    }

    expect($grewLinearly)->toBeTrue(sprintf(
        '%s: the full size took %.1f ms to scrub, more than %d times the %.1f ms of a quarter of it',
        $label,
        $large / 1_000_000,
        SCRUB_GROWTH_BOUND,
        $small / 1_000_000,
    ));

    return ['small' => $small, 'large' => $large];
}

test('it redacts values under sensitive keys', function (): void {
    $result = scrubber()->scrub([
        'password' => 'hunter2',
        'api_key' => 'sk_live_123',
        'token' => 'abc',
        'authorization' => 'Bearer xyz',
        'username' => 'alice',
    ]);

    expect($result['password'])->toBe('[REDACTED]')
        ->and($result['api_key'])->toBe('[REDACTED]')
        ->and($result['token'])->toBe('[REDACTED]')
        ->and($result['authorization'])->toBe('[REDACTED]')
        ->and($result['username'])->toBe('alice');
});

test('it matches sensitive keys case-insensitively and as substrings', function (): void {
    $result = scrubber()->scrub([
        'API_KEY' => 'x',
        'Stripe_Secret' => 'y',
        'csrf_token' => 'z',
        'safe' => 'keep',
    ]);

    expect($result['API_KEY'])->toBe('[REDACTED]')
        ->and($result['Stripe_Secret'])->toBe('[REDACTED]')
        ->and($result['csrf_token'])->toBe('[REDACTED]')
        ->and($result['safe'])->toBe('keep');
});

test('it redacts nested sensitive keys and the whole sensitive subtree', function (): void {
    $result = scrubber()->scrub([
        'user' => [
            'name' => 'bob',
            'credentials' => ['password' => 'p', 'pin' => '1234'],
        ],
        'authorization' => ['scheme' => 'Bearer', 'value' => 'tok'],
    ]);

    expect($result['user']['name'])->toBe('bob')
        ->and($result['user']['credentials'])->toBe('[REDACTED]')
        ->and($result['authorization'])->toBe('[REDACTED]');
});

test('a plain object in captured data is scrubbed by key as an array is', function (): void {
    $data = DataSanitizer::sanitizeForSerialization((object) ['id' => 7, 'login' => (object) ['password' => 'S3cr3t']]);

    expect(scrubber()->scrubDeep($data))->toBe(['id' => 7, 'login' => ['password' => '[REDACTED]']]);
});

test('it keeps a token count and still redacts every other value under its name', function (): void {
    $counts = ['max_tokens' => 4096, 'promptTokens' => 12, 'X-RateLimit-Remaining-Tokens' => 0, 'token_count' => 7, 'tokenCount' => 8, 'tokens' => 512];
    $redacted = [
        'max_tokens' => '4096',
        'api_tokens' => ['a', 'b'],
        'refresh_tokens' => 'abc',
        'Tokens' => '4096',
        'TOKENS' => [512],
        'input_tokens' => 1.5,
        'output_tokens' => -1,
        'user_tokens' => 1234567890123,
        'token' => 123456,
        'login_token' => 123456,
        'secret_tokens' => 12,
        'tokenCountHash' => 12,
    ];

    expect(scrubber()->scrub($counts))->toBe($counts)
        ->and(scrubber()->scrubDeep(['usage' => $counts]))->toBe(['usage' => $counts])
        ->and(scrubber()->scrub($redacted))->toBe(array_fill_keys(array_keys($redacted), '[REDACTED]'))
        ->and(scrubber(['scrubbing' => ['extra_keys' => ['max_tokens']]])->scrub(['max_tokens' => 4096]))->toBe(['max_tokens' => '[REDACTED]'], 'a name the host lists itself')
        ->and(scrubber()->scrubUrl('https://a.test/x?max_tokens=4096&api_tokens=S3cr3t&token=123456'))
        ->toBe('https://a.test/x?max_tokens=4096&api_tokens=[REDACTED]&token=[REDACTED]');
});

test('a name that ends in a token count keeps a plain whole number', function (): void {
    $counts = ['promptTokenCount' => 12, 'candidatesTokenCount' => 345, 'totalTokenCount' => 0, 'prompt_token_count' => 12, 'TOTAL_TOKEN_COUNT' => 357];
    $redacted = [
        'promptTokenCount' => '12',
        'totalTokenCount' => 1234567890123,
        'prompt_token_count' => -1,
        'token_count_code' => 123456,
        'accountToken' => 123456,
        'passwordTokenCount' => 12,
    ];
    $json = '{"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount": 345,"prompt_token_count":0}}';

    expect(scrubber()->scrubDeep(['usage' => $counts]))->toBe(['usage' => $counts])
        ->and(scrubber()->scrub($redacted))->toBe(array_fill_keys(array_keys($redacted), '[REDACTED]'))
        ->and(scrubber()->scrubString($json))->toBe($json)
        ->and(scrubSourceLine("'totalTokenCount' => 4_096,"))->toBe("'totalTokenCount' => 4_096,")
        ->and(scrubber()->scrubString('promptTokenCount=12ab total_token_count: "12" tokenCounter=12'))
        ->toBe('promptTokenCount=[REDACTED] total_token_count: "[REDACTED]" tokenCounter=[REDACTED]');
});

test('the details of a token count keep their counts and lose everything else', function (): void {
    $kept = [
        'prompt_tokens_details' => ['cached_tokens' => 0, 'audio_tokens' => 3, 'text' => 9],
        'completionTokensDetails' => ['reasoningTokens' => 12, 'cached' => ['ephemeral_5m' => 7]],
        'input_tokens_details' => [],
    ];

    expect(scrubber()->scrubDeep(['usage' => $kept]))->toBe(['usage' => $kept])
        ->and(scrubber()->scrub([
            'promptTokensDetails' => [
                ['modality' => 'TEXT', 'tokenCount' => 5, 'token' => 123456, 'secret' => ['a' => 1]],
                123456,
                'cached_tokens' => '0',
                'score' => 1.5,
                'user' => null,
                'code' => 1234567890123,
            ],
        ]))->toBe([
            'promptTokensDetails' => [
                ['modality' => '[REDACTED]', 'tokenCount' => 5, 'token' => '[REDACTED]', 'secret' => '[REDACTED]'],
                '[REDACTED]',
                'cached_tokens' => '[REDACTED]',
                'score' => '[REDACTED]',
                'user' => '[REDACTED]',
                'code' => '[REDACTED]',
            ],
        ])
        ->and(scrubber()->scrub(['prompt_tokens_details' => 'abc', 'output_tokens_details' => 12, 'api_token_details' => ['id' => 5], 'secret_tokens_details' => ['id' => 5]]))
        ->toBe(['prompt_tokens_details' => '[REDACTED]', 'output_tokens_details' => '[REDACTED]', 'api_token_details' => '[REDACTED]', 'secret_tokens_details' => '[REDACTED]']);
});

test('the details of a token count stay readable in text when they hold only counts', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubSourceLine($text))->toBe($text);
})->with([
    'json' => ['{"usage":{"prompt_tokens":12,"prompt_tokens_details":{"cached_tokens":0, "audio_tokens" : 3},"completionTokensDetails":{ "text":5 }}}'],
    'json inside json' => ['"{\\"input_tokens_details\\":{\\"cached_tokens\\":0,\\"audio_tokens\\":3}}"'],
    'json with escaped quotes' => ['{&quot;input_tokens_details&quot;:{&quot;cached_tokens&quot;:0}} {\\u0022input_tokens_details\\u0022:{\\u0022cached_tokens\\u0022:0}}'],
    'an array and an empty one' => ["['input_tokens_details' => ['cached_tokens' => 0, 'audio_tokens' => 3,], 'output_tokens_details' => []]"],
]);

test('the details of a token count are redacted in text when they hold anything else', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'a string' => ['{"prompt_tokens_details":{"cached_tokens":0,"user":"S3cr3t"},"id":7}', '{"prompt_tokens_details":[REDACTED],"id":7}'],
    'a number under a single token' => ['{"prompt_tokens_details":{"cached_tokens":0,"token":123456},"id":7}', '{"prompt_tokens_details":[REDACTED],"id":7}'],
    'a list of numbers' => ['{"prompt_tokens_details":[123456],"id":7}', '{"prompt_tokens_details":[REDACTED],"id":7}'],
    'a number longer than a count' => ['{"prompt_tokens_details":{"a":1234567890123},"id":7}', '{"prompt_tokens_details":[REDACTED],"id":7}'],
    'an object inside it' => ['{"prompt_tokens_details":{"cached":{"a":1}},"id":7}', '{"prompt_tokens_details":[REDACTED],"id":7}'],
    'more counts than such details hold' => ['{"prompt_tokens_details":{'.str_repeat('"a":1,', 100_000).'"b":2},"id":7}', '{"prompt_tokens_details":[REDACTED],"id":7}'],
    'an object cut short' => ['{"prompt_tokens_details":{"cached_tokens":0,"us', '{"prompt_tokens_details":[REDACTED]'],
]);

test('it redacts a value in json that is inside a json string', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'one level deep' => [
        '{"body":"{\\"user\\":\\"bob\\",\\"password\\":\\"S3 cr,3t\\",\\"id\\":7}"}',
        '{"body":"{\\"user\\":\\"bob\\",\\"password\\":\\"[REDACTED]\\",\\"id\\":7}"}',
    ],
    'two levels deep' => [
        '"{\\\\\\"token\\\\\\": \\\\\\"S3cr3t\\\\\\"}"',
        '"{\\\\\\"token\\\\\\": \\\\\\"[REDACTED]\\\\\\"}"',
    ],
    'a quote and a backslash in the value' => [
        '{\\"token\\":\\"a\\\\\\"b\\\\\\\\\\",\\"id\\":7}',
        '{\\"token\\":\\"[REDACTED]\\",\\"id\\":7}',
    ],
    'an object as the value' => [
        '{\\"secrets\\":{\\"a\\":\\"b}c\\",\\"d\\":[\\"e\\"]},\\"id\\":7}',
        '{\\"secrets\\":[REDACTED],\\"id\\":7}',
    ],
    'a number, a count and an empty value' => [
        '{\\"token\\":123456,\\"max_tokens\\":4096,\\"secret\\":\\"\\"}',
        '{\\"token\\":[REDACTED],\\"max_tokens\\":4096,\\"secret\\":\\"\\"}',
    ],
    'a value cut short, inside the string that holds it' => [
        '{"body":"{\\"password\\":\\"S3cr","id":7}',
        '{"body":"{\\"password\\":\\"[REDACTED]","id":7}',
    ],
    'a pair that is not json' => ['"password=\\"S3 cr3t\\" sent"', '"password=\\"[REDACTED]\\" sent"'],
]);

test('it redacts a value in json whose quotes are written as an escape or an entity', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected)
        ->and(scrubSourceLine($text))->toBe($expected);
})->with([
    'as json escapes' => [
        '"{\\u0022user\\u0022:\\u0022bob\\u0022,\\u0022password\\u0022:\\u0022S3 cr,3t\\u0022,\\u0022id\\u0022:7}"',
        '"{\\u0022user\\u0022:\\u0022bob\\u0022,\\u0022password\\u0022:\\u0022[REDACTED]\\u0022,\\u0022id\\u0022:7}"',
    ],
    'as json escapes, with a quote and a backslash in the value' => [
        '{\\u0022token\\u0022:\\u0022a\\\\\\u0022b\\\\\\\\\\u0022,\\u0022id\\u0022:7}',
        '{\\u0022token\\u0022:\\u0022[REDACTED]\\u0022,\\u0022id\\u0022:7}',
    ],
    'as json escapes, cut short inside the string that holds it' => [
        '{"body":"{\\u0022password\\u0022:\\u0022S3cr","id":7}',
        '{"body":"{\\u0022password\\u0022:\\u0022[REDACTED]","id":7}',
    ],
    'as entities' => [
        '{&quot;user&quot;:&quot;bob&quot;,&quot;password&quot;:&quot;S3 cr,3&amp;t&quot;,&quot;id&quot;:7}',
        '{&quot;user&quot;:&quot;bob&quot;,&quot;password&quot;:&quot;[REDACTED]&quot;,&quot;id&quot;:7}',
    ],
    'as entities, with a quote in the value' => ['{&quot;token&quot;:&quot;a\\&quot;b&quot;,&quot;id&quot;:7}', '{&quot;token&quot;:&quot;[REDACTED]&quot;,&quot;id&quot;:7}'],
    'as entities, cut short in an attribute' => ['<div data-page="{&quot;token&quot;:&quot;S3 cr3t" id="app">', '<div data-page="{&quot;token&quot;:&quot;[REDACTED]" id="app">'],
    'single quotes as entities' => ['password = &#039;S3 cr3t&#039; sent', 'password = &#039;[REDACTED]&#039; sent'],
    'an attribute of escaped xml' => ['&lt;user password=&quot;S3 cr3t&quot;/&gt;', '&lt;user password=&quot;[REDACTED]&quot;/&gt;'],
    'an authorization header' => ['{&quot;Authorization&quot;:&quot;Token S3 cr3t&quot;}', '{&quot;Authorization&quot;:&quot;[REDACTED]&quot;}'],
]);

test('a number and an object in json with escaped quotes are read as in any json', function (): void {
    expect(scrubber()->scrubString('{&quot;token&quot;:123456,&quot;max_tokens&quot;:4096,&quot;secret&quot;:&quot;&quot;}'))
        ->toBe('{&quot;token&quot;:[REDACTED],&quot;max_tokens&quot;:4096,&quot;secret&quot;:&quot;&quot;}')
        ->and(scrubber()->scrubString('{\\u0022token\\u0022:123456,\\u0022max_tokens\\u0022:4096,\\u0022secret\\u0022:\\u0022\\u0022}'))
        ->toBe('{\\u0022token\\u0022:[REDACTED],\\u0022max_tokens\\u0022:4096,\\u0022secret\\u0022:\\u0022\\u0022}')
        ->and(scrubber()->scrubString('{&quot;secrets&quot;:{&quot;a&quot;:&quot;b}c&quot;,&quot;d&quot;:[&quot;e&quot;]},&quot;id&quot;:7}'))
        ->toBe('{&quot;secrets&quot;:[REDACTED],&quot;id&quot;:7}')
        ->and(scrubber()->scrubString('{\\u0022secrets\\u0022:{\\u0022a\\u0022:\\u0022b}c\\u0022},\\u0022id\\u0022:7}'))
        ->toBe('{\\u0022secrets\\u0022:[REDACTED],\\u0022id\\u0022:7}');
});

test('escaped quotes around a sensitive word without a value stay readable', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubSourceLine($text))->toBe($text);
})->with([
    'prose' => ['The field &quot;password&quot; is required, and so is \\u0022token\\u0022 in the body.'],
    'other names' => ['{&quot;name&quot;:&quot;Bob&quot;,\\u0022id\\u0022:7}'],
    'a query string in a page' => ['<a href="/x?page=2&amp;sort=name&amp;id=7">The token &amp; the secret</a>'],
]);

test('scrubSource redacts a value in json that is written in a string literal', function (): void {
    expect(scrubSourceLine('$body = "{\\"password\\":\\"S3 cr3t\\",\\"id\\":7}";'))->toBe('$body = "{\\"password\\":\\"[REDACTED]\\",\\"id\\":7}";');
});

test('a query pair is redacted when its key is percent-encoded or its value is a pair itself', function (string $url, string $expected): void {
    expect(scrubber()->scrubUrl($url))->toBe($expected)
        ->and(scrubber()->scrubString("GET {$url} failed"))->toBe("GET {$expected} failed");
})->with([
    'encoded brackets' => ['https://a.test/x?user%5Bpassword%5D=S3cr3t&page=2', 'https://a.test/x?user%5Bpassword%5D=[REDACTED]&page=2'],
    'an encoded letter' => ['https://a.test/x?page=2&pass%77ord=S3cr3t', 'https://a.test/x?page=2&pass%77ord=[REDACTED]'],
    'encoded twice' => ['https://a.test/x?user%255Bpassword%255D=S3cr3t', 'https://a.test/x?user%255Bpassword%255D=[REDACTED]'],
    'an encoded url in a value' => [
        'https://a.test/login?next=https%3A%2F%2Fa.test%2Fr%3Ftoken%3DS3cr3t%26a%3D1&page=2',
        'https://a.test/login?next=[REDACTED]&page=2',
    ],
    'encoded json in a value' => ['https://a.test/x?q=%7B%22token%22%3A%22S3cr3t%22%7D&page=2', 'https://a.test/x?q=[REDACTED]&page=2'],
    'an encoded value without a secret' => ['https://a.test/x?next=%2Forders%3Fpage%3D2&q=token%20expired', 'https://a.test/x?next=%2Forders%3Fpage%3D2&q=token%20expired'],
    'a count' => ['https://a.test/x?limits%5Bmax_tokens%5D=4096&max_tokens=4096', 'https://a.test/x?limits%5Bmax_tokens%5D=[REDACTED]&max_tokens=4096'],
    'a pair as the value' => ['https://a.test/x?utm_campaign=password=S3cr3t&page=2', 'https://a.test/x?utm_campaign=password=[REDACTED]&page=2'],
]);

test('a pair as the value of a query pair is redacted up to the end of that value', function (): void {
    expect(scrubber()->scrubUrl('https://a.test/x?utm_campaign=password=S3,cr;3t&page=2'))
        ->toBe('https://a.test/x?utm_campaign=password=[REDACTED]&page=2')
        ->and(scrubber()->scrubUrl('https://a.test/x?token%3DS3cr3t'))->toBe('https://a.test/x?[REDACTED]');
});

test('scrubDeep redacts a string value that is a pair with a sensitive key', function (string $value, string $expected): void {
    // What `?utm_campaign=password=x` leaves under `utm_campaign`.
    expect(scrubber()->scrubDeep(['utm_campaign' => $value]))->toBe(['utm_campaign' => $expected]);
})->with([
    'one pair' => ['password=S3cr3t', 'password=[REDACTED]'],
    'with a slash in it' => ['password=S3/cr3t', 'password=[REDACTED]'],
    'with a space in it' => ['password=S3 cr3t', 'password=[REDACTED]'],
    'among others' => ['a=1&token=S3cr3t&max_tokens=4096', 'a=1&token=[REDACTED]&max_tokens=4096'],
    'another pair' => ['source=mail', 'source=mail'],
]);

test('scrubDeep redacts the secrets of a url that is the value of a pair', function (string $value, string $expected): void {
    expect(scrubber()->scrubDeep(['query' => $value], ['SEG']))->toBe(['query' => $expected]);
})->with([
    'a relative url with a fragment' => ['next=/reset?token=S3cr3t#top', 'next=/reset?token=[REDACTED]#top'],
    'an absolute url with a query and a fragment' => ['redirect=https://x.test/cb?a=1&token=S3cr3t#x', 'redirect=https://x.test/cb?a=1&token=[REDACTED]#x'],
    'a url that is no clean query' => ['next=https://x.test/{id}/SEG?token=S3cr3t', 'next=https://x.test/{id}/[REDACTED]?token=[REDACTED]'],
    'a secret in the fragment' => ['state=1&code=2#access_token=1/S3cr3t', 'state=1&code=2#access_token=[REDACTED]'],
    'a secret in the fragment, without a slash' => ['state=1&code=2#access_token=S3cr3t', 'state=1&code=2#access_token=[REDACTED]'],
    'an array parameter' => ['next=/r?token%5B%5D=S3cr3t', 'next=[REDACTED]'],
    'an array parameter with an index, encoded' => ['next=%2Fr%3Ftoken%5B0%5D%3DS3cr3t', 'next=[REDACTED]'],
    'a declared path segment' => ['redirect=https://a.test/reset/SEG', 'redirect=https://a.test/reset/[REDACTED]'],
    'a declared path segment before another pair' => ['a=1&redirect=/reset/SEG&b=2', 'a=1&redirect=/reset/[REDACTED]&b=2'],
    'a declared segment in a hash route' => ['a=1&redirect=/app#/reset/SEG', 'a=1&redirect=/app#/reset/[REDACTED]'],
    'a sensitive key before a fragment' => ['token=S3cr3t#S3cr3t', 'token=[REDACTED]'],
    'no secret' => ['redirect=https://a.test/x?a=1#top', 'redirect=https://a.test/x?a=1#top'],
]);

test('scrubDeep redacts a query-shaped fragment that is a value of its own', function (): void {
    expect(scrubber()->scrubDeep(['hash' => '#access_token=S3cr3t&state=1', 'color' => '#ff0000', 'title' => '# Set a token=x']))
        ->toBe(['hash' => '#access_token=[REDACTED]&state=1', 'color' => '#ff0000', 'title' => '# Set a token=x']);
});

test('scrubDeep reads a value that starts as a pair and is no query string as text', function (string $value, string $expected): void {
    expect(scrubber()->scrubDeep(['line' => $value]))->toBe(['line' => $expected]);
})->with([
    'a blank in it' => ['a=1&token=S3cr3t def', 'a=1&token=[REDACTED] def'],
    'pairs with a blank between them' => ['user=5 token=S3cr3t action=login', 'user=5 token=[REDACTED] action=login'],
    'a connection string' => ['host=db.test user=app password=S3cr3t', 'host=db.test user=app password=[REDACTED]'],
    'a statement' => ['sql=update t set `token` = S3cr3t where `token` like S3cr3t', 'sql=update t set `token` = [REDACTED] where `token` like [REDACTED]'],
    'lines' => ["APP_ENV=local\nDB_PASSWORD=S3cr3t\nAPP_URL=https://a.test", "APP_ENV=local\nDB_PASSWORD=[REDACTED]\nAPP_URL=https://a.test"],
    'no secret' => ['took=12 ms for (page 2)', 'took=12 ms for (page 2)'],
    'not a pair' => ['not a pair, token=abc stays', 'not a pair, token=abc stays'],
]);

test('scrubDeep hands the callable the url in a pair without its key', function (): void {
    $seen = [];

    $result = scrubber()->scrubDeep(['query' => 'a=1&next=/reset/AAA?token=live#top'], function (string $url) use (&$seen): array {
        $seen[] = $url;

        return ['AAA'];
    });

    expect($result)->toBe(['query' => 'a=1&next=/reset/[REDACTED]?token=[REDACTED]#top'])
        ->and($seen)->toBe(['/reset/AAA?token=live#top']);
});

test('the value of an array parameter with a sensitive name is redacted in text', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'an empty index' => ['password[]=S3cr3t rest', 'password[]=[REDACTED] rest'],
    'a number' => ['token[0]=S3cr3t&a=1', 'token[0]=[REDACTED]&a=1'],
    'a name' => ['user[plainPassword][first]=S3cr3t', 'user[plainPassword][first]=[REDACTED]'],
    'blanks around the sign' => ['password[] = S3cr3t', 'password[] = [REDACTED]'],
    'a colon' => ['password[0]: S3cr3t', 'password[0]: [REDACTED]'],
    'a json key' => ['{"user[password]":"S3cr3t","tokens[]" : "S3cr3t"}', '{"user[password]":"[REDACTED]","tokens[]" : "[REDACTED]"}'],
    'a json key in a json string' => ['{\\"user[password]\\":\\"S3cr3t\\"}', '{\\"user[password]\\":\\"[REDACTED]\\"}'],
    'a comparison' => ['if ($token[0] === T_STRING)', 'if ($token[0] === T_STRING)'],
    'a ternary' => ['is_array($token) ? $token[1] : $text', 'is_array($token) ? $token[1] : $text'],
]);

test('scrubSource leaves only a label in a blade component with a sensitive word in its name', function (string $content, bool $stays): void {
    expect(scrubSourceLine("<x-app.confirms-password wire:then=\"on\">{$content}</x-app.confirms-password>"))
        ->toBe('<x-app.confirms-password wire:then="on">'.($stays ? $content : '[REDACTED]').'</x-app.confirms-password>');
})->with([
    'words' => ["Don't ask again, please!", true],
    'one word' => ['Herstel', true],
    'a word with a digit' => ['Turn on S3cr3t', false],
    'a long word' => ['abcdefghijklmnop', false],
    'a scheme' => ['Bearer abcdef', false],
    'a scheme behind a word' => ['Send Basic abcdef', false],
    'a cdata section' => ['<![CDATA[abcdef]]>', false],
    'an element' => ['<v>abcdef</v>', false],
    'a bracket' => ['abc(def', false],
    'an echo' => ['{{ $label }}', false],
]);

test('scrubSource redacts what a header holds that is written as an element', function (string $element, string $expected): void {
    expect(scrubSourceLine($element))->toBe($expected);
})->with([
    'a scheme and a token' => ['<x-api-key>Bearer abc123</x-api-key>', '<x-api-key>[REDACTED]</x-api-key>'],
    'a cdata section' => ['<x-auth-token><![CDATA[abc123]]></x-auth-token>', '<x-auth-token>[REDACTED]</x-auth-token>'],
    'an element' => ['<x-api-key><v>abc123</v></x-api-key>', '<x-api-key>[REDACTED]</x-api-key>'],
    'a bracket' => ['<x-api-key>abc(123</x-api-key>', '<x-api-key>[REDACTED]</x-api-key>'],
    'words' => ['<x-access-token>Hunter two</x-access-token>', '<x-access-token>[REDACTED]</x-access-token>'],
]);

test('the text in a component with a sensitive word in its name is redacted in a message', function (): void {
    expect(scrubber()->scrubString('<x-app.password>Hunter two</x-app.password>'))->toBe('<x-app.password>[REDACTED]</x-app.password>');
});

test('what an xml element or attribute with a sensitive name holds is redacted', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected)
        ->and(scrubSourceLine($text))->toBe($expected);
})->with([
    'an element' => ['<user><name>Bob</name><password>S3 cr3t</password></user>', '<user><name>Bob</name><password>[REDACTED]</password></user>'],
    'a namespace and attributes' => [
        '<wsse:Password Type="PasswordText">S3cr3t</wsse:Password>',
        '<wsse:Password Type="PasswordText">[REDACTED]</wsse:Password>',
    ],
    'elements inside it' => ['<credentials><user>bob</user><pass>x</pass></credentials> sent', '<credentials>[REDACTED]</credentials> sent'],
    'an element of the same name inside it' => ['<secret>a<secret>b</secret>c</secret>', '<secret>[REDACTED]</secret>'],
    'cdata' => ['<token><![CDATA[S3<cr>3t]]></token>', '<token>[REDACTED]</token>'],
    'inside json' => ['{"xml":"<token>S3cr3t<\\/token>"}', '{"xml":"<token>[REDACTED]<\\/token>"}'],
    'an attribute' => ['<user name="Bob" password="S3 cr3t"/>', '<user name="Bob" password="[REDACTED]"/>'],
    'an element cut short' => ['<user><password>S3cr3t', '<user><password>[REDACTED]'],
    'an empty element, a closed one and a count' => [
        '<token></token><token/><max_tokens>4096</max_tokens>',
        '<token></token><token/><max_tokens>4096</max_tokens>',
    ],
    'a placeholder and a generic type' => [
        'Usage: deploy <token> [--force]. Expected array<AccessToken>, given null.',
        'Usage: deploy <token> [--force]. Expected array<AccessToken>, given null.',
    ],
]);

test('an xml element that holds a secret over several lines is redacted', function (): void {
    expect(scrubber()->scrubString("<privateKey>\n  abc\n  def\n</privateKey>\n<id>7</id>"))
        ->toBe("<privateKey>[REDACTED]</privateKey>\n<id>7</id>");
});

test('what an xml element holds is redacted when its angle brackets are escaped', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected)
        ->and(scrubSourceLine($text))->toBe($expected);
})->with([
    'as entities' => [
        '&lt;user&gt;&lt;name&gt;Bob&lt;/name&gt;&lt;password&gt;S3 &amp; cr3t&lt;/password&gt;&lt;/user&gt;',
        '&lt;user&gt;&lt;name&gt;Bob&lt;/name&gt;&lt;password&gt;[REDACTED]&lt;/password&gt;&lt;/user&gt;',
    ],
    'as entities, with an attribute and an element inside it' => [
        '&lt;credentials type=&quot;a&quot;&gt;&lt;user&gt;bob&lt;/user&gt;&lt;/credentials&gt; sent',
        '&lt;credentials type=&quot;a&quot;&gt;[REDACTED]&lt;/credentials&gt; sent',
    ],
    'as json escapes' => ['{"xml":"\\u003Cpassword\\u003ES3cr3t\\u003C/password\\u003E","id":7}', '{"xml":"\\u003Cpassword\\u003E[REDACTED]\\u003C/password\\u003E","id":7}'],
    'as json escapes in lower case, with an escaped slash' => [
        '{"xml":"\\u003cwsse:Password\\u003eS3cr3t\\u003c\\/wsse:Password\\u003e"}',
        '{"xml":"\\u003cwsse:Password\\u003e[REDACTED]\\u003c\\/wsse:Password\\u003e"}',
    ],
    'as json escapes inside json' => ['"{\\"xml\\":\\"\\\\u003Ctoken\\\\u003ES3cr3t\\\\u003C/token\\\\u003E\\"}"', '"{\\"xml\\":\\"\\\\u003Ctoken\\\\u003E[REDACTED]\\\\u003C/token\\\\u003E\\"}"'],
    'cut short' => ['&lt;user&gt; &lt;password&gt;S3cr3t', '&lt;user&gt; &lt;password&gt;[REDACTED]'],
    'cut short, behind an attribute' => ['<user><password type="x">S3cr3t', '<user><password type="x">[REDACTED]'],
]);

test('escaped angle brackets without a secret in them stay readable', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubSourceLine($text))->toBe($text);
})->with([
    'a placeholder and a generic type' => ['Usage: deploy &lt;token&gt; [--force]. Expected array&lt;AccessToken&gt;, given null.'],
    'the same as json escapes' => ['"Usage: deploy \\u003Ctoken\\u003E [--force]. Expected array\\u003CAccessToken\\u003E, given null."'],
    'an empty element, a closed one and a count' => ['&lt;token&gt;&lt;/token&gt;&lt;token/&gt;&lt;max_tokens&gt;4096&lt;/max_tokens&gt;'],
    'other elements' => ['&lt;name&gt;Bob&lt;/name&gt; \\u003Cid\\u003E7\\u003C/id\\u003E'],
    'a comparison in prose' => ['The password length must be &gt; 8 and &lt; 64, the token count &lt;= 5.'],
]);

test('the value of an input with a sensitive name is redacted', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected)
        ->and(scrubSourceLine($text))->toBe($expected);
})->with([
    'the name first' => ['<p>Hi</p><input type="password" name="password" value="S3 cr3t">', '<p>Hi</p><input type="password" name="password" value="[REDACTED]">'],
    'the value first' => ['<input value="S3>cr3t" name="user[password]" required/>', '<input value="[REDACTED]" name="user[password]" required/>'],
    'single quotes' => ["<INPUT NAME='_token' VALUE='S3\"cr3t'>", "<INPUT NAME='_token' VALUE='[REDACTED]'>"],
    'no quotes' => ['<input name=api_key value=S3cr3t>', '<input name=api_key value=[REDACTED]>'],
    'an id and no name' => ['<input id="password" value="S3cr3t"/>', '<input id="password" value="[REDACTED]"/>'],
    'a blank name and an id' => ['<input name="" id="password" value="S3cr3t"/>', '<input name="" id="password" value="[REDACTED]"/>'],
    'quotes escaped in json' => ['{"html":"<input name=\\"password\\" value=\\"S3cr3t\\">"}', '{"html":"<input name=\\"password\\" value=\\"[REDACTED]\\">"}'],
    'cut short' => ['<input name="password" value="S3 cr3t', '<input name="password" value="[REDACTED]'],
    'several, one with a harmless name' => [
        '<input name="email" value="a@b.test"><input name="token" value="S3cr3t"><input name="city" value="Oss">',
        '<input name="email" value="a@b.test"><input name="token" value="[REDACTED]"><input name="city" value="Oss">',
    ],
]);

test('the value of an input with a sensitive name is redacted when its angle brackets are escaped', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected)
        ->and(scrubSourceLine($text))->toBe($expected);
})->with([
    'entities, quotes as they are' => ['&lt;input name="password" value="S3 cr3t"&gt; sent', '&lt;input name="password" value="[REDACTED]"&gt; sent'],
    'entities, quotes too' => ['&lt;INPUT value=&quot;S3 cr3t&quot; name=&quot;user[password]&quot;/&gt;', '&lt;INPUT value=&quot;[REDACTED]&quot; name=&quot;user[password]&quot;/&gt;'],
    'entities, single quotes by number' => ['&lt;input id=&#039;api_key&#039; value=&#039;S3&quot;cr3t&#039;&gt;', '&lt;input id=&#039;api_key&#039; value=&#039;[REDACTED]&#039;&gt;'],
    'entities, no quotes' => ['&lt;input name=api_key value=S3cr3t&gt;', '&lt;input name=api_key value=[REDACTED]&gt;'],
    'entities, inside json' => ['{"html":"&lt;input name=\\"password\\" value=\\"S3cr3t\\"&gt;"}', '{"html":"&lt;input name=\\"password\\" value=\\"[REDACTED]\\"&gt;"}'],
    'json escapes, quotes escaped' => ['{"html":"\\u003cinput name=\\"password\\" value=\\"S3 cr3t\\"\\u003e"}', '{"html":"\\u003cinput name=\\"password\\" value=\\"[REDACTED]\\"\\u003e"}'],
    'json escapes, quotes too' => ['{"html":"\\u003Cinput name=\\u0022password\\u0022 value=\\u0022S3 cr3t\\u0022\\u003E"}', '{"html":"\\u003Cinput name=\\u0022password\\u0022 value=\\u0022[REDACTED]\\u0022\\u003E"}'],
    'json escapes inside json' => ['"{\\"a\\":\\"\\\\u003cinput name=\\\\\\"token\\\\\\" value=\\\\\\"S3cr3t\\\\\\"\\\\u003e\\"}"', '"{\\"a\\":\\"\\\\u003cinput name=\\\\\\"token\\\\\\" value=\\\\\\"[REDACTED]\\\\\\"\\\\u003e\\"}"'],
    'a closing bracket in the value' => ['&lt;input value="S3&gt;cr3t" name="password"&gt;', '&lt;input value="[REDACTED]" name="password"&gt;'],
    'cut short' => ['&lt;input name=&quot;password&quot; value=&quot;S3 cr3t', '&lt;input name=&quot;password&quot; value=&quot;[REDACTED]'],
    'behind another input' => [
        '&lt;input name="email" value="a@b.test"&gt;&lt;input name="token" value="S3cr3t"&gt;&lt;input name="city" value="Oss"&gt;',
        '&lt;input name="email" value="a@b.test"&gt;&lt;input name="token" value="[REDACTED]"&gt;&lt;input name="city" value="Oss"&gt;',
    ],
    'without a secret' => [
        '&lt;input name="email" value="a@b.test"&gt; \\u003cinput name=\\"max_tokens\\" value=\\"4096\\"\\u003e &lt;input name=&quot;password&quot; value=&quot;&quot;&gt;',
        '&lt;input name="email" value="a@b.test"&gt; \\u003cinput name=\\"max_tokens\\" value=\\"4096\\"\\u003e &lt;input name=&quot;password&quot; value=&quot;&quot;&gt;',
    ],
    'prose' => ['Expected &lt;input&gt; with a name and the value of the password.', 'Expected &lt;input&gt; with a name and the value of the password.'],
]);

test('an input that holds no secret stays readable', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubSourceLine($text))->toBe($text);
})->with([
    'a harmless name' => ['<input name="email" id="password-reset-email" value="a@b.test">'],
    'an empty value, no value and a count' => ['<input name="password" value=""><input name="password"><input name="max_tokens" value="4096">'],
    'a sensitive word in another attribute' => ['<input name="q" placeholder="name=\'password\'" title="Your token" value="shoes">'],
    'another attribute that ends in value' => ['<input name="password" data-value="4" aria-label="Password">'],
    'prose' => ['Expected <input> with a name and the value of the password, or an <input-group> with value="x" in it.'],
]);

test('scrubSource keeps code as the value of an input and redacts its literals', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'an echo' => ['<input name="_token" value="{{ csrf_token() }}">', '<input name="_token" value="{{ csrf_token() }}">'],
    'an unescaped echo' => ['<input name="password" value="{!! $password !!}">', '<input name="password" value="{!! $password !!}">'],
    'a joined call' => ["\$html = '<input name=\"_token\" value=\"'.csrf_token().'\">';", "\$html = '<input name=\"_token\" value=\"'.csrf_token().'\">';"],
    'an echo with a literal' => ['<input name="password" value="{{ $password ?? \'S3 cr3t\' }}">', '<input name="password" value="{{ $password ?? \'[REDACTED]\' }}">'],
    'an echo with a quote that nothing closes' => ['<input name="password" value="{{ \'S3cr3t }}">', '<input name="password" value="[REDACTED]">'],
    'a joined call with a literal' => ["\$html = '<input name=\"token\" value=\"'.f('S3cr3t').'\">';", "\$html = '<input name=\"token\" value=\"[REDACTED]\">';"],
]);

test('scrubString does not take the value of an input for code', function (): void {
    expect(scrubber()->scrubString('<input name="password" value="{{ S3cr3t }}">'))->toBe('<input name="password" value="[REDACTED]">');
});

test('it keeps a token count in text and in source', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubber()->scrubSource([$text]))->toBe([$text]);
})->with([
    'a message' => ['max_tokens=4096 is too large, and maxTokens: 8192.'],
    'json' => ['{"usage":{"prompt_tokens":12,"completion_tokens": 345,"total_tokens":0}}'],
    'an array' => ["['max_tokens' => 4096, 'temperature' => 1]"],
    'a dump' => ['[max_tokens:protected] => 4096'],
    'an environment name' => ['MAX_TOKENS=4096'],
    'a header' => ['x-ratelimit-remaining-tokens: 149984'],
    'a named count' => ['token_count=7 usage.tokenCount=8'],
    'a bare name' => ['tokens: 512, {"tokens":512}'],
    'a number with separators' => ["'max_tokens' => 128_000,"],
    'a comparison and a fallback' => ['if ($maxTokens === 4096 || ($outputTokens ?? 1024)) {'],
]);

test('it redacts what is not a plain number under a token count name', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'a value that starts with digits' => ['api_tokens=4096abc', 'api_tokens=[REDACTED]'],
    'digits and more after a dot' => ['api_tokens=4096.abc', 'api_tokens=[REDACTED]'],
    'digits and more after a dash' => ['api_tokens=4096-abc', 'api_tokens=[REDACTED]'],
    'a leading zero, as a code has' => ['user_tokens=012345', 'user_tokens=[REDACTED]'],
    'more digits than a count has' => ['user_tokens=1234567890123', 'user_tokens=[REDACTED]'],
    'a quoted number' => ['{"max_tokens":"4096"}', '{"max_tokens":"[REDACTED]"}'],
    'a word' => ['access_tokens=abc', 'access_tokens=[REDACTED]'],
    'a word under a bare name' => ['tokens=abc "tokens":[1,2] tokens: "512"', 'tokens=[REDACTED] "tokens":[REDACTED] tokens: "[REDACTED]"'],
    'a number under a single token' => ['token=123456 login_token: 123456', 'token=[REDACTED] login_token: [REDACTED]'],
    'a name with another sensitive word' => ['password_tokens=12', 'password_tokens=[REDACTED]'],
]);

test('it reads a private key and an access key in camel and kebab case as sensitive', function (): void {
    $result = scrubber()->scrubDeep([
        'privateKey' => 'x',
        'jwtPrivateKey' => 'x',
        'private-key' => 'x',
        'X-Access-Key' => 'x',
        'accessKey' => 'x',
        'awsAccessKeyId' => 'x',
        'publicKey' => 'keep',
        'keyboard-access' => 'keep',
        'url' => 'https://a.test/x?privateKey=abc&page=2',
    ]);

    expect($result)->toBe([
        'privateKey' => '[REDACTED]',
        'jwtPrivateKey' => '[REDACTED]',
        'private-key' => '[REDACTED]',
        'X-Access-Key' => '[REDACTED]',
        'accessKey' => '[REDACTED]',
        'awsAccessKeyId' => '[REDACTED]',
        'publicKey' => 'keep',
        'keyboard-access' => 'keep',
        'url' => 'https://a.test/x?privateKey=[REDACTED]&page=2',
    ])
        ->and(scrubber()->scrubString('{"privateKey":"abc","publicKey":"def"}'))->toBe('{"privateKey":"[REDACTED]","publicKey":"def"}')
        ->and(scrubber()->scrubString('{"accessKey":"abc"}'))->toBe('{"accessKey":"[REDACTED]"}')
        ->and(scrubber()->scrubString('<a accesskey="s" href="/save">'))->toBe('<a accesskey="[REDACTED]" href="/save">', 'the html attribute that names a shortcut goes with it');
});

test('it does not over-match unrelated keys', function (): void {
    $result = scrubber()->scrub([
        'author' => 'jane',
        'description' => 'a token of appreciation',
        'count' => 3,
    ]);

    // 'author' must not match 'authorization'; values (not keys) are never inspected.
    expect($result['author'])->toBe('jane')
        ->and($result['description'])->toBe('a token of appreciation')
        ->and($result['count'])->toBe(3);
});

test('it returns non-array input untouched', function (): void {
    expect(scrubber()->scrub('plain'))->toBe('plain')
        ->and(scrubber()->scrub(123))->toBe(123)
        ->and(scrubber()->scrub(null))->toBeNull();
});

test('it honors user-configured extra keys without dropping the built-ins', function (): void {
    $result = scrubber(['scrubbing' => ['extra_keys' => ['x_signature']]])->scrub([
        'x_signature' => 'deadbeef',
        'password' => 'hunter2',
        'keep' => 'ok',
    ]);

    expect($result['x_signature'])->toBe('[REDACTED]')
        ->and($result['password'])->toBe('[REDACTED]')
        ->and($result['keep'])->toBe('ok');
});

test('extra keys are matched case-insensitively', function (): void {
    $result = scrubber(['scrubbing' => ['extra_keys' => ['SeedValue']]])->scrub(['app_seedvalue' => 'x']);

    expect($result['app_seedvalue'])->toBe('[REDACTED]');
});

test('it preserves list/numeric-keyed arrays while scrubbing nested secrets', function (): void {
    $result = scrubber()->scrub([
        'headers' => [
            ['name' => 'Accept', 'value' => 'application/json'],
            ['name' => 'X-Api-Key', 'api_key' => 'secret-value'],
        ],
    ]);

    expect($result['headers'][0]['value'])->toBe('application/json')
        ->and($result['headers'][1]['api_key'])->toBe('[REDACTED]')
        ->and($result['headers'][1]['name'])->toBe('X-Api-Key');
});

test('scrubUrl redacts sensitive query params and preserves the rest', function (): void {
    expect(scrubber()->scrubUrl('https://example.com/reset?token=abc123&utm_source=google&page=2'))
        ->toBe('https://example.com/reset?token=[REDACTED]&utm_source=google&page=2');
});

test('scrubUrl redacts signed-url signatures', function (): void {
    expect(scrubber()->scrubUrl('https://example.com/invite?expires=1700000000&signature=deadbeef'))
        ->toBe('https://example.com/invite?expires=1700000000&signature=[REDACTED]');
});

test('scrubUrl preserves the fragment', function (): void {
    expect(scrubber()->scrubUrl('https://example.com/p?api_key=secret#section'))
        ->toBe('https://example.com/p?api_key=[REDACTED]#section');
});

test('scrubUrl leaves urls without sensitive params untouched', function (): void {
    expect(scrubber()->scrubUrl('https://example.com/list?page=2&sort=name'))
        ->toBe('https://example.com/list?page=2&sort=name')
        ->and(scrubber()->scrubUrl('https://example.com/plain'))
        ->toBe('https://example.com/plain')
        ->and(scrubber()->scrubUrl(null))->toBeNull()
        ->and(scrubber()->scrubUrl(''))->toBe('');
});

test('scrubDeep redacts secrets hiding in url-shaped values under innocent keys', function (): void {
    $result = scrubber()->scrubDeep([
        'endpoint' => 'https://api.test/v1/items?api_key=sk_live_9&page=2',
        'nested' => ['href' => 'http://example.test/a?token=abc'],
        'note' => 'not a url, token=abc stays',
        'token' => 'redacted by key',
    ]);

    expect($result['endpoint'])->toBe('https://api.test/v1/items?api_key=[REDACTED]&page=2')
        ->and($result['nested']['href'])->toBe('http://example.test/a?token=[REDACTED]')
        ->and($result['note'])->toBe('not a url, token=abc stays')
        ->and($result['token'])->toBe('[REDACTED]');
});

test('sensitiveRouteParameterValues returns the values of sensitively-named parameters', function (): void {
    expect(scrubber()->sensitiveRouteParameterValues([
        'token' => 'abc123',
        'reset_token' => 'def456',
        'hash' => 'deadbeef',
        'id' => '42',
        'slug' => 'my-post',
    ]))->toBe(['abc123', 'def456', 'deadbeef']);
});

test('sensitiveRouteParameterValues skips empty, non-scalar and duplicate values', function (): void {
    expect(scrubber()->sensitiveRouteParameterValues([
        'token' => '',
        'api_key' => null,
        'secret' => new stdClass,
        'password' => 'same',
        'password_confirmation_token' => 'same',
    ]))->toBe(['same'])
        ->and(scrubber()->sensitiveRouteParameterValues([]))->toBe([]);
});

test('sensitiveRouteParameterValues honours the binding field of a custom-key binding', function (): void {
    // `/invitations/{invitation:token}` names the parameter `invitation` and
    // records `token` as its binding field, and the field is the only place that
    // says the segment holds a secret.
    expect(scrubber()->sensitiveRouteParameterValues(
        ['invitation' => 'live-invite-abc', 'post' => 'my-post'],
        ['invitation' => 'token', 'post' => 'slug']
    ))->toBe(['live-invite-abc']);
});

test('isSensitiveRouteParameter matches on the name, the binding field, or neither', function (): void {
    expect(scrubber()->isSensitiveRouteParameter('token'))->toBeTrue()
        ->and(scrubber()->isSensitiveRouteParameter('hash'))->toBeTrue()
        ->and(scrubber()->isSensitiveRouteParameter('invitation', 'token'))->toBeTrue()
        ->and(scrubber()->isSensitiveRouteParameter('invitation'))->toBeFalse()
        ->and(scrubber()->isSensitiveRouteParameter('post', 'slug'))->toBeFalse()
        ->and(scrubber()->isSensitiveRouteParameter('post', ''))->toBeFalse();
});

test('the hash fragment applies to route parameters only, never to array keys', function (): void {
    $result = scrubber()->scrub([
        'user_agent_hash' => 'aaa',
        'session_id_hash' => 'bbb',
    ]);

    expect($result['user_agent_hash'])->toBe('aaa')
        ->and($result['session_id_hash'])->toBe('bbb');
});

test('scrubPathSegments redacts every segment equal to a sensitive value', function (): void {
    expect(scrubber()->scrubPathSegments('/reset/abc123/confirm/abc123', ['abc123']))
        ->toBe('/reset/[REDACTED]/confirm/[REDACTED]');
});

test('scrubPathSegments matches segments on their decoded form', function (): void {
    expect(scrubber()->scrubPathSegments('/invite/a%20b', ['a b']))
        ->toBe('/invite/[REDACTED]');
});

test('scrubPathSegments requires a whole-segment match', function (): void {
    expect(scrubber()->scrubPathSegments('/reset/abc123-suffix', ['abc123']))
        ->toBe('/reset/abc123-suffix');
});

test('scrubPathSegments leaves the path untouched without sensitive values', function (): void {
    expect(scrubber()->scrubPathSegments('/reset/abc123', []))->toBe('/reset/abc123')
        ->and(scrubber()->scrubPathSegments('/', ['abc123']))->toBe('/')
        ->and(scrubber()->scrubPathSegments('', ['abc123']))->toBe('');
});

test('scrubUrlPath redacts the path while preserving scheme, host, port, query and fragment', function (): void {
    expect(scrubber()->scrubUrlPath('https://example.com:8080/reset/abc123?page=2#top', ['abc123']))
        ->toBe('https://example.com:8080/reset/[REDACTED]?page=2#top');
});

test('scrubUrlPath composes with scrubUrl without re-encoding the query', function (): void {
    $url = 'https://example.com/reset/abc123?token=abc123&next=%2Fdashboard%3Fa%3D1';

    expect(scrubber()->scrubUrlPath(scrubber()->scrubUrl($url), ['abc123']))
        ->toBe('https://example.com/reset/[REDACTED]?token=[REDACTED]&next=%2Fdashboard%3Fa%3D1');
});

test('scrubUrlPath handles relative urls and urls without a path', function (): void {
    expect(scrubber()->scrubUrlPath('/reset/abc123?page=2', ['abc123']))
        ->toBe('/reset/[REDACTED]?page=2')
        ->and(scrubber()->scrubUrlPath('https://example.com', ['abc123']))
        ->toBe('https://example.com');
});

test('scrubUrlPath is a no-op when the host cannot name the sensitive segments', function (): void {
    expect(scrubber()->scrubUrlPath('https://example.com/reset/abc123', []))
        ->toBe('https://example.com/reset/abc123')
        ->and(scrubber()->scrubUrlPath('https://example.com/reset/abc123'))
        ->toBe('https://example.com/reset/abc123')
        ->and(scrubber()->scrubUrlPath('https://example.com/reset/abc123', null))
        ->toBe('https://example.com/reset/abc123')
        ->and(scrubber()->scrubUrlPath(null, ['abc123']))->toBeNull()
        ->and(scrubber()->scrubUrlPath('', ['abc123']))->toBe('');
});

test('scrubString redacts key=value secrets in free-form strings', function (): void {
    expect(scrubber()->scrubString('error with password=hunter2 in config'))
        ->toBe('error with password=[REDACTED] in config');
});

test('scrubString redacts json-style and arrow-style secrets', function (): void {
    expect(scrubber()->scrubString('"api_key":"sk_live_abc"'))->toBe('"api_key":"[REDACTED]"')
        ->and(scrubber()->scrubString("token => 'abc123'"))->toBe("token => '[REDACTED]'");
});

test('scrubString redacts query-string secrets while keeping the rest', function (): void {
    $scrubbed = scrubber()->scrubString('GET https://api.test/v1?api_key=secret&page=2');

    expect($scrubbed)->toContain('api_key=[REDACTED]')->and($scrubbed)->toContain('page=2');
});

test('scrubString leaves strings without sensitive keys untouched', function (): void {
    expect(scrubber()->scrubString('just a normal message, id=42'))->toBe('just a normal message, id=42')
        ->and(scrubber()->scrubString(''))->toBe('');
});

test('scrubString honours user-configured extra keys', function (): void {
    expect(scrubber(['scrubbing' => ['extra_keys' => ['seed']]])->scrubString('boot seed=abcdef done'))
        ->toBe('boot seed=[REDACTED] done');
});

test('scrubString redacts a quoted value up to its closing quote, whatever it holds', function (string $line, string $expected): void {
    // A quoted value ends at its closing quote, not at its first space, comma
    // or semicolon: ended there, a value holding one of those would be left
    // whole. Source lines around a frame are full of exactly that.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'array element' => ["'api_key' => 'sk_live_abc',", "'api_key' => '[REDACTED]',"],
    'assignment with a space' => ["\$password = 'two words';", "\$password = '[REDACTED]';"],
    'arrow with a comma inside' => ["'token' => \"a,b\",", "'token' => \"[REDACTED]\","],
    'json with a space' => ['{"password":"a b","user":"rutger"}', '{"password":"[REDACTED]","user":"rutger"}'],
    'escaped double quotes' => ['"password":"a \"b\" c"', '"password":"[REDACTED]"'],
    'escaped single quote' => ["'password' => 'it\\'s secret',", "'password' => '[REDACTED]',"],
    'the other quote inside' => ["'secret' => \"it's mine\",", "'secret' => \"[REDACTED]\","],
    'semicolon and paren inside' => ["\$secret = 'a;b)c}d&e';", "\$secret = '[REDACTED]';"],
    'named argument' => ["connect(token: 'x y', retries: 3);", "connect(token: '[REDACTED]', retries: 3);"],
    'comparison against a literal' => ["if (\$token === 'sk_live_x') {", "if (\$token === '[REDACTED]') {"],
    'loose comparison' => ["if (\$token != 'sk_live_x') {", "if (\$token != '[REDACTED]') {"],
]);

test('scrubString redacts the quoted value that follows a quoted sensitive key and a comma', function (string $line, string $expected): void {
    // define('NAME', 'value'), env('NAME', 'default') and a call or list whose
    // arguments are a key and then its value carry no separator at all.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'define' => ["define('STRIPE_SECRET', 'sk_live_x');", "define('STRIPE_SECRET', '[REDACTED]');"],
    'env default' => ["'key' => env('STRIPE_SECRET', \"sk test\"),", "'key' => env('STRIPE_SECRET', \"[REDACTED]\"),"],
    'setter call' => ["\$config->set('services.api_key', 'abc def');", "\$config->set('services.api_key', '[REDACTED]');"],
    'list element' => ["['token', 'abc'],", "['token', '[REDACTED]'],"],
]);

test('scrubString never splits => into a separator and a redacted value', function (): void {
    // The `=` of `=>` is not a separator on its own: read as one, it takes the
    // `>` for the value and leaves the real one in place.
    expect(scrubber()->scrubString("'token' => \"a,b\","))->not->toContain('a,b')
        ->and(scrubber()->scrubString("'token' => \"a,b\","))->toContain('=>')
        ->and(scrubber()->scrubString("'password' => '',"))->toBe("'password' => '',")
        ->and(scrubber()->scrubString("'token' => ;"))->toBe("'token' => ;");
});

test('scrubString leaves class constants and static calls on a sensitive name alone', function (string $line): void {
    // `::` is not a key/value separator, so a sensitive name before it is a
    // class or a static call, not a key.
    expect(scrubber()->scrubString($line))->toBe($line);
})->with([
    'class constant' => ['VerifyCsrfToken::class,'],
    'static call' => ['$found = PersonalAccessToken::findToken($plain);'],
    'quoted key alone' => ["throw new RuntimeException('Missing token in request');"],
    'quoted key before a variable' => ["Hash::check('password', \$user->password);"],
]);

test('a file reference whose name holds a sensitive word keeps its line number', function (string $text): void {
    // A browser stack frame from such a bundle and a PHP message that writes
    // `file:line` are of no use without it.
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubSourceLine($text))->toBe($text);
})->with([
    'a browser frame' => ['at submit (https://shop.test/build/assets/PasswordInput-B3k9.js:12:3456)'],
    'a php message' => ['called in /app/Http/PasswordController.php:33'],
    'before the end of a sentence' => ['Thrown at app/TokenGuard.php:33.'],
    'before a message' => ['/app/TokenGuard.php:33: undefined variable'],
    'in quotes' => ['"file":"resources/js/TokenField.vue:7"'],
    'in escaped json' => ['{"trace":"#0 TokenGuard.php:33\n#1 {main}"}'],
    'a typescript module' => ['src/apiTokenStore.ts:8:1'],
]);

test('a key that only resembles a file reference keeps its value redacted', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'more than digits' => ['token.js:12ab34', 'token.js:[REDACTED]'],
    'digits and a dash' => ['token.php:1234-5678', 'token.php:[REDACTED]'],
    'a space before the digits' => ['token.php: 1234', 'token.php: [REDACTED]'],
    'an equals sign' => ['token.php=1234', 'token.php=[REDACTED]'],
    'another extension' => ['token.live:1234', 'token.live:[REDACTED]'],
    'no extension' => ['token:1234', 'token:[REDACTED]'],
    'three numbers' => ['token.js:12:34:56', 'token.js:[REDACTED]'],
]);

test('scrubString redacts an unterminated quoted value to the end of its line and no further', function (): void {
    // A truncated message, or the first line of a multi-line string literal,
    // has no closing quote. Stopping at the line end keeps the next line of a
    // trace or message intact.
    expect(scrubber()->scrubString("\$secret = 'first line of"))->toBe("\$secret = '[REDACTED]")
        ->and(scrubber()->scrubString("password: 'abc\nnext line stays"))->toBe("password: '[REDACTED]\nnext line stays");
});

test('scrubString keeps the other pairs of a query string', function (): void {
    expect(scrubber()->scrubString('token=abc&x=1'))->toBe('token=[REDACTED]&x=1')
        ->and(scrubber()->scrubString('/cb?a=1&access_token=xyz&b=2'))->toBe('/cb?a=1&access_token=[REDACTED]&b=2');
});

test('scrubString redacts the credential of an authorization header, not its scheme', function (string $line, string $expected): void {
    // The scheme is not the value: taken for it, the credential after it is
    // sent as written.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'bearer' => ['Authorization: Bearer abc123', 'Authorization: Bearer [REDACTED]'],
    'basic, lower case' => ['authorization: basic dXNlcjpwYXNz', 'authorization: basic [REDACTED]'],
    'scheme alone' => ['Authorization: Bearer', 'Authorization: [REDACTED]'],
]);

test('an authorization header with any other scheme loses its scheme and its credential', function (string $line, string $expected): void {
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'token' => ['Authorization: Token abc123', 'Authorization: [REDACTED]'],
    'behind a prefix, and more text after it' => ['> Proxy-Authorization: GenieKey abc123 was refused', '> Proxy-Authorization: [REDACTED] was refused'],
    'a server variable' => ['[HTTP_AUTHORIZATION] => ApiKey abc123', '[HTTP_AUTHORIZATION] => [REDACTED]'],
    'inside the quotes of a command' => ['curl -H "Authorization: ApiKey dXNlcg==" https://a.test/x', 'curl -H "Authorization: [REDACTED]" https://a.test/x'],
    'a quoted parameter' => ['Authorization: Token token="abc123" sent', 'Authorization: [REDACTED] sent'],
    'a quoted parameter inside other quotes' => ["curl -H 'Authorization: Token token=\"abc123\"' https://a.test", "curl -H 'Authorization: [REDACTED]' https://a.test"],
    'the next header is on its own line' => ["Authorization: Token\nHost: a.test", "Authorization: [REDACTED]\nHost: a.test"],
    'an aws signature' => [
        'Authorization: AWS4-HMAC-SHA256 Credential=abc/20260101/eu-west-1/s3/aws4_request, SignedHeaders=host, Signature=def',
        'Authorization: [REDACTED]',
    ],
    'quoted parameters' => ["Authorization: Hawk id=\"a\", ts=\"1\", mac=\"S\"\nHost: a.test", "Authorization: [REDACTED]\nHost: a.test"],
    'quoted parameters inside other quotes' => [
        "curl -H 'Authorization: Hawk id=\"a, b\", mac=\"S\"' https://a.test",
        "curl -H 'Authorization: [REDACTED]' https://a.test",
    ],
    'quoted parameters escaped inside json' => [
        '{"raw":"Authorization: Hawk id=\\"a\\", mac=\\"S\\"","status":401}',
        '{"raw":"Authorization: [REDACTED]","status":401}',
    ],
    'an unquoted and an empty parameter, and text after them' => [
        'Authorization: OAuth realm="", oauth_nonce=abc, mac="S" was refused (x=1)',
        'Authorization: [REDACTED] was refused (x=1)',
    ],
    'a last parameter cut short' => ['Authorization: Hawk id="a", mac="S3cr', 'Authorization: [REDACTED]'],
    'already redacted' => ['Authorization: Token [REDACTED] sent', 'Authorization: [REDACTED] sent'],
]);

test('a digest authorization header loses all its parameters', function (string $line, string $expected): void {
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'up to the end of its line' => [
        "Authorization: Digest username=\"bob\", nc=00000001, opaque=\"\", response=\"abc\"\nHost: a.test",
        "Authorization: Digest [REDACTED]\nHost: a.test",
    ],
    'up to the closing quote' => [
        "curl -H 'Authorization: Digest username=\"O'Brien\", response=\"abc\"' https://a.test",
        "curl -H 'Authorization: Digest [REDACTED]' https://a.test",
    ],
    'with its quotes escaped inside json' => [
        '{"raw":"Authorization: Digest username=\"bob\", response=\"abc\"","status":401}',
        '{"raw":"Authorization: Digest [REDACTED]","status":401}',
    ],
]);

test('prose after an authorization label loses its first two words at most', function (string $line, string $expected): void {
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'one word' => ['authorization: failed', 'authorization: [REDACTED]'],
    'a word and a comma' => ['authorization: failed, retrying in 5 seconds', 'authorization: [REDACTED], retrying in 5 seconds'],
    'a sentence' => ['authorization: failed for user bob', 'authorization: [REDACTED] user bob'],
    'digest as a word' => ['authorization: digest mismatch for user bob', 'authorization: digest [REDACTED] for user bob'],
    'another key' => ['token: expired for user bob', 'token: [REDACTED] for user bob'],
    'a longer key' => ['authorization_code: expired for user bob', 'authorization_code: [REDACTED] for user bob'],
]);

test('scrubSource redacts the credential of an authorization header in a literal and keeps code readable', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'a header line' => ["CURLOPT_HTTPHEADER => ['Authorization: ApiKey abc123'],", "CURLOPT_HTTPHEADER => ['Authorization: [REDACTED]'],"],
    'an interpolated credential' => ['"Authorization: Token {$this->key}"', '"Authorization: [REDACTED] {$this->key}"'],
    'a joined credential' => ["'Authorization: Token '.\$key,", "'Authorization: [REDACTED] '.\$key,"],
    'a named argument' => ['send(authorization: new Basic($user), retries: 3);', 'send(authorization: new Basic($user), retries: 3);'],
    'a variable' => ['$authorization = SCHEME . $key;', '$authorization = [REDACTED] . $key;'],
]);

test('scrubString never keeps an unquoted value under a sensitive key', function (string $line, string $expected): void {
    // A message, a trace or a command line is not source: the shell or the
    // developer already put the secret there, so `$Up3r` or `(abc123)` is the
    // value itself, not code to keep.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'console argument' => ['--password=$Up3r', '--password=[REDACTED]'],
    'log message' => ['Login failed with password=$Up3rS3cret for bob', 'Login failed with password=[REDACTED] for bob'],
    'curl header' => ['curl -H "Authorization: Bearer $TOKEN"', 'curl -H "Authorization: Bearer [REDACTED]"'],
    'environment prefix' => ['DB_PASSWORD=$ecr3t php artisan migrate', 'DB_PASSWORD=[REDACTED] php artisan migrate'],
    'parentheses' => ['token=(abc123)', 'token=[REDACTED]'],
    'square brackets' => ['api_key: [sk_live_abc]', 'api_key: [REDACTED]'],
    'braces' => ['secret={abc}', 'secret=[REDACTED]'],
    'nested json' => ['{"token":{"value":"abc"}}', '{"token":[REDACTED]}'],
    'brackets inside literals' => ['token=(a "b)" c) next', 'token=[REDACTED] next'],
    'an unclosed bracket' => ['token=(abc def', 'token=[REDACTED]'],
]);

test('scrubString never ships a literal inside a code-shaped value under a sensitive key', function (string $line, string $expected): void {
    // The value does not stop at its first quote: stopped there, the literal,
    // the actual secret, is left behind the placeholder.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'a static call' => ["'password' => Hash::make('x'),", "'password' => [REDACTED],"],
    'a call with arguments' => ["token=foo(bar, 'baz') rest", 'token=[REDACTED] rest'],
    'an env lookup' => ["secret: env('X', 'y')", 'secret: [REDACTED]'],
    'a chain after the call' => ["token=\$a->get('x')->value rest", 'token=[REDACTED] rest'],
    'a bracket inside a literal' => ["token=f(')', 'y') rest", 'token=[REDACTED] rest'],
    'an unclosed call' => ["token=f('x', 'y'", 'token=[REDACTED]'],
    'an unclosed call ends with its line' => ["token=f('x'\nnext 'line'", "token=[REDACTED]\nnext 'line'"],
]);

test('scrubString keeps the code and redacts the literals of a sensitive call, as source does', function (): void {
    $line = '#0 /app/Billing.php(12): App\Billing->setApiKey(\'sk_live_x\')';

    expect(scrubber()->scrubString($line))->toBe('#0 /app/Billing.php(12): App\Billing->setApiKey(\'[REDACTED]\')')
        ->and(scrubSourceLine($line))->toBe(scrubber()->scrubString($line));
});

test('the same line is read as code in source and redacted whole in a message', function (): void {
    $line = "'password' => Hash::make('x'),";

    expect(scrubSourceLine($line))->toBe("'password' => Hash::make('[REDACTED]'),")
        ->and(scrubber()->scrubString("'password' => \$input,"))->toBe("'password' => [REDACTED],")
        ->and(scrubSourceLine("'password' => \$input,"))->toBe("'password' => \$input,");
});

test('scrubSource keeps a code value after a sensitive key and redacts only its literals', function (string $line, string $expected): void {
    // An unquoted value that is code does not end at its first quote or
    // bracket: a cut there garbles the code and leaves the literal after the
    // cut, the real secret, as written.
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'hashing a literal' => ["'password' => Hash::make('x'),", "'password' => Hash::make('[REDACTED]'),"],
    'a function on a literal' => ["'password' => bcrypt('x'),", "'password' => bcrypt('[REDACTED]'),"],
    'a method chain on a literal' => ["\$secret = \$this->secrets->get('a b');", "\$secret = \$this->secrets->get('[REDACTED]');"],
    'validation rules' => ["'password' => ['required', 'confirmed'],", "'password' => ['[REDACTED]', '[REDACTED]'],"],
    'a namespaced call' => ["\$token = \\App\\Tokens::issue('t');", "\$token = \\App\\Tokens::issue('[REDACTED]');"],
    'new' => ["\$secret = new Secret('s', \$x);", "\$secret = new Secret('[REDACTED]', \$x);"],
    'a cast' => ["\$token = (string) 'abc';", "\$token = (string) '[REDACTED]';"],
    'a json object' => ['{"token": {"value": "abc"}, "user": "rutger"}', '{"token": {"[REDACTED]": "[REDACTED]"}, "user": "rutger"}'],
    'a silenced call' => ["\$secret = @file_get_contents('/run/secret');", "\$secret = @file_get_contents('[REDACTED]');"],
    'a concatenation' => ["\$token = \$prefix.'abc';", "\$token = \$prefix.'[REDACTED]';"],
    'a null-coalescing default' => ["'password' => \$input ?? 'fallback',", "'password' => \$input ?? '[REDACTED]',"],
    'an escaped quote inside a literal' => ["'password' => Hash::make('it\\'s, really'),", "'password' => Hash::make('[REDACTED]'),"],
    'an empty literal' => ["'password' => Hash::make(''),", "'password' => Hash::make(''),"],
    'a heredoc opener' => ["\$secret = <<<'EOT'", "\$secret = <<<'EOT'"],
]);

test('scrubSource reads a name spaced from its call as code and redacts the name', function (string $line, string $expected): void {
    // Read as a bare token up to the space, the value leaves the literals after
    // it as written. A word spaced from a bracket is as likely prose in a comment
    // (`password: hunter2 (old)`) as a call, so the word goes and the rest is
    // read as code.
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'a function' => ["'password' => bcrypt ('secret'),", "'password' => [REDACTED] ('[REDACTED]'),"],
    'a tab' => ["'password' => bcrypt\t('secret'),", "'password' => [REDACTED]\t('[REDACTED]'),"],
    'an env lookup keeps its name' => ["'password' => env ('DB_PASSWORD', 'default'),", "'password' => [REDACTED] ('DB_PASSWORD', '[REDACTED]'),"],
    'a static call' => ["'password' => Hash ::make('x'),", "'password' => [REDACTED] ::make('[REDACTED]'),"],
    'a method call' => ["'password' => app ->make('x'),", "'password' => [REDACTED] ->make('[REDACTED]'),"],
    'a word before a remark in a comment' => ['// password: hunter2 (rotated in May)', '// password: [REDACTED] (rotated in May)'],
    'a word before an arrow in a comment' => ['// token: abc -> def', '// token: [REDACTED] -> def'],
    'a constant spaced from a comparison stays a bare token' => ["'password' => SECRET_VALUE , 'name' => 'Bob'", "'password' => [REDACTED] , 'name' => 'Bob'"],
    'the next pair keeps its value' => ["'password' => f ('x'), 'name' => 'Bob'", "'password' => [REDACTED] ('[REDACTED]'), 'name' => 'Bob'"],
]);

test('scrubSource leaves a code value with no literal in it byte-for-byte', function (string $line): void {
    expect(scrubSourceLine($line))->toBe($line);
})->with([
    'a method call' => ["'remember_token' => \$user->getRememberToken(),"],
    'a static call on a number' => ['$token = Str::random(60);'],
    'a variable' => ["'token' => \$token,"],
    'a closure' => ["'token' => fn () => \$this->token,"],
    'a nullsafe chain' => ['$secret = $user?->secret;'],
    'a class constant' => ["'token' => self::DEFAULT_TOKEN,"],
]);

test('a code value ends at a comma or semicolon outside its brackets, so the next pair keeps its value', function (): void {
    expect(scrubSourceLine("'token' => \$x, 'name' => 'Bob'"))->toBe("'token' => \$x, 'name' => 'Bob'")
        ->and(scrubSourceLine("['token' => \$x], 'Bob'"))->toBe("['token' => \$x], 'Bob'")
        ->and(scrubSourceLine("\$token = \$x; \$name = 'Bob';"))->toBe("\$token = \$x; \$name = 'Bob';")
        ->and(scrubSourceLine("connect(token: \$t, name: 'Bob')"))->toBe("connect(token: \$t, name: 'Bob')")
        ->and(scrubSourceLine("'password' => Hash::make('x', ['rounds' => 12]), 'name' => 'Bob'"))
        ->toBe("'password' => Hash::make('[REDACTED]', ['[REDACTED]' => 12]), 'name' => 'Bob'");
});

test('a code value ends where a comment or a closing php tag starts', function (string $line, string $expected): void {
    // A quote inside a trailing comment is prose, not a literal of the value.
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'a line comment' => ["'token' => \$x // the user's token", "'token' => \$x // the user's token"],
    'a hash comment' => ["'token' => \$x # the user's token", "'token' => \$x # the user's token"],
    'a block comment' => ["'token' => \$x /* it's */", "'token' => \$x /* it's */"],
    'a closing tag' => ["<?php \$token = \$x ?><p>'Bob'</p>", "<?php \$token = \$x ?><p>'Bob'</p>"],
    'an attribute is not a comment' => ["'token' => #[Sensitive] fn () => 'x',", "'token' => #[Sensitive] fn () => '[REDACTED]',"],
    'a url inside a literal' => ["'token' => \$base.'https://x.test/a',", "'token' => \$base.'[REDACTED]',"],
]);

test('scrubString redacts an unquoted value to the end of its line and leaves the next line of a trace alone', function (): void {
    expect(scrubber()->scrubString("token: \$x->get(\n#1 /app/Foo.php(12): bar('baz')"))
        ->toBe("token: [REDACTED]\n#1 /app/Foo.php(12): bar('baz')")
        ->and(scrubber()->scrubString("token=(abc\n#1 /app/Foo.php(12): bar('baz')"))
        ->toBe("token=[REDACTED]\n#1 /app/Foo.php(12): bar('baz')");
});

test('scrubString treats a quoted key that closes a subscript as a key', function (string $line, string $expected): void {
    // The `]` between the key and the separator does not hide the key, so an
    // assignment into a config array loses its value.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'single subscript' => ["\$config['password'] = 'hunter2';", "\$config['password'] = '[REDACTED]';"],
    'nested subscript' => ['$config["db"]["password"] = "hunter2";', '$config["db"]["password"] = "[REDACTED]";'],
    'environment' => ["\$_ENV['API_KEY'] = 'sk_live_x';", "\$_ENV['API_KEY'] = '[REDACTED]';"],
    'compared with a literal' => ["if (\$config['password'] === 'x') {", "if (\$config['password'] === '[REDACTED]') {"],
]);

test('scrubString redacts the binding of a backtick-quoted column in a mysql query', function (string $message, string $expected): void {
    // Laravel writes the bindings into the message of a QueryException
    // unquoted, and MySQL quotes a column with backticks.
    expect(scrubber()->scrubString($message))->toBe($expected);
})->with([
    'an update' => [
        'SQLSTATE[HY000]: General error (Connection: mysql, SQL: update `users` set `password` = S3cr3t, `remember_token` = abc where `id` = 1)',
        'SQLSTATE[HY000]: General error (Connection: mysql, SQL: update `users` set `password` = [REDACTED], `remember_token` = [REDACTED] where `id` = 1)',
    ],
    'a where' => ['select * from `users` where `api_token` = abc limit 1', 'select * from `users` where `api_token` = [REDACTED] limit 1'],
    'a column behind its table' => ['where `users`.`api_token` = abc and `users`.`id` = 1', 'where `users`.`api_token` = [REDACTED] and `users`.`id` = 1'],
    'a quoted binding' => ["set `password` = 'a b' where `id` = 1", "set `password` = '[REDACTED]' where `id` = 1"],
]);

test('a backtick-quoted name that is not a sensitive key with a value stays readable', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubSourceLine($text))->toBe($text);
})->with([
    'another column' => ['update `users` set `name` = Bob where `id` = 1'],
    'a column list' => ['insert into `users` (`email`, `password`) values (?, ?)'],
    'an insert without a sensitive column' => ['insert into `users` (`email`, `name`) values (a@b.test, Bob)'],
    'an unknown column' => ["Unknown column 'x' in 'field list' (SQL: select `password` from `users`)"],
    'a column definition' => ['alter table `users` add `remember_token` varchar(100) null'],
    'a table name' => ['select * from `password_reset_tokens` where `email` = a@b.test'],
    'a name in markdown' => ['Pass the `token` option, or set `expires` = 60.'],
]);

test('the value of a sensitive column in an insert is redacted by its position', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'the message of a failed query' => [
        'SQLSTATE[23000]: Duplicate entry (Connection: mysql, SQL: insert into `users` (`email`, `password`, `id`) values (a@b.test, S3cr3t, 7))',
        'SQLSTATE[23000]: Duplicate entry (Connection: mysql, SQL: insert into `users` (`email`, `password`, `id`) values (a@b.test, [REDACTED], 7))',
    ],
    'postgres, with a returning' => [
        'insert into "users" ("email", "api_token") values (a@b.test, S3cr3t) returning "id"',
        'insert into "users" ("email", "api_token") values (a@b.test, [REDACTED]) returning "id"',
    ],
    'sql server' => [
        'insert into [users] ([email], [password]) values (a@b.test, S3cr3t)',
        'insert into [users] ([email], [password]) values (a@b.test, [REDACTED])',
    ],
    'several rows' => [
        'insert ignore into `users` (`password`, `email`) values (S3cr3t, a@b.test), (0th3r, c@d.test) on duplicate key update `email` = values(`email`)',
        'insert ignore into `users` (`password`, `email`) values ([REDACTED], a@b.test), ([REDACTED], c@d.test) on duplicate key update `email` = values(`email`)',
    ],
    'an upsert with an alias' => [
        'insert into `users` (`email`, `password`) values (a@b.test, S3cr3t) as `laravel_upsert_alias` on duplicate key update `email` = 1',
        'insert into `users` (`email`, `password`) values (a@b.test, [REDACTED]) as `laravel_upsert_alias` on duplicate key update `email` = 1',
    ],
    'placeholders, with other text after them' => [
        'insert into `users` (`email`, `password`) values (?, ?), (?, ?) took 5 ms',
        'insert into `users` (`email`, `password`) values (?, ?), (?, ?) took 5 ms',
    ],
    'quoted values, one with a comma and a bracket' => [
        "INSERT INTO users (name, password, city) VALUES ('Bob, (Jr)', 'S3''cr,3t)', 'Oss');",
        "INSERT INTO users (name, password, city) VALUES ('Bob, (Jr)', '[REDACTED]', 'Oss');",
    ],
    'inside json' => [
        '{"sql":"insert into \\"users\\" (\\"email\\", \\"password\\") values (a@b.test, S3cr3t)","ms":3}',
        '{"sql":"insert into \\"users\\" (\\"email\\", \\"password\\") values (a@b.test, [REDACTED])","ms":3}',
    ],
    'the trace after it' => [
        "values: insert into `t` (`token`) values (S3cr3t)) in /app/Foo.php:12\nStack trace:\n#0 {main}",
        "values: insert into `t` (`token`) values ([REDACTED])) in /app/Foo.php:12\nStack trace:\n#0 {main}",
    ],
    'a token count' => [
        'insert into `runs` (`model`, `prompt_tokens`, `token`) values (opus, 4096, 123456)',
        'insert into `runs` (`model`, `prompt_tokens`, `token`) values (opus, 4096, [REDACTED])',
    ],
    'a bracket in the secret' => [
        'insert into `users` (`email`, `password`) values (a@b.test, S3c)r3t)',
        'insert into `users` (`email`, `password`) values (a@b.test, [REDACTED])',
    ],
]);

test('an insert whose values cannot be matched to its columns loses them all', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'a comma in a value' => [
        'insert into `logins` (`agent`, `token`) values (Mozilla/5.0 (KHTML, like Gecko), S3cr3t))',
        'insert into `logins` (`agent`, `token`) values ([REDACTED]))',
    ],
    'a comma in one of several rows' => [
        'insert into `users` (`name`, `password`) values (Bob, S3cr3t), (Ann, 0th,3r) returning "id"',
        'insert into `users` (`name`, `password`) values ([REDACTED]) returning "id"',
    ],
    'more columns than values' => ['insert into `users` (`name`, `password`, `id`) values (Bob, S3cr3t)', 'insert into `users` (`name`, `password`, `id`) values ([REDACTED])'],
    'a list cut short' => ['insert into `users` (`email`, `password`) values (a@b.test, S3cr', 'insert into `users` (`email`, `password`) values ([REDACTED]'],
    'no end that reads as one' => ['insert into `users` (`email`, `password`) values (a@b.test, S3) cr3t', 'insert into `users` (`email`, `password`) values ([REDACTED]'],
    'json in a value' => [
        'insert into `users` (`meta`, `password`) values ({"note":"(x)","b":1}, S3cr3t))',
        'insert into `users` (`meta`, `password`) values ([REDACTED]))',
    ],
]);

test('an insert that names no columns loses its values only when its table has a sensitive name', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected)
        ->and(scrubSourceLine($text))->toBe($expected);
})->with([
    'a sensitive table' => ["insert into password_reset_tokens values (1, 'S3cr3t')", "insert into password_reset_tokens values ([REDACTED], '[REDACTED]')"],
    'a quoted table in a schema, several rows' => [
        'insert into "auth"."personal_access_tokens" values (1, 123456), (2, 654321) returning "id"',
        'insert into "auth"."personal_access_tokens" values ([REDACTED], [REDACTED]), ([REDACTED], [REDACTED]) returning "id"',
    ],
    'more placeholders in a sensitive table' => ['insert into password_reset_tokens values (:TOKEN_0, @p1, $2), (?, @password, :api_key)', 'insert into password_reset_tokens values (:TOKEN_0, @p1, $2), (?, @password, :api_key)'],
    'placeholders in a sensitive table' => ['insert into password_reset_tokens values (?, :token)', 'insert into password_reset_tokens values (?, :token)'],
    'another table, where nothing says that a value is a secret' => ["insert into users values (1, 'x')", "insert into users values (1, 'x')"],
    'another table before an insert with columns' => [
        "insert into users values (1, 'x'); insert into logins (token) values ('S3cr3t');",
        "insert into users values (1, 'x'); insert into logins (token) values ('[REDACTED]');",
    ],
    'columns that are not sensitive in a sensitive table' => [
        'insert into password_reset_tokens (email, used) values (a@b.test, 1)',
        'insert into password_reset_tokens (email, used) values (a@b.test, 1)',
    ],
    'prose' => ['We insert into users values that the form (see above) sent.', 'We insert into users values that the form (see above) sent.'],
]);

test('a value like a placeholder is redacted in an insert that names no columns, and stays in source', function (string $value): void {
    $insert = "insert into password_reset_tokens values (?, {$value}) returning id";

    expect(scrubber()->scrubString($insert))->toBe('insert into password_reset_tokens values (?, [REDACTED]) returning id')
        ->and(scrubSourceLine($insert))->toBe($insert);
})->with([
    'behind a colon' => [':S3cr3t'],
    'behind an at sign' => ['@S3cr3t'],
    'a name that goes on after a sensitive word' => [':tokenS3cr3t'],
    'a number behind another word' => [':S3cr3t_0'],
    'a sensitive word with a number in it' => [':token0S3cr3t_1'],
]);

test('the list behind a sensitive column and in is redacted', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'mysql' => ['select * from `users` where `token` in (abc, def)', 'select * from `users` where `token` in ([REDACTED])'],
    'postgres, negated, and more after it' => [
        'where "users"."api_token" not in (abc, d)ef) and "id" in (1, 2) limit 1',
        'where "users"."api_token" not in ([REDACTED]) and "id" in (1, 2) limit 1',
    ],
    'without quotes around the name' => ["WHERE t.token IN ('abc', 'def') ORDER BY id", 'WHERE t.token IN ([REDACTED]) ORDER BY id'],
    'inside json' => ['{"sql":"where \\"token\\" in (abc)"}', '{"sql":"where \\"token\\" in ([REDACTED])"}'],
    'followed by something else' => ['`token` in (abc) was refused', '`token` in ([REDACTED]) was refused'],
    'placeholders' => ['where `token` in (?, ?)', 'where `token` in (?, ?)'],
    'a subquery' => ["where `token` in (select `id` from `x` where `secret` in ('a'))", 'where `token` in (select `id` from `x` where `secret` in ([REDACTED]))'],
    'behind not' => ['where not token in (abc) and 1', 'where not token in ([REDACTED]) and 1'],
    'behind having' => ['group by token having token in (abc, d)ef) limit 1', 'group by token having token in ([REDACTED]) limit 1'],
    'behind when' => ['select CASE WHEN token IN (abc, d)ef) THEN 1 else 2 end', 'select CASE WHEN token IN ([REDACTED]) THEN 1 else 2 end'],
    'behind xor' => ['where a = 1 XOR token in (abc)', 'where a = 1 XOR token in ([REDACTED])'],
    'behind a sign' => ['where a = 1 && token in (abc) || !token in (def)', 'where a = 1 && token in ([REDACTED]) || !token in ([REDACTED])'],
    'as a column' => ['select token in (abc) as found, 1 from t', 'select token in ([REDACTED]) as found, 1 from t'],
    'as an order' => ['order by token not in (abc) desc', 'order by token not in ([REDACTED]) desc'],
    'behind binary' => ['where binary token in (abc)', 'where binary token in ([REDACTED])'],
    'prose' => ['Unexpected token in (line 12)', 'Unexpected token in (line 12)'],
]);

test('a value that a condition compares a sensitive column with is redacted', function (string $condition, string $expected): void {
    expect(scrubber()->scrubString("select * from t where {$condition} and id = 1"))->toBe("select * from t where {$expected} and id = 1");
})->with([
    'like' => ['`token` like S3cr3t', '`token` like [REDACTED]'],
    'not like, a pattern with blanks' => ['`token` NOT LIKE %S3 cr3t%', '`token` NOT LIKE [REDACTED]'],
    'like, with a cast as laravel writes it for postgres' => ['"token"::text ilike S3cr3t', '"token"::text ilike [REDACTED]'],
    'a regular expression' => ['token regexp S3cr3t', 'token regexp [REDACTED]'],
    'a regular expression of postgres' => ['"token" ~* S3cr3t', '"token" ~* [REDACTED]'],
    'not equal' => ['`users`.`token` <> S3cr3t', '`users`.`token` <> [REDACTED]'],
    'larger, without blanks' => ["token>'S3cr3t'", "token>'[REDACTED]'"],
    'smaller, in brackets' => ['(t.token <= S3cr3t or a = 1)', '(t.token <= [REDACTED] or a = 1)'],
    'equal or null' => ['[token] <=> S3cr3t', '[token] <=> [REDACTED]'],
    'between' => ['`token` between S3cr3t and 0th3r', '`token` between [REDACTED] and [REDACTED]'],
    'a call around the column' => ['lower(token) = S3cr3t', 'lower(token) = [REDACTED]'],
    'a call around the column and one around the value' => ["lower(`t`.`token`) != lower('S3cr3t')", 'lower(`t`.`token`) != lower([REDACTED])'],
    'a call around the column of a list' => ['trim(lower(token)) in (S3cr3t, 0th3r)', 'trim(lower(token)) in ([REDACTED])'],
    'a collation' => ['token collate utf8mb4_bin = S3cr3t', 'token collate utf8mb4_bin = [REDACTED]'],
    'a key of a json column' => ['"meta"->>\'token\' like S3cr3t', '"meta"->>\'token\' like [REDACTED]'],
    'a key of a json column in mysql' => ['json_unquote(json_extract(`meta`, \'$."token"\')) = S3cr3t', 'json_unquote(json_extract(`meta`, \'$."token"\')) = [REDACTED]'],
    'a tuple' => ['(`email`, `token`) in ((a@b.test, S3cr3t), (c@d.test, 0th3r))', '(`email`, `token`) in ([REDACTED]))'],
    'a full text search' => ['match (`token`) against (S3cr3t in boolean mode)', 'match (`token`) against ([REDACTED])'],
    'signs and names written for html' => ['&quot;token&quot; &lt;&gt; S3cr3t', '&quot;token&quot; &lt;&gt; [REDACTED]'],
    'a value that holds signs and brackets' => ['`token` <> S3<>cr3t like (x),y', '`token` <> [REDACTED]'],
    'a value that holds its own quote' => ["`token` like 'S3'cr3t'", "`token` like '[REDACTED]'"],
    'a value like a placeholder' => ['`token` like :S3cr3t', '`token` like [REDACTED]'],
]);

test('a value stays only when all of it holds no secret', function (string $value, string $expected): void {
    expect(scrubber()->scrubString("select * from t where a.token <> {$value} and id = 1"))->toBe("select * from t where a.token <> {$expected} and id = 1");
})->with([
    'a blank in front, in quotes' => ["' S3cr3t'", "'[REDACTED]'"],
    'a semicolon in front, in quotes' => ["';S3cr3t'", "'[REDACTED]'"],
    'a semicolon in front' => [';S3cr3t', '[REDACTED]'],
    'a placeholder in front' => ['? S3cr3t', '[REDACTED]'],
    'null in front' => ['null S3cr3t', '[REDACTED]'],
    'a column in front' => ['b.token S3cr3t', '[REDACTED]'],
    'a column in quotes in front' => ['"b"."token" S3cr3t', '[REDACTED]'],
    'an empty string joined to it' => ["'' || 'S3cr3t'", "'' || '[REDACTED]'"],
    'a placeholder with a type' => ['?::text', '?::text'],
    'nothing' => ['', ''],
]);

test('a value that is assigned ends where the next column starts', function (): void {
    expect(scrubber()->scrubString('update users set `password` = S3cr3t, `name` = Ann, `token` = [REDACTED] where `id` = 1'))
        ->toBe('update users set `password` = [REDACTED], `name` = Ann, `token` = [REDACTED] where `id` = 1');
});

test('a value without quotes that an update sets is redacted whole', function (string $set, string $expected): void {
    expect(scrubber()->scrubString("(SQL: update users set {$set} where `id` = 1)"))->toBe("(SQL: update users set {$expected} where `id` = 1)");
})->with([
    'a blank' => ['`password` = S3 cr3t, `updated_at` = 2026-01-01 10:00:00', '`password` = [REDACTED], `updated_at` = 2026-01-01 10:00:00'],
    'a comma' => ['"name" = Ann, "remember_token" = S3, cr3t', '"name" = Ann, "remember_token" = [REDACTED]'],
    'a word of the statement' => ['`password` = and S3cr3t', '`password` = [REDACTED]'],
    'a column without quotes' => ['password = S3 cr3t', 'password = [REDACTED]'],
    'a word and a sign in it' => ['`password` = S3{cr3t or S3cr3t~cr3t, `name` = Ann', '`password` = [REDACTED], `name` = Ann'],
    'a column without quotes behind another' => ['name = Ann, password = S3 cr3t', 'name = Ann, password = [REDACTED]'],
]);

test('a value whose name stands beside it is redacted, in a message and in a string of a context', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected)
        ->and(scrubber()->scrubDeep(['body' => $value]))->toBe(['body' => $expected]);
})->with([
    'json' => ['{"name":"password","value":"S3cr3t"}', '{"name":"password","value":"[REDACTED]"}'],
    'the value first' => ['{"value":"S3cr3t","type":"text","name":"password"}', '{"value":"[REDACTED]","type":"text","name":"password"}'],
    'quotes and separators in the value' => ['{"name":"password","value":"S3\\":\\"x\\",cr3t"}', '{"name":"password","value":"[REDACTED]"}'],
    'over lines' => ["{\n  \"name\": \"password\",\n  \"value\": \"S3cr3t\"\n}", "{\n  \"name\": \"password\",\n  \"value\": \"[REDACTED]\"\n}"],
    'json inside json' => ['{\\"name\\":\\"password\\",\\"value\\":\\"S3cr3t\\"}', '{\\"name\\":\\"password\\",\\"value\\":\\"[REDACTED]\\"}'],
    'json inside json over lines' => ['{\\n\\"name\\": \\"password\\",\\n\\"value\\": \\"S3cr3t\\"}', '{\\n\\"name\\": \\"password\\",\\n\\"value\\": \\"[REDACTED]\\"}'],
    'json in a page' => ['{&quot;key&quot;:&quot;api_key&quot;,&quot;value&quot;:&quot;S3cr3t&quot;}', '{&quot;key&quot;:&quot;api_key&quot;,&quot;value&quot;:&quot;[REDACTED]&quot;}'],
    'an object of javascript' => ["{ name: 'password', value: 'S3cr3t' }", "{ name: 'password', value: '[REDACTED]' }"],
    'a list as the value' => ['{"name":"password","value":["S3","cr3t"]}', '{"name":"password","value":[REDACTED]}'],
    'the values of a change' => ['{"column":"password","old":"S3cr3t","new":"S3cr3t"}', '{"column":"password","old":"[REDACTED]","new":"[REDACTED]"}'],
    'one row of many' => ['[{"name":"a","value":"1"},{"name":"token","value":"S3cr3t"},{"name":"b","value":"2"}]', '[{"name":"a","value":"1"},{"name":"token","value":"[REDACTED]"},{"name":"b","value":"2"}]'],
    'print_r' => ["Array\n(\n    [name] => password\n    [value] => S3 cr3t\n)", "Array\n(\n    [name] => password\n    [value] => [REDACTED]\n)"],
    'var_dump' => ["  [\"name\"]=>\n  string(8) \"password\"\n  [\"value\"]=>\n  string(6) \"S3\"r3t\"", "  [\"name\"]=>\n  string(8) \"password\"\n  [\"value\"]=>\n  [REDACTED]"],
    'a number of tokens' => ['{"name":"max_tokens","value":4096}', '{"name":"max_tokens","value":4096}'],
    'a name that is not sensitive' => ['{"name":"email","value":"a@b.test"}', '{"name":"email","value":"a@b.test"}'],
]);

test('a value whose name stands beside it is redacted in data', function (): void {
    expect(scrubber()->scrubDeep(['fields' => [
        ['name' => 'email', 'value' => 'a@b.test'],
        ['name' => 'password', 'contents' => 'S3cr3t', 'type' => 'text'],
        ['value' => ['S3cr3t'], 'key' => 'api_token'],
        ['key' => 'max_tokens', 'value' => 4096],
    ]]))->toBe(['fields' => [
        ['name' => 'email', 'value' => 'a@b.test'],
        ['name' => 'password', 'contents' => '[REDACTED]', 'type' => 'text'],
        ['value' => '[REDACTED]', 'key' => 'api_token'],
        ['key' => 'max_tokens', 'value' => 4096],
    ]]);
});

test('the key behind a sensitive name stays and its value goes', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'any other key' => ['{"type":"password","hint":"S3cr3t"}', '{"type":"password","hint":"[REDACTED]"}'],
    'a word before a colon in prose' => ['Login for "password", "S3cr3t": bad', 'Login for "password", "[REDACTED]": bad'],
    'an argument' => ['login("password", "S3cr3t": "bad")', 'login("password", "[REDACTED]": "bad")'],
    'the columns of an insert' => [
        'login("password", "S3cr3t") ran insert into "users" ("name", "password", "created_at") values (Ann, S3cr3t, 2026-01-01)',
        'login("password", "[REDACTED]") ran insert into "users" ("name", "password", "created_at") values (Ann, [REDACTED], 2026-01-01)',
    ],
]);

test('scrubSource redacts a value whose name stands beside it', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'an array' => ["\$field = ['name' => 'password', 'value' => 'S3cr3t'];", "\$field = ['name' => 'password', 'value' => '[REDACTED]'];"],
    'json in a literal' => ["\$json = '{\"value\":\"S3cr3t\",\"name\":\"password\"}';", "\$json = '{\"value\":\"[REDACTED]\",\"name\":\"password\"}';"],
    'code' => ["\$field = ['name' => 'password', 'value' => \$value];", "\$field = ['name' => 'password', 'value' => \$value];"],
]);

test('a nested value over lines is redacted up to its closing bracket', function (string $dump, string $expected): void {
    expect(scrubber()->scrubString("Failed:\n{$dump}\nnext line"))->toBe("Failed:\n{$expected}\nnext line");
})->with([
    'json' => [
        "{\n    \"token\": {\n        \"value\": \"S3\\\"}cr3t\",\n        \"list\": [\n            \"S3cr3t\"\n        ]\n    },\n    \"id\": 1\n}",
        "{\n    \"token\": [REDACTED],\n    \"id\": 1\n}",
    ],
    'json, the bracket on the next line' => ["{\n  \"token\":\n  {\n    \"value\": \"S3cr3t\"\n  },\n  \"id\": 1\n}", "{\n  \"token\":\n  [REDACTED],\n  \"id\": 1\n}"],
    'json without indentation' => ["{\n\"token\": {\n\"a\": {\n\"b\": 1\n},\n\"value\": \"S3cr3t\"\n},\n\"id\": 1\n}", "{\n\"token\": [REDACTED],\n\"id\": 1\n}"],
    'a list that starts on the line of its key' => ["{\"token\": [\"a\",\n  \"S3cr3t\"],\n \"id\": 1}", "{\"token\": [REDACTED],\n \"id\": 1}"],
    'print_r' => [
        print_r(['authorization' => ['Bearer S3)cr3t'], 'id' => 1], true),
        "Array\n(\n    [authorization] => [REDACTED]\n\n    [id] => 1\n)\n",
    ],
    'print_r of an object' => [
        print_r(['authorization' => new ArrayObject(["S3'cr3t"]), 'id' => 1], true),
        "Array\n(\n    [authorization] => [REDACTED]\n\n    [id] => 1\n)\n",
    ],
    'var_export' => [
        var_export(['authorization' => ['Bearer S3)\'cr3t'], 'token' => (object) ['a' => 'S3cr3t'], 'id' => 1], true),
        "array (\n  'authorization' => \n  [REDACTED],\n  'token' => \n  [REDACTED],\n  'id' => 1,\n)",
    ],
    'var_export of an object' => ["  'token' => \n  \\App\\User::__set_state(array(\n     'a' => 'S3cr3t',\n  )),\n  'id' => 1", "  'token' => \n  [REDACTED],\n  'id' => 1"],
    'var_dump' => [
        "array(2) {\n  [\"authorization\"]=>\n  array(1) {\n    [0]=>\n    string(9) \"S3\"\n}cr3t\"\n  }\n  [\"id\"]=>\n  int(1)\n}",
        "array(2) {\n  [\"authorization\"]=>\n  [REDACTED]\n  [\"id\"]=>\n  int(1)\n}",
    ],
    'var_dump of an object' => ["  [\"token\"]=>\n  object(App\\User)#3 (1) {\n    [\"a\"]=>\n    string(6) \"S3cr3t\"\n  }\n}", "  [\"token\"]=>\n  [REDACTED]\n}"],
    'the dump of symfony' => ["array:2 [\n  \"token\" => array:1 [\n    0 => \"S3cr3t\"\n  ]\n  \"id\" => 1\n]", "array:2 [\n  \"token\" => [REDACTED]\n  \"id\" => 1\n]"],
    'an object in the dump of symfony' => ["  \"token\" => App\\User {#12\n    +a: \"S3cr3t\"\n  }\n]", "  \"token\" => [REDACTED]\n]"],
]);

test('a nested value that nothing closes ends where the text goes on', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'lines that are not indented' => ["token: {\n    \"a\": \"S3cr3t\",\nnext line", "token: [REDACTED]\nnext line"],
    'a line of prose' => ["token=(abc def\nnext line", "token=[REDACTED]\nnext line"],
    'a stack trace' => ["Unexpected token {\n    at parse (app.js:1:2)", "Unexpected token {\n    at parse (app.js:1:2)"],
    'a stack trace behind a pair' => ["token: {\n    at parse (app.js:1:2)\n#0 /app/a.php", "token: [REDACTED]\n    at parse (app.js:1:2)\n#0 /app/a.php"],
    'the end of the text' => ["token: {\n    \"a\": \"S3cr3t\",\n    \"b\": \"S3c", 'token: [REDACTED]'],
]);

test('an update is known in each of its forms', function (string $update): void {
    expect(scrubber()->scrubString("{$update} name = Ann, password = S3 cr3t"))->toBe("{$update} name = Ann, password = [REDACTED]")
        ->and(scrubber()->scrubString("{$update} password = S3 cr3t"))->toBe("{$update} password = [REDACTED]");
})->with([
    'an alias' => ['update users u set'],
    'a modifier' => ['update low_priority users set'],
    'an upsert of mysql' => ['insert into users (id) values (1) on duplicate key update'],
    'an upsert of postgres' => ['insert into users (id) values (1) on conflict (id) do update set'],
]);

test('a word of the statement in a value without quotes is part of the value', function (string $word): void {
    $operators = ['=', '!=', '<>', '<', '>', '<=', '>=', '<=>', 'like', 'not like', 'ilike', 'rlike', 'regexp', '~', '~*', '!~', 'similar to'];
    $readable = [];

    foreach (['token', '`token`', 'lower(token)'] as $column) {
        foreach ($operators as $operator) {
            foreach (['-', '!', '.', '/', '=', '7', ' '] as $glue) {
                foreach (["{$word}{$glue}S3cr3t", "S3cr3t{$glue}{$word}{$glue}S3cr3t", "S3cr3t{$glue}{$word}"] as $value) {
                    foreach (['', ' and id = 1', ' limit 1'] as $rest) {
                        $scrubbed = scrubber()->scrubString("select 1 from t where {$column} {$operator} {$value}{$rest}");

                        if (str_contains($scrubbed, 'S3cr3t') || ! str_ends_with($scrubbed, $rest)) {
                            $readable[] = "{$column} {$operator} {$value}{$rest}: {$scrubbed}";
                        }
                    }
                }
            }
        }
    }

    expect($readable)->toBe([]);
})->with(['and', 'or', 'xor', '&&', 'order', 'order by', 'group by', 'having', 'limit', 'offset', 'union', 'for', 'returning', 'on', 'fetch', 'where', 'when', 'then', 'else', 'end', 'as', 'asc', 'desc', 'escape', 'collate', 'join', 'inner join', 'in', 'is', 'not', 'null', 'like', 'between', 'select']);

test('both values of a between are redacted, in a message and in source', function (string $values, string $expected): void {
    $statement = "select 1 where token between {$values} and id = 1";

    expect(scrubber()->scrubString($statement))->toBe("select 1 where token between {$expected} and id = 1")
        ->and(scrubSourceLine($statement))->toBe("select 1 where token between {$expected} and id = 1");
})->with([
    'strings' => ["'S3cr3t' and '0th3r'", "'[REDACTED]' and '[REDACTED]'"],
    'a call first' => ["lower('S3cr3t') and '0th3r'", "lower([REDACTED]) and '[REDACTED]'"],
    'calls' => ["lower('S3cr3t') and trim('0th3r')", 'lower([REDACTED]) and trim([REDACTED])'],
    'brackets' => ["('S3cr3t') and ('0th3r')", '([REDACTED]) and ([REDACTED])'],
    'a type first' => ["'S3cr3t'::varchar(9) and '0th3r'", "'[REDACTED]'::varchar(9) and '[REDACTED]'"],
    'strings that are joined' => ["'S3' || 'cr3t' and '0th' || '3r'", "'[REDACTED]' || '[REDACTED]' and '[REDACTED]' || '[REDACTED]'"],
    'a placeholder first' => ["? and '0th3r'", "? and '[REDACTED]'"],
    'a call of a placeholder first' => ["lower(?) and lower('0th3r')", 'lower(?) and lower([REDACTED])'],
    'an empty string first' => ["'' and '0th3r'", "'' and '[REDACTED]'"],
    'a placeholder last' => ["'S3cr3t' and ?", "'[REDACTED]' and ?"],
]);

test('the value that is compared ends where the text around the statement goes on', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'at the end of a message of laravel' => ['failed (Connection: mysql, SQL: select * from `t` where `token` like S3 cr3t)', 'failed (Connection: mysql, SQL: select * from `t` where `token` like [REDACTED])'],
    'before the place it was thrown' => ['(SQL: select 1 where `token` like S3cr3t) in /app/Foo.php:12', '(SQL: select 1 where `token` like [REDACTED]) in /app/Foo.php:12'],
    'in json' => ['{"sql":"select 1 where `token` like S3cr3t","id":1}', '{"sql":"select 1 where `token` like [REDACTED]","id":1}'],
    'in quotes in json' => ['{"sql":"select 1 where \"token\" like \'S3cr3t\'","id":1}', '{"sql":"select 1 where \"token\" like \'[REDACTED]\'","id":1}'],
    'over lines' => ["select 1\nwhere `token`\n    like S3cr3t\nlimit 1", "select 1\nwhere `token`\n    like [REDACTED]\nlimit 1"],
]);

test('a comparison that holds no secret is left', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubSourceLine($text))->toBe($text);
})->with([
    'placeholders' => ['where `token` <> ? and `token` like :token and lower(token) = lower(?) and `token` between $1 and $2'],
    'a tuple of placeholders' => ['where (`email`, `token`) in ((?, ?), (?, ?)) limit 1'],
    'another column' => ['where `a`.`token` <> `b`.`token` and lower(a.token) = b.token'],
    'null and an empty string' => ["where `token` <> '' and token like null"],
    'a number of tokens' => ['where `total_tokens` > 500 and prompt_tokens >= 10'],
    'a count' => ['having count(token) > 5 and length(token) < 64'],
    'a subquery' => ['where (select count(*) from `tokens` where `t`.`id` = `tokens`.`t_id`) >= 2'],
    'another column in a statement about tokens' => ['select * from `tokens` where `email` like a@b.test and `id` > 5'],
    'markup' => ['where <input type="password"> is <b>shown</b>'],
    'a subscript' => ['where $used[$token] <= $limit'],
    'prose' => ['where the next token is > 5 characters long, or like this one'],
]);

test('scrubSource redacts the literal that a sensitive column is compared with', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'like' => ["->whereRaw(\"token like 'S3cr3t%'\")", "->whereRaw(\"token like '[REDACTED]'\")"],
    'a call around the column' => ["->whereRaw(\"lower(token) = 'S3cr3t'\")", "->whereRaw(\"lower(token) = '[REDACTED]'\")"],
    'calls around both' => ["where lower(token) = lower('S3cr3t')", 'where lower(token) = lower([REDACTED])'],
    'escaped quotes' => ['\'where token <> \\\'S3cr3t\\\'\'', '\'where token <> \\\'[REDACTED]\\\'\''],
    'a doubled quote' => ["where token <> 'S3''cr3t'", "where token <> '[REDACTED]'"],
    'a tuple' => ["->whereRaw(\"(email, token) in (('a', 'S3cr3t'))\")", '->whereRaw("(email, token) in ([REDACTED])")'],
    'a blank in front' => ["where token <> ' S3cr3t' and token <> ';S3cr3t'", "where token <> '[REDACTED]' and token <> '[REDACTED]'"],
    'a variable with more behind it' => ['"where token like \'" . $term . "S3cr3t\'"', '"where token like \'[REDACTED]\'"'],
    'a variable before a second value' => ["where token between \$from and 'S3cr3t'", "where token between \$from and '[REDACTED]'"],
    'a variable' => ['"where token like \'%{$term}%\' and token <> \'$x\'"', '"where token like \'%{$term}%\' and token <> \'$x\'"'],
    'a variable that is joined' => ['"where token like \'" . $term . "\'"', '"where token like \'" . $term . "\'"'],
    'code' => ['if ($a and $token > 5 && (token < limit))', 'if ($a and $token > 5 && (token < limit))'],
]);

test('a value that holds what follows a list is redacted with the rest of the list', function (string $value): void {
    expect(scrubber()->scrubString("select * from t where token in ({$value}) and id = 1"))->toBe('select * from t where token in ([REDACTED]) and id = 1')
        ->and(scrubber()->scrubString("failed (Connection: x, SQL: select * from t where (token in (1, {$value}) or id = 1) limit 1)"))->not->toContain('S3cr3t');
})->with([
    'a sign' => ['a)||S3cr3t'],
    'a sign with blanks' => ['a) && S3cr3t'],
    'a word glued to more' => ['a)as9S3cr3t'],
    'a word' => ['a) end S3cr3t'],
    'a word with a dash' => ['a)as-S3cr3t'],
    'an older word' => ['a) or S3cr3t'],
    'an older word with a dash' => ['a)and-S3cr3t'],
    'a semicolon' => ['a);S3cr3t'],
    'a quote' => ['a)", S3cr3t'],
    'several' => ['a) then b) or S3cr3t'],
]);

test('only what is known to be a placeholder stays under a sensitive column', function (string $column, string $values, bool $stays): void {
    $kept = $stays ? $values : '[REDACTED]';

    expect(scrubber()->scrubString("select * from t where {$column} in ({$values}) limit 1"))->toBe("select * from t where {$column} in ({$kept}) limit 1")
        ->and(scrubber()->scrubString("insert into t (id, {$column}) values (1, {$values}) returning id"))->toBe("insert into t (id, {$column}) values (1, {$kept}) returning id");
})->with([
    'a question mark' => ['token', '?', true],
    'a number' => ['token', '$1', true],
    'the highest number' => ['token', '$999', true],
    'the name of the column' => ['token', ':token', true],
    'a name that starts with that of the column' => ['token', ':token_0', true],
    'the same behind an at sign, in another case' => ['`Token`', '@TOKEN_0', true],
    'the column behind its table' => ['t.api_token', ':api_token_1', true],
    'the column behind its table, both in quotes' => ['"t"."api_token"', ':api_token_1', true],
    'the parameter of a driver' => ['[token]', '@p0', true],
    'a secret that starts with a dollar sign' => ['token', '$S3cr3t', false],
    'a number of four digits' => ['token', '$1234', false],
    'a number that no placeholder has' => ['token', '$007', false],
    'a secret that starts with a colon' => ['token', ':S3cr3t', false],
    'a secret that starts with an at sign' => ['token', '@S3cr3t', false],
    'a name that starts with that of the table' => ['tokens.secret', ':tokens_0', false],
    'a name that goes on after the parameter of a driver' => ['token', '@p0S3cr3t', false],
    'a placeholder with more behind it' => ['token', ':token_0-S3cr3t', false],
    'a column whose name ends in a dot' => ['`token.`', ':S3cr3t', false],
]);

test('a list behind a sensitive column and in stays only when all of it is placeholders', function (string $list, string $expected): void {
    expect(scrubber()->scrubString("where `token` in ({$list}) and `id` = 1"))->toBe("where `token` in ({$expected}) and `id` = 1");
})->with([
    'placeholders of every kind' => ['?, $2, :token_0, @p0', '?, $2, :token_0, @p0'],
    'a secret among them' => [':token_0, @p0, :S3cr3t', '[REDACTED]'],
    'a secret first' => ['$S3cr3t, ?', '[REDACTED]'],
]);

test('scrubSource redacts the values of a sql statement and keeps its placeholders and variables', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'placeholders' => ["DB::insert('insert into users (email, password) values (?, ?)', [\$email, \$hash]);", "DB::insert('insert into users (email, password) values (?, ?)', [\$email, \$hash]);"],
    'named placeholders' => ['$sql = "INSERT INTO users (email, password) VALUES (:email, :password)";', '$sql = "INSERT INTO users (email, password) VALUES (:email, :password)";'],
    'variables' => ['$sql = "insert into users (email, password) values ($email, {$user->hash})";', '$sql = "insert into users (email, password) values ($email, {$user->hash})";'],
    'literals' => ["\$sql = \"insert into users (email, password) values ('a@b.test', 'S3cr3t')\";", "\$sql = \"insert into users (email, password) values ('a@b.test', '[REDACTED]')\";"],
    'an in list' => ["->whereRaw(\"token in ('S3cr3t')\")", '->whereRaw("token in ([REDACTED])")'],
    'an in list of placeholders with any name' => ['->whereRaw("token in (:first, @second, $third)")', '->whereRaw("token in (:first, @second, $third)")'],
]);

test('the values a postgres constraint names in its detail are redacted under a sensitive column', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'one column' => ['DETAIL:  Key (token)=(S3cr3t) already exists.', 'DETAIL:  Key (token)=([REDACTED]) already exists.'],
    'several columns' => ['DETAIL:  Key (user_id, token)=(5, S3cr3t) already exists.', 'DETAIL:  Key (user_id, token)=(5, [REDACTED]) already exists.'],
    'a bracket and a comma without a space in the value' => ['Key (token, id)=(S3),cr3t, 5) already exists.', 'Key (token, id)=([REDACTED], 5) already exists.'],
    'more values than columns' => ['Key (user_id, token)=(5, S3, cr3t) already exists.', 'Key (user_id, token)=([REDACTED]) already exists.'],
    'an expression as the column' => [
        'Key (lower((api_token)::text), COALESCE(team, 0))=(S3cr3t, 7) already exists.',
        'Key (lower((api_token)::text), COALESCE(team, 0))=([REDACTED], 7) already exists.',
    ],
    'a quoted column inside json' => ['{"error":"Key (\\"apiToken\\")=(S3cr3t) already exists."}', '{"error":"Key (\\"apiToken\\")=([REDACTED]) already exists."}'],
    'a foreign key' => ['Key (client_secret)=(S3cr3t) is not present in table "clients".', 'Key (client_secret)=([REDACTED]) is not present in table "clients".'],
    'two rows that exclude each other' => [
        'Key (token, during)=(S3cr3t, ["2026-01-01","2026-01-02")) conflicts with existing key (token, during)=(0th3r, ["2026-01-01","2026-01-02")).',
        'Key (token, during)=([REDACTED], ["2026-01-01","2026-01-02")) conflicts with existing key (token, during)=([REDACTED], ["2026-01-01","2026-01-02")).',
    ],
    'a partition key' => ['Partition key of the failing row contains (token) = (S3cr3t).', 'Partition key of the failing row contains (token) = ([REDACTED]).'],
    'a server that speaks another language' => [
        "Schlüssel »(token)=(S3) cr3t)« existiert bereits. (Connection: pgsql)\nDie nächste Zeile.",
        "Schlüssel »(token)=([REDACTED]\nDie nächste Zeile.",
    ],
    'the statement after it' => [
        'DETAIL:  Key (token)=(S3cr3t) already exists. (Connection: pgsql, SQL: insert into "logins" ("id", "token") values (1, S3cr3t))',
        'DETAIL:  Key (token)=([REDACTED]) already exists. (Connection: pgsql, SQL: insert into "logins" ("id", "token") values (1, [REDACTED]))',
    ],
    'a token count' => ['Key (prompt_tokens, token)=(4096, 123456) already exists.', 'Key (prompt_tokens, token)=(4096, [REDACTED]) already exists.'],
]);

test('a postgres detail without a sensitive column and brackets around a sensitive word stay readable', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubSourceLine($text))->toBe($text);
})->with([
    'other columns' => ['DETAIL:  Key (user_id, email)=(5, a@b.test) already exists.'],
    'an empty value' => ['DETAIL:  Key (token)=() already exists.'],
    'prose' => ['The key (token) is required (see the docs), and the secret (password) already exists.'],
    'a comparison' => ['if (isset($token) === (bool) $strict && ($password) == ($other)) {'],
]);

test('scrubSource redacts a postgres detail in a literal and keeps code that looks like one', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'a literal' => ["\$e = 'Key (token)=(S3cr3t) already exists.';", "\$e = 'Key (token)=([REDACTED]) already exists.';"],
    'an unpacked array' => ['list($id, $token) = (fn (): array => $this->pair())();', 'list($id, $token) = (fn (): array => $this->pair())();'],
]);

test('scrubSource redacts the values of a sql statement written over several lines', function (array $lines, array $expected): void {
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'the values on the next line' => [
        ['$sql = "insert into users (email, password)', "    values ('a@b.test', 'S3cr3t')\";", 'return $sql;'],
        ['$sql = "insert into users (email, password)', "    values ('a@b.test', '[REDACTED]')\";", 'return $sql;'],
    ],
    'a column and a value a line, in a heredoc' => [
        ['DB::statement(<<<SQL', '    INSERT INTO users (', '        email,', '        password', '    ) VALUES (', "        'a@b.test',", "        'S3, cr3t'", '    )', '    SQL);', "\$name = 'Bob';"],
        ['DB::statement(<<<SQL', '    INSERT INTO users (', '        email,', '        password', '    ) VALUES (', "        'a@b.test',", "        '[REDACTED]'", '    )', '    SQL);', "\$name = 'Bob';"],
    ],
    'several rows' => [
        ['insert into users (id, password) values', "(1, 'S3cr3t'),", "(2, '0th3r')", 'SQL;', "\$name = 'Bob';"],
        ['insert into users (id, password) values', "(1, '[REDACTED]'),", "(2, '[REDACTED]')", 'SQL;', "\$name = 'Bob';"],
    ],
    'literals joined with a dot' => [
        ["\$sql = 'insert into users (email, password) '", "    .\"values ('a@b.test', 'S3cr3t'), \"", "    .\"('c@d.test', '0th3r')\";", "\$name = 'Bob';"],
        ["\$sql = 'insert into users (email, password) '", "    .\"values ('a@b.test', '[REDACTED]'), \"", "    .\"('c@d.test', '[REDACTED]')\";", "\$name = 'Bob';"],
    ],
    'escaped quotes' => [
        ["\$sql = 'insert into users (email, password)", "    values (\\'a@b.test\\', \\'S3cr3t)\\')';", "\$name = 'Bob';"],
        ["\$sql = 'insert into users (email, password)", "    values (\\'a@b.test\\', [REDACTED])';", "\$name = 'Bob';"],
    ],
    'a call in a value, and variables' => [
        ['insert into users (id, email, password) values (', '    {$user->id()},', "    lower('A@b.test'),", "    concat('S3', 'cr3t')", ')', "\$name = 'Bob';"],
        ['insert into users (id, email, password) values (', '    {$user->id()},', "    lower('A@b.test'),", '    [REDACTED]', ')', "\$name = 'Bob';"],
    ],
    'more values than columns' => [
        ['insert into users (email, password) values (', "    'a@b.test',", '', "    'S3cr3t',", '    1', ')";', "\$name = 'Bob';"],
        ['insert into users (email, password) values (', '    [REDACTED]', '', '    [REDACTED]', '    [REDACTED]', ')";', "\$name = 'Bob';"],
    ],
    'a window that ends inside the values' => [
        ['insert into users (email, password) values (', "    'a@b.test',", "    'S3cr3t'"],
        ['insert into users (email, password) values (', '    [REDACTED]', '    [REDACTED]'],
    ],
    'an in list' => [
        ['where token in (', "    'S3cr3t',", "    '0th3r)'", ') and id in (', '    1', ')', "\$name = f('Bob');"],
        ['where token in (', '    [REDACTED]', '    [REDACTED]', ') and id in (', '    1', ')', "\$name = f('Bob');"],
    ],
    'an in list before more code' => [
        ["->whereRaw(\"token in ('S3cr3t')\")", "->where('name', 'Bob')", '->get();'],
        ['->whereRaw("token in ([REDACTED])")', "->where('name', 'Bob')", '->get();'],
    ],
]);

test('scrubSource keeps a sql statement over several lines without a secret in it', function (array $lines): void {
    expect(scrubber()->scrubSource($lines))->toBe($lines);
})->with([
    'placeholders' => [['insert into users (', '    email, password', ') values (', '    ?, ?', ')', "\$name = 'Bob';"]],
    'named placeholders and variables' => [['insert into users (email, password, token) values (', '    :email,', '    :password,', '    {$token}', ')', "\$name = 'Bob';"]],
    'other columns' => [['insert into users (', '    email, name', ') values (', "    'a@b.test', 'Bob'", ')']],
    'an in list of placeholders and a subquery' => [['where token in (', '    ?, ?', ') or token in (', '    select token from logins', ')', "\$name = f('Bob');"]],
    'prose in a comment' => [['// Insert into the users (see below) the', '// values (the ones that were sent).', "\$name = f('Bob');"]],
]);

test('scrubSource gives a line back for each line, also when one holds a line break', function (): void {
    expect(scrubber()->scrubSource(["insert into users (password)\nvalues ('S3\ncr3t')", '', '$a = 1;']))
        ->toBe(["insert into users (password)\nvalues ('[REDACTED]\n[REDACTED]')", '', '$a = 1;'])
        ->and(scrubber()->scrubSource([]))->toBe([]);
});

test('scrubSource reads a backtick-quoted column that ends a line as a key', function (): void {
    expect(scrubber()->scrubSource(['set `password` =', "    'S3cr3t'"]))->toBe(['set `password` =', "    '[REDACTED]'"]);
});

test('a fallback after a sensitive key is its value', function (string $line, string $expected): void {
    // `??` and `?:` are separators, so the literal a sensitive read falls back
    // to is redacted.
    expect(scrubber()->scrubString($line))->toBe($expected)
        ->and(scrubSourceLine($line))->toBe($expected);
})->with([
    'a server header' => ["\$x = \$_SERVER['HTTP_AUTHORIZATION'] ?? 'Bearer abc';", "\$x = \$_SERVER['HTTP_AUTHORIZATION'] ?? '[REDACTED]';"],
    'a config subscript' => ["\$p = \$config['password'] ?? 'hunter2';", "\$p = \$config['password'] ?? '[REDACTED]';"],
    'a short ternary' => ["\$s = \$token ?: 'fallback';", "\$s = \$token ?: '[REDACTED]';"],
    'a null-coalescing assignment still wins over ??' => ["\$token ??= 'x';", "\$token ??= '[REDACTED]';"],
]);

test('a ternary on a sensitive variable and a fallback to code stay readable', function (string $line): void {
    expect(scrubber()->scrubString($line))->toBe($line)
        ->and(scrubSourceLine($line))->toBe($line);
})->with([
    'a full ternary' => ["\$label = \$token ? 'set' : 'missing';"],
    'a nullsafe chain' => ['$v = $token?->value;'],
]);

test('a fallback after a call read by a sensitive quoted key is its value', function (string $line, string $expected): void {
    expect(scrubber()->scrubString($line))->toBe($expected)
        ->and(scrubSourceLine($line))->toBe($expected);
})->with([
    'a request input' => ["\$p = \$request->input('password') ?? 'default';", "\$p = \$request->input('password') ?? '[REDACTED]';"],
    'a short ternary' => ["\$t = \$request->header(\"X-Api-Key\") ?: 'dev-key';", "\$t = \$request->header(\"X-Api-Key\") ?: '[REDACTED]';"],
    'blanks before the paren' => ["\$p = \$request->input( 'password' \t) ?? 'x';", "\$p = \$request->input( 'password' \t) ?? '[REDACTED]';"],
    'an env lookup keeps its name' => ["\$t = env('API_TOKEN') ?? 'x';", "\$t = env('API_TOKEN') ?? '[REDACTED]';"],
]);

test('a call read by a sensitive quoted key is not a key before anything but a fallback', function (string $line): void {
    // `strpos($x, 'token') !== false` is everywhere, and its `false` is not a
    // secret, so a comparison after the call does not make it a pair.
    expect(scrubber()->scrubString($line))->toBe($line)
        ->and(scrubSourceLine($line))->toBe($line);
})->with([
    'alone' => ["\$p = \$request->input('password');"],
    'a comparison' => ["if (strpos(\$header, 'token') !== false) {"],
    'an assignment after it' => ["\$p = input('password');"],
    'an unquoted argument' => ['$p = input(password) ?? $x;'],
    'blanks before the paren and a comparison' => ["if (strpos(\$x, 'token' ) !== false) {"],
]);

test('scrubSource keeps a fallback that is code', function (): void {
    expect(scrubSourceLine("\$p = \$config['password'] ?? \$input;"))->toBe("\$p = \$config['password'] ?? \$input;")
        ->and(scrubSourceLine('$s = $token ?: $this->issue();'))->toBe('$s = $token ?: $this->issue();');
});

test('scrubSource keeps a subscript key compared with code readable', function (): void {
    expect(scrubSourceLine("if (\$config['password'] === \$input) {"))->toBe("if (\$config['password'] === \$input) {")
        ->and(scrubSourceLine("\$value = \$config['password'];"))->toBe("\$value = \$config['password'];")
        ->and(scrubSourceLine("foo(\$config['token'], 'x');"))->toBe("foo(\$config['token'], 'x');")
        ->and(scrubSourceLine("\$config['password'] = Hash::make('x');"))->toBe("\$config['password'] = Hash::make('[REDACTED]');");
});

test('scrubString redacts the literals passed to a call whose name holds a sensitive fragment', function (string $line, string $expected): void {
    // The argument of a setter carries no key of its own, so the call's name is
    // the only thing that says what it holds.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'static setter' => ["Stripe::setApiKey('sk_live_abc123');", "Stripe::setApiKey('[REDACTED]');"],
    'method setter' => ["\$client->setToken('tok_abc');", "\$client->setToken('[REDACTED]');"],
    'fluent call' => ["Http::withToken('abc')->get(\$url);", "Http::withToken('[REDACTED]')->get(\$url);"],
    'every argument' => ["\$client->setCredentials('user', 'pass');", "\$client->setCredentials('[REDACTED]', '[REDACTED]');"],
    'a function' => ["\$hash = password_hash('hunter2', PASSWORD_DEFAULT);", "\$hash = password_hash('[REDACTED]', PASSWORD_DEFAULT);"],
    'nested arguments' => ["\$c->setSecret(trim('a'), ['k' => 'v']);", "\$c->setSecret(trim('[REDACTED]'), ['[REDACTED]' => '[REDACTED]']);"],
    'the rest of the line is untouched' => ["\$c->setToken('a'); \$name = 'Bob';", "\$c->setToken('[REDACTED]'); \$name = 'Bob';"],
    'a frame in a text trace' => ['#0 /app/Billing.php(12): App\Billing->setApiKey(\'sk_live_x\')', '#0 /app/Billing.php(12): App\Billing->setApiKey(\'[REDACTED]\')'],
]);

test('the value a query builder compares a sensitive column with is redacted', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected)
        ->and(scrubSourceLine($text))->toBe($expected);
})->with([
    'whereIn' => ["User::whereIn('token', ['S3cr3t', '0th3r'])->where('name', 'Bob');", "User::whereIn('token', ['[REDACTED]', '[REDACTED]'])->where('name', 'Bob');"],
    'whereNotIn' => ["->whereNotIn('users.token', [\$a, 'S3cr3t'])", "->whereNotIn('users.token', [\$a, '[REDACTED]'])"],
    'orWhereIn, with blanks' => ['->orWhereIn( "token" , array("S3, cr3t"))', '->orWhereIn( "token" , array("[REDACTED]"))'],
    'orWhereNotIn, with a call in the list' => ["->orWhereNotIn('token', collect([hash('sha256', 'S3cr3t')]))", "->orWhereNotIn('token', collect([hash('[REDACTED]', '[REDACTED]')]))"],
    'where' => ["->where('token', 'S3cr3t')", "->where('token', '[REDACTED]')"],
    'where, with an operator' => ["->where('token', '=', 'S3cr3t')->first()", "->where('token', '=', '[REDACTED]')->first()"],
    'where, with a word as the operator' => ["->orWhere('users.api_token', 'not like', \"S3cr3t%\")", "->orWhere('users.api_token', 'not like', \"[REDACTED]\")"],
    'where, with a call as the value' => ["->where('token', hash('sha256', 'S3cr3t'))", "->where('token', hash('[REDACTED]', '[REDACTED]'))"],
    'a condition in an array' => ["->where([['token', '=', 'S3cr3t'], ['name', '=', 'Bob']])", "->where([['token', '=', '[REDACTED]'], ['name', '=', 'Bob']])"],
    'a frame in a trace' => [
        "#3 /app/Login.php(12): Illuminate\\Database\\Eloquent\\Builder->where('token', '=', 'S3cr3t')",
        "#3 /app/Login.php(12): Illuminate\\Database\\Eloquent\\Builder->where('token', '=', '[REDACTED]')",
    ],
]);

test('a query on a sensitive column without a literal and other calls on its name stay readable', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubSourceLine($text))->toBe($text);
})->with([
    'variables' => ["->whereIn('token', \$tokens)->where('token', '=', \$request->token)"],
    'a call' => ["->whereIn('token', \$user->tokens()->all())->where('name', 'Bob')"],
    'an empty list' => ["->whereIn('token', [])->where('name', 'Bob')"],
    'a subquery' => ["->whereIn('token', fn (\$query) => \$query->select('id')->from('logins'))"],
    'a relation' => ["->whereHas('tokens', fn (\$query) => \$query->where('name', 'Bob'))"],
    'the rules of a field' => ["\$request->validate(['name' => 'x']); \$rules->add('password', ['required', 'min:8']);"],
    'a translation' => ["__('auth.token', ['name' => 'Bob'])"],
    'prose' => ["Look where('the token', ['a']) is not a column, or in a list such as 'token', 5 and 'name'."],
]);

test('scrubSource redacts the list of a query on a sensitive column over several lines', function (): void {
    expect(scrubber()->scrubSource(["->whereIn('token', [", "    'S3cr3t',", '    $other,', '])', "->where('name', 'Bob')"]))
        ->toBe(["->whereIn('token', [", "    '[REDACTED]',", '    $other,', '])', "->where('name', 'Bob')"])
        ->and(scrubber()->scrubSource(["->whereIn('token',", "    ['S3cr3t'])", "->where('name', 'Bob')"]))
        ->toBe(["->whereIn('token',", "    ['[REDACTED]'])", "->where('name', 'Bob')"]);
});

test('scrubString leaves a sensitive call with no literal byte-for-byte', function (string $line): void {
    expect(scrubber()->scrubString($line))->toBe($line);
})->with([
    'getter' => ['return $user->getRememberToken();'],
    'static lookup' => ['$found = PersonalAccessToken::findToken($token);'],
    'no arguments' => ['PersonalAccessToken::findToken();'],
    'a helper' => ['<input type="hidden" value="{{ csrf_token() }}">'],
]);

test('a call whose name ends in Exception or Error is not a sensitive call', function (string $line): void {
    // Its argument is a message, which already travels in the error's message
    // field, and a throw line is the line a source window highlights.
    expect(scrubber()->scrubString($line))->toBe($line)
        ->and(scrubSourceLine($line))->toBe($line);
})->with([
    'an exception' => ["throw new TokenMismatchException('CSRF token mismatch.');"],
    'an error' => ["throw new InvalidTokenError('The token has expired.');"],
    'lower case' => ["throw new tokenexception('expired');"],
    'a static constructor on it' => ["throw TokenException::expired('x');"],
    'a setter named for an error' => ["\$this->setTokenError('Expired, please retry.');"],
]);

test('a call that only contains Exception or Error in its name is still a sensitive call', function (string $line, string $expected): void {
    expect(scrubber()->scrubString($line))->toBe($expected)
        ->and(scrubSourceLine($line))->toBe($expected);
})->with([
    'a setter' => ["Stripe::setApiKey('x');", "Stripe::setApiKey('[REDACTED]');"],
    'a credentials setter' => ["\$c->setCredentials('u', 'p');", "\$c->setCredentials('[REDACTED]', '[REDACTED]');"],
    'a plural suffix' => ["\$c->setTokenErrors('x');", "\$c->setTokenErrors('[REDACTED]');"],
    'exception in the middle' => ["new TokenExceptionFactory('x');", "new TokenExceptionFactory('[REDACTED]');"],
]);

test('a sensitive key still governs a value that constructs an exception', function (): void {
    expect(scrubSourceLine("'token' => new TokenException('x'),"))->toBe("'token' => new TokenException('[REDACTED]'),")
        ->and(scrubber()->scrubString("'token' => new TokenException('x'),"))->toBe("'token' => [REDACTED],")
        ->and(scrubSourceLine("throw new TokenException('password=hunter2');"))->toBe("throw new TokenException('password=[REDACTED]');");
});

test('scrubSource keeps an exception spread over several lines and its heredoc readable', function (array $lines): void {
    expect(scrubber()->scrubSource($lines))->toBe($lines);
})->with([
    'arguments on lines of their own' => [['throw new TokenMismatchException(', "    'CSRF token mismatch.',", ');']],
    'a heredoc message' => [['throw new TokenException(<<<EOT', 'The token expired.', 'EOT);']],
]);

test('scrubSource keeps the name read by env, getenv, config or a superglobal and redacts the rest', function (string $line, string $expected): void {
    // The first argument of such a lookup names where a secret lives; the
    // secret is the default after it, if there is one.
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'env with a default' => ["'password' => env('DB_PASSWORD', 'x'),", "'password' => env('DB_PASSWORD', '[REDACTED]'),"],
    'env alone' => ["'password' => env('DB_PASSWORD'),", "'password' => env('DB_PASSWORD'),"],
    'env in double quotes and spaced' => ["'password' => env( \"DB_PASSWORD\" , 'x' ),", "'password' => env( \"DB_PASSWORD\" , '[REDACTED]' ),"],
    'env in upper case' => ["'password' => ENV('DB_PASSWORD'),", "'password' => ENV('DB_PASSWORD'),"],
    'a global env' => ["'password' => \\env('DB_PASSWORD', 'x'),", "'password' => \\env('DB_PASSWORD', '[REDACTED]'),"],
    'getenv with a fallback' => ["\$secret = getenv('APP_SECRET') ?: 'x';", "\$secret = getenv('APP_SECRET') ?: '[REDACTED]';"],
    'config' => ["\$token = config('services.api.token');", "\$token = config('services.api.token');"],
    'config with a default' => ["\$token = config('services.api.token', 'x');", "\$token = config('services.api.token', '[REDACTED]');"],
    'the env subscript' => ["'password' => \$_ENV['DB_PASSWORD'] ?? 'x',", "'password' => \$_ENV['DB_PASSWORD'] ?? '[REDACTED]',"],
    'the server subscript' => ["'password' => \$_SERVER['DB_PASSWORD'],", "'password' => \$_SERVER['DB_PASSWORD'],"],
    'a sensitive call on env' => ["\$client->setToken(env('API_TOKEN'));", "\$client->setToken(env('API_TOKEN'));"],
    'a credential call on env' => ["new PDO(env('DB_DSN'), env('DB_USER'), 'x');", "new PDO(env('DB_DSN'), env('DB_USER'), '[REDACTED]');"],
    'a default that is itself an env' => ["'password' => env('A', env('B', 'x')),", "'password' => env('A', env('B', '[REDACTED]')),"],
    'a default that is a call with a literal' => ["'password' => env('A', trim('x')),", "'password' => env('A', trim('[REDACTED]')),"],
]);

test('scrubSource keeps only a plain literal that is the first argument of a global lookup', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'config given an array' => ["'password' => config(['a.secret' => 'sk_live_x']),", "'password' => config(['[REDACTED]' => '[REDACTED]']),"],
    'config given an array on its own line' => ["config(['services.stripe.secret' => 'sk_live_x']);", "config(['services.stripe.secret' => '[REDACTED]']);"],
    'a name built by concatenation' => ["'password' => env('DB_' . 'PASSWORD'),", "'password' => env('[REDACTED]' . '[REDACTED]'),"],
    'a variable name' => ["'password' => env(\$name, 'x'),", "'password' => env(\$name, '[REDACTED]'),"],
    'a method named config' => ["'password' => \$this->config('x'),", "'password' => \$this->config('[REDACTED]'),"],
    'a static method named env' => ["'password' => Settings::env('x'),", "'password' => Settings::env('[REDACTED]'),"],
    'a namespaced function' => ["'password' => App\\env('x'),", "'password' => App\\env('[REDACTED]'),"],
    'a longer name' => ["'password' => myenv('x'),", "'password' => myenv('[REDACTED]'),"],
    'a variable call' => ["'password' => \$env('x'),", "'password' => \$env('[REDACTED]'),"],
    'a lower case superglobal is another variable' => ["'password' => \$_env['x'],", "'password' => \$_env['[REDACTED]'],"],
    'another array' => ["'password' => \$secrets['x'],", "'password' => \$secrets['[REDACTED]'],"],
    'putenv is not a lookup' => ["'password' => putenv('DB_PASSWORD=hunter2'),", "'password' => putenv('[REDACTED]'),"],
    'a name that is not alone in its slot' => ["'password' => env('A' ?: 'b'),", "'password' => env('[REDACTED]' ?: '[REDACTED]'),"],
    'a superglobal subscript built by concatenation' => ["'password' => \$_ENV['A' . 'B'],", "'password' => \$_ENV['[REDACTED]' . '[REDACTED]'],"],
]);

test('scrubSource redacts an env name on the line after its call', function (): void {
    expect(scrubber()->scrubSource(["'password' => env(", "    'DB_PASSWORD',", "    'x'", '),']))
        ->toBe(["'password' => env(", "    '[REDACTED]',", "    '[REDACTED]'", '),']);
});

test('scrubString redacts a constructor call under a sensitive key whole', function (string $line, string $expected): void {
    // An exception-named call is not an anchor of its own, so the prose value
    // has to take the call along with `new`.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'an exception' => ["'token' => new TokenException('x'), 'name' => 'Bob'", "'token' => [REDACTED], 'name' => 'Bob'"],
    'a namespaced class' => ["token=new \\App\\Secret('x') rest", 'token=[REDACTED] rest'],
    'new as a word' => ['password=new value', 'password=[REDACTED] value'],
]);

test('scrubString keeps an env name inside a sensitive call and redacts an env lookup under a key whole', function (): void {
    expect(scrubber()->scrubString("\$client->setToken(env('API_TOKEN', 'x'));"))->toBe("\$client->setToken(env('API_TOKEN', '[REDACTED]'));")
        ->and(scrubber()->scrubString("'password' => env('DB_PASSWORD'),"))->toBe("'password' => [REDACTED],");
});

test('scrubString redacts the literals passed to a known credential-taking call', function (string $line, string $expected): void {
    // Positional arguments carry no marker, so a call whose name says nothing
    // about a credential is caught only when it is on the curated list.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'new PDO' => ["\$pdo = new PDO(\$dsn, 'root', 'hunter2');", "\$pdo = new PDO(\$dsn, '[REDACTED]', '[REDACTED]');"],
    'new \PDO' => ["\$pdo = new \\PDO('mysql:host=db', 'root', 'hunter2');", "\$pdo = new \\PDO('[REDACTED]', '[REDACTED]', '[REDACTED]');"],
    'new\PDO with no space' => ["\$pdo = new\\PDO(\$dsn, 'root', 'pw');", "\$pdo = new\\PDO(\$dsn, '[REDACTED]', '[REDACTED]');"],
    'new mysqli' => ["\$db = new mysqli('db', 'root', 'hunter2', 'app');", "\$db = new mysqli('[REDACTED]', '[REDACTED]', '[REDACTED]', '[REDACTED]');"],
    'pdo constructor in a text trace' => [
        "#0 /app/Db.php(12): PDO->__construct('mysql:host=db', 'root', Object(SensitiveParameterValue))",
        "#0 /app/Db.php(12): PDO->__construct('[REDACTED]', '[REDACTED]', Object(SensitiveParameterValue))",
    ],
    'mysqli constructor in a text trace' => [
        "#0 /app/Db.php(12): mysqli->__construct('db', 'root', Object(SensitiveParameterValue))",
        "#0 /app/Db.php(12): mysqli->__construct('[REDACTED]', '[REDACTED]', Object(SensitiveParameterValue))",
    ],
    'mysqli_connect' => ["mysqli_connect('db', 'root', 'hunter2');", "mysqli_connect('[REDACTED]', '[REDACTED]', '[REDACTED]');"],
    'mysqli_real_connect' => ["mysqli_real_connect(\$db, 'h', 'root', 'pw');", "mysqli_real_connect(\$db, '[REDACTED]', '[REDACTED]', '[REDACTED]');"],
    'real_connect' => ["\$db->real_connect('h', 'root', 'pw');", "\$db->real_connect('[REDACTED]', '[REDACTED]', '[REDACTED]');"],
    'ldap_bind' => ["ldap_bind(\$ldap, 'cn=admin', 'pw');", "ldap_bind(\$ldap, '[REDACTED]', '[REDACTED]');"],
    'ldap_sasl_bind' => ["ldap_sasl_bind(\$ldap, null, 'pw');", "ldap_sasl_bind(\$ldap, null, '[REDACTED]');"],
    'ftp_login' => ["ftp_login(\$ftp, 'user', 'pw');", "ftp_login(\$ftp, '[REDACTED]', '[REDACTED]');"],
    'ssh2_auth_password' => ["ssh2_auth_password(\$ssh, 'user', 'pw');", "ssh2_auth_password(\$ssh, '[REDACTED]', '[REDACTED]');"],
    'imap_open' => ["imap_open('{imap.test:993}', 'user', 'pw');", "imap_open('[REDACTED]', '[REDACTED]', '[REDACTED]');"],
    'withBasicAuth' => ["Http::withBasicAuth('user', 'pass')->get(\$url);", "Http::withBasicAuth('[REDACTED]', '[REDACTED]')->get(\$url);"],
    'withDigestAuth' => ["Http::withDigestAuth('user', 'pass');", "Http::withDigestAuth('[REDACTED]', '[REDACTED]');"],
    'upper case and a space before the paren' => ["MYSQLI_CONNECT ('db', 'root', 'pw');", "MYSQLI_CONNECT ('[REDACTED]', '[REDACTED]', '[REDACTED]');"],
    'nested parentheses' => [
        "new PDO(sprintf('mysql:host=%s', \$h), 'root', 'pw');",
        "new PDO(sprintf('[REDACTED]', \$h), '[REDACTED]', '[REDACTED]');",
    ],
    'the rest of the line is untouched' => ["new PDO(\$dsn, 'root', 'pw'); \$name = 'Bob';", "new PDO(\$dsn, '[REDACTED]', '[REDACTED]'); \$name = 'Bob';"],
]);

test('scrubString leaves calls that only look like a credential-taking call readable', function (string $line): void {
    // The curated names match as whole words only, and `auth` is not one of
    // them: Laravel's `auth('api')` helper is everywhere.
    expect(scrubber()->scrubString($line))->toBe($line);
})->with([
    'a longer name around a listed one' => ["my_mysqli_connect_wrapper('db', 'root');"],
    'a listed name as a prefix' => ["mysqli_connect_errno('x');"],
    'a class whose name starts with a listed one' => ["throw new PDOException('Connection refused');"],
    'new glued to the class name' => ["newPDO('x');"],
    'the auth helper' => ["\$user = auth('api')->user();"],
    'a key that starts with auth' => ["'author' => 'Jane',"],
    'a credential call with no literal' => ['$pdo = new PDO($dsn, $user, $password);'],
    'a constructor of a subclass' => ["new MyPDO('dsn', 'root');"],
    'a method of the class that is not the constructor' => ["PDO->prepare('SELECT 1')"],
    'withBasicAuth with no literal' => ['Http::withBasicAuth($user, $pass);'],
]);

test('scrubSource reads parent::__construct as a credential call in a PDO or mysqli subclass', function (array $lines, array $expected): void {
    // A subclass passes the credentials on to the constructor PHP masks only
    // in a trace, so the call's name says nothing, but its class does.
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'one line' => [
        ['class Db extends PDO', '{', "    public function __construct() { parent::__construct(\$dsn, 'root', 'hunter2'); }", '}'],
        ['class Db extends PDO', '{', "    public function __construct() { parent::__construct(\$dsn, '[REDACTED]', '[REDACTED]'); }", '}'],
    ],
    'over several lines' => [
        ['final class Db extends \\PDO {', '    parent::__construct(', "        'mysql:host=db',", "        'root',", "        'hunter2',", '    );', "    \$name = 'Bob';"],
        ['final class Db extends \\PDO {', '    parent::__construct(', "        '[REDACTED]',", "        '[REDACTED]',", "        '[REDACTED]',", '    );', "    \$name = 'Bob';"],
    ],
    'mysqli in lower case, spaced' => [
        ['class Db extends mysqli', "parent :: __construct ('db', 'root', 'pw');"],
        ['class Db extends mysqli', "parent :: __construct ('[REDACTED]', '[REDACTED]', '[REDACTED]');"],
    ],
    'the class name on the line after extends' => [
        ['class Db extends', '    \\PDO', '{', "    parent::__construct(\$dsn, 'root', 'pw');"],
        ['class Db extends', '    \\PDO', '{', "    parent::__construct(\$dsn, '[REDACTED]', '[REDACTED]');"],
    ],
    'a blank line between extends and the class name' => [
        ['class Db extends', '', 'mysqli {', "parent::__construct('db', 'root', 'pw');"],
        ['class Db extends', '', 'mysqli {', "parent::__construct('[REDACTED]', '[REDACTED]', '[REDACTED]');"],
    ],
    'a line comment after extends' => [
        ['class Db extends // the connection', '    \\PDO', "parent::__construct('root', 'pw');"],
        ['class Db extends // the connection', '    \\PDO', "parent::__construct('[REDACTED]', '[REDACTED]');"],
    ],
    'a block comment after extends' => [
        ['class Db extends /* base */ PDO', "parent::__construct('root', 'pw');"],
        ['class Db extends /* base */ PDO', "parent::__construct('[REDACTED]', '[REDACTED]');"],
    ],
    'a hash comment after extends' => [
        ['class Db extends # note', 'mysqli', "parent::__construct('db', 'root');"],
        ['class Db extends # note', 'mysqli', "parent::__construct('[REDACTED]', '[REDACTED]');"],
    ],
    'the extends line far above the call' => [
        ['class Db extends PDO', ...array_fill(0, 40, '    // filler'), "parent::__construct(\$dsn, 'root', 'pw');"],
        ['class Db extends PDO', ...array_fill(0, 40, '    // filler'), "parent::__construct(\$dsn, '[REDACTED]', '[REDACTED]');"],
    ],
]);

test('scrubSource leaves parent::__construct readable outside a PDO or mysqli subclass', function (array $lines): void {
    expect(scrubber()->scrubSource($lines))->toBe($lines);
})->with([
    'an exception subclass' => [['class Expired extends RuntimeException', "parent::__construct('Your session has expired.');"]],
    'a PDO exception subclass' => [['class DbFailed extends PDOException', "parent::__construct('Connection refused.');"]],
    'a class whose name starts with PDO' => [['class Db extends PDOWrapper', "parent::__construct('root', 'pw');"]],
    'a namespaced PDO' => [['class Db extends App\\PDO', "parent::__construct('root', 'pw');"]],
    'PDO inside a block comment' => [['class Db extends /* PDO */ Model', "parent::__construct('root', 'pw');"]],
    'PDO inside a line comment' => [['class Db extends // PDO', '    Model', "parent::__construct('root', 'pw');"]],
    'a PDO exception on the line after extends' => [['class Failed extends', '    PDOException', "parent::__construct('Connection refused.');"]],
    'no extends line at all' => [["parent::__construct(\$dsn, 'root', 'pw');"]],
]);

test('a PDO subclass in one window does not change how the next window is read', function (): void {
    $scrubber = scrubber();
    $scrubber->scrubSource(['class Db extends PDO', "parent::__construct('root', 'pw');"]);

    expect($scrubber->scrubSource(["parent::__construct('Expired.');"]))->toBe(["parent::__construct('Expired.');"])
        ->and($scrubber->scrubString("parent::__construct('Expired.') extends PDO"))->toBe("parent::__construct('Expired.') extends PDO");
});

test('scrubSource redacts the literals passed to a known credential-taking call', function (array $lines, array $expected): void {
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'new PDO on one line' => [["\$pdo = new PDO(\$dsn, 'root', 'hunter2');"], ["\$pdo = new PDO(\$dsn, '[REDACTED]', '[REDACTED]');"]],
    'new PDO over several lines' => [
        ['$pdo = new PDO(', "    'mysql:host=db;dbname=app',", "    'root',", "    'hunter2',", ');', "\$name = 'Bob';"],
        ['$pdo = new PDO(', "    '[REDACTED]',", "    '[REDACTED]',", "    '[REDACTED]',", ');', "\$name = 'Bob';"],
    ],
    'mysqli_connect' => [["\$db = mysqli_connect('db', 'root', 'hunter2');"], ["\$db = mysqli_connect('[REDACTED]', '[REDACTED]', '[REDACTED]');"]],
    'withBasicAuth' => [
        ["\$response = Http::withBasicAuth('user', 'pass')->get(\$url);"],
        ["\$response = Http::withBasicAuth('[REDACTED]', '[REDACTED]')->get(\$url);"],
    ],
    'a heredoc passed to one' => [
        ["ftp_login(<<<'EOT'", 'hunter2', 'EOT);'],
        ["ftp_login(<<<'EOT'", '[REDACTED]', 'EOT);'],
    ],
    'a credential call with no literal' => [
        ['$pdo = new PDO(', '    $dsn,', '    $user,', ');'],
        ['$pdo = new PDO(', '    $dsn,', '    $user,', ');'],
    ],
]);

test('scrubString redacts a literal concatenated onto a quoted secret', function (string $line, string $expected): void {
    // The literal joined onto the first with `.` is part of the secret, so it
    // is redacted too.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'two literals' => ["'password' => 'abc' . 'def',", "'password' => '[REDACTED]' . '[REDACTED]',"],
    'with code between' => ["\$token = 'abc'.\$x.'def'; \$name = 'Bob';", "\$token = '[REDACTED]'.\$x.'[REDACTED]'; \$name = 'Bob';"],
    'after a quoted key and a comma' => ["define('API_SECRET', 'abc' . 'def');", "define('API_SECRET', '[REDACTED]' . '[REDACTED]');"],
    'a variable after it is code' => ["\$token = 'abc' . \$suffix;", "\$token = '[REDACTED]' . \$suffix;"],
    'a full stop in prose is not a concatenation' => ["token: 'abc'. Then 'x' happened", "token: '[REDACTED]'. Then 'x' happened"],
]);

test('a validation message key keeps its message', function (string $line): void {
    // A dotted key whose last segment is a validation rule names a message,
    // and a message is what a reader needs from a FormRequest.
    expect(scrubber()->scrubString($line))->toBe($line)
        ->and(scrubSourceLine($line))->toBe($line);
})->with([
    'required' => ["'password.required' => 'Vul je wachtwoord in',"],
    'min' => ["'password.min' => 'At least :min characters.',"],
    'upper case' => ["'PASSWORD.CONFIRMED' => 'The passwords differ.',"],
    'a nested field' => ["'user.api_token.required_with' => 'Required with the account.',"],
    'a wildcard' => ["'tokens.*.required' => 'Every token needs a value.',"],
    'current_password' => ["'password.current_password' => 'That is not your password.',"],
    'in double quotes' => ['"password.uncompromised" => "That password has leaked.",'],
    'in json' => ['{"password.required":"Vul je wachtwoord in"}'],
]);

test('a dotted key is a message key only when its last segment is a rule', function (string $line, string $expected): void {
    expect(scrubber()->scrubString($line))->toBe($expected)
        ->and(scrubSourceLine($line))->toBe($expected);
})->with([
    'a config key' => ["'stripe.secret' => 'x',", "'stripe.secret' => '[REDACTED]',"],
    'no dot' => ["'password' => 'x',", "'password' => '[REDACTED]',"],
    'a nested config key' => ["'services.stripe.secret' => 'x',", "'services.stripe.secret' => '[REDACTED]',"],
    'a segment that is not a rule' => ["'password.live' => 'x',", "'password.live' => '[REDACTED]',"],
    'the rule first' => ["'required.password' => 'x',", "'required.password' => '[REDACTED]',"],
    'a rule name inside a longer segment' => ["'password.not_required' => 'x',", "'password.not_required' => '[REDACTED]',"],
    'a subscript holding a message key' => ["\$config['password.min'] = 8;", "\$config['password.min'] = 8;"],
    'a rule joined by a dash' => ["'password-required' => 'x',", "'password-required' => '[REDACTED]',"],
    'an unquoted key' => ['token.min=abc', 'token.min=[REDACTED]'],
    'an unquoted key before an arrow' => ["password.required => 'x'", "password.required => '[REDACTED]'"],
]);

test('a validation message key at the end of a line does not carry onto the next', function (): void {
    expect(scrubber()->scrubSource(["'password.required' =>", "    'Vul je wachtwoord in',"]))
        ->toBe(["'password.required' =>", "    'Vul je wachtwoord in',"])
        ->and(scrubber()->scrubSource(["'password.required' => <<<EOT", 'Vul je wachtwoord in', 'EOT,']))
        ->toBe(["'password.required' => <<<EOT", 'Vul je wachtwoord in', 'EOT,'])
        ->and(scrubSourceLine("'password' => Password::min(8)->letters(),"))->toBe("'password' => Password::min(8)->letters(),");
});

test('scrubString redacts the value after a quoted label that holds a sensitive word', function (): void {
    // A translation key such as 'Enter your password' cannot be told from a
    // key, so its value is redacted. That costs a readable string, never a
    // secret.
    expect(scrubber()->scrubString("'Enter your password' => 'Voer je wachtwoord in',"))
        ->toBe("'Enter your password' => '[REDACTED]',");
});

test('scrubString still redacts a bare token whole, whatever it spells', function (string $line, string $expected): void {
    // true, null, numbers and constants are bare tokens, not code: they are
    // redacted whole, which hides nothing a reader needs.
    expect(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'a word' => ['password=hunter2', 'password=[REDACTED]'],
    'null' => ["'token' => null,", "'token' => [REDACTED],"],
    'a number' => ['$token = 42;', '$token = [REDACTED];'],
    'a constant' => ["'secret' => SECRET_VALUE,", "'secret' => [REDACTED],"],
    'a bcrypt hash' => ['password=$2y$10$abcdefghijklmnopqrstuv', 'password=[REDACTED]'],
    'punctuation first' => ['password=!hunter2 next', 'password=[REDACTED] next'],
    'inside brackets' => ['[token=abc]', '[token=[REDACTED]]'],
]);

test('scrubString keeps multibyte text whole and valid', function (): void {
    $quoted = scrubber()->scrubString("\$password = 'wachtwoord met ü en 日本';");
    $bare = scrubber()->scrubString('token=日本語 rest ünchanged');

    expect($quoted)->toBe("\$password = '[REDACTED]';")
        ->and($bare)->toBe('token=[REDACTED] rest ünchanged')
        ->and(mb_check_encoding($bare, 'UTF-8'))->toBeTrue()
        ->and(scrubber()->scrubString('Gebruiker « ü » heeft geen 日本 rechten'))->toBe('Gebruiker « ü » heeft geen 日本 rechten');
});

test('scrubString keeps multibyte keys and values whole under a UTF-8 locale', function (): void {
    // The pattern has no `u` flag, and outside the C locale PHP builds PCRE's
    // character tables from the locale, where `\s` and `\w` can match single
    // bytes of a multibyte character (0xA0 is a space in en_US.UTF-8, and the
    // second byte of `à`). A value cut on such a byte ends up invalid UTF-8.
    $previous = setlocale(LC_CTYPE, '0');

    if (setlocale(LC_CTYPE, 'en_US.UTF-8', 'C.UTF-8') === false) {
        $this->markTestSkipped('no UTF-8 locale available');
    }

    try {
        $results = [
            scrubber()->scrubString("'pässwörd_token' => 'geheimnis ü'"),
            scrubber()->scrubString("\$token = 'ü€𝄞';"),
            scrubber()->scrubString('token=àà rest'),
            scrubber()->scrubString('password: 𝄞à'),
            scrubber()->scrubString("'password' => ['à'], 'naam' => 'Zoë à'"),
        ];
    } finally {
        setlocale(LC_CTYPE, $previous === false ? 'C' : $previous);
    }

    expect($results)->toBe([
        "'pässwörd_token' => '[REDACTED]'",
        "\$token = '[REDACTED]';",
        'token=[REDACTED] rest',
        'password: [REDACTED]',
        "'password' => [REDACTED], 'naam' => 'Zoë à'",
    ]);

    foreach ($results as $result) {
        expect(mb_check_encoding($result, 'UTF-8'))->toBeTrue();
    }
});

test('scrubSource reads the start of the next line as the value of a key that ends a line', function (array $lines, array $expected): void {
    // A window is scrubbed as a whole, not line by line, so a value formatted
    // onto the line after its key is redacted.
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'array element' => [["'password' =>", "    'hunter2',"], ["'password' =>", "    '[REDACTED]',"]],
    'assignment' => [['$token =', "    'abc';"], ['$token =', "    '[REDACTED]';"]],
    'code value' => [["'password' =>", "    Hash::make('x'),"], ["'password' =>", "    Hash::make('[REDACTED]'),"]],
    'sensitive call' => [
        ['Stripe::setApiKey(', "    'sk_live_x'", ');'],
        ['Stripe::setApiKey(', "    '[REDACTED]'", ');'],
    ],
    'sensitive call, several arguments' => [
        ['$client->setCredentials(', "    'user', 'pass'", ');'],
        ['$client->setCredentials(', "    '[REDACTED]', '[REDACTED]'", ');'],
    ],
    'the rest of the next line is scrubbed as usual' => [
        ["'password' =>", "    'x', 'token' => 'y', 'name' => 'Bob'"],
        ["'password' =>", "    '[REDACTED]', 'token' => '[REDACTED]', 'name' => 'Bob'"],
    ],
]);

test('scrubSource reads the line after a fallback that ends a line as its value', function (array $lines, array $expected): void {
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'a subscript' => [["\$p = \$config['password'] ??", "    'hunter2';"], ["\$p = \$config['password'] ??", "    '[REDACTED]';"]],
    'a short ternary' => [['$s = $token ?:', "    'fallback';"], ['$s = $token ?:', "    '[REDACTED]';"]],
    'a call key with blanks before the paren' => [["\$p = input( 'password' ) ??", "    'default';"], ["\$p = input( 'password' ) ??", "    '[REDACTED]';"]],
    'a call read by a sensitive key' => [["\$p = \$request->input('password') ??", "    'default';"], ["\$p = \$request->input('password') ??", "    '[REDACTED]';"]],
    'a heredoc' => [["\$p = \$config['password'] ?? <<<EOT", 'hunter2', 'EOT;'], ["\$p = \$config['password'] ?? <<<EOT", '[REDACTED]', 'EOT;']],
]);

test('scrubSource reads a fallback that starts the line after a sensitive read as its value', function (array $lines, array $expected): void {
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'a call key' => [["\$p = \$request->input('password')", "    ?? 'x';"], ["\$p = \$request->input('password')", "    ?? '[REDACTED]';"]],
    'a subscript' => [["\$p = \$config['password']", "    ?: 'x';"], ["\$p = \$config['password']", "    ?: '[REDACTED]';"]],
    'a variable' => [['$p = $token', "    ?? Hash::make('x');"], ['$p = $token', "    ?? Hash::make('[REDACTED]');"]],
    'a call key with blanks before its paren' => [["\$p = input( 'password' )", "\t?? 'x';"], ["\$p = input( 'password' )", "\t?? '[REDACTED]';"]],
    'a null-coalescing assignment' => [["\$config['password']", "    ??= 'x';"], ["\$config['password']", "    ??= '[REDACTED]';"]],
    'a fallback whose bracket stays open' => [
        ['$p = $token', '    ?? Hash::make(', "        'x'", '    );', "\$name = 'Bob';"],
        ['$p = $token', '    ?? Hash::make(', "        '[REDACTED]'", '    );', "\$name = 'Bob';"],
    ],
    'only the fallback' => [["\$p = \$config['password']", "    ?? 'x'; \$name = 'Bob';"], ["\$p = \$config['password']", "    ?? '[REDACTED]'; \$name = 'Bob';"]],
]);

test('scrubSource does not carry a sensitive read onto a next line that is not a fallback', function (array $lines): void {
    expect(scrubber()->scrubSource($lines))->toBe($lines);
})->with([
    'a fallback that is code' => [["\$p = \$config['password']", '    ?? $default;']],
    'a method call' => [["\$p = \$request->input('password')", "    ->trim('x');"]],
    'a semicolon' => [['$p = $token', "    ; \$name = 'Bob';"]],
    'a comparison' => [['if ($token', "    === 'x') {"]],
    'a blank line between' => [["\$p = \$config['password']", '', "    ?? 'x';"]],
    'a key that is not sensitive' => [["\$p = \$config['name']", "    ?? 'x';"]],
    'a call key before a full ternary' => [["\$p = input('password')", "    ? 'a' : 'b';"]],
]);

test('a fallback after a call with a sensitive name is its value', function (string $line, string $expected): void {
    expect(scrubber()->scrubString($line))->toBe($expected)
        ->and(scrubSourceLine($line))->toBe($expected);
})->with([
    'a getter' => ["\$t = \$user->getToken() ?? 'x';", "\$t = \$user->getToken() ?? '[REDACTED]';"],
    'a getter with an argument and a short ternary' => ["\$t = \$vault->getSecret(\$id) ?: 'x';", "\$t = \$vault->getSecret(\$id) ?: '[REDACTED]';"],
    'a method named for the fragment' => ["\$t = \$this->token() ?? 'x';", "\$t = \$this->token() ?? '[REDACTED]';"],
    'nested parentheses in the arguments' => ["\$t = getToken(f(g(\$a))) ?? 'x';", "\$t = getToken(f(g(\$a))) ?? '[REDACTED]';"],
    'a call with a literal loses its fallback too' => ["\$t = \$client->tokenFor('api') ?? 'x';", "\$t = \$client->tokenFor('[REDACTED]') ?? '[REDACTED]';"],
    'an empty fallback' => ["\$t = csrf_token() ?? '';", "\$t = csrf_token() ?? '';"],
]);

test('a call with a sensitive name is not a key before anything but a fallback', function (string $line): void {
    expect(scrubber()->scrubString($line))->toBe($line)
        ->and(scrubSourceLine($line))->toBe($line);
})->with([
    'a comparison with null' => ['if ($user->getToken() === null) {'],
    'a comparison with a variable' => ['if (getToken() !== $given) {'],
    'a chained read' => ["\$v = \$user->getToken()->value ?? 'x';"],
    'an error name' => ["\$m = \$this->tokenError() ?? 'Expired.';"],
]);

test('scrubSource keeps a fallback after a sensitive call that is code', function (): void {
    expect(scrubSourceLine('$t = PersonalAccessToken::findToken($token) ?? abort(404);'))
        ->toBe('$t = PersonalAccessToken::findToken($token) ?? abort(404);');
});

test('scrubSource carries a sensitive call that ends a line onto a fallback on the next', function (array $lines, array $expected): void {
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'a getter' => [['$t = $user->getToken()', "    ?? 'x';"], ['$t = $user->getToken()', "    ?? '[REDACTED]';"]],
    'arguments over several lines' => [
        ['$t = $user->getToken(', '    $id', ')', "    ?: 'x';"],
        ['$t = $user->getToken(', '    $id', ')', "    ?: '[REDACTED]';"],
    ],
    'a closing paren with the fallback after it' => [
        ['$t = $user->getToken(', "    \$id) ?? 'x';"],
        ['$t = $user->getToken(', "    \$id) ?? '[REDACTED]';"],
    ],
    'a comparison is not carried' => [['$t = $user->getToken()', "    === 'x';"], ['$t = $user->getToken()', "    === 'x';"]],
    'a chained read is not carried' => [['$t = $user->getToken()->value', "    ?? 'x';"], ['$t = $user->getToken()->value', "    ?? 'x';"]],
]);

test('scrubSource does not carry a full ternary or a call key before a comparison', function (array $lines): void {
    expect(scrubber()->scrubSource($lines))->toBe($lines);
})->with([
    'a ternary' => [['$label = $token ?', "    'set' : 'missing';"]],
    'a call key before a comparison' => [["if (strpos(\$x, 'token') ===", "    'abc') {"]],
]);

test('scrubSource carries an open bracket of a sensitive value onto the lines after it until it closes', function (array $lines, array $expected): void {
    // The value runs to the closing bracket, not only over the line after the
    // opening one, so a call or a code value spread over more lines loses its
    // later literals too.
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'sensitive call over several lines' => [
        ['$client->setCredentials(', "    'user',", "    'pass'", ');', "\$name = 'Bob';"],
        ['$client->setCredentials(', "    '[REDACTED]',", "    '[REDACTED]'", ');', "\$name = 'Bob';"],
    ],
    'code value over several lines' => [
        ["'password' => Hash::make(", "    'x'", '),', "'name' => 'Bob',"],
        ["'password' => Hash::make(", "    '[REDACTED]'", '),', "'name' => 'Bob',"],
    ],
    'the rest of the closing line is scrubbed as usual' => [
        ['Stripe::setApiKey(', "    'a'); \$token = 'b'; \$name = 'Bob';"],
        ['Stripe::setApiKey(', "    '[REDACTED]'); \$token = '[REDACTED]'; \$name = 'Bob';"],
    ],
    'nested brackets and a blank line' => [
        ['$c->setSecret([', "    'a' => ['b'],", '', "    'c',", ']);', "\$x = 'y';"],
        ['$c->setSecret([', "    '[REDACTED]' => ['[REDACTED]'],", '', "    '[REDACTED]',", ']);', "\$x = 'y';"],
    ],
    'a literal open inside the call' => [
        ['$c->setToken(', "    'a", "b', 'c'", ');', "\$x = 'y';"],
        ['$c->setToken(', "    '[REDACTED]", "[REDACTED]', '[REDACTED]'", ');', "\$x = 'y';"],
    ],
    'a bracket that never closes costs only literals' => [
        ["'token' => \$this->issue(function () {", "    return \$x . 'y';", '    $z = 1;'],
        ["'token' => \$this->issue(function () {", "    return \$x . '[REDACTED]';", '    $z = 1;'],
    ],
]);

test('scrubSource carries an open bracket of a sensitive value past a comment', function (array $lines, array $expected): void {
    // A comment does not end the value, so the arguments after it are redacted.
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'a line comment on a line of its own' => [
        ['$client->setCredentials(', '    // filler', "    'user',", "    'pass',", ');', "\$name = 'Bob';"],
        ['$client->setCredentials(', '    // filler', "    '[REDACTED]',", "    '[REDACTED]',", ');', "\$name = 'Bob';"],
    ],
    'a hash comment' => [
        ['$client->setCredentials(', "    # the user's", "    'user',", ');'],
        ['$client->setCredentials(', "    # the user's", "    '[REDACTED]',", ');'],
    ],
    'a block comment on a line of its own' => [
        ['$client->setCredentials(', '    /* filler */', "    'user',", ');'],
        ['$client->setCredentials(', '    /* filler */', "    '[REDACTED]',", ');'],
    ],
    'a trailing comment after an argument' => [
        ['$client->setCredentials(', "    'user', // it's the user", "    'pass'", ');'],
        ['$client->setCredentials(', "    '[REDACTED]', // it's the user", "    '[REDACTED]'", ');'],
    ],
    'an open code bracket' => [
        ["'password' => Hash::make(", '    // the plain text', "    'x'", '),', "'name' => 'Bob',"],
        ["'password' => Hash::make(", '    // the plain text', "    '[REDACTED]'", '),', "'name' => 'Bob',"],
    ],
    'a comment that holds a key of its own' => [
        ['$c->setCredentials(', '    // token: abc', "    'pass'", ');'],
        ['$c->setCredentials(', '    // token: [REDACTED]', "    '[REDACTED]'", ');'],
    ],
    'a block comment that runs onto the next line' => [
        ['$c->setToken(', '    /* first', "    second */ 'x'", ');', "\$name = 'Bob';"],
        ['$c->setToken(', '    /* first', "    second */ '[REDACTED]'", ');', "\$name = 'Bob';"],
    ],
    'a block comment with an apostrophe before its end' => [
        ['$c->setToken(', '    /* first', "    it's */ 'x'", ');', "\$name = 'Bob';"],
        ['$c->setToken(', '    /* first', "    it's */ '[REDACTED]'", ');', "\$name = 'Bob';"],
    ],
    'a block comment of several lines' => [
        ['$c->setCredentials(', "    /* the user's", "    name, and don't", '       forget the', "    password: hunter2 */ 'u',", "    'p'", ');', "\$name = 'Bob';"],
        ['$c->setCredentials(', "    /* the user's", "    name, and don't", '       forget the', "    password: [REDACTED] */ '[REDACTED]',", "    '[REDACTED]'", ');', "\$name = 'Bob';"],
    ],
    'a block comment reopened after one closes' => [
        ['$c->setToken(', '    /* a', "    b */ 'u', /* c", '', "    d */ 'p'", ');'],
        ['$c->setToken(', '    /* a', "    b */ '[REDACTED]', /* c", '', "    d */ '[REDACTED]'", ');'],
    ],
    'a block comment that never closes in the window' => [
        ["'password' => Hash::make(", "    /* it's", "    'x'"],
        ["'password' => Hash::make(", "    /* it's", "    'x'"],
    ],
    'a closing php tag still ends it' => [
        ['$c->setCredentials(', "    'u' ?>", "<p>'Bob'</p>"],
        ['$c->setCredentials(', "    '[REDACTED]' ?>", "<p>'Bob'</p>"],
    ],
]);

test('scrubSource reads past a block comment inside a sensitive call and scrubs the comment', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected)
        ->and(scrubber()->scrubString($line))->toBe($expected);
})->with([
    'between arguments' => ["\$c->setCredentials('u' /* pw */, 'p');", "\$c->setCredentials('[REDACTED]' /* pw */, '[REDACTED]');"],
    'a secret inside it' => ["\$c->setCredentials(/* password=hunter2 */ 'p');", "\$c->setCredentials(/* password=[REDACTED] */ '[REDACTED]');"],
    'a quote inside it' => ["\$c->setToken(/* it's */ 'p');", "\$c->setToken(/* it's */ '[REDACTED]');"],
]);

test('a code value outside a call still ends at a trailing comment', function (): void {
    expect(scrubber()->scrubSource(["'password' => \$x, // it's the input", "    'Bob',"]))->toBe(["'password' => \$x, // it's the input", "    'Bob',"])
        ->and(scrubber()->scrubSource(["'password' => \$x // it's", "'Bob'"]))->toBe(["'password' => \$x // it's", "'Bob'"]);
});

test('scrubSource stops carrying once the bracket of a sensitive value closes', function (): void {
    $lines = ["'password' => Hash::make(\$a,", '    $b),', "'name' => 'Bob',", "    'Alice',"];

    expect(scrubber()->scrubSource($lines))->toBe($lines);
});

test('scrubSource carries a value over only after an assignment or a call, and only one line', function (array $lines): void {
    // `case 'token':` followed by `return $x;` is code to read, and so is the
    // literal a sensitive value is compared with on the next line.
    expect(scrubber()->scrubSource($lines))->toBe($lines);
})->with([
    'a case label' => [["case 'token':", "    return 'abc';"]],
    'a comparison' => [['if ($token ===', "    'abc') {"]],
    'a key with no separator' => [["'password'", "    'abc'"]],
    'two lines ahead' => [["'password' =>", '', "    'abc',"]],
    'a key that is not sensitive' => [["'name' =>", "    'Bob',"]],
    'a call that is not sensitive' => [['Hash::check(', "    'abc'", ');']],
]);

test('scrubSource returns one line per line given, in order', function (): void {
    $lines = ['<?php', '', '$token = Str::random(60);', 'password=hunter2', '    return $x;'];

    expect(scrubber()->scrubSource($lines))->toBe(['<?php', '', '$token = Str::random(60);', 'password=[REDACTED]', '    return $x;'])
        ->and(scrubber()->scrubSource([]))->toBe([])
        ->and(scrubber()->scrubSource([3 => 'token=a', 7 => 'x']))->toBe(['token=[REDACTED]', 'x']);
});

test('scrubSource redacts the body of a private key and keeps its markers and code shape', function (array $lines, array $expected): void {
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'a block in a string' => [
        [
            '$key = "-----BEGIN RSA PRIVATE KEY-----\n"',
            '    . "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n"',
            '    . "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n"',
            '    . "-----END RSA PRIVATE KEY-----";',
        ],
        [
            '$key = "-----BEGIN RSA PRIVATE KEY-----\n"',
            '    . "[REDACTED]\n"',
            '    . "[REDACTED]\n"',
            '    . "-----END RSA PRIVATE KEY-----";',
        ],
    ],
    'a block in a heredoc, with a short last line' => [
        ['-----BEGIN PRIVATE KEY-----', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj', 'AbC1=', '-----END PRIVATE KEY-----'],
        ['-----BEGIN PRIVATE KEY-----', '[REDACTED]', '[REDACTED]', '-----END PRIVATE KEY-----'],
    ],
    'the window starts inside the block' => [
        ['    xyz1AbC/+', '    AbC1=', '    -----END OPENSSH PRIVATE KEY-----', "    \$name = 'Bob';"],
        ['    [REDACTED]', '    [REDACTED]', '    -----END OPENSSH PRIVATE KEY-----', "    \$name = 'Bob';"],
    ],
    'the window ends inside the block' => [
        ["\$name = 'Bob';", '-----BEGIN EC PRIVATE KEY-----', 'short1A'],
        ["\$name = 'Bob';", '-----BEGIN EC PRIVATE KEY-----', '[REDACTED]'],
    ],
    'the window sits inside the body' => [
        ['MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj', "'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\\n' ."],
        ['[REDACTED]', "'[REDACTED]\\n' ."],
    ],
    'a single line' => [
        ['$key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----";'],
        ['$key = "-----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----";'],
    ],
    'a pgp block' => [
        ['-----BEGIN PGP PRIVATE KEY BLOCK-----', 'Version: 1', '', 'lQOYBF', '-----END PGP PRIVATE KEY BLOCK-----'],
        ['-----BEGIN PGP PRIVATE KEY BLOCK-----', '[REDACTED]', '', '[REDACTED]', '-----END PGP PRIVATE KEY BLOCK-----'],
    ],
]);

test('a private key marker carries a label of at most 40 characters behind the space it needs', function (string $marker, string $bodyLine): void {
    expect(scrubber()->scrubSource([$marker, 'short1A']))->toBe([$marker, $bodyLine]);
})->with([
    'no label' => ['-----BEGIN PRIVATE KEY-----', '[REDACTED]'],
    'a label of 40 characters' => ['-----BEGIN '.str_repeat('A', 39).' PRIVATE KEY-----', '[REDACTED]'],
    'a label of 41 characters' => ['-----BEGIN '.str_repeat('A', 40).' PRIVATE KEY-----', 'short1A'],
    'no space after BEGIN' => ['-----BEGINRSA PRIVATE KEY-----', 'short1A'],
]);

/**
 * Finds a bracket class repeated from zero up to a bound in PHP source: the
 * shape PCRE2 10.45 to 10.47 can miss a match behind under JIT. It reads the
 * bound as a digit, with spaces in it, with its zero left out, joined on from
 * a constant or a variable, interpolated, or as a `sprintf` placeholder, and
 * a class that holds a POSIX class.
 *
 * It cannot see a class and a bound that come from two strings (a class held
 * in a constant or a variable, then `'{0,5}'`), nor a bound built some other
 * way. Those need the reader.
 */
function zeroBoundClassGuard(): string
{
    return '/\[(?:[^\]\[\\\\\n]|\\\\.|\[:\^?\w+:\])*\][+?]?\{\s*0?\s*,\s*(?:\d*\s*\}|[\'"]\s*\.|%|\{?\$)/';
}

test('no pattern repeats a character class from zero up to a bound, apart from the two that say why they may', function (): void {
    // Nothing fails to compile on the affected versions, so on any other
    // PCRE2 only this test tells. Write the run from 1 up, as the private key
    // marker does.
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2).'/src', FilesystemIterator::SKIP_DOTS));
    $found = [];

    foreach ($files as $file) {
        preg_match_all(zeroBoundClassGuard(), (string) file_get_contents($file->getPathname()), $matches);

        foreach ($matches[0] as $match) {
            $found[] = $file->getFilename().': '.$match;
        }
    }

    // Each of these is exempt for the reason its docblock gives:
    // declaresCredentialSubclass() and keyAndCallPatterns().
    expect($found)->toBe([
        'SecretTextRedactor.php: [^\n]{0,\'.',
        'SecretTextRedactor.php: [\w.\-]{0,\'.',
    ]);
});

test('the guard against a class repeated from zero up reads a bound however it is written', function (string $source, int $expected): void {
    expect(preg_match_all(zeroBoundClassGuard(), $source))->toBe($expected);
})->with([
    'a literal bound' => ['/-----END [A-Z0-9 ]{0,40}KEY/', 1],
    'no upper bound' => ['/x[a-z]{0,}y/', 1],
    'the zero left out' => ['/x[a-z]{,5}y/', 1],
    'spaces in the bound' => ['/x[a-z]{0, 5}y/', 1],
    'a class that holds a POSIX class' => ['/x[[:alpha:]_]{0,5}y/', 1],
    'a POSIX class alone' => ['/x[[:alpha:]]{0,5}y/', 1],
    'a bound joined on from a constant' => ["'[\\w.\\-]{0,'.self::MAX_KEY_PREFIX.'}'", 1],
    'a bound joined on in a double-quoted string' => ['"[a-z]{0,".$limit."}"', 1],
    'an interpolated bound' => ['"[a-z]{0,{$limit}}"', 1],
    'an interpolated bound without braces' => ['"[a-z]{0,$limit}"', 1],
    'a sprintf placeholder' => ["sprintf('[a-z]{0,%d}', \$limit)", 1],
    'a run from one up' => ['/x[a-z]{1,41}y/', 0],
    'a class without a bound' => ['/x[a-z]*+y/', 0],
    'an escape that is not a bracket class' => ['/x\w{0,5}y/', 0],
]);

test('scrubSource keeps a certificate marker and a long path readable', function (): void {
    // A certificate is public, though a base64 line of its body can still be
    // taken for a key body: that costs the line, never a secret.
    $lines = [
        '-----BEGIN CERTIFICATE-----',
        "'/var/www/html/storage/app/public/uploads/images/avatars',",
        'SomeVeryLongIdentifierWithoutAnyDigitsInItAtAllReally',
        '-----END CERTIFICATE-----',
    ];

    expect(scrubber()->scrubSource($lines))->toBe($lines);
});

test('scrubSource redacts the body of a heredoc or nowdoc assigned to a sensitive key', function (array $lines, array $expected): void {
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'nowdoc' => [
        ["\$secret = <<<'EOT'", '    abc def', '    EOT;', "\$name = 'Bob';"],
        ["\$secret = <<<'EOT'", '    [REDACTED]', '    EOT;', "\$name = 'Bob';"],
    ],
    'heredoc in an array' => [
        ["'token' => <<<EOT", 'abc', '', 'EOT,'],
        ["'token' => <<<EOT", '[REDACTED]', '', 'EOT,'],
    ],
    'a sensitive call' => [
        ['$c->setToken(<<<"TXT"', 'abc', 'TXT);'],
        ['$c->setToken(<<<"TXT"', '[REDACTED]', 'TXT);'],
    ],
    'no closing marker in the window' => [
        ['$password = <<<EOT', 'EOTX is not the marker', 'still body'],
        ['$password = <<<EOT', '[REDACTED]', '[REDACTED]'],
    ],
    'not a sensitive key' => [
        ['$body = <<<EOT', 'Hello', 'EOT;'],
        ['$body = <<<EOT', 'Hello', 'EOT;'],
    ],
]);

test('scrubSource redacts a heredoc that is the fallback of a sensitive read', function (array $lines, array $expected): void {
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'a call, same line' => [['$t = $user->getToken() ?? <<<EOT', 'abc', 'EOT;'], ['$t = $user->getToken() ?? <<<EOT', '[REDACTED]', 'EOT;']],
    'a call, next line' => [['$t = $user->getToken()', '    ?? <<<EOT', 'abc', 'EOT;'], ['$t = $user->getToken()', '    ?? <<<EOT', '[REDACTED]', 'EOT;']],
    'a subscript, same line' => [["\$p = \$config['password'] ?: <<<EOT", 'abc', 'EOT;'], ["\$p = \$config['password'] ?: <<<EOT", '[REDACTED]', 'EOT;']],
    'a subscript, next line' => [["\$p = \$config['password']", '    ?: <<<EOT', 'abc', 'EOT;'], ["\$p = \$config['password']", '    ?: <<<EOT', '[REDACTED]', 'EOT;']],
    'a call key, same line' => [["\$p = input('password') ?? <<<EOT", 'abc', 'EOT;'], ["\$p = input('password') ?? <<<EOT", '[REDACTED]', 'EOT;']],
    'a call key, next line' => [["\$p = input('password')", '    ?? <<<EOT', 'abc', 'EOT;'], ["\$p = input('password')", '    ?? <<<EOT', '[REDACTED]', 'EOT;']],
    'a variable, same line' => [['$p = $token ?? <<<EOT', 'abc', 'EOT;'], ['$p = $token ?? <<<EOT', '[REDACTED]', 'EOT;']],
    'a variable, next line' => [['$p = $token', '    ?? <<<EOT', 'abc', 'EOT;'], ['$p = $token', '    ?? <<<EOT', '[REDACTED]', 'EOT;']],
    'a nowdoc' => [["\$t = \$user->getSecret(\$id) ?? <<<'TXT'", '  abc def', '  TXT;', "\$name = 'Bob';"], ["\$t = \$user->getSecret(\$id) ?? <<<'TXT'", '  [REDACTED]', '  TXT;', "\$name = 'Bob';"]],
    'a body that runs to the end of the window' => [['$t = $user->getToken()', '    ?? <<<EOT', 'abc', 'def'], ['$t = $user->getToken()', '    ?? <<<EOT', '[REDACTED]', '[REDACTED]']],
]);

test('scrubSource leaves a heredoc readable after a read that is not sensitive or not a fallback', function (array $lines): void {
    expect(scrubber()->scrubSource($lines))->toBe($lines);
})->with([
    'a read that is not sensitive' => [['$body = $name ?? <<<EOT', 'Hello', 'EOT;']],
    'on the next line' => [['$body = $user->getName()', '    ?? <<<EOT', 'Hello', 'EOT;']],
    'a blank line between' => [['$t = $user->getToken()', '', '    ?? <<<EOT', 'Hello', 'EOT;']],
    'a comparison' => [['if ($user->getToken() === <<<EOT', 'Hello', 'EOT) {']],
    'a chained read' => [['$v = $user->getToken()->value ?? <<<EOT', 'Hello', 'EOT;']],
]);

test('scrubSource goes on redacting a sensitive string literal that runs onto the next lines', function (array $lines, array $expected): void {
    // A literal still open at the end of its line is redacted to the end of
    // that line, and its rest, on the lines after it, up to its closing quote.
    expect(scrubber()->scrubSource($lines))->toBe($expected);
})->with([
    'quoted value' => [
        ["\$secret = 'line one", 'line two', "  line three';  \$name = 'Bob';", "\$x = 'y';"],
        ["\$secret = '[REDACTED]", '[REDACTED]', "  [REDACTED]';  \$name = 'Bob';", "\$x = 'y';"],
    ],
    'inside a code value' => [
        ["'password' => Hash::make(\"abc", 'def"),', "'name' => 'Bob',"],
        ["'password' => Hash::make(\"[REDACTED]", '[REDACTED]"),', "'name' => 'Bob',"],
    ],
    'an escaped quote on the next line' => [
        ["\$token = 'a", "it\\'s', 'Bob'"],
        ["\$token = '[REDACTED]", "[REDACTED]', 'Bob'"],
    ],
    'an empty line inside it' => [
        ["\$token = 'a", '', "b';"],
        ["\$token = '[REDACTED]", '', "[REDACTED]';"],
    ],
]);

test('scrubSource leaves the lines after an open literal alone when no sensitive key holds it', function (): void {
    $lines = ["\$name = 'line one", 'line two', "';"];

    expect(scrubber()->scrubSource($lines))->toBe($lines);
});

test('scrubSource redacts the whole window when PCRE gives up, and says so in the internal log', function (): void {
    $directory = tempDirectory();
    $scrubber = scrubber(['buffer_path' => $directory]);
    $limit = ini_get('pcre.backtrack_limit');

    try {
        ini_set('pcre.backtrack_limit', '10');

        $result = $scrubber->scrubSource(['$name = 1;', str_repeat('token', 400), '$x = 2;']);
    } finally {
        ini_set('pcre.backtrack_limit', $limit === false ? '1000000' : $limit);
    }

    expect($result)->toBe(['[REDACTED]', '[REDACTED]', '[REDACTED]'])
        ->and(internalLogContents($directory))->toContain('source window failed');
});

test('the growth check tells fourfold growth from sixteenfold', function (int $small, int $large, bool $isLinear): void {
    expect(scrubGrewLinearly($small, $large))->toBe($isLinear);
})->with([
    'linear, four times as long' => [2_000_000, 8_000_000, true],
    'on the bound, eight times as long' => [2_000_000, 16_000_000, true],
    'just over the bound' => [2_000_000, 16_000_001, false],
    'quadratic, sixteen times as long' => [2_000_000, 32_000_000, false],
    'any ratio under the floor' => [100_000, 4_999_999, true],
    'the same ratio at the floor' => [100_000, 5_000_000, false],
]);

/**
 * The shape the growth self-tests measure: a run of the letter a as both the
 * input and the expected output, which their stand-in scrubs scan whole and
 * return unchanged.
 *
 * @return array{0: string, 1: string}
 */
function unchangedRunOfA(int $scale): array
{
    return [str_repeat('a', 12_500 * $scale), str_repeat('a', 12_500 * $scale)];
}

test('the growth check fails a scrub whose time grows far faster than its input', function (): void {
    // The scans grow with the square of the length and each scan with the
    // length, so the full size takes 64 times as long as a quarter of it:
    // far enough over the bound that a slow quarter-size run on a busy
    // machine cannot make it look linear.
    $cubic = function (string $value): string {
        $scans = intdiv(mb_strlen($value), 2_500) ** 2 * 2;

        for ($scan = 0; $scan < $scans; $scan++) {
            preg_match('/[^a]/', $value);
        }

        return $value;
    };

    expect(fn (): array => expectScrubStaysLinear('a cubic scrub', unchangedRunOfA(...), $cubic))
        ->toThrow(function (ExpectationFailedException $exception): void {
            expect($exception->getMessage())->toMatch(
                '/^a cubic scrub: the full size took \d+\.\d ms to scrub, more than 8 times the \d+\.\d ms of a quarter of it/'
            );
        });
});

test('the growth check passes a scrub whose time grows in step with its input', function (): void {
    // Enough scans that the full size stays well over the floor on a fast
    // machine, where 1,000 of them take about five times the floor.
    $linear = function (string $value): string {
        for ($scan = 0; $scan < 1_000; $scan++) {
            preg_match('/[^a]/', $value);
        }

        return $value;
    };

    $times = expectScrubStaysLinear('a linear scrub', unchangedRunOfA(...), $linear);

    // Over the floor, so the pass comes from the ratio and not from the floor.
    expect($times['large'])->toBeGreaterThanOrEqual(SCRUB_GROWTH_FLOOR);
});

test('scrubSource stays linear on long windows', function (Closure $shape): void {
    $scrubber = scrubber();

    expectScrubStaysLinear((string) $this->dataName(), $shape, fn (array $lines): array => $scrubber->scrubSource($lines));
})->with([
    'eleven long base64 lines' => [
        fn (int $scale): array => [
            array_fill(0, 11, str_repeat('Ab1+', 3_125 * $scale)),
            array_fill(0, 11, '[REDACTED]'),
        ],
    ],
    'a begin with no end' => [
        fn (int $scale): array => [
            ['-----BEGIN PRIVATE KEY-----', ...array_fill(0, 10, str_repeat('Ab1 ', 3_125 * $scale))],
            ['-----BEGIN PRIVATE KEY-----', ...array_fill(0, 10, '[REDACTED] ')],
        ],
    ],
    'many markers on one line' => [
        fn (int $scale): array => [
            [str_repeat('-----BEGIN '.str_repeat('A', 39), 250 * $scale)],
            [str_repeat('-----BEGIN '.str_repeat('A', 39), 250 * $scale)],
        ],
    ],
    'a key and a long run of spaces at the end of every line' => [
        fn (int $scale): array => [
            array_fill(0, 11, "'token' =>".str_repeat(' ', 12_500 * $scale).'x'),
            array_fill(0, 11, "'token' =>".str_repeat(' ', 12_500 * $scale).'[REDACTED]'),
        ],
    ],
    'a code value of many literals' => [
        fn (int $scale): array => [
            ["'password' => f(".str_repeat("('a', ", 12_500 * $scale)],
            ["'password' => f(".str_repeat("('[REDACTED]', ", 12_500 * $scale)],
        ],
    ],
    'an unterminated quote inside a code value' => [
        fn (int $scale): array => [
            ["'password' => Hash::make('".str_repeat('a, ', 5_000 * $scale)],
            ["'password' => Hash::make('[REDACTED]"],
        ],
    ],
    'an open literal' => [
        fn (int $scale): array => [
            ["\$secret = '".str_repeat('a ', 6_250 * $scale), ...array_fill(0, 10, str_repeat('b ', 6_250 * $scale))],
            ["\$secret = '[REDACTED]", ...array_fill(0, 10, '[REDACTED]')],
        ],
    ],
    'keys that never end a line' => [
        fn (int $scale): array => [
            array_fill(0, 11, str_repeat("'token' => \$x ", 1_250 * $scale)),
            array_fill(0, 11, "'token' => ".str_repeat("\$x '[REDACTED]' => ", 1_250 * $scale - 1).'$x '),
        ],
    ],
    'a sensitive call left open over the window' => [
        fn (int $scale): array => [
            ['setToken(', ...array_fill(0, 10, str_repeat("('a', ", 2_500 * $scale))],
            ['setToken(', ...array_fill(0, 10, str_repeat("('[REDACTED]', ", 2_500 * $scale))],
        ],
    ],
    'an insert left open over the window' => [
        fn (int $scale): array => [
            ['insert into users (password) values', ...array_fill(0, 10, str_repeat("('a', ", 2_500 * $scale))],
            ['insert into users (password) values', '([REDACTED]', ...array_fill(0, 9, '[REDACTED]')],
        ],
    ],
    'in lists inside each other' => [
        fn (int $scale): array => [
            [str_repeat('token in (select where ', 1_000 * $scale)],
            [str_repeat('token in (select where ', 1_000 * $scale)],
        ],
    ],
    'a credential call left open over the window' => [
        fn (int $scale): array => [
            ['$pdo = new PDO(', ...array_fill(0, 10, str_repeat("('a', ", 2_500 * $scale))],
            ['$pdo = new PDO(', ...array_fill(0, 10, str_repeat("('[REDACTED]', ", 2_500 * $scale))],
        ],
    ],
    'lookups repeated inside a sensitive call' => [
        fn (int $scale): array => [
            ['setToken(', ...array_fill(0, 10, str_repeat("env( 'A', 'b'), ", 1_250 * $scale))],
            ['setToken(', ...array_fill(0, 10, str_repeat("env( 'A', '[REDACTED]'), ", 1_250 * $scale))],
        ],
    ],
    'long blanks around a lookup' => [
        fn (int $scale): array => [
            ["'password' => env".str_repeat(' ', 12_500 * $scale).'('.str_repeat(' ', 12_500 * $scale)."'A'".str_repeat(' ', 12_500 * $scale).')'],
            ["'password' => [REDACTED]".str_repeat(' ', 12_500 * $scale).'('.str_repeat(' ', 12_500 * $scale)."'A'".str_repeat(' ', 12_500 * $scale).')'],
        ],
    ],
    'many literals after blanks' => [
        fn (int $scale): array => [
            ["'password' => f(".str_repeat("   'a'", 5_000 * $scale)],
            ["'password' => f(".str_repeat("   '[REDACTED]'", 5_000 * $scale)],
        ],
    ],
    'block comments inside a sensitive call' => [
        fn (int $scale): array => [
            ['setToken(', ...array_fill(0, 10, str_repeat("/* a */ 'b', ", 1_250 * $scale))],
            ['setToken(', ...array_fill(0, 10, str_repeat("/* a */ '[REDACTED]', ", 1_250 * $scale))],
        ],
    ],
    'sensitive calls each opening a comment' => [
        fn (int $scale): array => [
            [str_repeat('setToken( // ', 1_250 * $scale), str_repeat('setToken(/* ', 1_250 * $scale), "*/ 'x'"],
            [str_repeat('setToken( // ', 1_250 * $scale), str_repeat('setToken(/* ', 1_250 * $scale), "*/ '[REDACTED]'"],
        ],
    ],
    'a name and a long run of blanks' => [
        fn (int $scale): array => [
            array_fill(0, 11, "'password' => a.b".str_repeat(" \t", 6_250 * $scale).'x'),
            array_fill(0, 11, "'password' => [REDACTED]".str_repeat(" \t", 6_250 * $scale).'x'),
        ],
    ],
    'a name spaced from its call' => [
        fn (int $scale): array => [
            array_fill(0, 11, "'password' => f".str_repeat(' ', 12_500 * $scale)."('x')"),
            array_fill(0, 11, "'password' => [REDACTED]".str_repeat(' ', 12_500 * $scale)."('[REDACTED]')"),
        ],
    ],
    'many closed sensitive calls on every line' => [
        fn (int $scale): array => [
            array_fill(0, 10, str_repeat("\$c->setToken('a'); ", 2_500 * $scale)),
            array_fill(0, 10, str_repeat("\$c->setToken('[REDACTED]'); ", 2_500 * $scale)),
        ],
    ],
    'a PDO subclass with many parent calls' => [
        fn (int $scale): array => [
            ['class Db extends PDO', ...array_fill(0, 10, str_repeat("parent::__construct('a'); ", 1_250 * $scale))],
            ['class Db extends PDO', ...array_fill(0, 10, str_repeat("parent::__construct('[REDACTED]'); ", 1_250 * $scale))],
        ],
    ],
    'every line ending in extends' => [
        fn (int $scale): array => [
            [...array_fill(0, 10, str_repeat('x extends ', 1_250 * $scale).'extends'), str_repeat(' ', 12_500 * $scale).'PDOX'],
            [...array_fill(0, 10, str_repeat('x extends ', 1_250 * $scale).'extends'), str_repeat(' ', 12_500 * $scale).'PDOX'],
        ],
    ],
    'extends before comments that never close' => [
        fn (int $scale): array => [
            [str_repeat('extends /* ', 5_000 * $scale), str_repeat('extends // ', 5_000 * $scale), str_repeat('extends # ', 5_000 * $scale), "parent::__construct('a');"],
            [str_repeat('extends /* ', 5_000 * $scale), str_repeat('extends // ', 5_000 * $scale), str_repeat('extends # ', 5_000 * $scale), "parent::__construct('a');"],
        ],
    ],
    'extends before a long run of comment lines' => [
        fn (int $scale): array => [
            ['class Db extends', ...array_fill(0, 10, str_repeat('/* a */ ', 1_250 * $scale).'// b'), "PDOX parent::__construct('a');"],
            ['class Db extends', ...array_fill(0, 10, str_repeat('/* a */ ', 1_250 * $scale).'// b'), "PDOX parent::__construct('a');"],
        ],
    ],
    'extends and long blank runs on every line' => [
        fn (int $scale): array => [
            array_fill(0, 11, str_repeat('extends ', 1_250 * $scale).'extends'.str_repeat(' ', 12_500 * $scale).'PDOX'),
            array_fill(0, 11, str_repeat('extends ', 1_250 * $scale).'extends'.str_repeat(' ', 12_500 * $scale).'PDOX'),
        ],
    ],
    'a block comment left open over the window' => [
        fn (int $scale): array => [
            ['setToken(/*', ...array_fill(0, 10, str_repeat("it's * / ", 2_500 * $scale))],
            ['setToken(/*', ...array_fill(0, 10, str_repeat("it's * / ", 2_500 * $scale))],
        ],
    ],
    'a fallback and long blanks ending every line' => [
        fn (int $scale): array => [
            array_fill(0, 11, 'token ??'.str_repeat(' ', 12_500 * $scale)),
            ['token ??'.str_repeat(' ', 12_500 * $scale), ...array_fill(0, 10, '[REDACTED] ??'.str_repeat(' ', 12_500 * $scale))],
        ],
    ],
    'sensitive reads ending every line' => [
        fn (int $scale): array => [
            array_fill(0, 11, '?? $token'.str_repeat(' ', 12_500 * $scale)),
            array_fill(0, 11, '?? $token'.str_repeat(' ', 12_500 * $scale)),
        ],
    ],
    'many keys on a line that ends in one' => [
        fn (int $scale): array => [
            array_fill(0, 11, str_repeat("\$config['token'] + ", 1_250 * $scale)."\$config['token']"),
            array_fill(0, 11, str_repeat("\$config['token'] + ", 1_250 * $scale)."\$config['token']"),
        ],
    ],
    'sensitive calls ending every line before a fallback' => [
        fn (int $scale): array => [
            array_fill(0, 11, "?? 'a' . getToken(".str_repeat('(', 2_500 * $scale).str_repeat(')', 2_500 * $scale).')'.str_repeat(' ', 5_000 * $scale)),
            ["?? 'a' . getToken(".str_repeat('(', 2_500 * $scale).str_repeat(')', 2_500 * $scale).')'.str_repeat(' ', 5_000 * $scale), ...array_fill(0, 10, "?? '[REDACTED]' . getToken(".str_repeat('(', 2_500 * $scale).str_repeat(')', 2_500 * $scale).')'.str_repeat(' ', 5_000 * $scale))],
        ],
    ],
    'a heredoc after a long run of fallbacks' => [
        fn (int $scale): array => [
            [str_repeat('$a ?: ', 1_250 * $scale).'getToken() ?? <<<EOT', ...array_fill(0, 10, str_repeat('?? <<<EOT ', 1_250 * $scale))],
            [str_repeat('$a ?: ', 1_250 * $scale).'getToken() ?? <<<EOT', ...array_fill(0, 10, '[REDACTED]')],
        ],
    ],
    'heredoc openers after reads that are not sensitive' => [
        fn (int $scale): array => [
            array_fill(0, 11, str_repeat('$name ?? ', 1_250 * $scale).'?? <<<EOT'),
            array_fill(0, 11, str_repeat('$name ?? ', 1_250 * $scale).'?? <<<EOT'),
        ],
    ],
    'an open heredoc' => [
        fn (int $scale): array => [
            ['$secret = <<<EOT', ...array_fill(0, 10, str_repeat('E', 12_500 * $scale))],
            ['$secret = <<<EOT', ...array_fill(0, 10, '[REDACTED]')],
        ],
    ],
]);

test('scrubDeep redacts a sensitive query param in a relative URL value', function (): void {
    // A signed download link recorded by the fetch/XHR breadcrumb hooks is
    // usually relative, so that form is redacted like the absolute one.
    expect(scrubber()->scrubDeep(['url' => '/exports/42/download?expires=1735689600&signature=a1b2c3']))
        ->toBe(['url' => '/exports/42/download?expires=1735689600&signature=[REDACTED]']);
});

test('scrubDeep redacts relative URL shapes that carry no leading slash', function (string $value, string $expected): void {
    expect(scrubber()->scrubDeep(['u' => $value]))->toBe(['u' => $expected]);
})->with([
    'bare path' => ['api/user?token=SECRET', 'api/user?token=[REDACTED]'],
    'current directory' => ['./api/user?token=SECRET', './api/user?token=[REDACTED]'],
    'parent directory' => ['../api/user?token=SECRET', '../api/user?token=[REDACTED]'],
    'query only' => ['?token=SECRET', '?token=[REDACTED]'],
    'sub-delimiter in a sibling param' => ['/download?ids=1,2&signature=SECRET', '/download?ids=1,2&signature=[REDACTED]'],
    'unencoded @ in the path' => ['/users/@rutger/files?token=SECRET', '/users/@rutger/files?token=[REDACTED]'],
]);

test('scrubString redacts the whole value when PCRE gives up, and says so in the internal log', function (): void {
    // Losing the string beats leaking it, and the give-up must never be silent.
    //
    // The limit has to be pinned artificially low to reach this path at all:
    // the pattern is linear, so no realistic input reaches the real limit.
    // The path has to work all the same, because a host can lower
    // `pcre.backtrack_limit` itself and PCRE gives up on bad UTF-8 too.
    $directory = tempDirectory();
    $scrubber = scrubber(['buffer_path' => $directory]);
    $value = str_repeat('token', 400);

    $limit = ini_get('pcre.backtrack_limit');

    try {
        ini_set('pcre.backtrack_limit', '10');

        $result = $scrubber->scrubString($value);
    } finally {
        ini_set('pcre.backtrack_limit', $limit === false ? '1000000' : $limit);
    }

    expect($result)->toBe('[REDACTED]')
        ->and(internalLogContents($directory))->toContain('WARNING')
        ->toContain('Backtrack limit');
});

test('a query is scrubbed when PCRE gives up on its shape', function (): void {
    $scrubber = scrubber();
    $query = str_repeat('a=1&', 400).'token=';

    try {
        ini_set('pcre.backtrack_limit', '1000');

        $scrubbed = [
            $scrubber->scrubUrl('https://a.test/#'.$query.'S3cr3t'),
            $scrubber->scrubUrl('https://a.test/#/reset?'.$query.'S3cr3t'),
            $scrubber->scrubDeep('/reset?'.$query.'S3cr3t'),
            $scrubber->scrubDeep($query.'S3cr3t'),
        ];
    } finally {
        ini_restore('pcre.backtrack_limit');
    }

    expect($scrubbed)->toBe([
        'https://a.test/#'.$query.'[REDACTED]',
        'https://a.test/#/reset?'.$query.'[REDACTED]',
        '/reset?'.$query.'[REDACTED]',
        $query.'[REDACTED]',
    ]);
});

test('a value that starts with a sensitive key is redacted whole when PCRE gives up on its shape', function (): void {
    $scrubber = scrubber();
    $query = 'password=x'.str_repeat('&a=1', 400);

    try {
        ini_set('pcre.backtrack_limit', '1000');

        $scrubbed = $scrubber->scrubDeep('password=S3c&r3t'.str_repeat('&a', 400).' and more');
    } finally {
        ini_restore('pcre.backtrack_limit');
    }

    expect($scrubbed)->toBe('password=[REDACTED]')
        ->and($scrubber->scrubDeep($query))->toBe('password=[REDACTED]'.str_repeat('&a=1', 400));
});

test('a relative url is scrubbed when PCRE gives up on its path', function (): void {
    $scrubber = scrubber();

    try {
        ini_set('pcre.backtrack_limit', '1');

        $scrubbed = $scrubber->scrubDeep('/b?token=Q3');
    } finally {
        ini_restore('pcre.backtrack_limit');
    }

    expect($scrubbed)->toBe('/b?token=[REDACTED]');
});

/**
 * PCRE gives up in two ways here, each with its own message. JIT is off and
 * the extra key makes the pattern one no other test compiled, because a
 * pattern PHP already holds JIT-compiled ignores the depth limit.
 */
test('a scrubber that fails for a second reason says so again', function (): void {
    $directory = tempDirectory();
    $scrubber = scrubber(['buffer_path' => $directory, 'scrubbing' => ['extra_keys' => ['only_'.bin2hex(random_bytes(6))]]]);
    $value = str_repeat('token', 400);

    try {
        ini_set('pcre.jit', '0');
        ini_set('pcre.recursion_limit', '1');
        $first = [$scrubber->scrubString($value), $scrubber->scrubString($value.'s')];

        ini_restore('pcre.recursion_limit');
        ini_set('pcre.backtrack_limit', '10');
        $second = $scrubber->scrubString($value);
    } finally {
        ini_restore('pcre.backtrack_limit');
        ini_restore('pcre.recursion_limit');
        ini_restore('pcre.jit');
    }

    $log = internalLogContents($directory);

    expect([...$first, $second])->toBe(['[REDACTED]', '[REDACTED]', '[REDACTED]'])
        ->and(mb_substr_count($log, 'Secret scrubbing of a free-form string failed'))->toBe(2)
        ->and($log)->toContain('Recursion limit exhausted')
        ->toContain('Backtrack limit exhausted');
});

/**
 * The internal log is a file per day, and a queue worker or an application
 * server keeps one scrubber for as long as it runs. A cause written once for
 * the life of the process would be missing from every file after the first,
 * the ones somebody opens when today's items read `[REDACTED]`.
 */
test('a scrubber that keeps failing names the cause again on a later day', function (): void {
    $directory = tempDirectory();
    $scrubber = scrubber(['buffer_path' => $directory]);
    $value = str_repeat('token', 400);
    $reported = new ReflectionProperty($scrubber, 'reportedFailures');

    try {
        ini_set('pcre.backtrack_limit', '10');
        $scrubber->scrubString($value);

        // What the scrubber holds once the day has turned: the same causes,
        // last written on an earlier day.
        $reported->setValue($scrubber, array_map(static fn (): string => '2026-01-01', $reported->getValue($scrubber)));

        $scrubber->scrubString($value);
        $scrubber->scrubString($value);
    } finally {
        ini_restore('pcre.backtrack_limit');
    }

    expect(mb_substr_count(internalLogContents($directory), 'Secret scrubbing of a free-form string failed'))->toBe(2);
});

test('scrubString stays linear on long runs of word characters', function (Closure $shape): void {
    // A pattern that re-scans a 50k run of word characters once per start
    // position is quadratic on these shapes, and PCRE then gives up and the
    // whole value is redacted wholesale. Each shape therefore also expects the
    // precise redaction, which is only reachable when the engine never gave up.
    $scrubber = scrubber();

    expectScrubStaysLinear((string) $this->dataName(), $shape, fn (string $value): string => $scrubber->scrubString($value));
})->with([
    'an authorization header of many parameters' => [
        fn (int $scale): array => [
            'Authorization: Hawk '.str_repeat('id="a", ', 1_500 * $scale).'mac="S"',
            'Authorization: [REDACTED]',
        ],
    ],
    'authorization headers with a parameter each' => [
        fn (int $scale): array => [
            str_repeat("Authorization: Hawk id=\"a\n", 500 * $scale),
            str_repeat("Authorization: [REDACTED]\n", 500 * $scale),
        ],
    ],
    'an escaped value of escaped quotes' => [
        fn (int $scale): array => [
            '{\\"token\\":\\"'.str_repeat('\\\\\\"', 3_000 * $scale).'\\"}',
            '{\\"token\\":\\"[REDACTED]\\"}',
        ],
    ],
    'a run of backslashes after a key' => [
        fn (int $scale): array => [
            str_repeat('token'.str_repeat('\\', 100), 125 * $scale),
            str_repeat('token'.str_repeat('\\', 100), 125 * $scale),
        ],
    ],
    'encoded pairs' => [
        fn (int $scale): array => [
            str_repeat('a%5Btoken%5D=S3cr3t&', 625 * $scale),
            str_repeat('a%5Btoken%5D=[REDACTED]&', 625 * $scale),
        ],
    ],
    'a run of escapes' => [
        fn (int $scale): array => [
            'x='.str_repeat('%25', 4_000 * $scale),
            'x='.str_repeat('%25', 4_000 * $scale),
        ],
    ],
    'elements that are never closed' => [
        fn (int $scale): array => [
            str_repeat('<token> ', 1_500 * $scale),
            str_repeat('<token> ', 1_500 * $scale),
        ],
    ],
    'elements that each hold a secret' => [
        fn (int $scale): array => [
            str_repeat('<token>x</token>', 750 * $scale),
            str_repeat('<token>[REDACTED]</token>', 750 * $scale),
        ],
    ],
    'an insert of many rows' => [
        fn (int $scale): array => [
            'insert into `t` (`a`, `token`) values '.implode(', ', array_fill(0, 1_000 * $scale, '(1, S3cr3t)')),
            'insert into `t` (`a`, `token`) values '.implode(', ', array_fill(0, 1_000 * $scale, '(1, [REDACTED])')),
        ],
    ],
    'an insert of closing brackets that end nothing' => [
        fn (int $scale): array => [
            'insert into `t` (`token`) values ('.str_repeat(')', 12_500 * $scale).'x',
            'insert into `t` (`token`) values ([REDACTED]',
        ],
    ],
    'an insert of closing brackets with blanks between them' => [
        fn (int $scale): array => [
            'insert into `t` (`token`) values ('.str_repeat(') ', 6_250 * $scale),
            'insert into `t` (`token`) values ([REDACTED] ) ',
        ],
    ],
    'an insert of values that open a quote' => [
        fn (int $scale): array => [
            'insert into `t` (`token`) values ('.str_repeat("'x,", 4_000 * $scale),
            'insert into `t` (`token`) values ([REDACTED]',
        ],
    ],
    'inserts back to back without values' => [
        fn (int $scale): array => [
            str_repeat('insert into `t` (`token`) ', 500 * $scale),
            str_repeat('insert into `t` (`token`) ', 500 * $scale),
        ],
    ],
    'in lists that nothing of a statement follows' => [
        fn (int $scale): array => [
            str_repeat('`token` in (a) x ', 750 * $scale),
            str_repeat('`token` in ([REDACTED]) x ', 750 * $scale),
        ],
    ],
    'subqueries inside each other' => [
        fn (int $scale): array => [
            str_repeat('where token in (select ', 1_500 * $scale),
            str_repeat('where token in (select ', 1_500 * $scale),
        ],
    ],
    'an in list of closing brackets' => [
        fn (int $scale): array => [
            '`token` in ('.str_repeat(')', 12_500 * $scale).'x',
            '`token` in ('.str_repeat(')', 12_500 * $scale).'x',
        ],
    ],
    'an in list of placeholders with a secret behind them' => [
        fn (int $scale): array => [
            '`token` in ('.str_repeat(':token_0, @p0, ', 2_500 * $scale).':S3cr3t)',
            '`token` in ([REDACTED])',
        ],
    ],
    'comparisons with an open quote' => [
        fn (int $scale): array => [
            'where '.str_repeat("token like 'x ", 2_500 * $scale).'x',
            'where token like [REDACTED]',
        ],
    ],
    'members with a name' => [fn (int $scale): array => [str_repeat('"name":"x",', 500 * $scale), str_repeat('"name":"x",', 500 * $scale)]],
    'names of lists' => [fn (int $scale): array => [str_repeat('name:x(', 500 * $scale), str_repeat('name:x(', 500 * $scale)]],
    'blocks that are open' => [fn (int $scale): array => [str_repeat("token: {\n", 500 * $scale), str_repeat("token: [REDACTED]\n", 500 * $scale)]],
    'a block of many lines' => [fn (int $scale): array => ["token: {\n".str_repeat("  \"a\": {\n", 500 * $scale).'}', 'token: [REDACTED]']],
    'comparisons with a string and nothing behind it' => [
        fn (int $scale): array => [
            'where '.str_repeat("`token` <> 'x' ", 2_500 * $scale),
            'where '.str_repeat("`token` <> '[REDACTED]' ", 2_500 * $scale),
        ],
    ],
    'comparisons with an open bracket' => [
        fn (int $scale): array => [
            'where '.str_repeat("token <> (x\n", 2_500 * $scale),
            'where token <> ([REDACTED]',
        ],
    ],
    'comparisons behind closing brackets' => [
        fn (int $scale): array => [
            'where '.str_repeat(') < ', 5_000 * $scale),
            'where '.str_repeat(') < ', 5_000 * $scale),
        ],
    ],
    'comparisons of placeholders' => [
        fn (int $scale): array => [
            'where '.str_repeat('token > ? and ', 1_500 * $scale).'token > S3cr3t',
            'where '.str_repeat('token > ? and ', 1_500 * $scale).'token > [REDACTED]',
        ],
    ],
    'comparisons with a list and a loose bracket' => [
        fn (int $scale): array => [
            'where '.str_repeat('token in (x) y ', 1_500 * $scale).')',
            'where token in ([REDACTED])',
        ],
    ],
    'postgres details that never end' => [
        fn (int $scale): array => [
            str_repeat("Key (token)=(x\n", 1_000 * $scale),
            str_repeat("Key (token)=([REDACTED]\n", 1_000 * $scale),
        ],
    ],
    'brackets that are not a postgres column list' => [
        fn (int $scale): array => [
            str_repeat('(', 12_500 * $scale).str_repeat('()', 6_250 * $scale).')=(x',
            str_repeat('(', 12_500 * $scale).str_repeat('()', 6_250 * $scale).')=(x',
        ],
    ],
    'inserts without columns back to back' => [
        fn (int $scale): array => [
            str_repeat('insert into tokens values (a, b) returning id ', 500 * $scale),
            str_repeat('insert into tokens values ([REDACTED], [REDACTED]) returning id ', 500 * $scale),
        ],
    ],
    'where in calls that are never closed' => [
        fn (int $scale): array => [
            str_repeat("whereIn('token', [", 1_000 * $scale),
            "whereIn('token', [".str_repeat("whereIn('[REDACTED]', [", 1_000 * $scale - 1),
        ],
    ],
    'key, comma and no quote repeated' => [
        fn (int $scale): array => [
            str_repeat("'token', (", 2_500 * $scale),
            str_repeat("'token', (", 2_500 * $scale),
        ],
    ],
    'escaped elements that are never closed' => [
        fn (int $scale): array => [
            str_repeat('&lt;token&gt; \\u003Ctoken a', 750 * $scale),
            str_repeat('&lt;token&gt; \\u003Ctoken a', 750 * $scale),
        ],
    ],
    'json with escaped quotes that are never closed' => [
        fn (int $scale): array => [
            str_repeat("&quot;token&quot;:&quot;a &amp; b\n", 500 * $scale).str_repeat("\\u0022token\\u0022:\\u0022a\n", 500 * $scale),
            str_repeat("&quot;token&quot;:&quot;[REDACTED]\n", 500 * $scale).str_repeat("\\u0022token\\u0022:\\u0022[REDACTED]\n", 500 * $scale),
        ],
    ],
    'an object of entities' => [
        fn (int $scale): array => [
            '{&quot;token&quot;:{'.str_repeat('&amp;&quot;a', 1_500 * $scale),
            '{&quot;token&quot;:[REDACTED]',
        ],
    ],
    'inputs that are never closed' => [
        fn (int $scale): array => [
            str_repeat('<input name="token" value="x" ', 750 * $scale),
            str_repeat('<input name="token" value="[REDACTED]" ', 750 * $scale),
        ],
    ],
    'inputs with a quote that is never closed' => [
        fn (int $scale): array => [
            str_repeat('<input \'"', 2_500 * $scale),
            str_repeat('<input \'"', 2_500 * $scale),
        ],
    ],
    'escaped inputs back to back' => [
        fn (int $scale): array => [
            str_repeat('&lt;input name=&quot;token&quot; value=&quot;x&quot; \\u003cinput name=\\"token\\" value=\\"x\\" ', 400 * $scale),
            str_repeat('&lt;input name=&quot;token&quot; value=&quot;[REDACTED]&quot; \\u003cinput name=\\"token\\" value=\\"[REDACTED]\\" ', 400 * $scale),
        ],
    ],
    'escaped inputs with quotes that nothing closes' => [
        fn (int $scale): array => [
            str_repeat('&lt;input &quot;\\u0022\\"', 2_500 * $scale),
            str_repeat('&lt;input &quot;\\u0022\\"', 2_500 * $scale),
        ],
    ],
    'an escaped input with long runs of backslashes' => [
        fn (int $scale): array => [
            '&lt;input name=token value='.str_repeat('\\', 6_250 * $scale).'"'.str_repeat(str_repeat('\\', 100).'x&', 125 * $scale),
            '&lt;input name=token value='.str_repeat('\\', 6_250 * $scale).'"[REDACTED]',
        ],
    ],
    'details of a token count that are never closed' => [
        fn (int $scale): array => [
            str_repeat("a_tokens_details:{\n", 1_000 * $scale).'a_tokens_details:{'.str_repeat('"a":1,', 5_000 * $scale),
            str_repeat("a_tokens_details:[REDACTED]\n", 1_000 * $scale).'a_tokens_details:[REDACTED]',
        ],
    ],
    'fragment leading the run' => [
        fn (int $scale): array => [
            'token'.str_repeat('a', 12_500 * $scale).'=x',
            'token'.str_repeat('a', 12_500 * $scale).'=[REDACTED]',
        ],
    ],
    'secret behind the run' => [
        fn (int $scale): array => [
            str_repeat('a', 12_500 * $scale).' password=hunter2',
            str_repeat('a', 12_500 * $scale).' password=[REDACTED]',
        ],
    ],
    'run with no secret at all' => [
        fn (int $scale): array => [
            str_repeat('a', 12_500 * $scale),
            str_repeat('a', 12_500 * $scale),
        ],
    ],
    'unterminated quoted value' => [
        fn (int $scale): array => [
            '"password":"'.str_repeat('a ', 6_250 * $scale),
            '"password":"[REDACTED]',
        ],
    ],
    'quoted value of escaped quotes' => [
        fn (int $scale): array => [
            "'token' => '".str_repeat("\\'", 6_250 * $scale)."'",
            "'token' => '[REDACTED]'",
        ],
    ],
    'quoted value of the other quote' => [
        fn (int $scale): array => [
            "'token' => '".str_repeat('"', 12_500 * $scale)."'",
            "'token' => '[REDACTED]'",
        ],
    ],
    'key, comma, value repeated' => [
        fn (int $scale): array => [
            str_repeat("'token', ", 2_500 * $scale),
            str_repeat("'token', '[REDACTED]', ", 1_250 * $scale),
        ],
    ],
    'whitespace run after a key' => [
        fn (int $scale): array => [
            'token'.str_repeat(' ', 12_500 * $scale).'x',
            'token'.str_repeat(' ', 12_500 * $scale).'x',
        ],
    ],
    'many keys without a separator' => [
        fn (int $scale): array => [
            str_repeat("'token' ", 2_500 * $scale),
            str_repeat("'token' ", 2_500 * $scale),
        ],
    ],
    'deeply nested code value' => [
        fn (int $scale): array => [
            "'password' => ".str_repeat('[', 6_250 * $scale).str_repeat(']', 6_250 * $scale).',',
            "'password' => [REDACTED],",
        ],
    ],
    'code-shaped value of many calls' => [
        fn (int $scale): array => [
            'token=a'.str_repeat("('x')", 6_250 * $scale).' rest',
            'token=[REDACTED] rest',
        ],
    ],
    'code-shaped value left open' => [
        fn (int $scale): array => [
            'token=a'.str_repeat("(('x', ", 5_000 * $scale),
            'token=[REDACTED]',
        ],
    ],
    'a long chain of names with no call' => [
        fn (int $scale): array => [
            'token='.str_repeat('a.', 6_250 * $scale),
            'token=[REDACTED]',
        ],
    ],
    'a sensitive call left open' => [
        fn (int $scale): array => [
            'setToken('.str_repeat("'a', (", 6_250 * $scale),
            'setToken('.str_repeat("'[REDACTED]', (", 6_250 * $scale),
        ],
    ],
    'sensitive calls repeated' => [
        fn (int $scale): array => [
            str_repeat('getToken()->', 2_500 * $scale),
            str_repeat('getToken()->', 2_500 * $scale),
        ],
    ],
    'a long name before a paren' => [
        fn (int $scale): array => [
            str_repeat('a', 12_500 * $scale).'token(',
            str_repeat('a', 12_500 * $scale).'token(',
        ],
    ],
    'new and a long run of spaces' => [
        fn (int $scale): array => [
            'new'.str_repeat(' ', 12_500 * $scale).'PDOX(',
            'new'.str_repeat(' ', 12_500 * $scale).'PDOX(',
        ],
    ],
    'credential call names with no paren' => [
        fn (int $scale): array => [
            str_repeat('mysqli_connect ', 1_250 * $scale).'x',
            str_repeat('mysqli_connect ', 1_250 * $scale).'x',
        ],
    ],
    'a credential call left open' => [
        fn (int $scale): array => [
            'new PDO('.str_repeat("'a', (", 6_250 * $scale),
            'new PDO('.str_repeat("'[REDACTED]', (", 6_250 * $scale),
        ],
    ],
    'comments in a sensitive call' => [
        fn (int $scale): array => [
            'setToken('.str_repeat('/* a */ # b ', 1_250 * $scale)."\n".str_repeat('setToken(/* ', 1_250 * $scale),
            'setToken('.str_repeat('/* a */ # b ', 1_250 * $scale)."\n".str_repeat('setToken(/* ', 1_250 * $scale),
        ],
    ],
    'a private key of dashes with no end' => [
        fn (int $scale): array => [
            '-----BEGIN PRIVATE KEY-----'.str_repeat('-----END A ', 2_500 * $scale),
            '[REDACTED]',
        ],
    ],
    'private keys back to back' => [
        fn (int $scale): array => [
            str_repeat('-----BEGIN PRIVATE KEY-----a-----END PRIVATE KEY-----', 250 * $scale),
            str_repeat('[REDACTED]', 250 * $scale),
        ],
    ],
    'visibility words that close nothing' => [
        fn (int $scale): array => [
            str_repeat('token:a:private ', 1_250 * $scale),
            str_repeat('token:[REDACTED] ', 1_250 * $scale),
        ],
    ],
    'dumped strings that say they are longer than the text' => [
        fn (int $scale): array => [
            str_repeat('["token"]=> string(99999999) "a" ', 1_250 * $scale),
            str_repeat('["token"]=> [REDACTED] ', 1_250 * $scale),
        ],
    ],
    'authorization headers repeated' => [
        fn (int $scale): array => [
            str_repeat('authorization: a ', 2_500 * $scale),
            str_repeat('authorization: [REDACTED] a ', 1_250 * $scale),
        ],
    ],
    'digest parameters and quotes repeated' => [
        fn (int $scale): array => [
            str_repeat('authorization: digest a="b" "', 1_250 * $scale),
            str_repeat('authorization: digest [REDACTED]"', 1_250 * $scale),
        ],
    ],
    'an authorization scheme and a long run of blanks' => [
        fn (int $scale): array => [
            str_repeat('authorization: digest'.str_repeat(' ', 100), 250 * $scale),
            str_repeat('authorization: digest'.str_repeat(' ', 100).'[REDACTED] digest'.str_repeat(' ', 100), 125 * $scale),
        ],
    ],
    'fallbacks repeated' => [
        fn (int $scale): array => [
            str_repeat("'token' ?? ", 2_500 * $scale).str_repeat('token ?', 2_500 * $scale),
            str_repeat("'token' ?? '[REDACTED]' ?? ", 1_250 * $scale).str_repeat('token ?', 2_500 * $scale),
        ],
    ],
    'message keys repeated' => [
        fn (int $scale): array => [
            str_repeat("'password.required' => 'a', 'password.requiredx' => 'b', ", 1_250 * $scale),
            str_repeat("'password.required' => 'a', 'password.requiredx' => '[REDACTED]', ", 1_250 * $scale),
        ],
    ],
    'call keys before long blanks' => [
        fn (int $scale): array => [
            str_repeat("f('token')     ", 2_500 * $scale)."f('token')".str_repeat(' ', 12_500 * $scale).'?? x',
            str_repeat("f('token')     ", 2_500 * $scale)."f('token')".str_repeat(' ', 12_500 * $scale).'?? [REDACTED]',
        ],
    ],
    'call keys with long blanks before the paren' => [
        fn (int $scale): array => [
            str_repeat("f('token'      x ", 2_500 * $scale)."f('token'".str_repeat(' ', 12_500 * $scale).') ?? x',
            str_repeat("f('token'      x ", 2_500 * $scale)."f('token'".str_repeat(' ', 12_500 * $scale).') ?? [REDACTED]',
        ],
    ],
    'sensitive calls each with a fallback' => [
        fn (int $scale): array => [
            str_repeat('getToken() ?? ', 2_500 * $scale),
            str_repeat('getToken() ?? [REDACTED] ?? ', 1_250 * $scale),
        ],
    ],
    'exception calls repeated' => [
        fn (int $scale): array => [
            str_repeat("new TokenException('x') ", 1_250 * $scale),
            str_repeat("new TokenException('x') ", 1_250 * $scale),
        ],
    ],
    'a long name ending in an exception' => [
        fn (int $scale): array => [
            'setToken'.str_repeat('a', 12_500 * $scale)."Exception('x')",
            'setToken'.str_repeat('a', 12_500 * $scale)."Exception('x')",
        ],
    ],
    'new before a long run under a key' => [
        fn (int $scale): array => [
            'token=new '.str_repeat('a', 12_500 * $scale),
            'token=[REDACTED] '.str_repeat('a', 12_500 * $scale),
        ],
    ],
    'slack prefixes with short bodies in one run' => [
        fn (int $scale): array => [
            str_repeat('xoxb-123_', 1_400 * $scale),
            str_repeat('xoxb-123_', 1_400 * $scale),
        ],
    ],
    'slack prefixes joined into one run that ends in an underscore' => [
        fn (int $scale): array => [
            'a-'.str_repeat('xoxb-', 2_500 * $scale).'_',
            'a-[REDACTED]_',
        ],
    ],
    'fine-grained github prefixes in one run' => [
        fn (int $scale): array => [
            str_repeat('github_pat_', 1_150 * $scale).'$',
            str_repeat('github_pat_', 1_150 * $scale).'$',
        ],
    ],
    'gitlab prefixes in one run that ends in a dollar sign' => [
        fn (int $scale): array => [
            'a_'.str_repeat('glpat-', 2_100 * $scale).'$',
            'a_[REDACTED]$',
        ],
    ],
    'stripe prefixes in one run' => [
        fn (int $scale): array => [
            str_repeat('sk_live_', 1_600 * $scale),
            str_repeat('sk_live_', 1_600 * $scale),
        ],
    ],
    'jwt heads joined by hyphens with no second part' => [
        fn (int $scale): array => [
            str_repeat('-eyJa', 2_500 * $scale),
            str_repeat('-eyJa', 2_500 * $scale),
        ],
    ],
    'jwt heads joined by dots' => [
        fn (int $scale): array => [
            'a'.str_repeat('.eyJa', 2_499 * $scale),
            'a'.str_repeat('.[REDACTED]', 833 * $scale),
        ],
    ],
    'many jwt heads before one long second part with no third' => [
        fn (int $scale): array => [
            str_repeat('-eyJa', 100).'.eyJ'.str_repeat('a', 12_500 * $scale).' ',
            str_repeat('-eyJa', 100).'.eyJ'.str_repeat('a', 12_500 * $scale).' ',
        ],
    ],
    'many code values in a row' => [
        fn (int $scale): array => [
            str_repeat("'token' => \$x, ", 1_250 * $scale),
            str_repeat("'token' => [REDACTED], ", 1_250 * $scale),
        ],
    ],
]);

test('scrubDeep asks a callable which segments are secret in each url it finds', function (): void {
    // The seam a host with a router needs: free-form data holds URLs from other
    // requests than the current one, and only a per-URL lookup can say what
    // those hold. One shared list would redact the wrong URL's secret.
    $result = scrubber()->scrubDeep([
        'from' => 'https://app.test/reset-password/AAA',
        'to' => 'https://app.test/invitations/BBB',
        'unknown' => 'https://app.test/dashboard/CCC',
    ], fn (string $url): array => match (true) {
        str_contains($url, '/reset-password/') => ['AAA'],
        str_contains($url, '/invitations/') => ['BBB'],
        default => [],
    });

    expect($result)->toBe([
        'from' => 'https://app.test/reset-password/[REDACTED]',
        'to' => 'https://app.test/invitations/[REDACTED]',
        'unknown' => 'https://app.test/dashboard/CCC',
    ]);
});

test('scrubDeep passes the callable the value as recorded, before the query is redacted', function (): void {
    // A host resolves the URL by matching it against its routes, so it must see
    // what the browser recorded rather than a rewritten copy of it.
    $seen = [];

    scrubber()->scrubDeep(
        ['url' => '/reset-password/AAA?token=live'],
        function (string $url) use (&$seen): array {
            $seen[] = $url;

            return ['AAA'];
        }
    );

    expect($seen)->toBe(['/reset-password/AAA?token=live']);
});

test('scrubUrlPath resolves a callable against the url it was given', function (): void {
    expect(scrubber()->scrubUrlPath('/reset-password/AAA', fn (string $url): array => ['AAA']))
        ->toBe('/reset-password/[REDACTED]')
        ->and(scrubber()->scrubUrlPath('/reset-password/AAA', fn (string $url): ?array => null))
        ->toBe('/reset-password/AAA');
});

test('a resolver that throws leaves the path unscrubbed instead of breaking the capture', function (): void {
    // The callable is host code reaching for a router mid-capture. Monitoring
    // must never be the reason an application breaks.
    $directory = tempDirectory();

    $result = scrubber(['buffer_path' => $directory])->scrubDeep(
        ['url' => '/reset-password/AAA?token=live'],
        function (string $url): array {
            throw new RuntimeException('the router is not booted');
        }
    );

    expect($result)->toBe(['url' => '/reset-password/AAA?token=[REDACTED]'])
        ->and(internalLogContents($directory))->toContain('the router is not booted');
});

test('scrubUrl redacts the query of a url php cannot parse', function (string $url, string $expected): void {
    // parse_url() answers false for each of these, and a browser or a client
    // still reports them.
    expect(scrubber()->scrubUrl($url))->toBe($expected);
})->with([
    'a port that is not a number' => ['https://a.test:abc/x?token=abc&page=2', 'https://a.test:abc/x?token=[REDACTED]&page=2'],
    'a port out of range' => ['https://a.test:99999/x?token=abc', 'https://a.test:99999/x?token=[REDACTED]'],
    'no host' => ['http:///x?token=abc', 'http:///x?token=[REDACTED]'],
]);

test('scrubUrl keeps every byte of a query it redacts nothing in or around', function (): void {
    expect(scrubber()->scrubUrl("https://a.test/x?q=a\tb&token=abc"))->toBe("https://a.test/x?q=a\tb&token=[REDACTED]")
        ->and(scrubber()->scrubUrl('https://a.test/x?'))->toBe('https://a.test/x?')
        ->and(scrubber()->scrubUrl('https://a.test:99999/x?page=2'))->toBe('https://a.test:99999/x?page=2');
});

test('scrubUrl redacts a query-shaped fragment', function (string $url, string $expected): void {
    // The OAuth implicit flow puts the grant in the fragment, so the fragment
    // is read like a query.
    expect(scrubber()->scrubUrl($url))->toBe($expected);
})->with([
    'no query before it' => [
        'https://app.test/callback#access_token=abc&expires_in=3600',
        'https://app.test/callback#access_token=[REDACTED]&expires_in=3600',
    ],
    'query before it' => [
        'https://app.test/callback?state=xyz#access_token=abc&expires_in=3600',
        'https://app.test/callback?state=xyz#access_token=[REDACTED]&expires_in=3600',
    ],
    'sensitive in both halves' => [
        'https://app.test/callback?token=q#access_token=f',
        'https://app.test/callback?token=[REDACTED]#access_token=[REDACTED]',
    ],
    'relative reference' => [
        '/callback#access_token=abc',
        '/callback#access_token=[REDACTED]',
    ],
]);

test('scrubUrl returns a fragment that is not query-shaped byte-for-byte', function (string $url): void {
    expect(scrubber()->scrubUrl($url))->toBe($url);
})->with([
    'anchor after a query' => ['https://app.test/docs?page=2#section-2'],
    'plain anchor' => ['/path#anchor'],
    'hash route' => ['/app#/reset/abc123'],
    'absolute hash route' => ['https://app.test/app#/reset/abc123'],
    'empty fragment' => ['https://app.test/docs#'],
]);

test('scrubUrl redacts the query inside a hash route', function (string $url, string $expected): void {
    expect(scrubber()->scrubUrl($url))->toBe($expected)
        ->and(scrubber()->scrubDeep(['url' => $url]))->toBe(['url' => $expected]);
})->with([
    'a hash route' => ['https://app.test/#/reset?token=abc', 'https://app.test/#/reset?token=[REDACTED]'],
    'a relative reference' => ['/app#/reset?token=abc&page=2', '/app#/reset?token=[REDACTED]&page=2'],
    'a hashbang route' => ['https://app.test/#!/reset?page=2&token=abc', 'https://app.test/#!/reset?page=2&token=[REDACTED]'],
    'a query on both sides' => ['https://app.test/x?token=abc#/reset?token=def', 'https://app.test/x?token=[REDACTED]#/reset?token=[REDACTED]'],
]);

test('a query with a part that is no pair is scrubbed in a hash route and in a relative url', function (string $query, string $expected): void {
    expect(scrubber()->scrubUrl("https://app.test/#/reset?{$query}"))->toBe("https://app.test/#/reset?{$expected}")
        ->and(scrubber()->scrubDeep(['to' => "/reset?{$query}"]))->toBe(['to' => "/reset?{$expected}"]);
})->with([
    'a bare parameter behind it' => ['token=S3cr3t&debug', 'token=[REDACTED]&debug'],
    'a bare parameter before it' => ['debug&token=S3cr3t', 'debug&token=[REDACTED]'],
    'a trailing separator' => ['token=S3cr3t&', 'token=[REDACTED]&'],
    'an empty part' => ['a=1&&token=S3cr3t', 'a=1&&token=[REDACTED]'],
    'a question mark in a value' => ['next=/x?y&token=S3cr3t', 'next=/x?y&token=[REDACTED]'],
]);

test('a hash route and a relative url with an array parameter are scrubbed', function (): void {
    expect(scrubber()->scrubUrl('https://app.test/#/x?filter[a]=1&user[password]=S3cr3t'))
        ->toBe('https://app.test/#/x?filter[a]=1&user[password]=[REDACTED]')
        ->and(scrubber()->scrubDeep(['to' => '/x?user[password]=S3cr3t&a=1']))->toBe(['to' => '/x?user[password]=[REDACTED]&a=1']);
});

test('scrubUrl returns a hash route whose question mark starts no query byte-for-byte', function (string $url): void {
    expect(scrubber()->scrubUrl($url))->toBe($url);
})->with([
    'a query without a secret' => ['https://app.test/#/orders?page=2&sort=%2Dname'],
    'prose' => ['https://app.test/#what is my token? it=token abc'],
    'nothing after it' => ['https://app.test/#/reset?'],
    'a word after it' => ['https://app.test/#/faq?token'],
]);

test('scrubDeep redacts a declared sensitive value inside an SPA hash route', function (): void {
    // `/app#/reset/abc123` puts the token in a path-shaped fragment; segment
    // matching is exact, so this is safe on any fragment.
    expect(scrubber()->scrubDeep(['url' => '/app#/reset/abc123'], ['abc123']))
        ->toBe(['url' => '/app#/reset/[REDACTED]']);
});

test('scrubUrlPath redacts a sensitive segment in a path-shaped fragment', function (): void {
    expect(scrubber()->scrubUrlPath('https://app.test/app#/reset/abc123', ['abc123']))
        ->toBe('https://app.test/app#/reset/[REDACTED]')
        ->and(scrubber()->scrubUrlPath('/app#/reset/abc123', ['abc123']))
        ->toBe('/app#/reset/[REDACTED]')
        // A query between the path and the hash route must not move the window.
        ->and(scrubber()->scrubUrlPath('https://app.test/app?page=2#/reset/abc123', ['abc123']))
        ->toBe('https://app.test/app?page=2#/reset/[REDACTED]');
});

test('scrubUrlPath redacts a declared segment right before the query of a hash route', function (): void {
    expect(scrubber()->scrubUrlPath('https://app.test/#/reset/abc123?email=a%40b.test', ['abc123']))
        ->toBe('https://app.test/#/reset/[REDACTED]?email=a%40b.test')
        ->and(scrubber()->scrubDeep(['to' => 'https://app.test/#/reset/abc123?a=1'], ['abc123']))
        ->toBe(['to' => 'https://app.test/#/reset/[REDACTED]?a=1']);
});

test('scrubUrlPath leaves a fragment without a sensitive segment byte-for-byte', function (): void {
    expect(scrubber()->scrubUrlPath('/docs#section-2', ['abc123']))->toBe('/docs#section-2');
});

test('scrubUrlPath redacts the path even when the query or fragment carries an absolute url', function (string $url, string $expected): void {
    // An unencoded `https://` in the query is not the URL's own scheme: taken
    // for it, the path window moves into the query and the live token is sent
    // untouched.
    expect(scrubber()->scrubUrlPath($url, ['TOKEN']))->toBe($expected)
        ->and(scrubber()->scrubDeep(['url' => $url], ['TOKEN']))->toBe(['url' => $expected]);
})->with([
    'no query' => ['/reset-password/TOKEN', '/reset-password/[REDACTED]'],
    'relative next' => ['/reset-password/TOKEN?next=/account', '/reset-password/[REDACTED]?next=/account'],
    'absolute next' => [
        '/reset-password/TOKEN?next=https://app.test/dashboard',
        '/reset-password/[REDACTED]?next=https://app.test/dashboard',
    ],
    'absolute return in the fragment' => [
        '/reset-password/TOKEN#ret=https://app.test/x',
        '/reset-password/[REDACTED]#ret=https://app.test/x',
    ],
    'absolute url with an absolute next' => [
        'https://app.test/reset-password/TOKEN?next=https://other/x',
        'https://app.test/reset-password/[REDACTED]?next=https://other/x',
    ],
    'protocol-relative' => ['//app.test/reset-password/TOKEN', '//app.test/reset-password/[REDACTED]'],
]);

test('scrubDeep leaves free-form values that merely contain a question mark untouched', function (string $value): void {
    // scrubUrl rewrites everything from the first `?` to the end, so admitting
    // a non-URL here would silently truncate it.
    expect(scrubber()->scrubDeep(['v' => $value]))->toBe(['v' => $value]);
})->with([
    'json payload' => ['{"callback":"/webhooks/return?token=abc","order_id":991,"amount":42.5}'],
    'ternary' => ['isset($token)?$token:null'],
    'regex' => ['/^(a|b)?token$/'],
    'prose' => ['Did the token=abc request fail?'],
    'markdown link' => ['[reset](/reset?token=abc)'],
    'windows path' => ['C:\Users\token'],
    'bare word' => ['token'],
]);

test('scrubString redacts the password of a url and keeps its user name and host', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected);
})->with([
    'in a message' => ['connect failed to pgsql://app:Pw0rd@db/app', 'connect failed to pgsql://app:[REDACTED]@db/app'],
    'no user name' => ['redis://:pw@cache:6379', 'redis://:[REDACTED]@cache:6379'],
    'an unencoded @ in the password' => ['mysql://root:p@ss@db:3306/app', 'mysql://root:[REDACTED]@db:3306/app'],
    'a colon in the password' => ['amqp://guest:a:b@mq', 'amqp://guest:[REDACTED]@mq'],
    'json with escaped slashes' => ['{"url":"pgsql:\/\/app:pw@db\/app"}', '{"url":"pgsql:\/\/app:[REDACTED]@db\/app"}'],
    'quoted in a trace' => ["#0 /app/Db.php(9): connect('pgsql://app:pw@db')", "#0 /app/Db.php(9): connect('pgsql://app:[REDACTED]@db')"],
    'two urls' => ['a://u:x@h b://v:y@i', 'a://u:[REDACTED]@h b://v:[REDACTED]@i'],
]);

test('scrubSource redacts the password of a url and keeps its user name and host', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'an unknown variable' => ["\$dsn = 'pgsql://app:Pw0rd@db/app';", "\$dsn = 'pgsql://app:[REDACTED]@db/app';"],
    'an array element' => ["'url' => 'redis://:pw@cache:6379',", "'url' => 'redis://:[REDACTED]@cache:6379',"],
    'a double-quoted literal' => ['$client = new Client("https://deploy:hunter2@git.example.com/repo.git");', '$client = new Client("https://deploy:[REDACTED]@git.example.com/repo.git");'],
]);

test('it leaves a url without a password readable', function (string $value): void {
    expect(scrubber()->scrubString($value))->toBe($value)
        ->and(scrubSourceLine($value))->toBe($value);
})->with([
    'a user name only' => ['https://user@example.com/x'],
    'a port and an @ in the path' => ['https://example.com:8443/users/@rutger'],
    'an @ in the query' => ['https://example.com:8443?email=a@b.test'],
    'an ipv6 host' => ['http://[::1]:8080/health'],
    'an empty password' => ['pgsql://app:@db/app'],
    'a pdo dsn' => ['mysql:host=db;dbname=app'],
    'an email address' => ['mail rutger@example.com: sent'],
]);

/*
 * Tokens of a real length. Each is joined from two parts, because the push
 * check refuses a commit that holds some of these shapes written whole.
 */
const LONG_STRIPE_KEY = 'sk_'.'live_51HabcDEF0123456789abcdefgh';

const LONG_GITHUB_TOKEN = 'gh'.'p_1234567890abcdefABCDEF1234567890abcd';

const LONG_SLACK_TOKEN = 'xox'.'b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx';

const LONG_AWS_KEY_ID = 'AK'.'IAIOSFODNN7EXAMPLE';

const LONG_JWT = 'eyJhbGciOiJIUzI1NiJ9'.'.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';

const LONG_GITHUB_APP_TOKEN = 'gh'.'s_1234567890abcdefABCDEF1234567890abcd';

/**
 * A GitHub App installation token in the format issued since 2026: the id
 * of the app and a JWT after the prefix.
 */
const LONG_GITHUB_APP_JWT_TOKEN = 'gh'.'s_123456_'.LONG_JWT;

const LONG_STRIPE_WEBHOOK_SECRET = 'whs'.'ec_AbCdEf0123456789AbCdEf0123456789';

const LONG_STRIPE_ORGANIZATION_KEY = 'sk_'.'org_live_51HabcDEF0123456789abcdefgh';

const LONG_SLACK_REFRESH_TOKEN = 'xox'.'e-1-My0xLTEyMzQ1Njc4OTAxMi0xMjM0NTY3ODkwMTIzLWFiY2RlZg';

const LONG_SLACK_ROTATED_TOKEN = 'xox'.'e.xoxp-1-Mi0yLTEyMzQ1Njc4OTAxMi0xMjM0NTY3ODkwMTIzLWFiY2RlZg';

const LONG_SLACK_APP_TOKEN = 'xap'.'p-1-A0123456789-1234567890123-0123456789abcdef0123456789abcdef';

/**
 * A GitLab personal access token in the routable format, without the
 * version and checksum it ends in.
 */
const ROUTABLE_GITLAB_TOKEN = 'glp'.'at-YzowCm86MQp1OjFSDdqkLmVS337oi4qlKHnlEA';

test('scrubString redacts a token whose prefix says what it is', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected)
        ->and(scrubber()->scrubDeep(['v' => $value]))->toBe(['v' => $expected]);
})->with([
    'stripe secret key' => ['charge failed with sk_live_abc123', 'charge failed with [REDACTED]'],
    'stripe restricted key' => ['key rk_live_51HabcDEF0123456789', 'key [REDACTED]'],
    'aws access key id' => ['using AKIAIOSFODNN7EXAMPLE for s3', 'using [REDACTED] for s3'],
    'aws temporary access key id' => ['ASIAY34FZKBOKMUTVV7A expired', '[REDACTED] expired'],
    'github classic token' => ['git push with ghp_1234567890abcdefABCDEF1234567890abcd', 'git push with [REDACTED]'],
    'github oauth token' => ['gho_1234567890abcdefABCDEF1234567890abcd', '[REDACTED]'],
    'github fine-grained token' => ['github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUV', '[REDACTED]'],
    'slack bot token' => ['slack said no to xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx.', 'slack said no to [REDACTED].'],
    'slack user token' => ['xoxp-123456789012-abcdef', '[REDACTED]'],
    'gitlab token' => ['glpat-AbCdEf0123456789_-xyz rejected', '[REDACTED] rejected'],
    'jwt' => [
        'Unauthenticated: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
        'Unauthenticated: Bearer [REDACTED]',
    ],
    'unsigned jwt' => ['token eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0. was refused', 'token [REDACTED] was refused'],
    'quoted in json' => ['{"key":"sk_live_abc123","ok":false}', '{"key":"[REDACTED]","ok":false}'],
    'a github app installation token' => ['clone failed with '.LONG_GITHUB_APP_TOKEN, 'clone failed with [REDACTED]'],
    'a github app user token' => ['gh'.'u_1234567890abcdefABCDEF1234567890abcd expired', '[REDACTED] expired'],
    'a github app refresh token' => [
        'gh'.'r_1234567890abcdefABCDEF1234567890abcd1234567890abcdefABCDEF1234567890abcd was refused',
        '[REDACTED] was refused',
    ],
    'a github app installation token with a jwt' => ['clone failed with '.LONG_GITHUB_APP_JWT_TOKEN.' today', 'clone failed with [REDACTED] today'],
    'a github app installation token with a jwt before a full stop' => ['refused '.LONG_GITHUB_APP_JWT_TOKEN.'.', 'refused [REDACTED].'],
    'a stripe webhook signing secret' => ['no signature matched '.LONG_STRIPE_WEBHOOK_SECRET, 'no signature matched [REDACTED]'],
    'a stripe organization key' => ['charge failed with '.LONG_STRIPE_ORGANIZATION_KEY, 'charge failed with [REDACTED]'],
    'a stripe organization key without a mode' => ['charge failed with sk_'.'org_51HabcDEF0123456789abcdefgh', 'charge failed with [REDACTED]'],
    'a slack refresh token' => ['slack said no to '.LONG_SLACK_REFRESH_TOKEN.'.', 'slack said no to [REDACTED].'],
    'a rotated slack user token' => ['slack said no to '.LONG_SLACK_ROTATED_TOKEN.'.', 'slack said no to [REDACTED].'],
    'a rotated slack bot token' => ['xox'.'e.xoxb-1-MS0xLTEyMzQ1Njc4OTAxMi0xMjM0NTY3ODkwMTIz expired', '[REDACTED] expired'],
    'a slack app-level token' => ['socket closed for '.LONG_SLACK_APP_TOKEN, 'socket closed for [REDACTED]'],
    'a rotated slack app-level token' => ['socket closed for xoxe.'.LONG_SLACK_APP_TOKEN, 'socket closed for [REDACTED]'],
    'a slack app-level token without a version' => ['socket closed for xap'.'p-A0123456789-1234567890123-0123456789abcdef', 'socket closed for [REDACTED]'],
]);

test('scrubSource redacts a token whose prefix says what it is', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'an unknown variable' => ["\$stripe = 'sk_live_abc123';", "\$stripe = '[REDACTED]';"],
    'a positional argument' => ["\$s3 = new S3Client('AKIAIOSFODNN7EXAMPLE', \$region);", "\$s3 = new S3Client('[REDACTED]', \$region);"],
    'an array element' => ["'slack' => 'xoxb-123456789012-1234567890123-AbCdEfGh',", "'slack' => '[REDACTED]',"],
]);

test('it leaves a look-alike of a prefixed token readable', function (string $value): void {
    expect(scrubber()->scrubString($value))->toBe($value)
        ->and(scrubSourceLine($value))->toBe($value);
})->with([
    'a variable named like a key' => ['$sk_live_mode = true;'],
    'an identifier that goes on with an underscore' => ['const sk_live_key_id = 1;'],
    'a stripe publishable key' => ['pk_live_abc123'],
    'a stripe test key' => ['sk_test_abc123'],
    'an aws key id one character too long' => ['AKIAIOSFODNN7EXAMPLEX'],
    'a lower-case aws prefix' => ['akiaiosfodnn7example'],
    'a short github prefix' => ['ghp_short'],
    'a word that only holds a prefix' => ['risk_live_update'],
    'a flag named after a key' => ['is_sk_live_enabled'],
    'a short body glued to a word' => ['launch-sk_live_abc123'],
    'a short slack body glued to a word' => ['my-xoxb-12345-short'],
    'an aws key id glued to a letter' => ['XAKIAIOSFODNN7EXAMPLE'],
    'an aws key id glued to a digit' => ['9AKIAIOSFODNN7EXAMPLE'],
    'a variable named after a fine-grained token' => ['$github_pat_rotation_schedule_days'],
    'a slack prefix alone' => ['xoxb-'],
    'base64 json without a second part' => ['eyJhbGciOiJIUzI1NiJ9'],
    'a short github app prefix' => ['ghs_short'],
    'a variable named after an installation' => ['$ghs_installation_lifetime_seconds'],
    'the newer installation shape with a short body' => ['ghs_123456_short'],
    'an identifier that starts like a webhook secret' => ['whsec_endpoint'],
    'a stripe organization test key' => ['sk_'.'org_test_51HabcDEF0123456789abcdefgh'],
    'an identifier that starts like an organization key' => ['sk_org_id'],
    'an identifier that starts like a slack app-level token' => ['xapp-settings-panel-component'],
    'a slug that ends like a slack app-level prefix' => ['linuxapp-1-westeurope-production-blue'],
    'a short slack app-level body' => ['xapp-1-A0123456789-short'],
    'the lead of a rotated slack token alone' => ['xoxe.'],
    'a host that starts like a rotated slack token' => ['xoxe.example.com'],
    'a short gitlab deploy prefix' => ['gldt-short'],
]);

test('scrubString redacts a prefixed token written with percent-encoding or after an encoded character', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected)
        ->and(scrubber()->scrubDeep(['v' => $value]))->toBe(['v' => $expected]);
})->with([
    'an encoded underscore in a path' => ['/keys/sk%5Flive%5F51HabcDEF0123456789', '/keys/[REDACTED]'],
    'a lower-case escape in a query' => ['https://app.test/x?ref=rk%5flive%5f51HabcDEF0123456789&page=2', 'https://app.test/x?ref=[REDACTED]&page=2'],
    'an encoded dash' => ['/hooks/xoxb%2D123456789012%2D1234567890123/ok', '/hooks/[REDACTED]/ok'],
    'an encoded underscore in a token body' => ['github%5Fpat%5F11ABCDEFG0123456789%5Fabcdefghijklmnop', '[REDACTED]'],
    'a jwt with encoded dots' => ['/verify/eyJhbGciOiJIUzI1NiJ9%2EeyJzdWIiOiIxMjM0In0%2Edozjg%2DNryP4J3jVmNHl0w5N', '/verify/[REDACTED]'],
    'after an encoded slash in a url inside a url' => [
        'https://app.test/login?next=https%3A%2F%2Fapp.test%2Fkeys%2Fsk_live_abc123',
        'https://app.test/login?next=https%3A%2F%2Fapp.test%2Fkeys%2F[REDACTED]',
    ],
    'after an encoded space' => ['/search?q=key%20AKIAIOSFODNN7EXAMPLE', '/search?q=key%20[REDACTED]'],
    'a rotated slack token with an encoded dot and dashes' => ['/hooks/xoxe%2Exoxp%2D1%2DMi0yLTEyMzQ1Njc4OTAxMi0x/ok', '/hooks/[REDACTED]/ok'],
    'a webhook secret with an encoded underscore' => ['/keys/whsec%5FAbCdEf0123456789AbCdEf0123456789', '/keys/[REDACTED]'],
    'an organization key with encoded underscores' => ['/keys/sk%5Forg%5Flive%5F51HabcDEF0123456789abcdefgh', '/keys/[REDACTED]'],
    'a github installation jwt with encoded separators' => [
        '/x/ghs%5F123456%5FeyJhbGciOiJIUzI1NiJ9%2EeyJzdWIiOiIxMjM0In0%2Edozjg%2DNryP4J3jVmNHl0w5N/y',
        '/x/[REDACTED]/y',
    ],
]);

test('it leaves a look-alike of an encoded prefixed token readable', function (string $value): void {
    expect(scrubber()->scrubString($value))->toBe($value);
})->with([
    'an identifier that goes on after an encoded underscore' => ['/flags/sk%5Flive%5Fmode'],
    'a short body after an encoded dash' => ['/x/launch%2Dsk_live_abc123'],
]);

/**
 * Every token whose body is its own evidence, 20 characters or more, glued to
 * each kind of text that can stand right before it.
 *
 * @return array<string, array{0: string, 1: string}>
 */
function longTokensGluedToTheTextBefore(): array
{
    $tokens = [
        'a stripe secret key' => LONG_STRIPE_KEY,
        'a stripe restricted key' => 'rk_'.'live_51HabcDEF0123456789abcdefgh',
        'a github classic token' => LONG_GITHUB_TOKEN,
        'a github oauth token' => 'gh'.'o_1234567890abcdefABCDEF1234567890abcd',
        'a github fine-grained token' => 'github_'.'pat_11ABCDEFG0123456789ABC_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUV',
        'a slack bot token' => LONG_SLACK_TOKEN,
        'a gitlab token' => 'glp'.'at-AbCdEf0123456789_-xyz',
        'a github app token' => LONG_GITHUB_APP_TOKEN,
        'a github app token with a jwt' => LONG_GITHUB_APP_JWT_TOKEN,
        'a stripe webhook secret' => LONG_STRIPE_WEBHOOK_SECRET,
        'a stripe organization key' => LONG_STRIPE_ORGANIZATION_KEY,
        'a slack refresh token' => LONG_SLACK_REFRESH_TOKEN,
        'a rotated slack token' => LONG_SLACK_ROTATED_TOKEN,
        'a slack app-level token' => LONG_SLACK_APP_TOKEN,
        'a gitlab deploy token' => 'gld'.'t-AbCdEf0123456789_-xyz',
        'a routable gitlab token' => ROUTABLE_GITLAB_TOKEN.'.01.121e8269o',
    ];

    $before = [
        'a hyphen' => 'acme-',
        'an underscore' => 'acme_',
        'a dot' => 'acme.',
        'an encoded hyphen' => 'acme%2D',
        'an encoded underscore' => 'acme%5F',
        'an encoded dot' => 'acme%2E',
        'a letter' => 'key',
        'a digit' => 'v2',
        'a dollar sign' => '$',
        'the escaped newline of a json string' => 'keys:\n',
        'the escaped tab of a json string' => 'keys:\t',
        'a curly quote' => '“',
    ];

    $cases = [];

    foreach ($tokens as $tokenLabel => $token) {
        foreach ($before as $beforeLabel => $glue) {
            $cases["{$tokenLabel} after {$beforeLabel}"] = [$glue.$token, $glue.'[REDACTED]'];
        }
    }

    return $cases;
}

test('a token of a real length is redacted whatever stands right before it', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected)
        ->and(scrubber()->scrubDeep(['v' => $value]))->toBe(['v' => $expected])
        ->and(scrubSourceLine("\$note = '{$value}';"))->toBe("\$note = '{$expected}';");
})->with(longTokensGluedToTheTextBefore());

test('a token of a real length is redacted whatever stands right after it', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected)
        ->and(scrubber()->scrubDeep(['v' => $value]))->toBe(['v' => $expected]);
})->with([
    'a stripe key before an underscore' => ['x '.LONG_STRIPE_KEY.'_backup', 'x [REDACTED]_backup'],
    'a stripe key before a dollar sign' => ['x '.LONG_STRIPE_KEY.'$', 'x [REDACTED]$'],
    'a github token before an underscore' => ['x '.LONG_GITHUB_TOKEN.'_old', 'x [REDACTED]_old'],
    'a slack token before an underscore' => ['x '.LONG_SLACK_TOKEN.'_old', 'x [REDACTED]_old'],
    'an aws key id before an underscore' => ['x '.LONG_AWS_KEY_ID.'_old', 'x [REDACTED]_old'],
    'an aws key id before a dollar sign' => ['x '.LONG_AWS_KEY_ID.'$', 'x [REDACTED]$'],
    'a jwt before a dollar sign' => ['x '.LONG_JWT.'$', 'x [REDACTED]$'],
    'glued on both sides' => ['acme-'.LONG_STRIPE_KEY.'_backup', 'acme-[REDACTED]_backup'],
    'a github app token before an underscore' => ['x '.LONG_GITHUB_APP_TOKEN.'_old', 'x [REDACTED]_old'],
    'a github app token with a jwt before a dollar sign' => ['x '.LONG_GITHUB_APP_JWT_TOKEN.'$', 'x [REDACTED]$'],
    'a stripe webhook secret before an underscore' => ['x '.LONG_STRIPE_WEBHOOK_SECRET.'_old', 'x [REDACTED]_old'],
    'a stripe organization key before an underscore' => ['x '.LONG_STRIPE_ORGANIZATION_KEY.'_old', 'x [REDACTED]_old'],
    'a slack refresh token before an underscore' => ['x '.LONG_SLACK_REFRESH_TOKEN.'_old', 'x [REDACTED]_old'],
    'a slack app-level token before an underscore' => ['x '.LONG_SLACK_APP_TOKEN.'_old', 'x [REDACTED]_old'],
]);

test('scrubString redacts a gitlab token of every prefix gitlab issues', function (string $prefix): void {
    // Joined here, because the push check refuses a commit that holds some of
    // these shapes written whole.
    $token = $prefix.'AbCdEf0123456789_-xy';

    expect(scrubber()->scrubString("gitlab said no to {$token}."))->toBe('gitlab said no to [REDACTED].')
        ->and(scrubber()->scrubString("runner_{$token} was refused"))->toBe('runner_[REDACTED] was refused');
})->with([
    'glpat-', 'gloas-', 'gldt-', 'glrt-', 'glrtr-', 'glcbt-', 'glptt-', 'glft-', 'glimt-', 'glagent-', 'glwt-', 'glsoat-', 'glffct-',
]);

test('scrubString redacts the checksum a routable gitlab token ends in, and nothing else that follows a dot', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected)
        ->and(scrubber()->scrubDeep(['v' => $value]))->toBe(['v' => $expected]);
})->with([
    'a version and a checksum' => [ROUTABLE_GITLAB_TOKEN.'.01.121e8269o was refused', '[REDACTED] was refused'],
    'a checksum alone' => [ROUTABLE_GITLAB_TOKEN.'.121e8269o was refused', '[REDACTED] was refused'],
    'a checksum before a full stop' => ['refused '.ROUTABLE_GITLAB_TOKEN.'.01.121e8269o.', 'refused [REDACTED].'],
    'encoded dots' => ['/t/'.ROUTABLE_GITLAB_TOKEN.'%2E01%2E121e8269o/x', '/t/[REDACTED]/x'],
    'a runner token' => ['glr'.'t-t3_AbCdEf0123456789_-xy.01.121e8269o expired', '[REDACTED] expired'],
    'a file extension stays' => ['could not read '.ROUTABLE_GITLAB_TOKEN.'.json', 'could not read [REDACTED].json'],
    'a full stop stays' => ['refused '.ROUTABLE_GITLAB_TOKEN.'.', 'refused [REDACTED].'],
    'a word one character longer than a checksum stays' => [ROUTABLE_GITLAB_TOKEN.'.121e8269ox', '[REDACTED].121e8269ox'],
    'a version with no checksum stays' => [ROUTABLE_GITLAB_TOKEN.'.01.short', '[REDACTED].01.short'],
]);

test('a token glued into a url, a campaign value or a file name is redacted', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected)
        ->and(scrubber()->scrubDeep(['v' => $value]))->toBe(['v' => $expected]);
})->with([
    'a path segment' => ['https://app.test/callback/acme-'.LONG_STRIPE_KEY, 'https://app.test/callback/acme-[REDACTED]'],
    'a path segment that goes on' => ['/callback/acme_'.LONG_STRIPE_KEY.'/done', '/callback/acme_[REDACTED]/done'],
    'a campaign value' => ['https://app.test/?utm_campaign=launch_'.LONG_STRIPE_KEY.'&page=2', 'https://app.test/?utm_campaign=launch_[REDACTED]&page=2'],
    'a file name in a message' => ['could not read export-'.LONG_STRIPE_KEY.'.csv', 'could not read export-[REDACTED].csv'],
    'a file name at the start of the string' => [LONG_STRIPE_KEY.'_backup.json was not found', '[REDACTED]_backup.json was not found'],
    'the end of the string' => ['restored from backup-'.LONG_GITHUB_TOKEN, 'restored from backup-[REDACTED]'],
    'the whole string' => [LONG_STRIPE_KEY, '[REDACTED]'],
]);

test('an aws key id and a jwt are redacted after a separator or an escape', function (string $glue): void {
    foreach ([LONG_AWS_KEY_ID, LONG_JWT] as $token) {
        expect(scrubber()->scrubString($glue.$token.' was refused'))->toBe($glue.'[REDACTED] was refused')
            ->and(scrubber()->scrubDeep(['v' => $glue.$token]))->toBe(['v' => $glue.'[REDACTED]']);
    }
})->with([
    'a hyphen' => ['acme-'],
    'an underscore' => ['acme_'],
    'a dot' => ['acme.'],
    'an encoded hyphen' => ['acme%2D'],
    'an encoded underscore' => ['acme%5F'],
    'an encoded dot' => ['acme%2E'],
    'the escaped newline of a json string' => ['keys:\n'],
    'the escaped tab of a json string' => ['keys:\t'],
    'the escaped character of a json string' => ['\u201c'],
]);

/**
 * A Telegram bot token as BotFather issues them, with made-up digits and
 * letters: the bot id, a colon and 35 characters that start with an A.
 */
const TELEGRAM_BOT_TOKEN = '123456789:AAF4k3T0kenF4k3T0kenF4k3T0ken_F4k-3';

test('scrubString redacts the bot token of a telegram api url and keeps the rest of the url', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected);
})->with([
    'a guzzle client error' => [
        'Client error: `POST https://api.telegram.org/bot'.TELEGRAM_BOT_TOKEN.'/sendMessage` resulted in a `401 Unauthorized` response',
        'Client error: `POST https://api.telegram.org/bot[REDACTED]/sendMessage` resulted in a `401 Unauthorized` response',
    ],
    'a curl error' => [
        'cURL error 28: Operation timed out (see https://curl.se/libcurl/c/libcurl-errors.html) for https://api.telegram.org/bot'.TELEGRAM_BOT_TOKEN.'/sendMessage',
        'cURL error 28: Operation timed out (see https://curl.se/libcurl/c/libcurl-errors.html) for https://api.telegram.org/bot[REDACTED]/sendMessage',
    ],
    'a file download' => [
        'https://api.telegram.org/file/bot'.TELEGRAM_BOT_TOKEN.'/documents/file_1.pdf',
        'https://api.telegram.org/file/bot[REDACTED]/documents/file_1.pdf',
    ],
    'the url ends at the token' => ['GET https://api.telegram.org/bot'.TELEGRAM_BOT_TOKEN, 'GET https://api.telegram.org/bot[REDACTED]'],
    'json with escaped slashes' => [
        '{"url":"https:\/\/api.telegram.org\/bot'.TELEGRAM_BOT_TOKEN.'\/getMe"}',
        '{"url":"https:\/\/api.telegram.org\/bot[REDACTED]\/getMe"}',
    ],
    'an upper-case host' => ['https://API.TELEGRAM.ORG/bot'.TELEGRAM_BOT_TOKEN.'/getMe', 'https://API.TELEGRAM.ORG/bot[REDACTED]/getMe'],
    'an encoded colon' => ['https://api.telegram.org/bot123456789%3AAAF4k3T0kenF4k3T0kenF4k3T0ken_F4k-3/getMe', 'https://api.telegram.org/bot[REDACTED]/getMe'],
    'a token cut short on the api host' => ['https://api.telegram.org/bot123456789:AAF4k3T0ken/getMe', 'https://api.telegram.org/bot[REDACTED]/getMe'],
    'a token pasted with its quotes on the api host' => ['https://api.telegram.org/bot%22'.TELEGRAM_BOT_TOKEN.'%22/getMe', 'https://api.telegram.org/bot[REDACTED]/getMe'],
    'a self-hosted bot api server' => ['http://localhost:8081/bot'.TELEGRAM_BOT_TOKEN.'/getUpdates', 'http://localhost:8081/bot[REDACTED]/getUpdates'],
    'a self-hosted server in json' => ['{"url":"http:\/\/bot-api.internal\/bot'.TELEGRAM_BOT_TOKEN.'\/getMe"}', '{"url":"http:\/\/bot-api.internal\/bot[REDACTED]\/getMe"}'],
    'two urls' => [
        'https://api.telegram.org/bot'.TELEGRAM_BOT_TOKEN.'/getMe then https://api.telegram.org/bot'.TELEGRAM_BOT_TOKEN.'/close',
        'https://api.telegram.org/bot[REDACTED]/getMe then https://api.telegram.org/bot[REDACTED]/close',
    ],
]);

test('scrubString redacts a telegram bot token that stands on its own', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected);
})->with([
    'in prose' => ['the bot '.TELEGRAM_BOT_TOKEN.' was refused', 'the bot [REDACTED] was refused'],
    'quoted in json under a key that says nothing' => ['{"bot":"'.TELEGRAM_BOT_TOKEN.'","ok":false}', '{"bot":"[REDACTED]","ok":false}'],
    'an argument in a trace' => ["#0 /app/Bot.php(9): Bot->connect('".TELEGRAM_BOT_TOKEN."')", "#0 /app/Bot.php(9): Bot->connect('[REDACTED]')"],
    'at the end of a sentence' => ['Unauthorized: '.TELEGRAM_BOT_TOKEN.'.', 'Unauthorized: [REDACTED].'],
    'an encoded colon' => ['/setup?bot=123456789%3AAAF4k3T0kenF4k3T0kenF4k3T0ken_F4k-3&step=2', '/setup?bot=[REDACTED]&step=2'],
]);

test('scrubSource redacts a telegram bot token', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'a positional argument' => ["\$bot = new Api('".TELEGRAM_BOT_TOKEN."');", "\$bot = new Api('[REDACTED]');"],
    'a url under a key that says nothing' => [
        "'endpoint' => 'https://api.telegram.org/bot".TELEGRAM_BOT_TOKEN."/sendMessage',",
        "'endpoint' => 'https://api.telegram.org/bot[REDACTED]/sendMessage',",
    ],
]);

test('scrubDeep redacts a telegram bot token in a value under a key that says nothing', function (): void {
    $result = scrubber()->scrubDeep([
        'endpoint' => 'https://api.telegram.org/bot'.TELEGRAM_BOT_TOKEN.'/sendMessage?chat_id=42',
        'nested' => ['bots' => [TELEGRAM_BOT_TOKEN, 'plain']],
    ]);

    expect($result)->toBe([
        'endpoint' => 'https://api.telegram.org/bot[REDACTED]/sendMessage?chat_id=42',
        'nested' => ['bots' => ['[REDACTED]', 'plain']],
    ]);
});

test('scrubString redacts a telegram bot token glued to the text before it', function (string $glue): void {
    expect(scrubber()->scrubString($glue.TELEGRAM_BOT_TOKEN.' was refused'))->toBe($glue.'[REDACTED] was refused')
        ->and(scrubber()->scrubDeep(['v' => $glue.TELEGRAM_BOT_TOKEN]))->toBe(['v' => $glue.'[REDACTED]']);
})->with([
    'a hyphen' => ['alerts-'],
    'an underscore' => ['alerts_'],
    'a dot' => ['alerts.'],
]);

test('it leaves a look-alike of a telegram bot token readable', function (string $value): void {
    expect(scrubber()->scrubString($value))->toBe($value)
        ->and(scrubSourceLine($value))->toBe($value);
})->with([
    'a cache key of an id and a hash' => ['lock user:12345678:9f86d081884c7d659a2feaa0c55ad015a3b held'],
    'a cache key whose hash starts with an A' => ['lock user:12345678:A9f86d081884c7d659a2feaa0c55ad015a3bf4f1b held'],
    'a number and a colon in prose' => ['order 123456789: shipped'],
    'a clock time' => ['at 12:34:56 AAF4k3T0kenF4k3T0kenF4k3T0ken_F4k-3'],
    'a bot id too short' => ['1234:AAF4k3T0kenF4k3T0kenF4k3T0ken_F4k-3'],
    'a number inside a word' => ['build123456789:AAF4k3T0kenF4k3T0kenF4k3T0ken_F4k-3'],
    'a path that starts with bot' => ['GET /bots/123456789/status'],
    'a bot path with a short second part' => ['GET /bot123456789:latest/status'],
    'the telegram docs' => ['see https://core.telegram.org/bots/api#sendmessage'],
    'the api host alone' => ['could not resolve api.telegram.org'],
]);

/*
 * The Slack URLs below are joined from two parts, because the push check
 * refuses a commit that holds some of these shapes written whole.
 */
test('scrubString redacts the secret part of a webhook url and keeps what says whose it is', function (string $value, string $expected): void {
    expect(scrubber()->scrubString($value))->toBe($expected)
        ->and(scrubber()->scrubDeep(['v' => $value]))->toBe(['v' => $expected]);
})->with([
    'a slack webhook in a guzzle client error' => [
        'Client error: `POST https://hooks.slack.com/services/'.'T00000000/B00000000/F4k3F4k3F4k3F4k3F4k3F4k3` resulted in a `404 Not Found` response',
        'Client error: `POST https://hooks.slack.com/services/[REDACTED]` resulted in a `404 Not Found` response',
    ],
    'a slack workflow webhook' => [
        'https://hooks.slack.com/workflows/'.'T00000000/A00000000/123456789012345678/F4k3F4k3F4k3F4k3F4k3F4k3 timed out',
        'https://hooks.slack.com/workflows/[REDACTED] timed out',
    ],
    'a slack trigger' => ['https://hooks.slack.com/triggers/'.'T00000000/1234567890123/f4k3f4k3f4k3f4k3', 'https://hooks.slack.com/triggers/[REDACTED]'],
    'a slack webhook in json' => [
        '{"url":"https:\/\/hooks.slack.com\/services\/'.'T00000000\/B00000000\/F4k3F4k3F4k3","ok":false}',
        '{"url":"https:\/\/hooks.slack.com\/services\/[REDACTED]","ok":false}',
    ],
    'an upper-case slack host' => ['https://HOOKS.SLACK.COM/services/'.'T00000000/B00000000/F4k3F4k3', 'https://HOOKS.SLACK.COM/services/[REDACTED]'],
    'a discord webhook' => [
        'cURL error 28: Operation timed out for https://discord.com/api/webhooks/123456789012345678/F4k3-F4k3_F4k3F4k3F4k3F4k3F4k3F4k3',
        'cURL error 28: Operation timed out for https://discord.com/api/webhooks/123456789012345678/[REDACTED]',
    ],
    'a discord webhook with an api version and a query' => [
        'https://discord.com/api/v10/webhooks/123456789012345678/F4k3F4k3F4k3F4k3?wait=true',
        'https://discord.com/api/v10/webhooks/123456789012345678/[REDACTED]?wait=true',
    ],
    'a discord webhook to slack format' => [
        'https://discordapp.com/api/webhooks/123456789012345678/F4k3F4k3F4k3F4k3/slack',
        'https://discordapp.com/api/webhooks/123456789012345678/[REDACTED]/slack',
    ],
    'a discord webhook in json' => [
        '{"url":"https:\/\/discord.com\/api\/webhooks\/123456789012345678\/F4k3F4k3F4k3F4k3"}',
        '{"url":"https:\/\/discord.com\/api\/webhooks\/123456789012345678\/[REDACTED]"}',
    ],
]);

test('scrubSource redacts the secret part of a webhook url', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'a slack webhook under a key that says nothing' => [
        "'slack' => 'https://hooks.slack.com/services/"."T00000000/B00000000/F4k3F4k3F4k3',",
        "'slack' => 'https://hooks.slack.com/services/[REDACTED]',",
    ],
    'a discord webhook as a positional argument' => [
        "Http::post('https://discord.com/api/webhooks/123456789012345678/F4k3F4k3F4k3F4k3', \$payload);",
        "Http::post('https://discord.com/api/webhooks/123456789012345678/[REDACTED]', \$payload);",
    ],
]);

test('it leaves a url that only looks like a webhook readable', function (string $value): void {
    expect(scrubber()->scrubString($value))->toBe($value)
        ->and(scrubSourceLine($value))->toBe($value);
})->with([
    'the slack host alone' => ['could not resolve hooks.slack.com'],
    'the slack api' => ['POST https://slack.com/api/chat.postMessage failed'],
    'another path on the slack hooks host' => ['https://hooks.slack.com/status'],
    'the discord api without a webhook' => ['GET https://discord.com/api/v10/channels/123456789012345678/messages'],
    'a discord webhook id without a token' => ['https://discord.com/api/webhooks/123456789012345678'],
    'the discord docs' => ['see https://discord.com/developers/docs/resources/webhook'],
]);

test('a private key in a string or in data is redacted whole, markers and body', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected)
        ->and(scrubber()->scrubDeep(['value' => $text]))->toBe(['value' => $expected]);
})->with([
    'with real newlines' => [
        "Could not read -----BEGIN RSA PRIVATE KEY-----\nMIIEow+/IB\nAbC1=\n-----END RSA PRIVATE KEY----- from disk",
        'Could not read [REDACTED] from disk',
    ],
    'with escaped newlines' => [
        '{"key":"-----BEGIN PRIVATE KEY-----\nMIIEow\/IB\nAbC1=\n-----END PRIVATE KEY-----\n","id":1}',
        '{"key":"[REDACTED]\n","id":1}',
    ],
    'cut short' => ["-----BEGIN OPENSSH PRIVATE KEY-----\r\nb3BlbnNz\r\naC1r", '[REDACTED]'],
    'two of them' => [
        "-----BEGIN EC PRIVATE KEY-----\nabc\n-----END EC PRIVATE KEY-----\nand -----BEGIN PRIVATE KEY-----\ndef\n-----END PRIVATE KEY-----.",
        "[REDACTED]\nand [REDACTED].",
    ],
    'encrypted, with headers in it' => [
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,ABC\n\nabc\n-----END RSA PRIVATE KEY-----",
        '[REDACTED]',
    ],
    'a pgp block' => ["-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBF\n-----END PGP PRIVATE KEY BLOCK-----", '[REDACTED]'],
    'beside its certificate' => [
        "-----BEGIN CERTIFICATE-----\nMIIDdz\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
        "-----BEGIN CERTIFICATE-----\nMIIDdz\n-----END CERTIFICATE-----\n[REDACTED]",
    ],
]);

test('scrubString redacts the body of a private key under a sensitive key', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'quoted' => [
        "JWT_PRIVATE_KEY=\"-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nAbC1=\n-----END RSA PRIVATE KEY-----\"\nAPP_NAME=shop",
        "JWT_PRIVATE_KEY=\"[REDACTED]\"\nAPP_NAME=shop",
    ],
    'unquoted' => [
        "private_key: -----BEGIN PRIVATE KEY-----\nMIIEow\nAbC1=\n-----END PRIVATE KEY-----\nname: shop",
        "private_key: [REDACTED]\nname: shop",
    ],
]);

test('it leaves public key material and talk of a private key readable', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubber()->scrubDeep(['value' => $text]))->toBe(['value' => $text]);
})->with([
    'a public key' => ["-----BEGIN PUBLIC KEY-----\nMIIBIjANBg\n-----END PUBLIC KEY-----"],
    'a certificate' => ["-----BEGIN CERTIFICATE-----\nMIIDdz\n-----END CERTIFICATE-----"],
    'a pgp message' => ["-----BEGIN PGP MESSAGE-----\nhQEMA\n-----END PGP MESSAGE-----"],
    'a sentence' => ['The PRIVATE KEY could not be read'],
    'an end marker alone' => ['Expected -----END PRIVATE KEY----- on the last line'],
]);

/** A bcrypt hash as password_hash() writes one, with a `/` and a `.` in it. */
const BCRYPT_HASH = '$2y$12$Q8zTq5rXx/0dYw3c.Vb2LeJk7Nf9aHs4uPmGi6oRt1BvCyDxEz5Wq';

const ARGON2ID_HASH = '$argon2id$v=19$m=65536,t=4,p=1$ZHVtbXlzYWx0MTIzNA$k7Jw+2n/3hR0m1YxQe5sVb8uTz4pLc6dGf9aHiKoWqE';

test('it redacts a password hash wherever it stands', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected)
        ->and(scrubber()->scrubDeep(['value' => $text]))->toBe(['value' => $expected]);
})->with([
    'the values of an insert' => [
        'insert into `users` (`email`, `password`) values (a@b.test, '.BCRYPT_HASH.')',
        'insert into `users` (`email`, `password`) values (a@b.test, [REDACTED])',
    ],
    'argon2id in the values of an insert' => [
        'insert into "users" ("email", "active", "password") values (a@b.test, 1, '.ARGON2ID_HASH.')',
        'insert into "users" ("email", "active", "password") values (a@b.test, 1, [REDACTED])',
    ],
    'the older bcrypt prefixes' => [
        str_replace('$2y', '$2a', BCRYPT_HASH).' '.str_replace('$2y', '$2b', BCRYPT_HASH),
        '[REDACTED] [REDACTED]',
    ],
    'argon2i without a version' => [
        str_replace(['$argon2id', '$v=19'], ['$argon2i', ''], ARGON2ID_HASH),
        '[REDACTED]',
    ],
    'the end of a sentence' => ['Stored '.BCRYPT_HASH.'.', 'Stored [REDACTED].'],
    'json, which escapes the slash' => ['{"old":'.json_encode(BCRYPT_HASH).',"id":1}', '{"old":"[REDACTED]","id":1}'],
    'argon2id in json' => ['{"old":'.json_encode(ARGON2ID_HASH).',"id":1}', '{"old":"[REDACTED]","id":1}'],
]);

test('a password hash under a sensitive key is redacted whole, past the commas inside it', function (string $line, string $expected): void {
    expect(scrubber()->scrubString($line))->toBe($expected)
        ->and(scrubSourceLine($line))->toBe($expected);
})->with([
    'argon2id' => ['// password: '.ARGON2ID_HASH.' for bob', '// password: [REDACTED] for bob'],
    'bcrypt' => ['// password: '.BCRYPT_HASH.' for bob', '// password: [REDACTED] for bob'],
    'argon2id in a query' => ['set `password` = '.ARGON2ID_HASH.' where `id` = 1', 'set `password` = [REDACTED] where `id` = 1'],
    'a literal under another name' => ["\$old = '".BCRYPT_HASH."';", "\$old = '[REDACTED]';"],
]);

test('it leaves a look-alike of a password hash readable', function (string $text): void {
    expect(scrubber()->scrubString($text))->toBe($text)
        ->and(scrubber()->scrubDeep(['value' => $text]))->toBe(['value' => $text])
        ->and(scrubSourceLine($text))->toBe($text);
})->with([
    'a bcrypt prefix' => ["str_starts_with(\$hash, '\$2y\$12\$')"],
    'a bcrypt salt with no hash' => ['$2y$12$Q8zTq5rXx/0dYw3c.Vb2Le'],
    'argon2id parameters with no hash' => ['$argon2id$v=19$m=65536,t=4,p=1$'],
    'an apr1 name' => ['$1$ is md5crypt'],
    'prices' => ['from $2 to $20 for 53 characters'],
]);

test('scrubString redacts the value of a dumped property and keeps its visibility', function (string $dump, string $expected): void {
    expect(scrubber()->scrubString($dump))->toBe($expected);
})->with([
    'print_r, protected' => ["    [password:protected] => S3cr3t\n    [id:protected] => 7", "    [password:protected] => [REDACTED]\n    [id:protected] => 7"],
    'print_r, private' => ['[apiToken:App\Models\User:private] => S3cr3t', '[apiToken:App\Models\User:private] => [REDACTED]'],
    'print_r, private in an anonymous class' => [
        "[secret:class@anonymous\0/app/x y.php:3\$0:private] => S3cr3t",
        "[secret:class@anonymous\0/app/x y.php:3\$0:private] => [REDACTED]",
    ],
    'an authorization property' => ['[authorization:protected] => Token S3cr3t', '[authorization:protected] => [REDACTED]'],
    'var_dump of an array' => ['["password"]=> string(6) "S3cr3t" ["id"]=> int(7)', '["password"]=> [REDACTED] ["id"]=> int(7)'],
    'var_dump, protected' => ["  [\"password\":protected]=>\n  string(6) \"S3cr3t\"\n  [\"id\"]=>\n  int(7)", "  [\"password\":protected]=>\n  [REDACTED]\n  [\"id\"]=>\n  int(7)"],
    'var_dump, private' => ["[\"token\":\"App\\User\":private]=>\n  string(6) \"S3cr3t\"", "[\"token\":\"App\\User\":private]=>\n  [REDACTED]"],
    'var_dump of a string with quotes and a newline in it' => ["[\"password\"]=>\n  string(9) \"a\"b\"\nc\"de\"\n}", "[\"password\"]=>\n  [REDACTED]\n}"],
    'var_dump of a string cut short' => ["[\"password\"]=>\n  string(60) \"S3cr3t", "[\"password\"]=>\n  [REDACTED]"],
    'var_dump of a hash' => ["[\"password\"]=>\n  string(60) \"".BCRYPT_HASH."\"\n}", "[\"password\"]=>\n  [REDACTED]\n}"],
    'var_dump of an empty string' => ["[\"password\"]=>\n  string(0) \"\"\n}", "[\"password\"]=>\n  [REDACTED]\n}"],
]);

test('a dumped property that is not sensitive, or a visibility word that is not one, is read as before', function (string $text, string $expected): void {
    expect(scrubber()->scrubString($text))->toBe($expected);
})->with([
    'another property' => ['[name:protected] => Bob', '[name:protected] => Bob'],
    'another string' => ['["name"]=> string(3) "Bob"', '["name"]=> string(3) "Bob"'],
    'a value that starts with a visibility word' => ['token:protected] rest', 'token:[REDACTED]] rest'],
    'a value in brackets before a colon' => ['[token:abc:private]: sent', '[token:[REDACTED]]: sent'],
    'a secret that holds the word' => ['[password:notprivate]', '[password:[REDACTED]]'],
]);

test('scrubSource redacts a value under a pwd key, but pass and dsn are not sensitive fragments', function (string $line, string $expected): void {
    expect(scrubSourceLine($line))->toBe($expected);
})->with([
    'pwd variable' => ["\$pwd = 'hunter2';", "\$pwd = '[REDACTED]';"],
    'curl option array' => ["CURLOPT_USERPWD => 'user:hunter2',", "CURLOPT_USERPWD => '[REDACTED]',"],
    'pass in another word' => ["\$compass = 'north';", "\$compass = 'north';"],
    'bypass flag' => ["\$bypass = 'cache';", "\$bypass = 'cache';"],
    'a validator call' => ["if (\$validator->passes('strict')) {", "if (\$validator->passes('strict')) {"],
    'a pdo dsn' => ["\$dsn = 'mysql:host=db;dbname=app';", "\$dsn = 'mysql:host=db;dbname=app';"],
]);

test('scrub redacts a value under a pwd key and keeps keys that only hold pass or dsn', function (): void {
    $result = scrubber()->scrub([
        'db_pwd' => 'hunter2',
        'bypass_cache' => true,
        'compass_heading' => 'N',
        'dsn' => 'mysql:host=db;dbname=app',
    ]);

    expect($result)->toBe([
        'db_pwd' => '[REDACTED]',
        'bypass_cache' => true,
        'compass_heading' => 'N',
        'dsn' => 'mysql:host=db;dbname=app',
    ]);
});

test('the value shapes stay linear on long runs', function (Closure $shape): void {
    $scrubber = scrubber();

    expectScrubStaysLinear((string) $this->dataName(), $shape, fn (string $value): string => $scrubber->scrubString($value));
    expectScrubStaysLinear(
        $this->dataName().', read as source',
        fn (int $scale): array => array_map(fn (string $part): array => [$part], $shape($scale)),
        fn (array $lines): array => $scrubber->scrubSource($lines),
    );
})->with([
    'a password run with no @' => [
        fn (int $scale): array => ['a://u:'.str_repeat('x:', 6_250 * $scale), 'a://u:'.str_repeat('x:', 6_250 * $scale)],
    ],
    'a password run of @' => [
        fn (int $scale): array => ['a://u:'.str_repeat('@', 12_500 * $scale), 'a://u:[REDACTED]@'],
    ],
    'schemes back to back' => [
        fn (int $scale): array => [str_repeat('a://', 3_125 * $scale), str_repeat('a://', 3_125 * $scale)],
    ],
    'private key begin markers cut short' => [
        fn (int $scale): array => [str_repeat('-----BEGIN ', 1_250 * $scale), str_repeat('-----BEGIN ', 1_250 * $scale)],
    ],
    'bcrypt prefixes back to back' => [
        fn (int $scale): array => [str_repeat('$2y$12$abc', 1_250 * $scale), str_repeat('$2y$12$abc', 1_250 * $scale)],
    ],
    'argon2id hashes that never reach their digest' => [
        fn (int $scale): array => [
            str_repeat('$argon2id$m=1,t=1,p=1$'.str_repeat('a', 100).',', 100 * $scale),
            str_repeat('$argon2id$m=1,t=1,p=1$'.str_repeat('a', 100).',', 100 * $scale),
        ],
    ],
    'a scheme run' => [
        fn (int $scale): array => [str_repeat('a.', 6_250 * $scale).'://u', str_repeat('a.', 6_250 * $scale).'://u'],
    ],
    'jwt heads joined by dashes' => [
        fn (int $scale): array => [str_repeat('eyJa-', 2_500 * $scale), str_repeat('eyJa-', 2_500 * $scale)],
    ],
    'jwt heads joined by dots' => [
        fn (int $scale): array => [
            'eyJ'.str_repeat('a', 12_500 * $scale).'.eyJ'.str_repeat('a', 12_500 * $scale),
            'eyJ'.str_repeat('a', 12_500 * $scale).'.eyJ'.str_repeat('a', 12_500 * $scale),
        ],
    ],
    'slack prefixes back to back' => [
        fn (int $scale): array => [str_repeat('xoxb-', 2_500 * $scale), '[REDACTED]'],
    ],
    'a long stripe key' => [
        fn (int $scale): array => ['sk_live_'.str_repeat('a', 12_500 * $scale), '[REDACTED]'],
    ],
    'jwt heads joined by encoded dashes' => [
        fn (int $scale): array => [str_repeat('eyJa%2D', 2_500 * $scale), str_repeat('eyJa%2D', 2_500 * $scale)],
    ],
    'jwt heads joined by encoded spaces' => [
        fn (int $scale): array => [str_repeat('eyJa%20', 2_500 * $scale), str_repeat('eyJa%20', 2_500 * $scale)],
    ],
    'jwt heads joined by encoded dots' => [
        fn (int $scale): array => [
            'eyJ'.str_repeat('a', 12_500 * $scale).'%2EeyJ'.str_repeat('a', 12_500 * $scale),
            'eyJ'.str_repeat('a', 12_500 * $scale).'%2EeyJ'.str_repeat('a', 12_500 * $scale),
        ],
    ],
    'encoded underscores in a token body' => [
        fn (int $scale): array => ['glpat-'.str_repeat('a%5F', 5_000 * $scale), '[REDACTED]'],
    ],
    'stripe prefixes after encoded slashes' => [
        fn (int $scale): array => [str_repeat('%2Fsk_live_', 2_000 * $scale), str_repeat('%2Fsk_live_', 2_000 * $scale)],
    ],
    'github installation prefixes in one run' => [
        fn (int $scale): array => [str_repeat('ghs_1_', 4_000 * $scale), '[REDACTED]'],
    ],
    'github app prefixes with short bodies' => [
        fn (int $scale): array => [str_repeat('ghs_1', 5_000 * $scale), str_repeat('ghs_1', 5_000 * $scale)],
    ],
    'the parts of a github installation jwt' => [
        fn (int $scale): array => ['ghs_1_'.str_repeat('a', 20).str_repeat('.a', 12_500 * $scale), '[REDACTED]'],
    ],
    'rotated slack leads back to back' => [
        fn (int $scale): array => [str_repeat('xoxe.', 5_000 * $scale), str_repeat('xoxe.', 5_000 * $scale)],
    ],
    'rotated slack leads before short tokens' => [
        fn (int $scale): array => [str_repeat('xoxe.xoxp-1 ', 2_000 * $scale), str_repeat('xoxe.xoxp-1 ', 2_000 * $scale)],
    ],
    'a long version of a slack app-level token' => [
        fn (int $scale): array => ['xapp-'.str_repeat('1', 25_000 * $scale), 'xapp-'.str_repeat('1', 25_000 * $scale)],
    ],
    'a long app id of a slack app-level token' => [
        fn (int $scale): array => ['xapp-1-'.str_repeat('A', 25_000 * $scale), 'xapp-1-'.str_repeat('A', 25_000 * $scale)],
    ],
    'slack app-level prefixes back to back' => [
        fn (int $scale): array => [str_repeat('xapp-1-A1-', 2_500 * $scale), '[REDACTED]'],
    ],
    'webhook secret prefixes in one run' => [
        fn (int $scale): array => [str_repeat('whsec_', 4_000 * $scale), str_repeat('whsec_', 4_000 * $scale)],
    ],
    'organization key prefixes in one run' => [
        fn (int $scale): array => [str_repeat('sk_org_live_', 2_000 * $scale), str_repeat('sk_org_live_', 2_000 * $scale)],
    ],
    'gitlab versions with no checksum' => [
        fn (int $scale): array => [
            'glpat-'.str_repeat('a', 20).str_repeat('.01', 8_000 * $scale),
            '[REDACTED]'.str_repeat('.01', 8_000 * $scale),
        ],
    ],
    'gitlab prefixes of two kinds in one run' => [
        fn (int $scale): array => [str_repeat('glagent-glrtr-', 1_800 * $scale), '[REDACTED]'],
    ],
    'a digit run' => [
        fn (int $scale): array => [str_repeat('1', 25_000 * $scale), str_repeat('1', 25_000 * $scale)],
    ],
    'bot ids and colons' => [
        fn (int $scale): array => [str_repeat('12345:A ', 3_000 * $scale), str_repeat('12345:A ', 3_000 * $scale)],
    ],
    'bot paths back to back' => [
        fn (int $scale): array => [str_repeat('/bot12345:', 2_500 * $scale), str_repeat('/bot12345:', 2_500 * $scale)],
    ],
    'telegram hosts back to back' => [
        fn (int $scale): array => [str_repeat('api.telegram.org/bot/', 1_200 * $scale), str_repeat('api.telegram.org/bot/', 1_200 * $scale)],
    ],
    'a long bot path token' => [
        fn (int $scale): array => ['/bot12345:'.str_repeat('a', 25_000 * $scale), '/bot[REDACTED]'],
    ],
    'slack hosts back to back' => [
        fn (int $scale): array => [str_repeat('hooks.slack.com/services ', 1_000 * $scale), str_repeat('hooks.slack.com/services ', 1_000 * $scale)],
    ],
    'a long slack webhook path of escaped slashes' => [
        fn (int $scale): array => ['hooks.slack.com/services/'.str_repeat('a\/', 8_000 * $scale), 'hooks.slack.com/services/[REDACTED]'],
    ],
    'discord webhook ids back to back' => [
        fn (int $scale): array => [str_repeat('discord.com/api/webhooks/12345/ ', 800 * $scale), str_repeat('discord.com/api/webhooks/12345/ ', 800 * $scale)],
    ],
]);

test('scrubDeep redacts a secret that its value gives away under a key that says nothing', function (): void {
    $result = scrubber()->scrubDeep([
        'dsn' => 'pgsql://app:Pw0rd@db/app',
        'note' => 'charged with sk_live_abc123',
        'nested' => ['cache' => ['url' => 'redis://:pw@cache:6379']],
        'list' => ['AKIAIOSFODNN7EXAMPLE', 'plain'],
        'count' => 3,
        'enabled' => true,
        'missing' => null,
        'empty' => '',
    ]);

    expect($result)->toBe([
        'dsn' => 'pgsql://app:[REDACTED]@db/app',
        'note' => 'charged with [REDACTED]',
        'nested' => ['cache' => ['url' => 'redis://:[REDACTED]@cache:6379']],
        'list' => ['[REDACTED]', 'plain'],
        'count' => 3,
        'enabled' => true,
        'missing' => null,
        'empty' => '',
    ]);
});

test('scrubDeep redacts the password of a url and its sensitive query together', function (): void {
    // The value pass runs last because parse_url(), which the query scrub
    // relies on, gives up on the `[` of a placeholder in the userinfo.
    expect(scrubber()->scrubDeep(['endpoint' => 'https://app:pw@api.test/v1?token=abc&page=2']))
        ->toBe(['endpoint' => 'https://app:[REDACTED]@api.test/v1?token=[REDACTED]&page=2']);
});

test('scrubDeep leaves a look-alike of a secret value readable', function (string $value): void {
    expect(scrubber()->scrubDeep(['v' => $value]))->toBe(['v' => $value]);
})->with([
    'a url without a password' => ['https://user@example.com/x'],
    'a stripe publishable key' => ['pk_live_abc123'],
    'an identifier' => ['sk_live_key_id'],
    'prose' => ['the build passed in 3s'],
]);

test('scrubDeep passes the callable the value as recorded, before its password is redacted', function (): void {
    $seen = [];

    scrubber()->scrubDeep(
        ['url' => 'https://app:pw@app.test/reset-password/AAA'],
        function (string $url) use (&$seen): array {
            $seen[] = $url;

            return ['AAA'];
        }
    );

    expect($seen)->toBe(['https://app:pw@app.test/reset-password/AAA']);
});

test('scrubDeep redacts a private key whose lines are the elements of an array', function (array $lines, array $expected): void {
    expect(scrubber()->scrubDeep(['pem' => $lines]))->toBe(['pem' => $expected]);
})->with([
    'whole, with a short last line' => [
        ['-----BEGIN PRIVATE KEY-----', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC', 'AB==', '-----END PRIVATE KEY-----', 'after'],
        ['[REDACTED]', '[REDACTED]', '[REDACTED]', '-----END PRIVATE KEY-----', 'after'],
    ],
    'as file() reads it, encrypted, inside other values' => [
        ['Bob', 7, "-----BEGIN RSA PRIVATE KEY-----\n", "Proc-Type: 4,ENCRYPTED\n", "\n", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n", "-----END RSA PRIVATE KEY-----\n", 'Ann'],
        ['Bob', 7, '[REDACTED]', '[REDACTED]', "\n", '[REDACTED]', "-----END RSA PRIVATE KEY-----\n", 'Ann'],
    ],
    'cut short, then other values' => [
        ['-----BEGIN PRIVATE KEY-----', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC', 'x-1', 'Ann Lee'],
        ['[REDACTED]', '[REDACTED]', '[REDACTED]', 'x-1', 'Ann Lee'],
    ],
    'its start missing' => [
        ['Ann Lee', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC', 'AB==', '-----END PRIVATE KEY-----'],
        ['Ann Lee', '[REDACTED]', '[REDACTED]', '-----END PRIVATE KEY-----'],
    ],
    'its end glued to its last line' => [
        ['-----BEGIN PRIVATE KEY-----', 'AB==-----END PRIVATE KEY-----'],
        ['[REDACTED]', '[REDACTED]'],
    ],
    'a whole key in one element' => [
        ['key' => "-----BEGIN PRIVATE KEY-----\nMIIEvQ==\n-----END PRIVATE KEY-----", 'name' => 'Bob'],
        ['key' => '[REDACTED]', 'name' => 'Bob'],
    ],
    'the start of a key in one element' => [
        ['key' => "-----BEGIN PRIVATE KEY-----\nMIIEvQ==", 'name' => 'Bob'],
        ['key' => '[REDACTED]', 'name' => 'Bob'],
    ],
    'a certificate' => [
        ['-----BEGIN CERTIFICATE-----', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC', '-----END CERTIFICATE-----'],
        ['-----BEGIN CERTIFICATE-----', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC', '-----END CERTIFICATE-----'],
    ],
]);

test('scrub stays key-based and leaves a secret value under a key that says nothing alone', function (): void {
    // scrub() is the key primitive; every capture path goes through
    // scrubDeep(), which adds the value pass.
    expect(scrubber()->scrub(['note' => 'sk_live_abc123']))->toBe(['note' => 'sk_live_abc123']);
});

test('scrubDeep redacts a value whose value pass fails, and says so in the internal log', function (): void {
    // The value patterns barely backtrack, so the limit has to be 1 before
    // PCRE gives up on them, and only on a value with a match to find.
    $directory = tempDirectory();
    $scrubber = scrubber(['buffer_path' => $directory]);
    $limit = ini_get('pcre.backtrack_limit');

    try {
        ini_set('pcre.backtrack_limit', '1');

        $result = $scrubber->scrubDeep(['note' => 'pgsql://app:pw@db', 'count' => 3]);
    } finally {
        ini_set('pcre.backtrack_limit', $limit === false ? '1000000' : $limit);
    }

    expect($result)->toBe(['note' => '[REDACTED]', 'count' => 3])
        ->and(internalLogContents($directory))->toContain('Secret scrubbing of a value failed');
});
