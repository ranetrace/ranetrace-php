<?php

declare(strict_types=1);

use Ranetrace\Php\Support\TraceText;

/**
 * Throws from every kind of call PHP spells in its own way, each with an
 * argument that reads like a piece of a trace, and prints as JSON the texts
 * that $print makes of each exception.
 */
const TRACE_TEXT_THROWS = <<<'PHP'
    namespace App;

    use Exception;
    use LogicException;
    use Ranetrace\Php\Support\TraceText;
    use ReflectionMethod;
    use RuntimeException;

    class Login
    {
        public string $user { get { throw new LogicException('hook'); } }

        public function __call(string $name, array $arguments): mixed { throw new LogicException('__call'); }
        public static function __callStatic(string $name, array $arguments): mixed { throw new LogicException('__callStatic'); }
        public function attempt(mixed ...$values): void { throw new LogicException('attempt'); }
        public static function check(mixed $value): void { (new self)->attempt($value, name: $value); }
        public function nested(mixed $value): void { (function ($a) { (fn ($b) => throw new LogicException('nested'))($a); })($value); }
        public function rows(mixed $value): iterable { yield $value; throw new LogicException('rows'); }
        private function hidden(mixed $value): void { throw new LogicException('hidden'); }
    }

    function login(mixed $value): void { Login::check($value); }

    $anonymous = new class
    {
        public function run(mixed $value): void { (fn ($a) => self::fail($a))($value); }
        private static function fail(mixed $value): never { throw new LogicException('anonymous'); }
    };

    $calls = [
        static fn ($value) => login($value),
        static fn ($value) => (new Login)->user,
        static fn ($value) => (new Login)->missing($value),
        static fn ($value) => Login::missing($value),
        static fn ($value) => (new Login)->nested($value),
        static function ($value) { foreach ((new Login)->rows($value) as $row); },
        static fn ($value) => (new ReflectionMethod(Login::class, 'hidden'))->invoke(new Login, $value),
        static fn ($value) => array_map(static fn ($item) => login($item), [$value]),
        static fn ($value) => $anonymous->run($value),
        static fn ($value) => eval('(static function ($item) { throw new \LogicException("eval"); })($value);'),
        static function ($value) {
            try {
                login($value);
            } catch (Exception $exception) {
                (static fn ($item) => throw new RuntimeException('Two lines'."\n".'#0 of a message(1): kept(as it is)', 0, $exception))($value);
            }
        },
    ];

    $values = [
        's3cret', "s3cret'(\"}\n#1 /app/a.php(3): b(", '/app/s3cret.php(12): foo(', '{"s3cret":1}', "x:1}('s3cret", "{closure:s3cret:1}(\0", ")\r\ns3cret",
        ['s3cret'], new Login, null, 1.5, STDOUT, false,
    ];

    $texts = [];

    foreach ($calls as $call) {
        foreach ($values as $value) {
            try {
                $call($value);
            } catch (Exception $exception) {
                $texts[] = array_map(base64_encode(...), $print($exception));
            }
        }
    }

    echo json_encode($texts);
    PHP;

/**
 * The texts $print makes of the exceptions of {@see TRACE_TEXT_THROWS}, in a
 * process where PHP keeps the arguments of a call or leaves them out.
 *
 * The same $path gives the same file names.
 *
 * @return list<list<string>>
 */
function traceTexts(string $path, string $print, bool $keepsArguments): array
{
    $autoload = var_export(dirname(__DIR__, 2).'/vendor/autoload.php', true);

    file_put_contents($path, '<?php '.str_replace(
        'use RuntimeException;',
        "use RuntimeException;\n\nrequire {$autoload};\n\$print = static fn (Exception \$exception): array => {$print};",
        TRACE_TEXT_THROWS,
    ));

    $run = runPhp([
        '-d', 'zend.exception_ignore_args='.($keepsArguments ? '0' : '1'),
        '-d', 'zend.exception_string_param_max_len=200',
        $path,
    ]);

    expect($run['stderr'])->toBe('')->and($run['status'])->toBe(0);

    return array_map(
        static fn (array $texts): array => array_map(base64_decode(...), $texts),
        json_decode($run['stdout'], true, flags: JSON_THROW_ON_ERROR),
    );
}

test('a text without arguments is, line for line, the one PHP writes when it keeps no arguments', function (): void {
    $path = tempDirectory().'/throws.php';

    $withArguments = traceTexts($path, '[$exception->getTraceAsString(), (string) $exception]', keepsArguments: true);
    $expected = traceTexts($path, '[$exception->getTraceAsString(), (string) $exception, (string) $exception]', keepsArguments: false);
    $texts = traceTexts($path, '[TraceText::of($exception), TraceText::withoutArgumentsOf($exception, (string) $exception), TraceText::withoutArguments((string) $exception)]', keepsArguments: true);

    expect($texts)->toHaveCount(143)
        ->and($texts)->toBe($expected)
        ->and(json_encode($withArguments, JSON_INVALID_UTF8_SUBSTITUTE))->toContain('s3cret')
        ->and(json_encode($texts, JSON_INVALID_UTF8_SUBSTITUTE))->not->toContain('s3cret')
        ->and($texts[10 * 13][1])->toContain('#0 of a message(1): kept(as it is)');
});

test('the path given to a require is left out as well', function (): void {
    $root = frameProject();
    $path = writeProjectFile($root, 'app/fails.php', "<?php\n\nthrow new LogicException('fails');\n");

    try {
        require $path;
    } catch (LogicException $exception) {
        $text = TraceText::of($exception);
    }

    expect($text)->toStartWith('#0 '.__FILE__.'(')
        ->and(explode("\n", $text)[0])->toEndWith('): require()');
});

test('a text without a trace of PHP in it is left as it is', function (string $text): void {
    expect(TraceText::withoutArguments($text))->toBe($text);
})->with([
    'no trace' => ["Import failed\n#0 /app/a.php(3): kept('as it is')"],
    'a heading with something else under it' => ["Stack trace:\nnone (yet)"],
    'an empty trace' => ["Exception: a in /a.php:1\nStack trace:\n#0 {main}"],
]);

test('a trace no pattern can read is left out rather than sent with its arguments', function (): void {
    $previous = ini_set('pcre.backtrack_limit', '1');
    $previousJit = ini_set('pcre.jit', '0');

    try {
        $text = TraceText::withoutArguments("Uncaught LogicException: Boom in /a.php:1\nStack trace:\n#0 /app/a.php(3): login('s3cret')\n#1 {main}");
    } finally {
        ini_set('pcre.backtrack_limit', (string) $previous);
        ini_set('pcre.jit', (string) $previousJit);
    }

    expect($text)->toBe("Uncaught LogicException: Boom in /a.php:1\nStack trace:\n");
});

/**
 * Only reflection makes frames like these.
 */
test('frames PHP itself never makes are written as PHP writes them', function (): void {
    $exception = new RuntimeException('Rebuilt');
    $trace = [
        ['args' => ['s3cret']],
        ['file' => "/app/caf\xB1.php", 'line' => 3, 'args' => ['s3cret']],
        ['file' => '', 'function' => 'login', 'args' => ['s3cret']],
        ['class' => "class@anonymous\0/app/a.php:3$0", 'type' => '->', 'function' => 'run', 'args' => 's3cret'],
    ];
    (new ReflectionProperty(Exception::class, 'trace'))->setValue($exception, $trace);

    expect(TraceText::of($exception))->toBe("#0 [internal function]: ()\n#1 /app/caf\xB1.php(3): ()\n#2 (0): login()\n#3 [internal function]: class@anonymous->run()\n#4 {main}");

});

test('a frame that is no array is skipped with the warning PHP gives for it', function (): void {
    $exception = new RuntimeException('Rebuilt');
    (new ReflectionProperty(Exception::class, 'trace'))->setValue($exception, ['no frame', ['function' => 'login', 'args' => ['s3cret']]]);
    $warnings = [];
    set_error_handler(static function (int $level, string $message) use (&$warnings): bool {
        $warnings[] = $message;

        return true;
    });

    try {
        $text = TraceText::of($exception);
    } finally {
        restore_error_handler();
    }

    expect($text)->toBe("#0 [internal function]: login()\n#1 {main}")
        ->and($warnings)->toBe(['Expected array for frame 0']);
});

test('a chain of exceptions that loops back on itself ends', function (): void {
    $first = new RuntimeException('First');
    $second = new RuntimeException('Second', 0, $first);
    (new ReflectionProperty(Exception::class, 'previous'))->setValue($first, $second);

    expect(TraceText::withoutArgumentsOf($second, 'text'))->toBe('text');
});
