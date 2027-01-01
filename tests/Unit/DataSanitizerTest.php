<?php

declare(strict_types=1);

use Ranetrace\Php\Support\DataSanitizer;

test('it sanitizes arrays correctly', function (): void {
    $data = [
        'string' => 'test',
        'number' => 123,
        'bool' => true,
        'null' => null,
    ];

    expect(DataSanitizer::sanitizeForSerialization($data))->toBe($data);
});

test('it replaces closures with placeholder', function (): void {
    $result = DataSanitizer::sanitizeForSerialization([
        'closure' => fn (): string => 'test',
        'normal' => 'value',
    ]);

    expect($result['closure'])->toBe('[Closure]')
        ->and($result['normal'])->toBe('value');
});

test('it handles nested closures', function (): void {
    $result = DataSanitizer::sanitizeForSerialization([
        'nested' => [
            'closure' => fn (): string => 'test',
            'another_closure' => function (): void {
                // do nothing
            },
            'safe_value' => 'test',
        ],
    ]);

    expect($result['nested']['closure'])->toBe('[Closure]')
        ->and($result['nested']['another_closure'])->toBe('[Closure]')
        ->and($result['nested']['safe_value'])->toBe('test');
});

test('it converts objects with toArray method', function (): void {
    $object = new class
    {
        /**
         * @return array<string, string>
         */
        public function toArray(): array
        {
            return ['key' => 'value'];
        }
    };

    expect(DataSanitizer::sanitizeForSerialization($object))->toBe(['key' => 'value']);
});

test('it converts objects with jsonSerialize method', function (): void {
    $object = new class implements JsonSerializable
    {
        /**
         * @return array<string, bool>
         */
        public function jsonSerialize(): array
        {
            return ['serialized' => true];
        }
    };

    expect(DataSanitizer::sanitizeForSerialization($object))->toBe(['serialized' => true]);
});

test('it converts objects with __toString method', function (): void {
    $object = new class
    {
        public function __toString(): string
        {
            return 'string representation';
        }
    };

    expect(DataSanitizer::sanitizeForSerialization($object))->toBe('string representation');
});

test('it handles objects without serialization methods', function (): void {
    expect(DataSanitizer::sanitizeForSerialization(new ArrayObject(['password' => 'hunter2'])))->toBe('[Object: ArrayObject]');
});

enum SanitizedStatus: string
{
    case Paid = 'paid';

    /**
     * What many an application's enums offer for a select list.
     *
     * @return list<string>
     */
    public static function toArray(): array
    {
        return array_column(self::cases(), 'value');
    }
}

enum SanitizedPriority: int
{
    case High = 3;
}

enum SanitizedSuit
{
    case Hearts;
}

enum SanitizedPlan: string implements JsonSerializable
{
    case Pro = 'pro';

    /**
     * @return array{id: string, label: string}
     */
    public function jsonSerialize(): array
    {
        return ['id' => $this->value, 'label' => 'Professional'];
    }
}

test('an enum, a date and a plain object arrive as their value', function (): void {
    $data = [
        'status' => SanitizedStatus::Paid,
        'priority' => SanitizedPriority::High,
        'suit' => SanitizedSuit::Hearts,
        'plan' => SanitizedPlan::Pro,
        'at' => new DateTimeImmutable('2026-08-06 10:00:00.5', new DateTimeZone('Europe/Amsterdam')),
        'until' => new DateTimeImmutable('2026-08-07 00:00:00', new DateTimeZone('UTC')),
        'customer' => (object) ['id' => 7, 'status' => SanitizedStatus::Paid, 'address' => (object) ['city' => 'Utrecht'], 'ratio' => INF],
        'nothing' => new stdClass,
    ];
    $expected = [
        'status' => 'paid',
        'priority' => 3,
        'suit' => 'Hearts',
        'plan' => ['id' => 'pro', 'label' => 'Professional'],
        'at' => '2026-08-06T10:00:00+02:00',
        'until' => '2026-08-07T00:00:00+00:00',
        'customer' => ['id' => 7, 'status' => 'paid', 'address' => ['city' => 'Utrecht'], 'ratio' => 'INF'],
        'nothing' => [],
    ];
    $serializable = new class($data) implements JsonSerializable
    {
        /**
         * @param  array<string, mixed>  $data
         */
        public function __construct(private array $data) {}

        /**
         * @return array<string, mixed>
         */
        public function jsonSerialize(): array
        {
            return $this->data;
        }
    };

    expect(DataSanitizer::sanitizeForSerialization($data))->toBe($expected)
        ->and(DataSanitizer::sanitizeForSerialization(['order' => $serializable]))->toBe(['order' => $expected]);
});

test('a date that says itself how it is written to JSON is written as any other', function (): void {
    $date = new class('2026-08-06 10:00:00', new DateTimeZone('Europe/Amsterdam')) extends DateTimeImmutable implements JsonSerializable
    {
        public function jsonSerialize(): string
        {
            return '2026-08-06T08:00:00.000000Z';
        }
    };

    expect(DataSanitizer::sanitizeForSerialization($date))->toBe('2026-08-06T10:00:00+02:00');
});

test('a plain object is held to the limits an array is held to', function (): void {
    $loop = new stdClass;
    $loop->id = 1;
    $loop->first = $loop;
    $loop->second = $loop;

    $sanitized = DataSanitizer::sanitizeForSerialization($loop);
    $long = DataSanitizer::sanitizeForSerialization((object) ['rows' => (object) range(1, 25_000)]);

    expect(count($sanitized, COUNT_RECURSIVE))->toBeLessThan(20_100)
        ->and(json_encode($sanitized))->toContain('Max depth exceeded')
        ->and(count($long['rows']))->toBe(19_999)
        ->and(end($long['rows']))->toBe('[Max values exceeded]');
});

test('the text of a throwable goes through the callback, and no other text does', function (): void {
    $sanitized = DataSanitizer::sanitizeForSerialization(
        ['note' => 'plain', 'list' => [new RuntimeException('Broken')], 'object' => new ArrayObject(['plain'])],
        static fn (string $text): string => mb_strtoupper(mb_substr($text, 0, 24, 'UTF-8'), 'UTF-8'),
    );

    expect($sanitized)->toBe(['note' => 'plain', 'list' => ['RUNTIMEEXCEPTION: BROKEN'], 'object' => '[Object: ArrayObject]']);
});

/**
 * What an exception becomes that $make made from the value it was called with,
 * in a process where PHP keeps the arguments of a call.
 *
 * @param  Closure(string): Throwable  $make
 */
function sanitizedExceptionWithArguments(Closure $make): mixed
{
    $previous = ini_set('zend.exception_ignore_args', '0');

    try {
        $exception = $make('s3cret');
    } finally {
        ini_set('zend.exception_ignore_args', (string) $previous);
    }

    expect($exception->getTraceAsString())->toContain("('s3cret')");

    return DataSanitizer::sanitizeForSerialization($exception);
}

test('the trace of another exception in the message of an exception has no arguments', function (): void {
    $sanitized = sanitizedExceptionWithArguments(static function (string $pin): RuntimeException {
        $check = static fn (string $code) => new LogicException('Wrong code');

        return new RuntimeException('Job failed: '.$check($pin));
    });

    expect($sanitized)->toStartWith('RuntimeException: Job failed: LogicException: Wrong code in ')
        ->and(mb_substr_count($sanitized, "\nStack trace:\n#0 "))->toBe(2)
        ->and($sanitized)->not->toContain('s3cret');
});

test('a trace an exception puts in its own array or JSON form has no arguments', function (Closure $make): void {
    $sanitized = sanitizedExceptionWithArguments($make);

    expect($sanitized['message'])->toBe('Wrong code')
        ->and($sanitized['args'])->toBe(['kept'])
        ->and($sanitized['frames'][0])->toHaveKeys(['file', 'line', 'function'])->not->toHaveKey('args')
        ->and($sanitized['previous']['trace'][0])->toHaveKey('function')->not->toHaveKey('args')
        ->and($sanitized['lines'][0])->toMatch('/^#0 [^\n]+\(\d+\): [^\n]+\(\)$/')
        ->and($sanitized['shortened'])->toMatch('/^#0 [^\n]+\(\d+\): [^\n]+\(\)$/')
        ->and(json_encode($sanitized, JSON_THROW_ON_ERROR))->not->toContain('s3cr');
})->with([
    'toArray()' => [static fn (string $pin) => new class('Wrong code', 0, new LogicException('Before')) extends RuntimeException
    {
        public function toArray(): array
        {
            return exceptionAsArray($this);
        }
    }],
    'jsonSerialize()' => [static fn (string $pin) => new class('Wrong code', 0, new LogicException('Before')) extends RuntimeException implements JsonSerializable
    {
        public function jsonSerialize(): array
        {
            return exceptionAsArray($this);
        }
    }],
]);

/**
 * The ways an exception class writes its own trace into its array form.
 *
 * @return array<string, mixed>
 */
function exceptionAsArray(Throwable $exception): array
{
    $text = $exception->getTraceAsString();

    return [
        'message' => $exception->getMessage(),
        'args' => ['kept'],
        'frames' => $exception->getTrace(),
        'previous' => ['trace' => $exception->getPrevious()?->getTrace()],
        'lines' => explode("\n", $text),
        'shortened' => mb_substr($text, 0, mb_strpos($text, 's3cret') + 4),
    ];
}

test('it survives an object whose serialization throws', function (): void {
    $object = new class
    {
        /**
         * @return array<string, string>
         */
        public function toArray(): array
        {
            throw new RuntimeException('nope');
        }
    };

    expect(DataSanitizer::sanitizeForSerialization($object))->toContain('serialization failed');
});

test('it handles resources', function (): void {
    $resource = fopen('php://memory', 'r');

    expect(DataSanitizer::sanitizeForSerialization($resource))->toContain('Resource');

    fclose($resource);
});

test('a resource that is closed by the time it is captured is named, and costs nothing beside it', function (): void {
    $resource = fopen('php://memory', 'r');
    fclose($resource);

    $sanitized = DataSanitizer::sanitizeForSerialization(['order' => 1, 'file' => $resource]);

    expect($sanitized)->toBe(['order' => 1, 'file' => '[Resource: closed]'])
        ->and(json_encode($sanitized))->not->toBeFalse();
});

test('it preserves primitive values', function (): void {
    expect(DataSanitizer::sanitizeForSerialization('string'))->toBe('string')
        ->and(DataSanitizer::sanitizeForSerialization(123))->toBe(123)
        ->and(DataSanitizer::sanitizeForSerialization(45.67))->toBe(45.67)
        ->and(DataSanitizer::sanitizeForSerialization(true))->toBeTrue()
        ->and(DataSanitizer::sanitizeForSerialization(false))->toBeFalse()
        ->and(DataSanitizer::sanitizeForSerialization(null))->toBeNull();
});

test('it bounds recursion depth instead of overflowing the stack', function (): void {
    // 30 levels deep, beyond MAX_DEPTH (20). Must terminate with a marker
    // rather than recursing to a fatal stack exhaustion.
    $deep = 'leaf';
    for ($i = 0; $i < 30; $i++) {
        $deep = ['nested' => $deep];
    }

    expect(json_encode(DataSanitizer::sanitizeForSerialization($deep)))->toContain('Max depth exceeded');
});

test('it handles deeply nested structures', function (): void {
    $result = DataSanitizer::sanitizeForSerialization([
        'level1' => [
            'level2' => [
                'level3' => [
                    'closure' => fn (): string => 'test',
                    'value' => 'deep',
                ],
            ],
        ],
    ]);

    expect($result['level1']['level2']['level3']['closure'])->toBe('[Closure]')
        ->and($result['level1']['level2']['level3']['value'])->toBe('deep');
});

test('a float JSON cannot spell becomes the string PHP spells it as', function (float $value, string $spelled): void {
    expect(DataSanitizer::sanitizeForSerialization(['value' => $value]))->toBe(['value' => $spelled]);
})->with([
    'infinity' => [INF, 'INF'],
    'negative infinity' => [-INF, '-INF'],
    'not a number' => [NAN, 'NAN'],
]);

test('finite floats JSON can spell keep their type, at both ends of the range', function (): void {
    $data = ['negative_zero' => -0.0, 'huge' => PHP_FLOAT_MAX, 'tiny' => PHP_FLOAT_MIN, 'plain' => 1.5];

    $sanitized = DataSanitizer::sanitizeForSerialization($data);

    expect($sanitized)->toBe($data)
        ->and(json_encode($sanitized))->not->toBeFalse();
});

test('a non-finite float inside an object flattened through jsonSerialize or toArray is spelled too', function (): void {
    $serializable = new class implements JsonSerializable
    {
        /**
         * @return array<string, float>
         */
        public function jsonSerialize(): array
        {
            return ['ratio' => INF];
        }
    };

    $arrayable = new class
    {
        /**
         * @return array<string, float>
         */
        public function toArray(): array
        {
            return ['ratio' => NAN];
        }
    };

    expect(DataSanitizer::sanitizeForSerialization(['a' => $serializable, 'b' => $arrayable, 'c' => [[[INF]]]]))
        ->toBe(['a' => ['ratio' => 'INF'], 'b' => ['ratio' => 'NAN'], 'c' => [[['INF']]]]);
});

/**
 * An object whose `toArray()` returns the objects it is linked to, as a DTO or
 * a resource of a many-to-many relation does.
 */
function linkedNode(string $name): object
{
    return new class($name)
    {
        /** @var list<object> */
        public array $links = [];

        public function __construct(private string $name) {}

        /**
         * @return array{name: string, links: list<object>}
         */
        public function toArray(): array
        {
            return ['name' => $this->name, 'links' => $this->links];
        }
    };
}

test('a graph of objects that link back to each other ends quickly and in little memory', function (): void {
    $users = array_map(static fn (int $index): object => linkedNode("user {$index}"), range(1, 15));
    $roles = array_map(static fn (int $index): object => linkedNode("role {$index}"), range(1, 15));

    foreach ($users as $user) {
        $user->links = $roles;
    }

    foreach ($roles as $role) {
        $role->links = $users;
    }

    memory_reset_peak_usage();
    $memoryBefore = memory_get_usage();
    $startedAt = microtime(true);

    $sanitized = DataSanitizer::sanitizeForSerialization(['user' => $users[0]]);

    expect(microtime(true) - $startedAt)->toBeLessThan(2.0)
        ->and(memory_get_peak_usage() - $memoryBefore)->toBeLessThan(32 * 1024 * 1024)
        ->and($sanitized['user']['name'])->toBe('user 1')
        ->and($sanitized['user']['links'][0]['name'])->toBe('role 1')
        ->and(json_encode($sanitized))->toContain('[Max values exceeded]');
});

test('an array that refers to itself more than once is read a bounded number of times', function (): void {
    $data = ['order_id' => 7];
    $data['first'] = &$data;
    $data['second'] = &$data;

    $sanitized = DataSanitizer::sanitizeForSerialization($data);

    // Every array still open when the reading stops ends in one marker.
    expect(count($sanitized, COUNT_RECURSIVE))->toBeLessThan(20_100)
        ->and($sanitized['order_id'])->toBe(7)
        ->and($sanitized['first']['order_id'])->toBe(7);
});

test('a list of more values than one call reads keeps those it read and ends in a marker', function (): void {
    $sanitized = DataSanitizer::sanitizeForSerialization(range(1, 25_000));

    // The list is a value too, so 19,999 of its own are read.
    expect($sanitized)->toBe([...range(1, 19_999), '[Max values exceeded]']);
});

test('data of exactly as many values as one call reads comes back whole', function (): void {
    $data = [...range(1, 19_997), [], static fn (): int => 1];

    $sanitized = DataSanitizer::sanitizeForSerialization($data);

    expect($sanitized)->toBe([...range(1, 19_997), [], '[Closure]']);
});

test('a value beside a list too long to read is kept, on whichever side of it it stands', function (): void {
    $sanitized = DataSanitizer::sanitizeForSerialization([
        'before' => 'kept',
        'rows' => range(1, 25_000),
        'after' => 7,
        'ratio' => INF,
        'nested' => ['id' => 1],
    ]);

    expect(array_keys($sanitized))->toBe(['before', 'rows', 'after', 'ratio', 'nested'])
        ->and($sanitized['before'])->toBe('kept')
        ->and($sanitized['after'])->toBe(7)
        ->and($sanitized['ratio'])->toBe('INF')
        ->and($sanitized['nested'])->toBe(['id' => '[Max values exceeded]']);
});
