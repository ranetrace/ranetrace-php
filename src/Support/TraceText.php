<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use Exception;
use ReflectionProperty;
use Throwable;

/**
 * PHP's own text of a stack trace, without the values the functions in it
 * were called with. They can hold credentials and personal data, and PHP
 * writes them into the text unless `zend.exception_ignore_args` is on.
 *
 * A line reads `#0 /app/Login.php(12): App\Login->attempt()`, with nothing
 * between the parentheses. The path given to an `include` or a `require` is
 * an argument too, which PHP writes whatever that setting says.
 */
final class TraceText
{
    /**
     * Where a frame was called from, as PHP writes it after the number.
     */
    private const string LOCATION = '(?>\[internal function\]: |[^\n]+?\(\d++\): )';

    /**
     * A line under a frame that starts no frame and no trace of its own.
     */
    private const string NEXT_LINE = '(?:\n(?!#\d++ |Stack trace:\n#0 )[^\n]*+)';

    /**
     * A line that goes on with the name of an argument and its value, which
     * starts as PHP writes one.
     */
    private const string NAMED_VALUE = '\n[^\n]*?: (?:\'|-?\d|Array|Object\(|Resource id|true|false|NULL|NAN|-?INF)';

    /**
     * One frame of a trace, after its heading or after the frame before it: its
     * number, what comes before the parenthesis its arguments start with, and
     * the arguments. PHP escapes a line break in an argument but not in the
     * name of one, so they can go on over several lines: up to the next frame,
     * or, in a shortened trace without one, up to a line that ends in a
     * parenthesis and has no name and value under it. A message that ends in a
     * shortened trace is followed by the heading of the real one.
     *
     * A frame without a location or such a parenthesis keeps its number only.
     *
     * A closure's name can hold parentheses of its own, as in
     * `{closure:App\Login::attempt():12}`. That of a closure in an anonymous
     * class stops short after `@anonymous` before PHP 8.6.
     */
    private const string FRAME = '(#\d++ )(?!\{main\})'
        .'(?:('.self::LOCATION
        .'(?>[^(\n]*+(?<=@anonymous)(?=\()|[^({\n]*+\{closure:[^\n]*?:\d++\}(?::\d++\})*+(?=\()|[^(\n]*+))\(|)'
        .'[^\n]*+(?:'.self::NEXT_LINE.'++(?=\n#\d++ )|(?:(?:(?<!\))|(?='.self::NAMED_VALUE.'))'.self::NEXT_LINE.')*+)';

    /**
     * Where a trace starts in a text PHP wrote: under its heading.
     */
    private const string HEADING = '\nStack trace:\n(?=#0 )';

    /**
     * Where a trace starts in a text that is a piece of one: at its first
     * frame.
     */
    private const string FIRST_FRAME = '\A(?=#\d++ '.self::LOCATION.')';

    /**
     * The text of the trace of $throwable, as `getTraceAsString()` gives it.
     *
     * PHP writes it, from the frames without their arguments, so it has the
     * format of the PHP version that runs.
     *
     * @param  int|null  $maxFrames  How many frames to write, for a caller that cuts the text anyway. Null writes them all.
     */
    public static function of(Throwable $throwable, ?int $maxFrames = null): string
    {
        $frames = array_map(
            static fn (mixed $frame): mixed => is_array($frame) ? array_diff_key($frame, ['args' => true]) : $frame,
            array_slice($throwable->getTrace(), 0, $maxFrames),
        );

        $carrier = new Exception;
        new ReflectionProperty(Exception::class, 'trace')->setValue($carrier, $frames);

        return $carrier->getTraceAsString();
    }

    /**
     * $text, made by or from $throwable, such as its string form, with the
     * trace of $throwable and of every exception before it written by
     * {@see of()}. A $text that starts with a frame is a piece of such a
     * trace, a line or a shortened one, and loses its arguments too.
     */
    public static function withoutArgumentsOf(Throwable $throwable, string $text): string
    {
        $seen = [];

        for ($current = $throwable; $current !== null && ! isset($seen[spl_object_id($current)]); $current = $current->getPrevious()) {
            $seen[spl_object_id($current)] = true;
            $text = str_replace($current->getTraceAsString(), self::of($current), $text);
        }

        return str_starts_with($text, '#') ? self::clean($text, self::FIRST_FRAME) ?? '' : $text;
    }

    /**
     * $text without the arguments in the traces of the exceptions that PHP
     * wrote into it, for a text whose exception is not at hand: the message of
     * a fatal error nobody caught, and an exception logged as the message.
     *
     * Only a trace under PHP's own `Stack trace:` heading is read. When it
     * cannot be, everything after the first heading is left out.
     */
    public static function withoutArguments(string $text): string
    {
        $heading = "\nStack trace:\n";
        $position = mb_strpos($text, $heading.'#0 ', 0, '8bit');

        if ($position === false) {
            return $text;
        }

        return self::clean($text, self::HEADING)
            ?? mb_substr($text, 0, $position + mb_strlen($heading, '8bit'), '8bit');
    }

    /**
     * $text without the arguments of each frame from where $start matches, or
     * null when PCRE gives up on it.
     */
    private static function clean(string $text, string $start): ?string
    {
        return preg_replace('/('.$start.'|\G(?!\A)\n)'.self::FRAME.'/', '$1$2$3()', $text);
    }
}
