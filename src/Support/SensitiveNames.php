<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

/**
 * Says of a name found in text whether what it names is a secret, from the
 * sensitive fragments {@see SecretScrubber} holds.
 *
 * @internal
 */
final readonly class SensitiveNames
{
    /**
     * A whole number as a count is written, as a pattern for a value in text:
     * digits without a leading zero, 12 of them at most.
     */
    public const string COUNT = '(?:0|[1-9]\d{0,11}+)';

    /**
     * @param  list<string>  $fragments  The sensitive key fragments, lower case.
     */
    public function __construct(
        public array $fragments,
    ) {}

    public function matches(string $name): bool
    {
        $name = mb_strtolower($name, encoding: 'UTF-8');

        // A plain loop, since this runs for every key of captured data.
        foreach ($this->fragments as $fragment) {
            if (str_contains($name, $fragment)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a value under $name is a number of tokens, as a language model
     * API counts them, rather than a token. The name alone cannot say:
     * `user_tokens` can hold either. So two things are asked:
     *
     * - The name is `tokens` or ends in it as a word of its own, or in `token_count`
     *   or `TokenCount` as a word of its own, and holds no sensitive fragment
     *   but `token`. Under a single `token` a number can be a login code.
     * - The value is a whole number, an integer in data and bare digits in
     *   text. A string of digits in data, or digits in quotes, is what a
     *   secret would be too. So is a number with a leading zero, or one of
     *   more than 12 digits, which no count reaches.
     */
    public function isTokenCount(string $name, mixed $value): bool
    {
        return is_int($value) && $this->isWrittenTokenCount($name, (string) $value);
    }

    /**
     * {@see isTokenCount()} for a value that is known only as text.
     */
    public function isWrittenTokenCount(string $name, string $value): bool
    {
        return preg_match('/^'.self::COUNT.'$/D', $value) === 1 && $this->nameTokenCount($name);
    }

    /**
     * Whether $name is what {@see isTokenCount()} asks of a name.
     */
    public function nameTokenCount(string $name): bool
    {
        // The longest ending asked for is `.token_count`, so no name is read whole.
        $ending = mb_substr($name, -12, null, '8bit');

        if (preg_match('/^(?:(?:.*[_\-.])?(?i:tokens)|.*[a-z0-9]Tokens|(?:.*[_.])?(?i:token_count)|(?:.*\.)?tokenCount|(?:.*[a-z0-9])?TokenCount)$/Ds', $ending) !== 1) {
            return false;
        }

        return $this->holdsNoFragmentButToken($name);
    }

    /**
     * Whether $name is what a language model API calls the parts a number of
     * tokens is made of, `prompt_tokens_details` or `promptTokensDetails`.
     */
    public function nameTokenDetails(string $name): bool
    {
        // The longest ending asked for is `_tokens_details`, as in nameTokenCount().
        return preg_match('/(?:_(?i:tokens_details)|[a-z0-9]TokensDetails)$/D', mb_substr($name, -15, null, '8bit')) === 1
            && $this->holdsNoFragmentButToken($name);
    }

    /**
     * Whether $value may stay under $name in such details: a whole number,
     * under a name that is not sensitive or that names a number of tokens.
     */
    public function isTokenDetail(string $name, mixed $value): bool
    {
        return is_int($value)
            && preg_match('/^'.self::COUNT.'$/D', (string) $value) === 1
            && $this->nameTokenDetail($name);
    }

    /**
     * Whether $name is what {@see isTokenDetail()} asks of a name.
     */
    public function nameTokenDetail(string $name): bool
    {
        return ! $this->matches($name) || $this->nameTokenCount($name);
    }

    /**
     * Whether what stands under $key names something, as in
     * `['name' => 'password', 'value' => 'x']`.
     */
    public function isNameKey(string $key): bool
    {
        return preg_match('/^(?:\w*[_\-])?(?:name|key|id|label|field|param|parameter|header|attribute|property|variable|option|setting|column)$/iD', $key) === 1
            || preg_match('/[a-z](?:Name|Key|Id|Label)$/D', $key) === 1;
    }

    /**
     * Whether what stands under $key is the value of what is named beside it,
     * see {@see isNameKey()}.
     */
    public function isValueKey(string $key): bool
    {
        return preg_match('/(?:values?|^(?:val|old|new|default|contents?))$/iD', $key) === 1;
    }

    private function holdsNoFragmentButToken(string $name): bool
    {
        $name = mb_strtolower($name, encoding: 'UTF-8');

        return ! array_any(
            $this->fragments,
            static fn (string $fragment): bool => $fragment !== 'token' && str_contains($name, $fragment),
        );
    }
}
