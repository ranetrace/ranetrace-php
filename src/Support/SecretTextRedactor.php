<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use UnexpectedValueException;

/**
 * Finds the secrets in free-form text and in windows of source lines, for
 * {@see SecretScrubber::scrubString()} and {@see SecretScrubber::scrubSource()},
 * which own the sensitive fragment list and what failing closed means. Every
 * method here throws UnexpectedValueException when PCRE gives up.
 *
 * It catches `key=value`, `key: value` and `key => value` pairs whose key
 * holds a sensitive fragment, query-string-like leakage and the arguments of a
 * call whose name holds one or that is on {@see CREDENTIAL_CALLS}, and the
 * value a query builder compares a sensitive column with, but not a
 * positional secret argument to any other call. A regex finds each key and
 * its separator (the anchor), and the value after it is read by hand, because
 * a code value has to balance brackets and one pattern cannot do that
 * cheaply. See {@see anchorPattern()} for what an anchor is and why the
 * pattern stays linear.
 *
 * A few secrets are caught by their value alone, wherever they stand: the
 * password of a URL (`pgsql://app:[REDACTED]@db`, user name and host kept),
 * a token on a short list of prefixes that say what it is, such as
 * `sk_live_` or `AKIA`, a Telegram bot token, the secret part of a Slack or
 * Discord webhook URL, a password hash and a PEM private key, see
 * {@see redactSecretValues()}. Any other secret under a name the fragment
 * list does not hold is not.
 *
 * The value after an anchor takes one of these shapes:
 *
 * - A quoted value is redacted whole. It runs to its matching closing quote,
 *   past spaces, commas and the other quote, with backslash escapes skipped.
 *   Without a closing quote it runs to the end of the line, never further. An
 *   empty one (`''`) holds nothing and is left alone. A literal joined onto it
 *   with `.` is redacted with it.
 * - In source only, a code value, which keeps its code byte-for-byte and loses
 *   only the bodies of its string literals, since in
 *   `'password' => Hash::make('x')` the literal is the secret and the rest is
 *   what makes the line worth reading. {@see startsCodeValue()} says what
 *   starts one, and {@see redactCodeValue()} where it ends. A literal that
 *   names a lookup, as in `env('DB_PASSWORD', 'x')`, is kept, see
 *   {@see namesLookup()}.
 * - Outside source, an unquoted value is redacted whole, and a bracket in it
 *   is followed to its matching close: `token=(abc)`,
 *   `{"token":{"value":"abc"}}` and `'password' => Hash::make('x')` lose the
 *   value and every literal it holds. So does the `string(6) "S3cr3t"` of a
 *   `var_dump()`.
 * - A value in escaped quotes, as JSON inside a JSON string has them
 *   (`\"password\":\"x\"`), is redacted up to the quote that is escaped the
 *   same way, see {@see escapedBodyEnd()}. So is one whose quotes are written
 *   as `\u0022`, and one in `&quot;` up to the next of those, see
 *   {@see redactEntityQuotedValue()}.
 * - The value of a query pair whose key or whose own pair is
 *   percent-encoded is redacted by {@see redactEncodedPairs()}.
 * - Under an `Authorization` key, whatever stands before that name, a scheme
 *   and its credential are redacted together, see
 *   {@see redactAuthorizationValue()}.
 * - Anything else is a bare token, redacted up to whitespace, a quote or
 *   `,;&)]}`, after an optional `Bearer`, `Basic` or `Digest` scheme that is
 *   kept. `true`, `null`, a number or a constant is a bare token too: it is
 *   redacted, which costs nothing readable and needs no list of literals.
 *   The one exception is a token count, `max_tokens=4096`, see
 *   {@see SensitiveNames::isTokenCount()}.
 * - The values of an SQL insert and of an `in` list stand away from the name
 *   of their column, see {@see SecretSqlRedactor}.
 * - What an XML element with a sensitive name holds is redacted up to its end
 *   tag, and so is the value of an HTML input with such a name, see
 *   {@see SecretMarkupRedactor}.
 *
 * @internal
 *
 * @phpstan-type CarriedState array{kind: string, depth: int, quote: string|null}
 */
final class SecretTextRedactor
{
    /**
     * A quote in any of these spellings, or as it is, with the backslashes
     * that escape it.
     */
    public const string WRITTEN_QUOTE = '(?:\\\\*+["\']|'.self::ENTITY_QUOTE.'|\\\\++'.self::UNICODE_QUOTE.')';

    /**
     * How many characters of a key token may precede the sensitive fragment
     * inside it, in {@see anchorPattern()}. Bounding this is what keeps the
     * pattern's cost linear; see that method for why, and for what it costs.
     */
    private const int MAX_KEY_PREFIX = 64;

    /** What can quote a key in {@see anchorPattern()}. */
    private const string KEY_QUOTE = '["\'`]';

    /** A quote as HTML writes it, the `&quot;` of JSON in a page. */
    private const string ENTITY_QUOTE = '&(?:quot|apos|#0?3[49]|#x2[27]);';

    /** A quote as JSON can write it inside a string, `\u0022`. */
    private const string UNICODE_QUOTE = 'u002[27]';

    /**
     * The rest of a property's name after its key, as `print_r()` writes it
     * (`[password:protected]`, `[password:App\User:private]`) and `var_dump()`
     * does (`["password":protected]`, `["password":"App\User":private]`). The
     * class of an anonymous object holds the path of its file, hence the
     * length. The bound keeps the cost of a key that has a `:` and no such
     * word constant, and the `=>` of a dump is asked for so that a value
     * which only looks like one is still redacted.
     */
    private const string PROPERTY_VISIBILITY = ':[^\]\r\n]{1,300}+(?<=:protected|:private)\](?= ?=>)';

    /**
     * What ends a bare token: the whitespace `\s` means, a quote, and the
     * characters that end a pair in a query string, an argument list or an
     * array.
     */
    private const string BARE_VALUE_STOPS = "\"' \t\n\v\f\r,;&)]}";

    /**
     * What a line can leave open for the lines after it in
     * {@see redactSource()}: the value of a key that ended the line, the
     * arguments of a sensitive call, or a code value whose bracket is open.
     * A fallback is the value of a sensitive read that ended the line, and
     * only when the next line starts with `??`, `??=` or `?:`.
     */
    private const string CARRIED_VALUE = 'value';

    private const string CARRIED_FALLBACK = 'fallback';

    private const string CARRIED_CALL = 'call';

    private const string CARRIED_CODE = 'code';

    /**
     * What a carried value's `quote` holds when the line before left a block
     * comment open inside it, rather than a string literal.
     */
    private const string CARRIED_BLOCK_COMMENT = '*/';

    /**
     * The characters that continue a heredoc marker, so `EOT` closes a body
     * and `EOTX` does not.
     */
    private const string NAME_CHARACTERS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_';

    /**
     * The fewest base64 characters a line must hold to be taken for the body
     * of a private key in {@see redactPrivateKeyBodies()}. A PEM body line is
     * 64, and the last one of a block is often shorter.
     */
    private const int MIN_KEY_BODY_LINE = 40;

    /**
     * The global functions whose first argument, and the superglobals whose
     * subscript, name where a value lives rather than hold it, see
     * {@see namesLookup()}. Function names are matched case-insensitively, as
     * PHP calls them; superglobals are case-sensitive variables. `getenv`
     * comes before `env`, which it ends in.
     */
    private const array LOOKUP_FUNCTIONS = ['getenv', 'env', 'config'];

    private const array LOOKUP_SUPERGLOBALS = ['$_ENV', '$_SERVER'];

    /**
     * Calls known to take a credential by position, as patterns for their name
     * up to the space before the `(`, read like a sensitive call (see
     * {@see anchorPattern()}). A positional argument carries no key, so nothing
     * but its call can say it is a credential, and a name such as `PDO` or
     * `ftp_login` holds no sensitive fragment. The list is curated and never
     * complete: a call joins it when it is common and takes a credential this
     * way, and only by its whole name. It stays apart from the fragment list
     * because a word like `auth` there would turn every key that starts with it
     * (`author`) and Laravel's `auth('api')` helper into secrets.
     *
     * A constructor appears as `new PDO(` in source and as `PDO->__construct(`
     * in a text trace, where PHP masks only the password parameter.
     */
    private const array CREDENTIAL_CALLS = [
        'new(?:\s++\\\\?+|\\\\)(?:pdo|mysqli)',
        '(?:pdo|mysqli)->__construct',
        'mysqli_connect',
        'mysqli_real_connect',
        'real_connect',
        'ldap_bind',
        'ldap_sasl_bind',
        'ftp_login',
        'ssh2_auth_password',
        'imap_open',
        'withbasicauth',
        'withdigestauth',
    ];

    /**
     * The calls of a query builder that compare the column they are given
     * first with what follows it, as a pattern for the end of their name.
     */
    private const string WHERE_CALL = '/\G.*?(?<![\w$])(?:or|first)?+where(?:not)?+(?:in)?+(?:strict)?+$/isD';

    /** The longest name {@see WHERE_CALL} matches, and the character before it. */
    private const int MAX_WHERE_CALL = 19;

    /**
     * The operator between a column and its value in the arguments of a query
     * builder, `'token', '=', 'x'`, up to where the value starts.
     */
    private const string COMPARISON_OPERATOR = '/(*NO_START_OPT)\G(["\'])(?:[=<>!~*&|^#@?\-]{1,4}+|(?:not )?+(?:i?like|rlike|regexp|similar to)(?: binary)?+)\1\s*+,\s*+/i';

    /**
     * The Laravel validation rules whose name, as the last segment of a quoted
     * dotted key, makes the key name a validation message rather than a value:
     * `'password.required' => 'Vul je wachtwoord in'`. Curated and never
     * complete; a rule missing here costs a readable message, never a secret.
     * The key must be quoted, as a FormRequest's `messages()` writes it, so
     * `token.min=abc` in a query string is still a pair.
     */
    private const array VALIDATION_RULES = [
        'required', 'required_if', 'required_with', 'required_without', 'confirmed',
        'min', 'max', 'size', 'between', 'string', 'regex', 'not_regex', 'same',
        'different', 'current_password', 'alpha', 'alpha_num', 'alpha_dash', 'email',
        'in', 'not_in', 'numeric', 'integer', 'uncompromised', 'mixed_case', 'letters',
        'numbers', 'symbols', 'nullable', 'sometimes', 'filled', 'present', 'prohibited',
        'unique', 'exists', 'lowercase', 'uppercase', 'ascii',
    ];

    /**
     * The extensions that make a key the name of a source file, in PHP and in
     * what a browser reports, see {@see fileReferenceGuard()}.
     */
    private const array SOURCE_FILE_EXTENSIONS = [
        'php', 'phtml', 'inc', 'js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'vue', 'svelte',
    ];

    /**
     * The most counts {@see tokenDetailsAt()} reads. PCRE runs out of memory
     * on a list without an end, which would cost the whole string.
     */
    private const int MAX_TOKEN_DETAILS = 50;

    /**
     * The longest comment {@see declaresCredentialSubclass()} skips between
     * `extends` and a class name.
     */
    private const int MAX_SKIPPED_COMMENT = 200;

    /**
     * The constructor call a subclass of `PDO` or `mysqli` passes its
     * credentials on with, read as a {@see CREDENTIAL_CALLS} entry only while
     * {@see redactSource()} reads lines that declare such a subclass. Anywhere
     * else it is most often an exception handing its message on.
     */
    private const string PARENT_CONSTRUCTOR_CALL = 'parent\s*+::\s*+__construct';

    /**
     * The password in the userinfo of a URL, `pgsql://app:secret@db`, with
     * the scheme, `//` (or the `\/\/` of a JSON-encoded URL) and user name in
     * group 1, kept, and the password in group 2. See
     * {@see redactSecretValues()}.
     *
     * The password runs to the LAST `@` of the authority, so the unencoded
     * `@` in `mysql://root:p@ss@db` stays inside it rather than leaving `ss`
     * behind. Finding that `@` is the one place this pattern backtracks, and
     * it is bounded: the authority it walks back over stops at the first `/`,
     * and every later match attempt needs a `//` of its own, so no character
     * is walked over by more than one attempt. The scheme can start only where
     * a scheme token can, and every other repeat is possessive, for the
     * reasons {@see anchorPattern()} gives.
     */
    private const string URL_PASSWORD = '~(?<![A-Za-z0-9+.\-])([A-Za-z][A-Za-z0-9+.\-]*+:(?://|\\\\/\\\\/)'
        .'[^\s:@/\\\\?#\'"`<>\[\]]*+:)([^\s/\\\\?#\'"`<>\[\]]+)@~';

    /**
     * Tokens whose own prefix says they are a credential, wherever they stand.
     * The list is curated, short and high-signal: a provider's live secret
     * key, never its publishable or test key, and only prefixes that do not
     * start an ordinary word or identifier.
     *
     * - Stripe secret and restricted live keys (`sk_live_`, `rk_live_`), the
     *   signing secret of a webhook endpoint (`whsec_`) and an organization
     *   key (`sk_org_`, with or without `live_` after it, never `test_`).
     * - AWS access key ids: `AKIA` (long-term) and `ASIA` (temporary), then
     *   exactly 16 upper-case letters and digits.
     * - GitHub classic and OAuth tokens (`ghp_`, `gho_`), the three tokens of
     *   a GitHub App (`ghs_` installation, `ghu_` user, `ghr_` refresh) and
     *   fine-grained tokens (`github_pat_`). An installation token is also
     *   issued as `ghs_<app id>_<JWT>`, see {@see GITHUB_INSTALLATION_JWT}.
     * - Slack tokens, see {@see SLACK_PREFIX}: `xoxa-`, `xoxb-`, `xoxp-`,
     *   `xoxr-`, the refresh token `xoxe-`, the app-level token `xapp-`,
     *   and each of them behind the `xoxe.` of a rotated token.
     * - GitLab tokens, see {@see GITLAB_PREFIX}: `glpat-` and the other
     *   prefixes GitLab issues, with the checksum of a routable token.
     * - A JWT: two base64url segments that each start with `eyJ`, the encoded
     *   `{"`, and the signature after the second `.`, empty when unsigned.
     *
     * Matching is case-sensitive, as the prefixes are. Each shape is read in
     * two ways, and the length of its body decides which applies.
     *
     * A short body has to stand free, which is the first branch. It has a
     * minimum length per shape, it can start only where no word character,
     * `$`, `.` or `-` precedes it, and it must end where a token does. That
     * keeps `$sk_live_mode`, `sk_live_key_id`, `is_sk_live_enabled` and
     * `ghp_short` readable.
     *
     * A body of {@see MIN_GLUED_TOKEN_BODY} characters or more is its own
     * evidence, which is the branches after the first. No real key is
     * shorter, and no identifier goes on that long without a separator. So
     * it is redacted whatever it is glued to: `acme-sk_live_…` in a path
     * segment, `launch_sk_live_…` in a campaign value, `keysk_live_…` where
     * a message was joined without a space, `sk_live_…_backup.json`, and
     * after the `\n` or `“` of text that is JSON inside a string. Two
     * shapes are held tighter there:
     *
     * - A fine-grained GitHub token needs 20 letters and digits before its
     *   first `_`, as a real one has 22, since its body can hold `_` and
     *   `$github_pat_rotation_schedule_days` is a variable.
     * - An AWS key id and a JWT have no long run of their own to count: the
     *   first is exact and the second is three parts. They are read after
     *   anything but a letter, a digit or `$`, so after `-`, `_` and `.`,
     *   and after the letter or digit that ends a `\n`, `\r`, `\t` or
     *   `\uXXXX` escape. A key id must not be followed by a letter or a
     *   digit.
     *
     * Inside a URL a token can be written percent-encoded, so the `_`, `-`
     * and `.` of a prefix or a body are also read as `%5F`, `%2D` and `%2E`,
     * and a short token can start right after any other escape: the `%2F` of
     * a URL inside a query string, or a `%20`. No prefix starts with a digit,
     * so the hex digits of an escape start no token either.
     *
     * Every repeat is possessive, and the scan stays linear for a reason per
     * branch. A short token is entered only where a run of token characters
     * starts; the `-` in that lookbehind keeps `eyJa-eyJa-...` from being
     * entered at every `eyJ`. A long body is entered at every prefix, but once
     * it holds {@see MIN_GLUED_TOKEN_BODY} characters nothing after it can
     * make it fail, so an attempt either gives up within that many characters
     * or takes everything it read. The glued JWT is the one shape that can
     * read far and still fail, for want of its second part, so its first part
     * is bounded to {@see MAX_GLUED_JWT_HEAD} characters there: at most that
     * many are read per attempt, and at most a fixed number of attempts share
     * the parts after it.
     */
    private const string PREFIXED_TOKEN = '~(?:(?<![\w$.\-])|(?<=%[0-9A-Fa-f]{2})(?<!%5[Ff]|%2[DdEe]))(?:'
        .'[sr]k'.self::UNDERSCORE.'live'.self::UNDERSCORE.'[A-Za-z0-9]{6,}+'
        .'|A[KS]IA[A-Z0-9]{16}'
        .'|gh[oprsu]'.self::UNDERSCORE.'[A-Za-z0-9]{20,}+'
        .'|github'.self::UNDERSCORE.'pat'.self::UNDERSCORE.'(?:\w|%5[Ff]){20,}+'
        .'|'.self::SLACK_PREFIX.'(?:[A-Za-z0-9\-]|%2[Dd]){10,}+'
        .'|'.self::GITLAB_PREFIX.self::TOKEN_CHARACTER.'{20,}+'.self::GITLAB_ROUTABLE_TAIL
        .'|eyJ'.self::TOKEN_CHARACTER.'++'.self::JWT_AFTER_HEAD
        .')(?![\w$])'
        .'|(?:[sr]k'.self::UNDERSCORE.'live|whsec)'.self::UNDERSCORE.'[A-Za-z0-9]{'.self::MIN_GLUED_TOKEN_BODY.',}+'
        .'|sk'.self::UNDERSCORE.'org'.self::UNDERSCORE.'(?:live'.self::UNDERSCORE.')?+[A-Za-z0-9]{'.self::MIN_GLUED_TOKEN_BODY.',}+'
        .'|'.self::GITHUB_INSTALLATION_JWT
        .'|gh[oprsu]'.self::UNDERSCORE.'[A-Za-z0-9]{'.self::MIN_GLUED_TOKEN_BODY.',}+'
        .'|github'.self::UNDERSCORE.'pat'.self::UNDERSCORE.'[A-Za-z0-9]{'.self::MIN_GLUED_TOKEN_BODY.',}+(?:'.self::UNDERSCORE.'[A-Za-z0-9]++)*+'
        .'|'.self::SLACK_PREFIX.'(?:[A-Za-z0-9\-]|%2[Dd]){'.self::MIN_GLUED_TOKEN_BODY.',}+'
        .'|'.self::GITLAB_PREFIX.self::TOKEN_CHARACTER.'{'.self::MIN_GLUED_TOKEN_BODY.',}+'.self::GITLAB_ROUTABLE_TAIL
        .'|(?:(?<![A-Za-z0-9$])|(?<=%5[Ff])|(?<=%2[DdEe])|(?<=\\\\[nrt])|(?<=\\\\u[0-9A-Fa-f]{4}))(?:'
        .'A[KS]IA[A-Z0-9]{16}(?![A-Za-z0-9])'
        .'|eyJ'.self::TOKEN_CHARACTER.'{1,'.self::MAX_GLUED_JWT_HEAD.'}+'.self::JWT_AFTER_HEAD
        .')~';

    /**
     * The fewest body characters that make a prefixed token its own evidence
     * in {@see PREFIXED_TOKEN}, whatever it is glued to. A GitLab token has
     * 20 or more, a legacy Stripe key 24, and every other shape more.
     */
    private const int MIN_GLUED_TOKEN_BODY = 20;

    /** A `_` in {@see PREFIXED_TOKEN}, also read percent-encoded as `%5F`. */
    private const string UNDERSCORE = '(?:_|%5[Ff])';

    /** A `.` in {@see PREFIXED_TOKEN}, also read percent-encoded as `%2E`. */
    private const string DOT = '(?:\.|%2[Ee])';

    /** A `-` in {@see PREFIXED_TOKEN}, also read percent-encoded as `%2D`. */
    private const string HYPHEN = '(?:-|%2[Dd])';

    /**
     * One character of a token body in {@see PREFIXED_TOKEN}: a word
     * character or a `-`, with the `_` and `-` also read percent-encoded.
     */
    private const string TOKEN_CHARACTER = '(?:[\w\-]|%5[Ff]|%2[Dd])';

    /**
     * What follows the first part of a JWT in {@see PREFIXED_TOKEN}: a `.`,
     * the second part, which starts with `eyJ`, then a `.` and the signature,
     * which is empty when the token is unsigned.
     */
    private const string JWT_AFTER_HEAD = self::DOT.'eyJ'.self::TOKEN_CHARACTER.'++'.self::DOT.self::TOKEN_CHARACTER.'*+';

    /**
     * What a Slack token starts with in {@see PREFIXED_TOKEN}, up to the `-`
     * before its body. With token rotation on, Slack issues an access token
     * as `xoxe.xoxp-1-…` (or `xoxe.xoxb-`, `xoxe.xapp-`) and its refresh
     * token as `xoxe-1-…`, so the `xoxe.` is read as part of the token it
     * leads. An app-level token is `xapp-1-A0123ABCD-…`: a version, which
     * some carry and some do not, and the id of the app, upper case and
     * starting with an `A`. The app id is asked for because `xapp-` alone
     * can start or end an identifier, as in `xapp-settings-panel` and
     * `linuxapp-1-westeurope`.
     */
    private const string SLACK_PREFIX = '(?:xoxe'.self::DOT.')?+'
        .'(?:xox[abepr]|xapp'.self::HYPHEN.'(?:\d++'.self::HYPHEN.')?+A[A-Z0-9]++)'.self::HYPHEN;

    /**
     * What a GitLab token starts with in {@see PREFIXED_TOKEN}: every prefix
     * of GitLab's token table. Personal, project and group access tokens
     * (`glpat-`), an OAuth application secret (`gloas-`), and the deploy
     * (`gldt-`), runner (`glrt-`, `glrtr-`), CI job (`glcbt-`), trigger
     * (`glptt-`), feed (`glft-`), incoming mail (`glimt-`), agent
     * (`glagent-`), workspace (`glwt-`), SCIM (`glsoat-`) and feature flags
     * client (`glffct-`) tokens.
     */
    private const string GITLAB_PREFIX = 'gl(?:pat|oas|dt|rtr?+|cbt|ptt|ft|imt|agent|wt|soat|ffct)'.self::HYPHEN;

    /**
     * What a routable GitLab token ends in after its body, which the body's
     * characters stop before: an optional two-character version, then the
     * length of its payload and a checksum, nine lower-case base36 characters
     * together, each part behind a `.`. Read this exactly, so that the
     * `.json` of `glpat-….json` and the full stop of a sentence stay.
     */
    private const string GITLAB_ROUTABLE_TAIL = '(?:(?:'.self::DOT.'[0-9a-z]{2}(?=\.|%2[Ee]))?+'.self::DOT.'[0-9a-z]{9}(?![A-Za-z0-9]))?+';

    /**
     * A GitHub App installation token in the format GitHub issues since
     * 2026: `ghs_`, the id of the app, `_` and a JWT of about 500
     * characters. The app id is a short run of digits, so the body of the
     * older format is not there to count. The first part of the JWT is
     * counted instead, {@see MIN_GLUED_TOKEN_BODY} characters or more, and
     * the parts after it are taken with it. Each part is asked to hold a
     * character, so the full stop that ends a sentence stays.
     */
    private const string GITHUB_INSTALLATION_JWT = 'ghs'.self::UNDERSCORE.'\d++'.self::UNDERSCORE.self::TOKEN_CHARACTER.'{'.self::MIN_GLUED_TOKEN_BODY.',}+'
        .'(?:'.self::DOT.self::TOKEN_CHARACTER.'++)*+';

    /**
     * The longest first part of a JWT that is read glued to the text before
     * it in {@see PREFIXED_TOKEN}. An ordinary header is 36 to 150
     * characters. One that stands free is read whatever its length.
     */
    private const int MAX_GLUED_JWT_HEAD = 256;

    /**
     * A Telegram bot token, `<bot id>:<secret>`. It is a segment of the path
     * of every Bot API URL, `https://api.telegram.org/bot<token>/sendMessage`,
     * so the message of a failed request carries it, and no key or prefix
     * marks it. Three shapes, with what stays readable in group 1 or 2:
     *
     * - Whatever follows `bot` on the API host, up to the next `/`, also
     *   under `/file/`. The host says what the segment is, so its shape is
     *   not asked: a token cut short or pasted with its quotes is redacted
     *   too.
     * - A `/bot<digits>:<30 or more token characters>` segment on any other
     *   host: a self-hosted Bot API server or a proxy.
     * - The token on its own, in prose or under a key nobody listed: 5 to 16
     *   digits, `:` and exactly 35 token characters, the first an `A`, which
     *   is what BotFather issues. Exact, because a number and a colon before
     *   a long word are common: the cache key `user:12345678:<hash>` stays
     *   readable. It can start after anything but a letter, a digit or `$`,
     *   so `alerts_123456789:AA…` is redacted and `build123456789:AA…`
     *   is not.
     *
     * The `:` can be written `%3A`, and a `/` as the `\/` of a JSON-encoded
     * URL. Every repeat is possessive and each of the three reads a bounded
     * number of characters past where it starts, or a run no other attempt
     * starts in, so the scan stays linear.
     */
    private const string TELEGRAM_BOT_TOKEN = '~'
        .'((?i:api\.telegram\.org)(?:/|\\\\/)(?:file(?:/|\\\\/))?+bot)[^\s/\\\\?#\'"`<>]++'
        .'|((?:/|\\\\/)bot)\d{5,16}+(?::|%3[Aa])[\w\-]{30,}+'
        .'|(?<![A-Za-z0-9$])\d{5,16}+(?::|%3[Aa])A[\w\-]{34}(?![\w\-])'
        .'~';

    /**
     * An incoming webhook URL, whose path is the credential: whoever holds it
     * can post. Like a Bot API URL it is what an HTTP client puts in the
     * message of a failed request. What stays readable is in group 1 or 2:
     *
     * - Slack: `hooks.slack.com/services/T.../B.../...`, and that host's
     *   `workflows` and `triggers` URLs. Everything after that first segment
     *   is redacted, since the secret is its last part and the ids before it
     *   only matter together with it.
     * - Discord: `discord.com/api/webhooks/<id>/<token>`, on `discordapp.com`
     *   and with an API version (`/api/v10/`) as well. The id stays, the
     *   token is redacted.
     *
     * A `/` can be the `\/` of a JSON-encoded URL. Every repeat is possessive
     * and each match starts at a literal host, so the scan stays linear.
     */
    private const string WEBHOOK_URL = '~'
        .'((?i:hooks\.slack\.com)(?:/|\\\\/)(?:services|workflows|triggers)(?:/|\\\\/))(?:[^\s\\\\?#\'"`<>]|\\\\/)++'
        .'|((?i:discord(?:app)?+\.com)(?:/|\\\\/)api(?:/|\\\\/)(?:v\d{1,3}+(?:/|\\\\/))?+webhooks(?:/|\\\\/)\d{5,25}+(?:/|\\\\/))[^\s/\\\\?#\'"`<>]++'
        .'~';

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
     * A password hash as `password_hash()` writes it, which is what a failed
     * insert carries among its values, away from its column's name: bcrypt
     * (`$2y$12$` and exactly 53 characters of salt and hash, `$2a$` and `$2b$`
     * as well) and argon2i or argon2id (parameters, salt and hash, each behind
     * a `$`). A `/` in one can be the `\/` of JSON.
     *
     * Nothing is asked of the character after a bcrypt hash, since the full
     * stop that ends a sentence could be part of one. Every repeat is
     * possessive or of a fixed length and each match starts at a literal, so
     * the scan stays linear.
     */
    private const string PASSWORD_HASH = '~\$2[aby]\$\d{2}\$(?:[./A-Za-z0-9]|\\\\/){53}'
        .'|\$argon2id?+\$(?:v=\d++\$)?+m=\d++,t=\d++,p=\d++\$(?:[A-Za-z0-9+/]|\\\\/)++\$(?:[A-Za-z0-9+/]|\\\\/)++~';

    /**
     * The parameters of an authorization header, `id="a", mac="S"`, read at
     * the first of them. A quote can be escaped, as in JSON, and its value
     * then ends at a quote escaped the same way, or at the end of the line.
     * What can stand after the quote of the first value is what
     * {@see opensParameterValue()} says.
     */
    private const string AUTHORIZATION_PARAMETERS = '~(*NO_START_OPT)\G[\w\-]++[ \t]*+=[ \t]*+(?:(\\\\*+["\'])(?![\s.,;)\]}]|$)'
        .'(?:(?!\1)[^\r\n])*+(?:\1)?+|[^\s"\'&)\]}<>,;]*+)'
        .'(?:[ \t]*+[,;]?+[ \t]*+[\w\-]++[ \t]*+=[ \t]*+(?:(\\\\*+["\'])(?:(?!\2)[^\r\n])*+(?:\2)?+|[^\s"\'&)\]}<>,;]*+))*+~';

    /**
     * {@see anchorPattern()}, built once per instance for each value of
     * {@see $readsCredentialSubclass}.
     *
     * @var array<int, string>
     */
    private array $anchorPatterns = [];

    /**
     * {@see carryPatterns()}, built once per instance for each value of
     * {@see $readsCredentialSubclass}.
     *
     * @var array<int, array{value: string, fallback: string, heredoc: string}>
     */
    private array $carryPatterns = [];

    /**
     * Whether {@see redactSource()} is reading lines that declare a subclass
     * of `PDO` or `mysqli`, see {@see PARENT_CONSTRUCTOR_CALL}.
     */
    private bool $readsCredentialSubclass = false;

    /**
     * Whether {@see scrubComment()} is scrubbing a comment, inside which a
     * comment ends a code value as it does outside a bracket. That keeps the
     * nesting at one level, however many comments a line holds.
     */
    private bool $scrubbingComment = false;

    private readonly SensitiveNames $names;

    private readonly SecretSqlRedactor $sql;

    private readonly SecretMarkupRedactor $markup;

    /**
     * @param  list<string>  $fragments  The sensitive key fragments, lower case.
     */
    public function __construct(
        private readonly array $fragments,
    ) {
        $this->names = new SensitiveNames($fragments);
        $this->sql = new SecretSqlRedactor($this->names);
        $this->markup = new SecretMarkupRedactor($this->names);
    }

    /**
     * A free-form string, such as a message, a trace, a log record or a
     * command line, with its secrets redacted. An unquoted value is never
     * read as code here, see {@see redactValue()}.
     *
     * Private keys and password hashes go before the key pass, which would
     * redact one under a sensitive key only up to the end of its first line or
     * to its first comma. The values of an SQL statement and of an XML element
     * go before it as well, while the brackets and tags around them are as
     * they were.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redactString(string $text): string
    {
        $text = $this->redactPasswordHashes($this->redactPrivateKeys($text));
        $text = $this->markup->redact($this->sql->redact($text), readsCode: false);

        return $this->redactValuesInLine($this->redactEncodedPairs($this->scrubText($text, readsCode: false)[0]));
    }

    /**
     * A window of consecutive source lines with its secrets redacted, read as
     * a whole so that a secret spanning lines is caught. Each line is read as
     * {@see redactString()} reads a string, except that an unquoted value can
     * be code, plus what only a run of lines can show:
     *
     * - A value on the next line. A line that ends in a sensitive key and
     *   `=>`, `=`, `.=`, `??=`, `??` or `?:` has the start of the next line
     *   read as that value. Only one line ahead, and never after `:` or a
     *   comparison, so `case 'token':` followed by `return $x;` stays
     *   readable. A line that ends in a sensitive read (`$token`,
     *   `$config['password']`, `input('password')`) whose next line starts
     *   with `??`, `??=` or `?:` has the value after it read the same way.
     * - An open bracket. While the parentheses of a sensitive call, or a
     *   bracket opened inside a code value after a sensitive key, are still
     *   open at the end of a line, the lines after it go on as that value,
     *   literals redacted and code kept, until the bracket closes or the
     *   window ends. An unclosed bracket costs only the literals after it.
     * - A heredoc or nowdoc assigned to a sensitive key, or passed to a
     *   sensitive call, loses every body line up to its closing marker. Its
     *   opener and closer stay, and so does each line's indentation.
     * - A string literal redacted for a sensitive key that is still open at
     *   the end of its line goes on being redacted on the lines after it, up
     *   to its closing quote, and the value goes on as code after it.
     * - A private key. See {@see redactPrivateKeyBodies()}.
     * - An SQL statement, see {@see SecretSqlRedactor::redactLines()}.
     * - A subclass of `PDO` or `mysqli`. When the lines declare one, its
     *   `parent::__construct(` is read as a credential call in every line.
     *
     * @param  list<string>  $lines  Without their line breaks.
     * @return list<string> One line per line given, in the same order.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redactSource(array $lines): array
    {
        $lines = array_values($lines);
        $this->readsCredentialSubclass = $this->declaresCredentialSubclass($lines);

        try {
            $lines = array_map($this->redactPasswordHashes(...), $lines);
            $lines = $this->redactHeredocBodies($this->redactPrivateKeyBodies($lines));
            $lines = array_map(fn (string $line): string => $this->markup->redact($line, readsCode: true), $this->sql->redactLines($lines));
            $scrubbed = [];
            $carried = null;

            foreach ($lines as $line) {
                if ($line === '') {
                    $scrubbed[] = $line;
                    $carried = in_array($carried['kind'] ?? null, [self::CARRIED_VALUE, self::CARRIED_FALLBACK], true) ? null : $carried;

                    continue;
                }

                [$scrubbed[], $open] = $this->scrubText($line, readsCode: true, carried: $carried);
                $carried = $open ?? $this->valueCarriedOver($line);
            }

            return array_map(fn (string $line): string => $this->redactValuesInLine($this->redactEncodedPairs($line)), $scrubbed);
        } finally {
            $this->readsCredentialSubclass = false;
        }
    }

    /**
     * One pair of a query string, `key=value` as it is written there, with its
     * value redacted when the key is sensitive once its percent-encoding is
     * undone (`user%5Bpassword%5D`), or when the value holds a sensitive pair
     * itself, as {@see redactQueryValue()} says. A pair without a `=` is read
     * as a value.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redactQueryPair(string $pair): string
    {
        $keyLength = strcspn($pair, '=');
        $key = mb_substr($pair, 0, $keyLength, '8bit');

        if ($key === $pair) {
            return $this->redactQueryValue($pair);
        }

        $value = mb_substr($pair, $keyLength + 1, null, '8bit');
        $decodedKey = $this->decodedQueryPart($key);

        if (! $this->names->matches($decodedKey)) {
            return $key.'='.$this->redactQueryValue($value);
        }

        return $this->names->isWrittenTokenCount($decodedKey, $value) ? $pair : $key.'='.SecretScrubber::REDACTION;
    }

    /**
     * $text with every secret that its value alone gives away redacted: a
     * private key ({@see PRIVATE_KEY}) and what {@see redactValuesInLine()}
     * finds. {@see SecretScrubber::scrubDeep()} runs it on every string value
     * on its own, without the key pass, which the keys of an array stand in
     * for there.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redactSecretValues(string $text): string
    {
        return $this->redactValuesInLine($this->redactPrivateKeys($text));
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
                if ($this->matchAt('/\G\s*+[A-Za-z0-9+\/]++={0,2}+-----END/', $value, 0) !== '') {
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
     * The value of a query pair, redacted from the first secret in it on when
     * it is a pair with a sensitive key (`utm_campaign=password=x`). When only
     * its decoded form holds a sensitive pair or JSON key, as that of an
     * encoded URL does (`next=%2Freset%3Ftoken%3Dabc`), the whole value goes.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactQueryValue(string $value): string
    {
        foreach ([$value, $this->decodedQueryPart($value)] as $index => $readable) {
            if (($index === 1 && $readable === $value) || strpbrk($readable, '="') === false) {
                continue;
            }

            $redacted = $this->scrubText($readable, readsCode: false)[0];

            if ($redacted !== $readable) {
                return $index === 1 ? SecretScrubber::REDACTION : mb_strstr($redacted, SecretScrubber::REDACTION, true, '8bit').SecretScrubber::REDACTION;
            }
        }

        return $value;
    }

    /**
     * Part of a query string with its percent-encoding undone, up to three
     * times over, since a URL inside a URL is encoded once more per level.
     */
    private function decodedQueryPart(string $part): string
    {
        for ($level = 0; $level < 3 && str_contains($part, '%'); $level++) {
            $part = urldecode($part);
        }

        return urldecode($part);
    }

    /**
     * $text with the query pairs that hold a percent-encoded character
     * redacted by {@see redactQueryPair()}: the key pass reads a key and a
     * separator as they are written, so it misses `user%5Bpassword%5D=x` and
     * `%3Ftoken%3Dabc`. A part is read once, since a match can start only
     * where one does, and one without an escape is not a match.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactEncodedPairs(string $text): string
    {
        $redacted = preg_replace_callback(
            '~(?<![^\s"\'`<>\\\\&?#])[^\s"\'`<>\\\\&?#%]*+%[0-9A-Fa-f]{2}[^\s"\'`<>\\\\&?#]*+~',
            fn (array $matches): string => $this->redactQueryPair($matches[0]),
            $text,
        );

        if ($redacted === null) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        return $redacted;
    }

    /**
     * The token count at $offset and the offset just past it, when $anchor is
     * the key and separator of one, or null. See
     * {@see SensitiveNames::isTokenCount()}. The number has to end where a
     * value does, or at the punctuation that ends a sentence, so `4096abc` and
     * `4096.abc` are not one. `128_000` is how source writes it.
     *
     * @return array{0: string, 1: int, 2: null}|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function tokenCountAt(string $anchor, string $text, int $offset): ?array
    {
        $nameStart = mb_strlen($this->matchAt('/\G(?:["\'`]|'.self::UNICODE_QUOTE.')/i', $anchor, 0), '8bit');
        $name = mb_substr($anchor, $nameStart, strspn($anchor, self::NAME_CHARACTERS.'.-', $nameStart), '8bit');

        if ($this->names->nameTokenDetails($name)) {
            return $this->tokenDetailsAt($text, $offset);
        }

        if (! $this->names->nameTokenCount($name)) {
            return null;
        }

        $count = $this->matchAt('/\G(?:'.SensitiveNames::COUNT.'|[1-9]\d{0,2}+(?:_\d{3}){1,3}+)(?=[\s"\',;&)\]}]|[.:!?](?:\s|$)|$)/', $text, $offset);

        return $count === '' ? null : [$count, $offset + mb_strlen($count, '8bit'), null];
    }

    /**
     * The details of a token count at $offset, `{"cached_tokens":0}`, and the
     * offset just past them, or null when they hold anything but counts under
     * names of their own, or too many. An object inside one is not read.
     *
     * @return array{0: string, 1: int, 2: null}|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function tokenDetailsAt(string $text, int $offset): ?array
    {
        $quote = '(?:\\\\*+["\']|'.self::ENTITY_QUOTE.'|\\\\++'.self::UNICODE_QUOTE.')';
        $details = $this->matchAt(
            '/(*NO_START_OPT)\G[{\[]\s*+(?:'.$quote.'[\w.\-]++'.$quote.'\s*+(?::|=>)\s*+'.SensitiveNames::COUNT.'\s*+(?:,\s*+|(?=[}\]]))){0,'.self::MAX_TOKEN_DETAILS.'}+[}\]]/i',
            $text,
            $offset,
        );

        if ($details === '') {
            return null;
        }

        if (preg_match_all('/'.$quote.'([\w.\-]++)/i', $details, $names) === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        return array_all($names[1], $this->names->nameTokenDetail(...)) ? [$details, $offset + mb_strlen($details, '8bit'), null] : null;
    }

    /**
     * $text with the secrets that their value alone gives away and that never
     * span lines redacted: the password of a URL ({@see URL_PASSWORD}), a
     * token with a known prefix ({@see PREFIXED_TOKEN}), a Telegram bot token
     * ({@see TELEGRAM_BOT_TOKEN}), the secret part of a Slack or Discord
     * webhook URL ({@see WEBHOOK_URL}) and a password hash
     * ({@see PASSWORD_HASH}). It runs after the key pass, on its output, so it
     * reaches what that pass keeps: a literal under a name nobody listed
     * (`$dsn = 'pgsql://app:secret@db'`), a positional argument and prose.
     * A shape inside a placeholder the key pass left cannot match, since
     * `[REDACTED]` holds none.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactValuesInLine(string $text): string
    {
        return $this->replaceMatches([
            self::URL_PASSWORD => '${1}'.SecretScrubber::REDACTION.'@',
            self::PREFIXED_TOKEN => SecretScrubber::REDACTION,
            self::TELEGRAM_BOT_TOKEN => '${1}${2}'.SecretScrubber::REDACTION,
            self::WEBHOOK_URL => '${1}${2}'.SecretScrubber::REDACTION,
            self::PASSWORD_HASH => SecretScrubber::REDACTION,
        ], $text);
    }

    /**
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactPrivateKeys(string $text): string
    {
        return $this->replaceMatches([self::PRIVATE_KEY => SecretScrubber::REDACTION], $text);
    }

    /**
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactPasswordHashes(string $text): string
    {
        return $this->replaceMatches([self::PASSWORD_HASH => SecretScrubber::REDACTION], $text);
    }

    /**
     * $text with every match of each pattern replaced, in the order given.
     *
     * @param  array<non-empty-string, string>  $replacements  Pattern => replacement.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function replaceMatches(array $replacements, string $text): string
    {
        $replaced = preg_replace(array_keys($replacements), array_values($replacements), $text);

        if ($replaced === null) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        return $replaced;
    }

    /**
     * Whether the lines declare a class that extends `PDO` or `mysqli`, the
     * global class itself and not one whose name merely starts the same. The
     * lines are read as one text, so the class name can sit on a line after
     * `extends`, with blank lines and `//`, `#` or `/* *\/` comments between.
     * A name inside a comment is not the class. Each comment is bounded to
     * {@see MAX_SKIPPED_COMMENT} characters, so a comment that never closes
     * costs a bounded scan per `extends` rather than one to the end of the
     * text.
     *
     * The comment body is a run from zero up, which PCRE2 10.45 to 10.47 can
     * miss a match behind under JIT when it is a character class (see
     * {@see PRIVATE_KEY_LABEL}). This one is not: PCRE2 compiles a
     * negated single character as a character and not as a class, and the
     * fault is in how it reads a class.
     *
     * @param  list<string>  $lines
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function declaresCredentialSubclass(array $lines): bool
    {
        $limit = self::MAX_SKIPPED_COMMENT;
        $between = '(?:\s++|(?://|#)[^\n]{0,'.$limit.'}+(?=\n|$)|/\*(?:[^*]|\*(?!/)){0,'.$limit.'}+\*/)++';
        $found = preg_match('~(?<![\w$])extends'.$between.'\\\\?+(?:pdo|mysqli)(?![\w\\\\])~i', implode("\n", $lines));

        if ($found === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        return $found === 1;
    }

    /**
     * {@see redactString()} and {@see redactSource()} for one string or line.
     * $readsCode says $text is source, where an unquoted value can be
     * code; see {@see redactValue()}. $carried is what the line before left
     * open: its `kind` is one of the `CARRIED_*` constants, `depth` the
     * brackets open inside it and `quote` the quote of a literal it left
     * open, or {@see CARRIED_BLOCK_COMMENT} for a block comment it left open,
     * which is read as a comment up to its end before the value goes on.
     * Comes back with what $text leaves open in turn, or null.
     *
     * Offsets here are byte offsets, as PCRE reports them, hence `8bit` on
     * every length and substring. Every boundary the scrubber cuts at is an
     * ASCII character, so a multibyte character is never split.
     *
     * @param  CarriedState|null  $carried
     * @return array{0: string, 1: CarriedState|null}
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function scrubText(string $text, bool $readsCode, ?array $carried = null): array
    {
        $length = mb_strlen($text, '8bit');
        $scrubbed = '';
        $offset = 0;
        $open = null;

        if ($carried !== null) {
            $start = strspn($text, " \t");
            $scrubbed = mb_substr($text, 0, $start, '8bit');
            $offset = $start;

            if ($carried['quote'] === self::CARRIED_BLOCK_COMMENT) {
                [$commentEnd, $closed] = $this->blockCommentEnd($text, $start);
                $scrubbed .= $this->scrubComment(mb_substr($text, $start, $commentEnd - $start, '8bit'));

                if (! $closed) {
                    return [$scrubbed.mb_substr($text, $commentEnd, null, '8bit'), $carried];
                }

                $offset = $commentEnd;
                $carried['quote'] = null;
            } elseif ($carried['quote'] !== null) {
                [$bodyEnd, $closed] = $this->literalBodyEnd($text, $start, $carried['quote']);
                $scrubbed .= $bodyEnd > $start ? SecretScrubber::REDACTION : '';

                if (! $closed) {
                    return [$scrubbed.mb_substr($text, $bodyEnd, null, '8bit'), $carried];
                }

                $scrubbed .= $carried['quote'];
                $offset = $bodyEnd + 1;
            }

            $fallback = $carried['kind'] === self::CARRIED_FALLBACK
                ? $this->matchAt('/\G(?:\?\?=?+|\?:)[ \t]*+/', $text, $offset)
                : '';
            $scrubbed .= $fallback;
            $offset += mb_strlen($fallback, '8bit');

            $value = match ($carried['kind']) {
                self::CARRIED_VALUE => $this->redactValue($text, $offset, true),
                self::CARRIED_FALLBACK => $fallback === '' ? null : $this->redactValue($text, $offset, true),
                self::CARRIED_CALL => $this->redactCallValue($text, $offset, $readsCode, $carried['depth']),
                default => $this->redactCodeValue($text, $offset, false, $carried['depth']),
            };

            if ($value !== null) {
                $scrubbed .= $value[0];
                [, $offset, $open] = $value;
            }
        }

        while ($offset < $length) {
            $found = preg_match($this->anchorPattern(), $text, $matches, PREG_OFFSET_CAPTURE | PREG_UNMATCHED_AS_NULL, $offset);

            if ($found === false) {
                throw new UnexpectedValueException(preg_last_error_msg());
            }

            if ($found === 0) {
                break;
            }

            $anchorEnd = $matches[0][1] + mb_strlen((string) $matches[0][0], '8bit');
            $value = match (true) {
                ($matches['call'][1] ?? -1) >= 0 => $this->redactCallValue($text, $anchorEnd, $readsCode),
                ($matches['comma'][1] ?? -1) >= 0 => $this->redactNextArgument($text, $matches[0][1], $anchorEnd),
                default => $this->redactAuthorizationValue((string) $matches[0][0], $text, $anchorEnd, $readsCode)
                    ?? $this->tokenCountAt((string) $matches[0][0], $text, $anchorEnd)
                    ?? $this->redactValue($text, $anchorEnd, $readsCode),
            };

            $scrubbed .= mb_substr($text, $offset, $anchorEnd - $offset, '8bit');
            $offset = $anchorEnd;

            if ($value !== null) {
                [$replacement, $offset, $open] = $value;
                $scrubbed .= $replacement;
            }
        }

        return [$scrubbed.mb_substr($text, $offset, null, '8bit'), $open];
    }

    /**
     * The pattern that finds where a secret value starts: a sensitive key and
     * the separator after it.
     *
     * - A key is a token of `[\w.\-]` holding a sensitive fragment, optionally
     *   quoted and optionally closing a subscript: `password=`, `"api_key":`,
     *   `'token' =>`, `$config['db']['password'] =`. A backtick is a quote
     *   too: MySQL quotes a column with it, and the message of a failed query
     *   holds the binding after it. A key in `"` or `'` that closes a call is
     *   one as well, but only before a fallback:
     *   `$request->input('password') ?? 'default'`. Before a comparison it is
     *   not, since `strpos($x, 'token') !== false` is everywhere.
     * - The separator is `=>`, `:`, `=`, `.=`, `??=`, a comparison (`==`,
     *   `===`, `!=`, `!==`) or a fallback (`??`, `?:`), held atomically so
     *   `=>` can never be taken as `=` followed by a value of `>`, nor `??=` as
     *   `??`. `::` is not a separator, so `PersonalAccessToken::findToken()`
     *   stays readable, and neither is the `?` of a full ternary, nor the `:`
     *   between a source file and a line number, `PasswordController.php:33`.
     * - A quoted key followed by `,` is an anchor too:
     *   `define('STRIPE_SECRET', '...')`, `env('API_KEY', '...')`. What of it
     *   is a value is what {@see redactNextArgument()} says.
     * - A call to a function or method whose name holds a sensitive fragment
     *   is an anchor as well, up to its `(`: `Stripe::setApiKey(`,
     *   `$client->setToken(`, `Http::withToken(`. What follows is read as a code
     *   value inside the call's parentheses, so its literals are redacted, every
     *   argument of it, and a call with no literal stays as written. So is a
     *   call on {@see CREDENTIAL_CALLS}, matched by its whole name and allowed
     *   whitespace before its `(`: `new PDO(`, `mysqli_connect (`. A credential
     *   passed by position to any other call is not recognised. A name that
     *   ends in `Exception` or `Error` is not a sensitive call: its argument
     *   is a message, which the error carries as its message anyway, so
     *   `throw new TokenMismatchException('CSRF token mismatch.')` stays
     *   readable.
     *
     * Three details are load-bearing, all of them about cost. It runs on stack
     * traces and log messages, which are the longest, least structured strings
     * the SDK ever touches, and the naive spelling
     * `[\w.\-]*(?:fragment)[\w.\-]*` is quadratic on a long word-character run:
     * every start position re-tries every prefix length. On a 50k run that is
     * billions of steps, which PCRE ends by hitting its backtrack limit.
     *
     * - `(?<![\w.\-])` means a match can only START where a key token can, so a
     *   long word run is entered once instead of once per character. This is
     *   what turns the scan linear.
     * - The prefix is bounded to {@see MAX_KEY_PREFIX} characters. It exists to
     *   keep the full key name in the anchor, and no real key name (`stripe_`,
     *   `user_api_`) comes close. A sensitive fragment buried further than that
     *   into one unbroken token is not recognised, which is the one case this
     *   spelling gives up on deliberately.
     * - Every other repeat is possessive. The characters that can follow a key
     *   are all outside `[\w.\-]`, so giving characters back can never help it
     *   match: the backtracking it would do is pure waste.
     */
    private function anchorPattern(): string
    {
        $variant = (int) $this->readsCredentialSubclass;

        if (isset($this->anchorPatterns[$variant])) {
            return $this->anchorPatterns[$variant];
        }

        [$key, $call] = $this->keyAndCallPatterns();
        $separator = '(?>=>|:(?!:)'.$this->fileReferenceGuard().'|!==?|===?|\.=|\?\?=|\?\?|\?:|=)';

        return $this->anchorPatterns[$variant] = '/(?<![\w.\-])(?:'
            .self::KEY_QUOTE.'?'.$key.$this->keyClose().'\s*+'.$separator.'\s*+'
            .'|(?<comma>["\']'.$key.'["\']'.$this->messageKeyGuard().'\s*+,\s*+)'
            .')|(?<!\w)(?<call>'.$call.')/i';
    }

    /**
     * The sub-patterns for a sensitive key and for the name of a sensitive
     * call up to its `(`, as {@see anchorPattern()} describes them.
     *
     * The key's prefix is a character class repeated from zero up, behind
     * which PCRE2 10.45 to 10.47 can miss a match under JIT (see
     * {@see PRIVATE_KEY_LABEL}). Those versions go wrong while they
     * collect the characters a match can start with: at a class with a zero
     * minimum they stop collecting and leave a count behind, and a literal
     * they read next, from a branch that began earlier, is then repeated
     * over every start position between that branch's beginning and the
     * class. A key is safe from that while at most one character stands
     * before its prefix on every path through a pattern, as the quote does,
     * optional in one alternative and required in the other: with one
     * position or none before the class there is nothing to repeat a literal
     * over. Two characters or more before the key, in any alternative, take
     * that away. The call name's prefix is a `\w` run, which PCRE2 does not
     * compile as a class.
     *
     * @return array{0: string, 1: string}
     */
    private function keyAndCallPatterns(): array
    {
        $alternation = implode('|', array_map(
            static fn (string $fragment): string => preg_quote($fragment, '/'),
            $this->fragments
        ));

        return [
            '[\w.\-]{0,'.self::MAX_KEY_PREFIX.'}(?:'.$alternation.')[\w.\-]*+',
            '(?:\w{0,'.self::MAX_KEY_PREFIX.'}(?:'.$alternation.')\w*+(?<!exception|error)'
                .'|(?:'.implode('|', $this->credentialCalls()).')\s*+)\(',
        ];
    }

    /**
     * What may follow a key in {@see anchorPattern()} and {@see carryPatterns()}
     * before its separator: its closing quote, as it is or escaped, unless it
     * names a validation message, then the `]` of a subscript, the visibility of a dumped
     * property ({@see PROPERTY_VISIBILITY}) or, before a fallback only, the
     * `)` of a call it is the argument of, after any spaces or tabs. Where the
     * fallback is on the next line, $fallbackFollows is false and the `)` is
     * taken without looking for it.
     */
    private function keyClose(bool $fallbackFollows = true): string
    {
        return '(?:'.self::ENTITY_QUOTE.'|\\\\++'.self::UNICODE_QUOTE.'|(?:\\\\++(?=["\']))?+'.self::KEY_QUOTE.'?)'.$this->messageKeyGuard()
            .'(?:\]|'.self::PROPERTY_VISIBILITY.'|(?<=["\'])[ \t]*+\)'.($fallbackFollows ? '(?=\s*+\?[?:])' : '').')?';
    }

    /**
     * A lookbehind, placed just past a key's closing quote, that refuses a
     * quoted key whose last dot segment is a {@see VALIDATION_RULES} entry.
     * Its alternatives are fixed-length words, so it costs a constant per key.
     * They sit at the top level of the lookbehind because a nested alternation
     * of unequal lengths needs PCRE2 10.43, and PHP is often linked to an older
     * system PCRE2.
     */
    private function messageKeyGuard(): string
    {
        return '(?<!'.implode('|', array_map(
            static fn (string $rule): string => '\.'.$rule.'["\']',
            self::VALIDATION_RULES
        )).')';
    }

    /**
     * What refuses the `:` just before it as a separator when a source file's
     * name stands before that and a line number after it, with or without a
     * column (`PasswordInput-B3k9.js:12:3456`). The number has to end where a
     * word does, so `token.js:12ab34` is still a pair. Its lookbehind is
     * written as {@see messageKeyGuard()} says.
     */
    private function fileReferenceGuard(): string
    {
        $file = implode('|', array_map(
            static fn (string $extension): string => '\.'.$extension.':',
            self::SOURCE_FILE_EXTENSIONS
        ));

        return '(?!(?<='.$file.')\d++(?::\d++)?+(?:[.:]?+(?:\s|$)|["\'`,;)\]}<>|\\\\]))';
    }

    /**
     * {@see CREDENTIAL_CALLS}, plus {@see PARENT_CONSTRUCTOR_CALL} while the
     * lines being read declare a subclass of `PDO` or `mysqli`.
     *
     * @return list<string>
     */
    private function credentialCalls(): array
    {
        return $this->readsCredentialSubclass
            ? [...self::CREDENTIAL_CALLS, self::PARENT_CONSTRUCTOR_CALL]
            : self::CREDENTIAL_CALLS;
    }

    /**
     * The redacted form of the value that starts at $offset, the offset just
     * past it and what it leaves open at the end of the line (see
     * {@see scrubText()}), or null when nothing there is a value.
     *
     * Only in source ($readsCode) is an unquoted value read as code, keeping
     * its code and losing its literals. In a message, a trace or a command
     * line, `password=$Up3r`, `Bearer $TOKEN` and `token=(abc)` are not code:
     * the shell or the developer already put the secret there. So outside
     * source an unquoted value is redacted whole, see {@see proseValueEnd()}.
     *
     * @return array{0: string, 1: int, 2: CarriedState|null}|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactValue(string $text, int $offset, bool $readsCode): ?array
    {
        $dumpedEnd = $readsCode ? null : $this->dumpedStringEnd($text, $offset);

        if ($dumpedEnd !== null) {
            return [SecretScrubber::REDACTION, $dumpedEnd, null];
        }

        $scheme = $this->matchAt('/\G(?:bearer|basic|digest)\s++(?![,;&)\]}]|$)/i', $text, $offset);
        $start = $offset + mb_strlen($scheme, '8bit');
        $first = $text[$start] ?? '';

        if ($first === '') {
            return null;
        }

        if ($first === '"' || $first === "'") {
            $quoted = $this->redactQuotedValue($text, $start);

            return $quoted === null ? null : [$scheme.$quoted[0], $quoted[1], $quoted[2]];
        }

        if ($first === '\\') {
            $escaped = $this->redactEscapedValue($text, $start);

            if ($escaped !== null) {
                return [$scheme.$escaped[0], $escaped[1], null];
            }
        }

        $entityQuoted = $first === '&' ? $this->redactEntityQuotedValue($text, $start) : null;

        if ($entityQuoted !== null) {
            return [$scheme.$entityQuoted[0], $entityQuoted[1], null];
        }

        if (! $readsCode) {
            $end = $this->proseValueEnd($text, $start);

            return $end === $start ? null : [$scheme.SecretScrubber::REDACTION, $end, null];
        }

        $heredoc = $this->matchAt('/\G<<<[ \t]*+(["\']?)[A-Za-z_]\w*+\1/', $text, $start);

        if ($heredoc !== '') {
            return [$scheme.$heredoc, $start + mb_strlen($heredoc, '8bit'), null];
        }

        if ($this->startsCodeValue($text, $start)) {
            [$code, $end, $open] = $this->redactCodeValue($text, $start, false);

            return [$scheme.$code, $end, $open];
        }

        $spacedName = $this->spacedCallName($text, $start);

        if ($spacedName !== '') {
            [$code, $end, $open] = $this->redactCodeValue($text, $start + mb_strlen($spacedName, '8bit'), false);

            return [$scheme.SecretScrubber::REDACTION.$code, $end, $open];
        }

        return $this->redactBareValue($text, $start, $scheme);
    }

    /**
     * The redacted form of the argument at $offset, behind the quoted key at
     * $keyOffset and a `,`, or null when it is not the value of that key. A
     * quoted argument is, or the one after an operator, `'token', '=', 'x'`.
     * So is any argument in a {@see WHERE_CALL}, `whereIn('token', ['x'])`,
     * which is read as the rest of that call and can go on on the next line.
     * A closure there is a subquery, whose literals are the names of a table
     * and its columns.
     *
     * @return array{0: string, 1: int, 2: CarriedState|null}|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactNextArgument(string $text, int $keyOffset, int $offset): ?array
    {
        $operator = $this->matchAt(self::COMPARISON_OPERATOR, $text, $offset);
        $start = $offset + mb_strlen($operator, '8bit');

        if (in_array($text[$start] ?? '', ['"', "'"], true)) {
            $value = $this->redactQuotedValue($text, $start);
        } else {
            $insideCall = $this->isWhereArgument($text, $keyOffset);

            if ((! $insideCall && $operator === '') || $this->matchAt('/\G(?:static\s++)?+(?:fn|function)\b/i', $text, $start) !== '') {
                return null;
            }

            $value = $this->redactCodeValue($text, $start, $insideCall);
        }

        return $value === null ? null : [$operator.$value[0], $value[1], $value[2]];
    }

    /**
     * Whether the argument at $offset is the first one of a {@see WHERE_CALL}.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function isWhereArgument(string $text, int $offset): bool
    {
        $bracketEnd = $this->blanksBefore($text, $offset);

        if ($bracketEnd === 0 || $text[$bracketEnd - 1] !== '(') {
            return false;
        }

        $nameEnd = $this->blanksBefore($text, $bracketEnd - 1);
        $nameStart = max(0, $nameEnd - self::MAX_WHERE_CALL);

        return $this->matchAt(self::WHERE_CALL, mb_substr($text, $nameStart, $nameEnd - $nameStart, '8bit'), 0) !== '';
    }

    /**
     * The redacted form of the credential at $offset and the offset just past
     * it, when $anchor is the key of an authorization header and the value is
     * a scheme and more. Null for any other key and any other value, which
     * {@see redactValue()} reads, the `Bearer` and `Basic` schemes included.
     *
     * - `Digest` keeps its name and loses all its parameters, since the secret
     *   is one of the last.
     * - Any other scheme (`Token`, `ApiKey`, `AWS4-HMAC-SHA256`) is redacted
     *   with the one word after it, or with every `name=value` when that word
     *   is one, since any of them can be the secret (`mac`, `oauth_nonce`).
     *   No list of schemes is complete, so the scheme cannot be told from the
     *   first word of prose (`authorization: failed for bob`), which then
     *   loses its second too.
     *
     * In source only a `:` makes such a key, as a header in a literal has it,
     * and code after it or a variable in place of the credential is left to
     * {@see redactValue()}.
     *
     * @return array{0: string, 1: int, 2: null}|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactAuthorizationValue(string $anchor, string $text, int $offset, bool $readsCode): ?array
    {
        $key = $readsCode ? '/authorization["\'`]?+:\s*+$/i' : '/authorization["\'`]?+(?:'.self::PROPERTY_VISIBILITY.'|[\])]*+)\s*+[:=>]++\s*+$/i';

        if ($this->matchAt($key, $anchor, 0) === '') {
            return null;
        }

        $digest = $this->matchAt('/\Gdigest[ \t]++(?=[\w\-]++[ \t]*+=)/i', $text, $offset);

        if ($digest !== '') {
            return [$digest.SecretScrubber::REDACTION, $this->digestParametersEnd($text, $offset + mb_strlen($digest, '8bit')), null];
        }

        if ($readsCode && ($this->startsCodeValue($text, $offset) || $this->spacedCallName($text, $offset) !== '')) {
            return null;
        }

        $credential = $readsCode ? '(?=[\w+\/%])' : '(?![\s"\'`,;&)\]}]|$)';
        $scheme = $this->matchAt('/\G(?!(?:bearer|basic|digest)\s)[a-z][\w.\-]*+[ \t]++'.$credential.'/i', $text, $offset);

        if ($scheme === '') {
            return null;
        }

        $start = $offset + mb_strlen($scheme, '8bit');
        $end = $this->proseValueEnd($text, $start);

        if ($this->opensParameterValue($text, $end)) {
            [$bodyEnd, $closed] = $this->quotedBodyEnd($text, $end);
            $end = $closed ? $bodyEnd + 1 : $bodyEnd;
        }

        $parameters = $this->matchAt(self::AUTHORIZATION_PARAMETERS, $text, $start);

        return [SecretScrubber::REDACTION, max($end, $start + mb_strlen($parameters, '8bit')), null];
    }

    /**
     * Where the parameters of a `Digest` authorization header that start at
     * $offset end: at the end of the line, or at the quote that closes the
     * string the header is in. A quote that opens the value of a parameter is
     * followed to its match, and an escaped one, as in JSON, is passed over.
     */
    private function digestParametersEnd(string $text, int $offset): int
    {
        $position = $offset;

        while (true) {
            $position += strcspn($text, "\\\"'\r\n", $position);

            if (($text[$position] ?? '') === '\\' && ! in_array($text[$position + 1] ?? '', ['', "\r", "\n"], true)) {
                $position += 2;

                continue;
            }

            if (! $this->opensParameterValue($text, $position)) {
                return $position;
            }

            [$bodyEnd, $closed] = $this->quotedBodyEnd($text, $position);

            if (! $closed) {
                return $bodyEnd;
            }

            $position = $bodyEnd + 1;
        }
    }

    /**
     * Whether a quote at $offset opens the value of a `name="value"`
     * parameter. A quote right after the `=` that pads a base64 credential
     * closes the string the header is in, and what follows it then ends a
     * literal or a word.
     */
    private function opensParameterValue(string $text, int $offset): bool
    {
        return in_array($text[$offset] ?? '', ['"', "'"], true)
            && $text[$offset - 1] === '='
            && strspn($text, " \t\r\n.,;)]}", $offset + 1) === 0
            && isset($text[$offset + 1]);
    }

    /**
     * A bare token at $offset redacted whole behind $scheme, or null when
     * there is none.
     *
     * @return array{0: string, 1: int, 2: null}|null
     */
    private function redactBareValue(string $text, int $offset, string $scheme): ?array
    {
        $bareLength = strcspn($text, self::BARE_VALUE_STOPS, $offset);

        if ($bareLength === 0) {
            return null;
        }

        return [$scheme.SecretScrubber::REDACTION, $offset + $bareLength, null];
    }

    /**
     * The offset just past a string as `var_dump()` writes it,
     * `string(6) "S3cr3t"`, when one starts at $offset, or null. Nothing in it
     * is escaped, so it ends where its length in bytes says. When no quote
     * stands there, because the text was cut short or something in the string
     * was redacted before, it ends as any quoted value does.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function dumpedStringEnd(string $text, int $offset): ?int
    {
        $opening = $this->matchAt('/(*NO_START_OPT)\Gstring\(\d{1,9}+\) "/', $text, $offset);

        if ($opening === '') {
            return null;
        }

        $bodyStart = $offset + mb_strlen($opening, '8bit');
        $bodyEnd = $bodyStart + (int) mb_substr($opening, mb_strlen('string(', '8bit'), null, '8bit');

        if (($text[$bodyEnd] ?? '') === '"') {
            return $bodyEnd + 1;
        }

        [$bodyEnd, $closed] = $this->quotedBodyEnd($text, $bodyStart - 1);

        return $closed ? $bodyEnd + 1 : $bodyEnd;
    }

    /**
     * Where an unquoted value outside source that starts at $offset ends: at a
     * bare value's stop, except that a bracket it reaches is followed to its
     * matching close first. So `Hash::make('x')`, `foo(bar, 'baz')` and
     * `(abc)` are redacted whole, and no literal inside one is left behind
     * the placeholder. A `new` before a constructor call is part of the value,
     * so `new Foo('x')` loses `'x'` too.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function proseValueEnd(string $text, int $offset): int
    {
        $position = $offset + mb_strlen($this->matchAt('/\Gnew\s++(?=\\\\?+[A-Za-z_][\w\\\\]*+\()/i', $text, $offset), '8bit');

        while (true) {
            $position += strcspn($text, self::BARE_VALUE_STOPS.'([{', $position);

            if (! in_array($text[$position] ?? '', ['(', '[', '{'], true)) {
                return $position;
            }

            $position = $this->bracketedValueEnd($text, $position);
        }
    }

    /**
     * The offset just past the bracket that closes the one opened at $offset,
     * counting `()[]{}` alike and skipping string literals, escaped ones
     * included, or the end of the line when nothing closes it.
     */
    private function bracketedValueEnd(string $text, int $offset): int
    {
        $length = mb_strlen($text, '8bit');
        $depth = 0;
        $position = $offset;

        while (true) {
            $position += strcspn($text, "\"'()[]{}\\&\r\n", $position);

            if ($position >= $length) {
                return $length;
            }

            $character = $text[$position];

            if ($character === '\\') {
                $escaped = $this->redactEscapedValue($text, $position);
                $position = $escaped === null ? $position + strspn($text, '\\', $position) : $escaped[1];

                continue;
            }

            if ($character === '&') {
                $position = $this->redactEntityQuotedValue($text, $position)[1] ?? $position + 1;

                continue;
            }

            if ($character === "\r" || $character === "\n") {
                return $position;
            }

            if ($character === '"' || $character === "'") {
                [$bodyEnd, $closed] = $this->quotedBodyEnd($text, $position);

                if (! $closed) {
                    return $bodyEnd;
                }

                $position = $bodyEnd + 1;

                continue;
            }

            $depth += str_contains('([{', $character) ? 1 : -1;
            $position++;

            if ($depth === 0) {
                return $position;
            }
        }
    }

    /**
     * Whether a code value starts at $offset: a variable, an opening bracket,
     * an attribute, `new`, `clone`, `fn`, `function`, `static` or `match`, or a name
     * (namespaced with `\` or chained with `.`) directly followed by `(`, `::`,
     * `->` or `?->`, optionally behind one `@` or `!`.
     *
     * A `$` counts only before a character a variable name can start with, so
     * a bcrypt hash such as `$2y$10$...` stays a bare token and is redacted.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function startsCodeValue(string $text, int $offset): bool
    {
        $name = '[A-Za-z_\x80-\xff][\w\x80-\xff]*+';

        return $this->matchAt(
            '/\G[@!]?+(?:\$[A-Za-z_\x80-\xff{$]|[\[({]|#\[|(?:new|clone|fn|function|static|match)(?=[\s(])'
            .'|\\\\?'.$name.'(?:[\\\\.]'.$name.')*+(?:\(|::|\??->))/i',
            $text,
            $offset,
        ) !== '';
    }

    /**
     * The name at $offset when spaces or tabs, and then what
     * {@see startsCodeValue()} looks for after a name, follow it, or `''`. PHP
     * allows `bcrypt ('x')`, but a word spaced from a bracket or an arrow is as
     * likely the secret in a comment (`password: hunter2 (old)`). So the name
     * is redacted as a bare token would be, and only what follows is read as
     * code, which keeps its literals from shipping either way.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function spacedCallName(string $text, int $offset): string
    {
        $name = '[A-Za-z_\x80-\xff][\w\x80-\xff]*+';

        return $this->matchAt(
            '/\G[@!]?+\\\\?'.$name.'(?:[\\\\.]'.$name.')*+(?=[ \t]++(?:\(|::|\??->))/',
            $text,
            $offset,
        );
    }

    /**
     * The arguments of a sensitive call that start at $offset, read as
     * {@see redactCodeValue()} reads them, and then its fallback: a call whose
     * name says it returns a secret, `$user->getToken() ?? 'x'`, falls back to
     * one. So when `??` or `?:` follows the call's closing `)`, the value after
     * it is read as the call's value, and when nothing but blanks follows it,
     * a fallback that starts the next line is. Anything else after it, a
     * comparison or a chained `->value`, leaves it a plain call.
     *
     * The call's own arguments are balanced by the one pass that reads them,
     * so nothing here has to match an argument list.
     *
     * @return array{0: string, 1: int, 2: CarriedState|null}
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactCallValue(string $text, int $offset, bool $readsCode, int $depth = 0): array
    {
        [$code, $end, $open] = $this->redactCodeValue($text, $offset, true, $depth);

        if ($open !== null || ($text[$end] ?? '') !== ')') {
            return [$code, $end, $open];
        }

        $fallback = $this->matchAt('/(*NO_START_OPT)\G\)[ \t]*+(?:\?\?(?!=)|\?:)[ \t]*+/', $text, $end);

        if ($fallback !== '') {
            $after = $end + mb_strlen($fallback, '8bit');
            $value = $this->redactValue($text, $after, $readsCode);

            return $value === null ? [$code.$fallback, $after, null] : [$code.$fallback.$value[0], $value[1], $value[2]];
        }

        $lineEnd = $this->matchAt('/\G\)[ \t]*+$/', $text, $end);

        return $lineEnd === ''
            ? [$code, $end, null]
            : [$code.$lineEnd, $end + mb_strlen($lineEnd, '8bit'), ['kind' => self::CARRIED_FALLBACK, 'depth' => 0, 'quote' => null]];
    }

    /**
     * A code value with the body of every string literal in it redacted, the
     * offset just past it, and what it leaves open when it runs to the end of
     * the line with a bracket or a literal still open. $depth is the brackets
     * already open where it starts, when it goes on from a line before.
     *
     * The value ends at the end of its line, at a closing bracket that has no
     * opening one inside the value (for a call, the one that closes it), at a
     * `,` (not inside a call, where it only separates arguments) or `;` outside
     * every bracket, or where a `?>` starts. A `//`, `/*` or `#` comment ends
     * it too, unless the value is inside a call or a bracket: there the comment
     * is scrubbed as prose and passed over, so a block comment between two
     * arguments costs nothing and a comment that runs to the end of the line
     * leaves the value open for the next one. A literal runs as a quoted value
     * does, so a comma, bracket or comment marker inside one is never taken for
     * the end. This is one pass over the value: each step jumps to the next
     * character that can matter.
     *
     * @return array{0: string, 1: int, 2: CarriedState|null}
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactCodeValue(string $text, int $offset, bool $insideCall, int $depth = 0): array
    {
        $length = mb_strlen($text, '8bit');
        $redacted = '';
        $kept = $offset;
        $position = $offset;
        $openQuote = null;
        $reachedLineEnd = false;

        while (true) {
            $position += strcspn($text, "\"'()[]{},;/#?\r\n", $position);

            if ($position >= $length) {
                $reachedLineEnd = true;

                break;
            }

            $character = $text[$position];
            $next = $text[$position + 1] ?? '';

            if ($character === '"' || $character === "'") {
                [$bodyEnd, $closed] = $this->quotedBodyEnd($text, $position);

                if ($bodyEnd > $position + 1
                    && ! $this->opensHeredoc($text, $position)
                    && ! ($closed && $this->namesLookup($text, $position, $bodyEnd))) {
                    $redacted .= mb_substr($text, $kept, $position + 1 - $kept, '8bit').SecretScrubber::REDACTION;
                    $kept = $bodyEnd;
                }

                $position = $closed ? $bodyEnd + 1 : $bodyEnd;
                $openQuote = $closed ? null : $character;

                continue;
            }

            if ($character === "\r" || $character === "\n") {
                $reachedLineEnd = true;

                break;
            }

            if ($character === '(' || $character === '[' || $character === '{') {
                $depth++;
            } elseif ($character === ')' || $character === ']' || $character === '}') {
                if ($depth === 0) {
                    break;
                }

                $depth--;
            } elseif ($depth === 0 && ($character === ';' || ($character === ',' && ! $insideCall))) {
                break;
            } elseif ($character === '?' && $next === '>') {
                break;
            } elseif (($character === '/' && ($next === '/' || $next === '*')) || ($character === '#' && $next !== '[')) {
                if ($this->scrubbingComment || (! $insideCall && $depth === 0)) {
                    break;
                }

                [$commentEnd, $closed] = $this->commentEnd($text, $position);
                $redacted .= mb_substr($text, $kept, $position - $kept, '8bit')
                    .$this->scrubComment(mb_substr($text, $position, $commentEnd - $position, '8bit'));
                $kept = $position = $commentEnd;

                if (! $closed) {
                    $reachedLineEnd = true;
                    $openQuote = $character === '/' && $next === '*' ? self::CARRIED_BLOCK_COMMENT : null;

                    break;
                }

                continue;
            }

            $position++;
        }

        $open = $reachedLineEnd && ($insideCall || $depth > 0 || $openQuote !== null)
            ? ['kind' => $insideCall ? self::CARRIED_CALL : self::CARRIED_CODE, 'depth' => $depth, 'quote' => $openQuote]
            : null;

        return [$redacted.mb_substr($text, $kept, $position - $kept, '8bit'), $position, $open];
    }

    /**
     * Where the comment that starts at $offset ends, and whether it closes
     * before the end of its line: a block comment just past its closing
     * marker, a line comment at the end of its line.
     *
     * @return array{0: int, 1: bool}
     */
    private function commentEnd(string $text, int $offset): array
    {
        if ($text[$offset] !== '/' || $text[$offset + 1] !== '*') {
            return [$offset + strcspn($text, "\r\n", $offset), false];
        }

        return $this->blockCommentEnd($text, $offset + 2);
    }

    /**
     * Where a block comment that is open at $from ends, just past its closing
     * marker, and whether that marker comes before the end of the line.
     *
     * @return array{0: int, 1: bool}
     */
    private function blockCommentEnd(string $text, int $from): array
    {
        $position = $from;

        while (true) {
            $position += strcspn($text, "*\r\n", $position);

            if (($text[$position] ?? '') !== '*') {
                return [$position, false];
            }

            if (($text[$position + 1] ?? '') === '/') {
                return [$position + 2, true];
            }

            $position++;
        }
    }

    /**
     * A comment inside a code value, scrubbed as prose.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function scrubComment(string $comment): string
    {
        $this->scrubbingComment = true;

        try {
            return $this->scrubText($comment, readsCode: false)[0];
        } finally {
            $this->scrubbingComment = false;
        }
    }

    /**
     * Whether the closed string literal from the quote at $open to the one at
     * $close is a name looked up rather than a value: the first argument of a
     * global `env()`, `getenv()` or `config()` call, or the subscript of
     * `$_ENV` or `$_SERVER`, alone in its slot. `env('DB_PASSWORD', 'x')` names
     * the secret and holds it only in its default. A method or a namespaced
     * function of the same name is not the lookup, and a literal joined onto
     * something else is not a plain name, so both stay redacted.
     */
    private function namesLookup(string $text, int $open, int $close): bool
    {
        $bracketEnd = $this->blanksBefore($text, $open);
        $bracket = $bracketEnd > 0 ? $text[$bracketEnd - 1] : '';
        $after = $close + 1 + strspn($text, " \t", $close + 1);
        $closer = $text[$after] ?? '';
        $nameEnd = $this->blanksBefore($text, $bracketEnd - 1);

        if ($bracket === '[') {
            return $closer === ']' && array_any(
                self::LOOKUP_SUPERGLOBALS,
                fn (string $variable): bool => $this->endsWithAt($text, $nameEnd, $variable, caseInsensitive: false),
            );
        }

        if ($bracket !== '(' || ($closer !== ',' && $closer !== ')')) {
            return false;
        }

        foreach (self::LOOKUP_FUNCTIONS as $function) {
            if (! $this->endsWithAt($text, $nameEnd, $function, caseInsensitive: true)) {
                continue;
            }

            $start = $nameEnd - mb_strlen($function, '8bit');
            if ($start > 0 && $text[$start - 1] === '\\') {
                $start--;
            }

            return $start === 0 || strpbrk($text[$start - 1], self::NAME_CHARACTERS.'$\\>:') === false;
        }

        return false;
    }

    /**
     * The offset where the run of spaces and tabs that ends at $offset starts.
     */
    private function blanksBefore(string $text, int $offset): int
    {
        while ($offset > 0 && ($text[$offset - 1] === ' ' || $text[$offset - 1] === "\t")) {
            $offset--;
        }

        return $offset;
    }

    /**
     * Whether $text holds $needle ending just before $end.
     */
    private function endsWithAt(string $text, int $end, string $needle, bool $caseInsensitive): bool
    {
        $length = mb_strlen($needle, '8bit');

        return $end >= $length && substr_compare($text, $needle, $end - $length, $length, $caseInsensitive) === 0;
    }

    /**
     * Whether the quote at $offset names the marker of a heredoc or nowdoc
     * (`<<<"EOT"`, `<<<'EOT'`) rather than opening a string literal.
     */
    private function opensHeredoc(string $text, int $offset): bool
    {
        $from = max(0, $offset - 16);

        return str_ends_with(mb_rtrim(mb_substr($text, $from, $offset - $from, '8bit'), " \t", '8bit'), '<<<');
    }

    /**
     * A quoted value that starts at $offset, redacted whole with its quotes
     * kept, the offset just past it and what it leaves open when it runs to
     * the end of the line unclosed, or null when its body is empty.
     *
     * A literal concatenated onto it (`'abc' . 'def'`, `'abc' . $x . 'def'`)
     * is part of the same secret, so from a `.` followed by a quote or a `$`
     * on, the value is read on as a code value. A `.` followed by anything
     * else is more likely a full stop in prose.
     *
     * @return array{0: string, 1: int, 2: CarriedState|null}|null
     */
    private function redactQuotedValue(string $text, int $offset): ?array
    {
        [$bodyEnd, $closed] = $this->quotedBodyEnd($text, $offset);

        if ($bodyEnd === $offset + 1) {
            return null;
        }

        $quote = $text[$offset];

        if (! $closed) {
            return [$quote.SecretScrubber::REDACTION, $bodyEnd, ['kind' => self::CARRIED_CODE, 'depth' => 0, 'quote' => $quote]];
        }

        $after = $bodyEnd + 1;
        $dot = $after + strspn($text, " \t", $after);
        $next = $dot + 1 + strspn($text, " \t", $dot + 1);

        if (($text[$dot] ?? '') === '.' && in_array($text[$next] ?? '', ['"', "'", '$'], true)) {
            [$code, $end, $open] = $this->redactCodeValue($text, $after, false);

            return [$quote.SecretScrubber::REDACTION.$quote.$code, $end, $open];
        }

        return [$quote.SecretScrubber::REDACTION.$quote, $after, null];
    }

    /**
     * The value in escaped quotes at $offset with its body redacted, and the
     * offset just past it, or null when no escaped quote stands there. An
     * empty one holds nothing and is left alone.
     *
     * @return array{0: string, 1: int}|null
     */
    private function redactEscapedValue(string $text, int $offset): ?array
    {
        $backslashes = strspn($text, '\\', $offset);
        $quote = $this->matchAt('/\G(?:["\']|'.self::UNICODE_QUOTE.')/i', $text, $offset + $backslashes);

        if ($backslashes === 0 || $quote === '') {
            return null;
        }

        $from = $offset + $backslashes + mb_strlen($quote, '8bit');
        $escapedQuote = mb_substr($text, $offset, $from - $offset, '8bit');
        [$bodyEnd, $closed] = $this->escapedBodyEnd($text, $from, $backslashes, $quote);

        return [
            $escapedQuote.($bodyEnd > $from ? SecretScrubber::REDACTION : '').($closed ? $escapedQuote : ''),
            $closed ? $bodyEnd + mb_strlen($escapedQuote, '8bit') : $bodyEnd,
        ];
    }

    /**
     * The value between two {@see ENTITY_QUOTE}s at $offset with its body
     * redacted, and the offset just past it, or null when none stands there.
     * It ends at the same entity, unless a backslash escapes that, and without
     * one at a `"`, which closes the attribute it is in, or at the end of the
     * line. An empty one holds nothing and is left alone.
     *
     * @return array{0: string, 1: int}|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactEntityQuotedValue(string $text, int $offset): ?array
    {
        $quote = $this->matchAt('/(*NO_START_OPT)\G'.self::ENTITY_QUOTE.'/i', $text, $offset);

        if ($quote === '') {
            return null;
        }

        $from = $offset + mb_strlen($quote, '8bit');
        $body = $this->matchAt('/(*NO_START_OPT)\G(?:[^&"\\\\\r\n]++|\\\\[^\r\n]|&(?!'.mb_substr($quote, 1, null, '8bit').'))++/i', $text, $from);
        $end = $from + mb_strlen($body, '8bit');
        $closingQuote = $this->matchAt('/\G'.$quote.'/i', $text, $end);

        return [
            $quote.($body === '' ? '' : SecretScrubber::REDACTION).$closingQuote,
            $end + mb_strlen($closingQuote, '8bit'),
        ];
    }

    /**
     * Where the body of a literal ends whose own quotes are written behind
     * $backslashes backslashes, and whether such a quote ends it. Each level
     * of JSON in JSON doubles the backslashes there were and adds one before
     * the quote. So at `\"`, a backslash of the value itself is written as
     * four and a quote in it as `\\\"`, and a run of them ends the body only
     * when the one that escapes the closing quote is left over. A quote behind
     * fewer backslashes closes the string around the literal, which was then
     * cut short, and so does a `"` when $quote is a {@see UNICODE_QUOTE}.
     *
     * @return array{0: int, 1: bool}
     */
    private function escapedBodyEnd(string $text, int $from, int $backslashes, string $quote): array
    {
        $length = mb_strlen($text, '8bit');
        $quoteLength = mb_strlen($quote, '8bit');
        $stops = ($quoteLength === 1 ? $quote : '"')."\\\r\n";
        $position = $from;

        while (true) {
            $position += strcspn($text, $stops, $position);

            if ($position >= $length) {
                return [$length, false];
            }

            $run = strspn($text, '\\', $position);

            if (strcasecmp(mb_substr($text, $position + $run, $quoteLength, '8bit'), $quote) !== 0) {
                if ($run === 0) {
                    return [$position, false];
                }

                $position += $run;

                continue;
            }

            if ($run < $backslashes) {
                return [$position, false];
            }

            if (($run - $backslashes) % (2 * ($backslashes + 1)) === 0) {
                return [$position + $run - $backslashes, true];
            }

            $position += $run + $quoteLength;
        }
    }

    /**
     * Where the body of the string literal opened at $offset ends, and whether
     * a closing quote ends it.
     *
     * @return array{0: int, 1: bool}
     */
    private function quotedBodyEnd(string $text, int $offset): array
    {
        return $this->literalBodyEnd($text, $offset + 1, $text[$offset]);
    }

    /**
     * Where the body of a $quote literal that is open at $from ends, and
     * whether a closing quote ends it. A backslash escapes the character after
     * it; the body ends unclosed at a line break or the end of the string.
     *
     * @return array{0: int, 1: bool}
     */
    private function literalBodyEnd(string $text, int $from, string $quote): array
    {
        $length = mb_strlen($text, '8bit');
        $position = $from;

        while (true) {
            $position += strcspn($text, $quote."\\\r\n", $position);

            if ($position >= $length) {
                return [$length, false];
            }

            $character = $text[$position];

            if ($character === $quote) {
                return [$position, true];
            }

            $escaped = $text[$position + 1] ?? '';

            if ($character !== '\\' || $escaped === '' || $escaped === "\r" || $escaped === "\n") {
                return [$position, false];
            }

            $position += 2;
        }
    }

    /**
     * The value of a sensitive key that $line ends in after `=>`, `=`, `.=`,
     * `??=` or a fallback (`??`, `?:`), left for the start of the next line,
     * or else the fallback of a sensitive read $line ends in (a variable, a
     * subscript or a call's quoted argument), or null.
     *
     * @return CarriedState|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function valueCarriedOver(string $line): ?array
    {
        foreach ([self::CARRIED_VALUE, self::CARRIED_FALLBACK] as $kind) {
            $found = preg_match($this->carryPatterns()[$kind], $line);

            if ($found === false) {
                throw new UnexpectedValueException(preg_last_error_msg());
            }

            if ($found === 1) {
                return ['kind' => $kind, 'depth' => 0, 'quote' => null];
            }
        }

        return null;
    }

    /**
     * The patterns {@see valueCarriedOver()} and {@see redactHeredocBodies()}
     * look for at the end of a line: a sensitive key and an assignment
     * followed by nothing, a sensitive key read followed by nothing, or an
     * assignment or a sensitive call's `(` followed by a heredoc opener.
     *
     * @return array{value: string, fallback: string, heredoc: string}
     */
    private function carryPatterns(): array
    {
        $variant = (int) $this->readsCredentialSubclass;

        if (isset($this->carryPatterns[$variant])) {
            return $this->carryPatterns[$variant];
        }

        [$key, $call] = $this->keyAndCallPatterns();
        $assignment = '(?<![\w.\-])'.self::KEY_QUOTE.'?'.$key.$this->keyClose().'\s*+(?:=>|\?\?=|\?\?|\?:|\.=|=)';

        return $this->carryPatterns[$variant] = [
            'value' => '/'.$assignment.'\s*+$/i',
            'fallback' => '/(?<![\w.\-])'.self::KEY_QUOTE.'?'.$key.$this->keyClose(fallbackFollows: false).'\s*+$/i',
            'heredoc' => '/(?:'.$assignment.'|(?<!\w)'.$call.')'
                .'\s*+<<<[ \t]*+(?<quote>["\']?)(?<marker>[A-Za-z_]\w*+)\k<quote>\s*+$/i',
        ];
    }

    /**
     * Replace the body lines of every heredoc or nowdoc that holds a sensitive
     * value, see {@see redactSource()}. A body runs to the line its closing
     * marker starts, or to the end of the window. Besides the openers of
     * {@see carryPatterns()}, a heredoc after `??` or `?:` opens one when what
     * it falls back from is a sensitive read, see {@see fallbackHeredocMarker()}.
     *
     * @param  list<string>  $lines
     * @return list<string>
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function redactHeredocBodies(array $lines): array
    {
        $closing = null;
        $previous = '';

        foreach ($lines as $index => $line) {
            $lineBefore = $previous;
            $previous = $line;

            if ($closing !== null) {
                $indent = strspn($line, " \t");
                $markerLength = mb_strlen($closing, '8bit');

                if (mb_substr($line, $indent, $markerLength, '8bit') === $closing
                    && strspn($line, self::NAME_CHARACTERS, $indent + $markerLength) === 0) {
                    $closing = null;

                    continue;
                }

                if ($indent < mb_strlen($line, '8bit')) {
                    $lines[$index] = mb_substr($line, 0, $indent, '8bit').SecretScrubber::REDACTION;
                }

                continue;
            }

            $found = preg_match($this->carryPatterns()['heredoc'], $line, $matches);

            if ($found === false) {
                throw new UnexpectedValueException(preg_last_error_msg());
            }

            $closing = $found === 1 ? $matches['marker'] : $this->fallbackHeredocMarker($line, $lineBefore);
        }

        return $lines;
    }

    /**
     * The marker of a heredoc or nowdoc that $line opens after `??` or `?:`
     * when what it falls back from is a sensitive read, or null. The read is
     * whatever comes before the separator on $line, or $lineBefore when the
     * separator starts $line. It is recognised as the line pass recognises
     * the read before a fallback on the next line: a sensitive call that the
     * text ends with ({@see redactCallValue()}) or a key the text ends in
     * ({@see valueCarriedOver()}).
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function fallbackHeredocMarker(string $line, string $lineBefore): ?string
    {
        $found = preg_match(
            '/(?:\?\?|\?:)[ \t]*+<<<[ \t]*+(["\']?)(?<marker>[A-Za-z_]\w*+)\1\s*+$/',
            $line,
            $matches,
            PREG_OFFSET_CAPTURE,
        );

        if ($found === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        if ($found === 0) {
            return null;
        }

        $read = mb_substr($line, 0, $matches[0][1], '8bit');
        $read = mb_trim($read, " \t", '8bit') === '' ? $lineBefore : $read;

        if ($read === '') {
            return null;
        }

        $endsInSensitiveRead = ($this->scrubText($read, readsCode: true)[1]['kind'] ?? null) === self::CARRIED_FALLBACK
            || ($this->valueCarriedOver($read)['kind'] ?? null) === self::CARRIED_FALLBACK;

        return $endsInSensitiveRead ? $matches['marker'][0] : null;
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
    private function redactPrivateKeyBodies(array $lines): array
    {
        $marker = '/-----(?<kind>BEGIN|END)'.self::PRIVATE_KEY_LABEL.'/';
        $markers = [];
        $insideKey = null;

        foreach ($lines as $index => $line) {
            if (preg_match_all($marker, $line, $markers[$index], PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) {
                throw new UnexpectedValueException(preg_last_error_msg());
            }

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

        if (preg_match_all('/-----(BEGIN|END)'.self::PRIVATE_KEY_LABEL.'(\s*+$)?+/D', $value, $markers, PREG_SET_ORDER) === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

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
     * @param  list<mixed>  $values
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
    private function isKeyBodyElement(mixed $value): bool
    {
        return is_string($value) && $this->matchAt('/\G\s*+[A-Za-z0-9+\/]++={0,2}+\s*+$/D', $value, 0) !== '';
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

        return $this->matchAt('/\G[A-Za-z0-9+\/]++={0,2}+$/', $body, 0) !== ''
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

    /**
     * What $pattern matches at $offset, where `\G` anchors it, or `''`.
     *
     * A pattern with a literal that every match needs after its first one
     * starts with `(*NO_START_OPT)`. Otherwise PCRE2's JIT first looks for
     * that literal from $offset to the end of $text, on every call.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    private function matchAt(string $pattern, string $text, int $offset): string
    {
        $found = preg_match($pattern, $text, $matches, 0, $offset);

        if ($found === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        return $found === 1 ? $matches[0] : '';
    }
}
