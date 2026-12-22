<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use UnexpectedValueException;

/**
 * Redacts the secrets that their own shape gives away, whatever name they
 * stand under or without one: the password of a URL, a token with a known
 * prefix, a Telegram bot token, the secret part of a Slack or Discord webhook
 * URL and a password hash. A private key is one as well, but it spans lines,
 * see {@see SecretPrivateKeyRedactor}.
 *
 * @internal
 */
final class SecretShapeRedactor
{
    /**
     * The password in the userinfo of a URL, `pgsql://app:secret@db`, with
     * the scheme, `//` (or the `\/\/` of a JSON-encoded URL) and user name in
     * group 1, kept, and the password in group 2. See
     * {@see redactValuesInLine()}.
     *
     * The password runs to the LAST `@` of the authority, so the unencoded
     * `@` in `mysql://root:p@ss@db` stays inside it rather than leaving `ss`
     * behind. Finding that `@` is the one place this pattern backtracks, and
     * it is bounded: the authority it walks back over stops at the first `/`,
     * and every later match attempt needs a `//` of its own, so no character
     * is walked over by more than one attempt. The scheme can start only where
     * a scheme token can, and every other repeat is possessive, for the
     * reasons {@see SecretTextRedactor::anchorPattern()} gives.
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
     * $text with the secrets that their value alone gives away and that never
     * span lines redacted: the password of a URL ({@see URL_PASSWORD}), a
     * token with a known prefix ({@see PREFIXED_TOKEN}), a Telegram bot token
     * ({@see TELEGRAM_BOT_TOKEN}), the secret part of a Slack or Discord
     * webhook URL ({@see WEBHOOK_URL}) and a password hash
     * ({@see PASSWORD_HASH}). {@see SecretTextRedactor} runs it after the key
     * pass, on its output, so it reaches what that pass keeps: a literal under
     * a name nobody listed (`$dsn = 'pgsql://app:secret@db'`), a positional
     * argument and prose. A shape inside a placeholder the key pass left
     * cannot match, since `[REDACTED]` holds none.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public function redactValuesInLine(string $text): string
    {
        return Pcre::replace([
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
    public function redactPasswordHashes(string $text): string
    {
        return Pcre::replace([self::PASSWORD_HASH => SecretScrubber::REDACTION], $text);
    }
}
