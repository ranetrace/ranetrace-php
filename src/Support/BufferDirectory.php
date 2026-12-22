<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use Ranetrace\Php\Config;

/**
 * Creates the buffer directory for everything that writes in it, unless this
 * process may not. Whoever creates it owns it, and it has to belong to the user
 * that captures: a command that is run as another user, once, would otherwise
 * leave a directory in which no capture can be stored.
 */
final class BufferDirectory
{
    /**
     * @return bool Whether the directory is there.
     */
    public static function ensure(Config $config): bool
    {
        return ! self::isToStayMissing($config) && JsonFile::ensureDirectory($config->bufferPath());
    }

    /**
     * Whether the directory is not there, and this process has to leave it so.
     */
    public static function isToStayMissing(Config $config): bool
    {
        return ! $config->mayCreateBufferPath() && ! is_dir($config->bufferPath());
    }
}
