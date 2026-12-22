<?php

declare(strict_types=1);

use Ranetrace\Php\Buffer\SpoolFile;

/**
 * Another process can finish with a file, and put another in its place, between
 * the moment it is opened here and the moment it is locked.
 */
it('locks an open file only while its path still leads to it', function (Closure $meanwhile, bool $isLocked): void {
    $path = tempDirectory().'/errors.backlog';
    file_put_contents($path, 'the file that was opened');
    $handle = fopen($path, 'rb');

    $meanwhile($path);

    expect(SpoolFile::lockOpened($handle, $path))->toBe($isLocked);
})->with([
    'nothing happened' => [function (string $path): void {}, true],
    'it was removed' => [function (string $path): void {
        unlink($path);
    }, false],
    'it was replaced' => [function (string $path): void {
        file_put_contents($path.'.tmp', 'another file');
        rename($path.'.tmp', $path);
    }, false],
]);
