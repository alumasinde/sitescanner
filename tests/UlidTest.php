<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Support\Ulid;

final class UlidTest extends TestCase
{
    public function testGenerateProducesValidId(): void
    {
        $id = Ulid::generate();
        self::assertSame(26, strlen($id));
        self::assertTrue(Ulid::isValid($id));
    }

    public function testGeneratesUniqueIds(): void
    {
        $ids = [];
        for ($i = 0; $i < 50; $i++) {
            $ids[] = Ulid::generate();
        }
        self::assertSame(50, count(array_unique($ids)));
    }

    public function testIsValidRejectsBadIds(): void
    {
        self::assertFalse(Ulid::isValid(''));
        self::assertFalse(Ulid::isValid('abc'));
        // I, L, O and U are excluded from Crockford base32
        self::assertFalse(Ulid::isValid('IIIIIIIIIIIIIIIIIIIIIIIIII'));
        self::assertFalse(Ulid::isValid('OOOOOOOOOOOOOOOOOOOOOOOOOO'));
        self::assertFalse(Ulid::isValid(strtolower(Ulid::generate())));
        self::assertFalse(Ulid::isValid(Ulid::generate() . 'X'));
        self::assertFalse(Ulid::isValid('../../etc/passwd'));
    }

    public function testIdsSortByCreationTime(): void
    {
        $a = Ulid::generate();
        usleep(2000);
        $b = Ulid::generate();
        self::assertLessThan(0, strcmp($a, $b));
    }
}
