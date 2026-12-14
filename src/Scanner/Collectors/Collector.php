<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Collectors;

use SiteScanner\Scanner\Target;

/**
 * Collectors do network I/O once and return plain facts (observations).
 * Rules later turn observations into findings, so rules never touch the network.
 */
interface Collector
{
    public function name(): string;

    /** @return array<string,mixed> */
    public function collect(Target $target): array;
}
