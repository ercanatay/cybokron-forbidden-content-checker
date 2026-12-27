<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Scan;

use ForbiddenChecker\Support\Utils;

final class ResultScorer
{
    public function score(string $keyword, string $title, string $url, bool $regexMode): int
    {
        $score = 40;

        if (str_contains(Utils::foldCase($title), Utils::foldCase($keyword))) {
            $score += 30;
        }

        if (str_contains(Utils::foldCase($url), Utils::foldCase($keyword))) {
            $score += 15;
        }

        if ($regexMode) {
            $score += 10;
        }

        if (preg_match('/casino|bet|gambl|slot|poker|adult|pharma|crypto/i', $title . ' ' . $url) === 1) {
            $score += 5;
        }

        return max(0, min(100, $score));
    }
}
