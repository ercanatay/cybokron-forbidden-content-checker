<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Scan;

/**
 * Five-part cron expression (minute hour day month weekday) with numeric lists,
 * ranges and steps, evaluated in UTC.
 */
final class CronExpression
{
    private const RANGES = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];

    /** Covers the longest gap between two leap days. */
    private const MAX_DAYS = 366 * 8 + 2;

    /** @param array<int, array<int, true>> $fields */
    private function __construct(
        private readonly array $fields,
        private readonly bool $anyDay,
        private readonly bool $anyWeekday
    ) {
    }

    /**
     * Returns null when the expression is malformed.
     */
    public static function parse(string $expression): ?self
    {
        $parts = preg_split('/\s+/', trim($expression)) ?: [];
        if (count($parts) !== 5) {
            return null;
        }

        $fields = [];
        foreach ($parts as $i => $part) {
            $values = self::parseField($part, ...self::RANGES[$i]);
            if ($values === null) {
                return null;
            }
            $fields[] = $values;
        }

        if (isset($fields[4][7])) {
            $fields[4][0] = true;
        }

        return new self($fields, str_starts_with($parts[2], '*'), str_starts_with($parts[4], '*'));
    }

    /**
     * First matching minute after $from, or null when the date never occurs (e.g. February 30).
     */
    public function nextRun(int $from): ?int
    {
        [$minutes, $hours, , $months] = $this->fields;
        $start = $from - ($from % 60) + 60;
        $day = $start - ($start % 86400);

        for ($i = 0; $i < self::MAX_DAYS; $i++, $day += 86400) {
            if (!isset($months[(int) gmdate('n', $day)]) || !$this->matchesDay($day)) {
                continue;
            }

            for ($hour = 0; $hour < 24; $hour++) {
                if (!isset($hours[$hour])) {
                    continue;
                }
                for ($minute = 0; $minute < 60; $minute++) {
                    $candidate = $day + $hour * 3600 + $minute * 60;
                    if (isset($minutes[$minute]) && $candidate >= $start) {
                        return $candidate;
                    }
                }
            }
        }

        return null;
    }

    private function matchesDay(int $day): bool
    {
        $dayOfMonth = isset($this->fields[2][(int) gmdate('j', $day)]);
        $weekday = isset($this->fields[4][(int) gmdate('w', $day)]);

        // Standard cron: when both day fields are restricted, either one may match.
        return $this->anyDay || $this->anyWeekday ? $dayOfMonth && $weekday : $dayOfMonth || $weekday;
    }

    /**
     * @return array<int, true>|null
     */
    private static function parseField(string $field, int $min, int $max): ?array
    {
        $values = [];
        foreach (explode(',', $field) as $item) {
            if (preg_match('~^(?:\*|(\d{1,2})(?:-(\d{1,2}))?)(?:/(\d{1,2}))?$~', $item, $m, PREG_UNMATCHED_AS_NULL) !== 1) {
                return null;
            }

            $step = (int) ($m[3] ?? 1);
            $start = (int) ($m[1] ?? $min);
            $end = (int) ($m[2] ?? ($m[1] !== null && $m[3] === null ? $start : $max));
            if ($step < 1 || $start < $min || $end > $max || $start > $end) {
                return null;
            }

            foreach (range($start, $end, $step) as $value) {
                $values[$value] = true;
            }
        }

        return $values;
    }
}
