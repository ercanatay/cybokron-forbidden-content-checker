<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

/** Keeps the interface script, its built-in English texts and the self-hosted assets consistent. */
final class UiAssetsTest extends TestCase
{
    public function run(): void
    {
        $root = dirname(__DIR__);
        $assets = $root . '/public/assets';
        $script = (string) file_get_contents($assets . '/app.js');
        $messages = json_decode((string) file_get_contents($root . '/locales/en-US.json'), true);

        // t("key", "English text") and msg("key", "English text")
        $count = preg_match_all('/\b(?:t|msg)\(\s*"([a-z0-9_.]+)",\s*("(?:[^"\\\\]|\\\\.)*")/', $script, $calls, PREG_SET_ORDER);
        $this->assertTrue($count > 100, 'Expected translated texts in app.js.');
        foreach ($calls as [, $key, $literal]) {
            $this->assertSame($messages[$key] ?? null, json_decode($literal), 'Fallback text differs from en-US.json: ' . $key);
        }

        // Placeholders must survive translation.
        foreach (glob($root . '/locales/*.json') ?: [] as $file) {
            foreach (json_decode((string) file_get_contents($file), true) as $key => $text) {
                $this->assertSame($this->placeholders($messages[$key]), $this->placeholders($text), basename($file) . ': placeholders of ' . $key);
            }
        }

        $this->assertTrue(!preg_match('/\.(?:innerHTML|outerHTML)\b|insertAdjacentHTML/', $script), 'app.js must build the page without HTML strings.');

        preg_match_all('/url\(([^)]+)\)/', (string) file_get_contents($assets . '/fonts.css'), $fonts);
        $this->assertTrue($fonts[1] !== [], 'Expected font files in fonts.css.');
        foreach (array_unique($fonts[1]) as $font) {
            $this->assertTrue(is_file($assets . '/' . $font), 'Missing font file: ' . $font);
        }
    }

    /** @return list<string> */
    private function placeholders(string $text): array
    {
        preg_match_all('/\{\w+\}/', $text, $found);
        sort($found[0]);

        return $found[0];
    }
}
