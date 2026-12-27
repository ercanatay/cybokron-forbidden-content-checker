<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Http\Controllers\UiController;

/**
 * Runs public/assets/app.js in a headless Chrome or Chromium and checks what the interface does
 * (tests/ui-behavior.js). Skipped where no browser is installed; CHROME_BIN names another one.
 */
final class UiBehaviorTest extends TestCase
{
    public function run(): void
    {
        $browser = $this->browser();
        if ($browser === null) {
            fwrite(STDOUT, "No Chrome or Chromium found, interface behavior is not tested.\n");
            return;
        }

        $root = dirname(__DIR__);
        $state = [
            'locale' => 'de-DE',
            'rtl' => false,
            'supportedLocales' => ['en-US', 'de-DE'],
            'messages' => json_decode((string) file_get_contents($root . '/locales/de-DE.json'), true),
            'csrfToken' => 'x',
            'user' => ['id' => 1, 'roles' => ['admin']],
            'apiBase' => '/api/v1',
        ];
        // Served with the policy of the real page, so that anything it forbids fails here.
        $nonce = 'dGVzdA==';
        file_put_contents($this->tmpDir() . '/ui-behavior.html', '<!doctype html><html lang="de-DE" dir="ltr"><head><meta charset="utf-8">'
            . '<link rel="stylesheet" href="/public/assets/app.css"></head><body>'
            . '<div class="app" id="app" lang="de-DE" dir="ltr"></div>'
            . '<div class="app overlay" id="overlayHost"><div class="toasts" id="noticeHost"></div></div>'
            . '<script nonce="' . $nonce . '">window.__cspViolations = [];'
            . 'document.addEventListener("securitypolicyviolation", (event) => window.__cspViolations.push(`${event.violatedDirective} ${event.blockedURI} ${event.sourceFile}:${event.lineNumber}`));'
            . 'window.__FCC_STATE__ = ' . json_encode($state, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG) . ';'
            // The first request leaves before the test script runs.
            . 'window.fetch = (...args) => new Promise((resolve) => setTimeout(() => resolve(window.fetch(...args)), 20));</script>'
            . '<script src="/public/assets/app.js"></script>'
            . '<script src="/tests/ui-behavior.js"></script></body></html>');
        file_put_contents($this->tmpDir() . '/ui-router.php', '<?php if ($_SERVER["REQUEST_URI"] !== "/") { return false; }'
            . ' header(' . var_export('Content-Security-Policy: ' . UiController::contentSecurityPolicy($nonce), true) . ');'
            . ' readfile(__DIR__ . "/ui-behavior.html");');
        $url = $this->startServer($this->tmpDir() . '/ui-router.php', $root) . '/';

        $process = proc_open([
            $browser, '--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run', '--window-size=1280,900',
            '--user-data-dir=' . $this->tmpDir() . '/chrome', '--virtual-time-budget=20000', '--dump-dom', $url,
        ], [['file', '/dev/null', 'r'], ['pipe', 'w'], ['file', '/dev/null', 'w']], $pipes);
        $this->assertTrue(is_resource($process), 'Could not start ' . $browser);
        stream_set_blocking($pipes[1], false);
        $dom = '';
        for ($end = time() + 60; !feof($pipes[1]) && time() < $end;) {
            $read = [$pipes[1]];
            $write = $except = null;
            stream_select($read, $write, $except, 1);
            $dom .= (string) fread($pipes[1], 65536);
        }
        fclose($pipes[1]);
        proc_terminate($process);
        proc_close($process);

        $found = preg_match('/<script type="application\/json" id="results">(.*?)<\/script>/s', $dom, $match);
        $this->assertSame(1, $found, 'The browser returned no results.');
        $results = json_decode($match[1], true);
        $this->assertTrue(is_array($results) && count($results) >= 25, 'Expected the results of every step.');
        foreach ($results as $result) {
            $this->assertTrue($result['passed'], $result['name'] . ' (seen: ' . $result['seen'] . ')');
        }
    }

    private function browser(): ?string
    {
        $candidates = [(string) getenv('CHROME_BIN'), '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'];
        foreach (['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser'] as $name) {
            foreach (explode(PATH_SEPARATOR, (string) getenv('PATH')) as $dir) {
                $candidates[] = $dir . '/' . $name;
            }
        }
        foreach ($candidates as $file) {
            if ($file !== '' && is_file($file) && is_executable($file)) {
                return $file;
            }
        }

        return null;
    }
}
