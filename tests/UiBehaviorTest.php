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
    /** Seconds. Only a browser that hangs needs them. */
    private const TIMEOUT = 120;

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
            . '<div class="app overlay" id="overlayHost">' . UiController::NOTICE_HOST . '</div>'
            . '<script nonce="' . $nonce . '">window.__cspViolations = [];'
            . 'document.addEventListener("securitypolicyviolation", (event) => window.__cspViolations.push(`${event.violatedDirective} ${event.blockedURI} ${event.sourceFile}:${event.lineNumber}`));'
            . 'window.__FCC_STATE__ = ' . json_encode($state, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG) . ';'
            // The first request leaves before the test script runs.
            . 'window.fetch = (...args) => new Promise((resolve) => setTimeout(() => resolve(window.fetch(...args)), 20));</script>'
            . '<script src="/public/assets/app.js"></script>'
            . '<script src="/tests/ui-behavior.js"></script></body></html>');
        // The script sends its results when it is done, however long that takes.
        $results = $this->tmpDir() . '/ui-results.json';
        file_put_contents($this->tmpDir() . '/ui-router.php', '<?php if ($_SERVER["REQUEST_URI"] === "/results") {'
            . ' file_put_contents(__DIR__ . "/ui-results.part", file_get_contents("php://input"));'
            . ' rename(__DIR__ . "/ui-results.part", __DIR__ . "/ui-results.json"); return true; }'
            . ' if ($_SERVER["REQUEST_URI"] !== "/") { return false; }'
            . ' header(' . var_export('Content-Security-Policy: ' . UiController::contentSecurityPolicy($nonce), true) . ');'
            . ' readfile(__DIR__ . "/ui-behavior.html");');
        $url = $this->startServer($this->tmpDir() . '/ui-router.php', $root) . '/';

        // Real time, not --virtual-time-budget: that clock runs ahead of work the browser has not finished.
        $log = $this->tmpDir() . '/chrome.log';
        $process = proc_open([
            $browser, '--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run', '--window-size=1280,900',
            '--enable-logging=stderr', '--user-data-dir=' . $this->tmpDir() . '/chrome', $url,
        ], [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', $log, 'w']], $pipes);
        $this->assertTrue(is_resource($process), 'Could not start ' . $browser);
        $started = microtime(true);
        while (!is_file($results) && microtime(true) - $started < self::TIMEOUT && proc_get_status($process)['running']) {
            usleep(20000);
        }
        $waited = round(microtime(true) - $started, 1);
        $this->stop($process);

        $this->assertTrue(is_file($results), "The browser sent no results within $waited seconds. Its last messages:\n" . substr((string) file_get_contents($log), -3000));
        $results = json_decode((string) file_get_contents($results), true);
        foreach ($results as $number => $result) {
            $this->assertTrue($result['passed'], sprintf('Check %d of %d: %s (seen: %s)', $number + 1, count($results), $result['name'], $result['seen']));
        }
        $this->assertTrue(count($results) >= 60, 'Only ' . count($results) . ' checks were made.');
    }

    /** @param resource $process */
    private function stop($process): void
    {
        proc_terminate($process);
        for ($i = 0; $i < 250 && proc_get_status($process)['running']; $i++) {
            usleep(20000);
        }
        proc_terminate($process, 9);
        proc_close($process);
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
