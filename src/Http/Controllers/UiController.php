<?php

declare(strict_types=1);

namespace ForbiddenChecker\Http\Controllers;

use ForbiddenChecker\Http\Request;
use ForbiddenChecker\Http\Response;

final class UiController extends ApiController
{
    /**
     * Where app.js shows its messages. Screen readers announce what is added to a region that already
     * exists, and once per region around it, so the two are empty, side by side and not nested.
     */
    public const NOTICE_HOST = '<div class="toasts" id="noticeHost"><div id="noticeStatus" role="status"></div><div id="noticeAlert" role="alert"></div></div>';

    public static function contentSecurityPolicy(string $nonce): string
    {
        return "default-src 'none'; script-src 'self' 'nonce-$nonce'; style-src 'self'; font-src 'self'; img-src 'self' data:;"
            . " connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
    }

    public function app(Request $request): void
    {
        $user = $this->user($request);
        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        $messages = $this->app->translator()->messages($locale);
        $csrf = $this->app->csrf()->token();
        $rtl = $locale === 'ar-SA';

        $initialState = [
            'locale' => $locale,
            'rtl' => $rtl,
            'supportedLocales' => $this->app->translator()->supportedLocales(),
            'messages' => $messages,
            'csrfToken' => $csrf,
            'user' => $user,
            'apiBase' => '/api/v1',
            'legacyEnabled' => $this->app->config()['compat_legacy_enabled'],
            'tokenDays' => $this->app->config()['api_token_days'],
        ];

        $nonce = base64_encode(random_bytes(18));

        // Styles are bound to .app and its dir attribute, so both hosts carry the locale as well.
        $langDir = 'lang="' . htmlspecialchars($locale, ENT_QUOTES, 'UTF-8') . '" dir="' . ($rtl ? 'rtl' : 'ltr') . '"';

        // The application mark. Inline, so the page requests no /favicon.ico.
        $icon = 'data:image/svg+xml,' . rawurlencode(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36"><rect width="36" height="36" rx="7" fill="#0B4A5F"/>'
            . '<path fill="#fff" d="M7 8h16v4H7zM7 16h5v4H7zM7 24h20v4H7z"/><path fill="#FFE27A" d="M14 13.5h15v9H14z"/></svg>'
        );

        // app.js draws everything. Without JavaScript only this is shown.
        $text = static fn (string $key): string => htmlspecialchars($messages[$key], ENT_QUOTES, 'UTF-8');
        $noScript = '<noscript><main class="splash"><img class="mark-sq" src="' . $icon . '" alt="">'
            . '<h1>' . $text('app.title') . '</h1><p>' . $text('app.no_script') . '</p></main></noscript>';

        $html = '<!doctype html>
<html ' . $langDir . '>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Cybokron Forbidden Content Checker v3</title>
  <link rel="icon" href="' . $icon . '">
  <link rel="stylesheet" href="/assets/fonts.css">
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <div class="app" id="app" ' . $langDir . '>' . $noScript . '</div>
  <div class="app overlay" id="overlayHost" ' . $langDir . '>
    ' . self::NOTICE_HOST . '
  </div>
  <script nonce="' . $nonce . '">window.__FCC_STATE__ = ' . json_encode($initialState, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG) . ';</script>
  <script src="/assets/app.js" defer></script>
</body>
</html>';

        Response::html($html, 200, ['Content-Security-Policy' => self::contentSecurityPolicy($nonce)]);
    }
}
