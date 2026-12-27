<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/bootstrap.php';

set_exception_handler('fcc_handle_exception');

[$app, $router, $request] = fcc_bootstrap();

if ($request->isBodyLargerThan(\ForbiddenChecker\Http\Request::MAX_BODY_BYTES)) {
    \ForbiddenChecker\Http\Response::envelopeError(
        'payload_too_large',
        'The request body is too large.',
        (string) $app->config()['default_locale'],
        \ForbiddenChecker\Support\Utils::traceId(),
        ['limit' => \ForbiddenChecker\Http\Request::MAX_BODY_BYTES],
        413
    );
    exit;
}

$dispatched = $router->dispatch($request);
if (!$dispatched) {
    \ForbiddenChecker\Http\Response::json([
        'success' => false,
        'data' => null,
        'error' => [
            'code' => 'not_found',
            'message' => 'Route not found.',
            'locale' => $app->config()['default_locale'],
            'traceId' => \ForbiddenChecker\Support\Utils::traceId(),
            'details' => ['path' => $request->uriPath(), 'method' => $request->method()],
        ],
        'meta' => [],
    ], 404);
}
