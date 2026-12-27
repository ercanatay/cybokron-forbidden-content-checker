<?php

declare(strict_types=1);

namespace ForbiddenChecker\Http\Controllers;

use ForbiddenChecker\App;
use ForbiddenChecker\Domain\Auth\TokenScope;
use ForbiddenChecker\Domain\Scan\LimitExceededException;
use ForbiddenChecker\Http\Request;
use ForbiddenChecker\Http\Response;
use ForbiddenChecker\Support\Utils;

abstract class ApiController
{
    /** How the request of requireAuth() was authenticated: "session" or "token". */
    private string $authType = 'session';

    public function __construct(protected readonly App $app)
    {
    }

    /**
     * @return array<string, mixed>|null
     */
    protected function user(Request $request): ?array
    {
        return $this->app->auth()->currentUser($request);
    }

    /**
     * @param array<int, string> $roles
     * @param string $scope What an API token needs for this endpoint. Tokens are refused unless it is named.
     * @return array<string, mixed>|null
     */
    protected function requireAuth(Request $request, array $roles = [], string $scope = TokenScope::NONE): ?array
    {
        $traceId = Utils::traceId();
        $user = $this->user($request);
        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);

        if (!$user) {
            Response::envelopeError(
                'unauthorized',
                $this->app->translator()->t('error.unauthorized', $locale),
                $locale,
                $traceId,
                [],
                401
            );
            return null;
        }

        if (!$this->app->enforceRateLimit($request, $user)) {
            Response::envelopeError(
                'rate_limited',
                $this->app->translator()->t('error.rate_limited', $locale),
                $locale,
                $traceId,
                [],
                429
            );
            return null;
        }

        if (count($roles) > 0 && !Utils::hasAnyRole((array) ($user['roles'] ?? []), $roles)) {
            Response::envelopeError(
                'forbidden',
                $this->app->translator()->t('error.forbidden', $locale),
                $locale,
                $traceId,
                ['requiredRoles' => $roles],
                403
            );
            return null;
        }

        if (!TokenScope::permits($user, $scope)) {
            Response::envelopeError(
                'forbidden',
                $this->app->translator()->t('error.forbidden', $locale),
                $locale,
                $traceId,
                ['requiredScope' => $scope === TokenScope::NONE ? 'session login' : $scope],
                403
            );
            return null;
        }

        $this->authType = (string) $user['auth_type'];

        return $user;
    }

    /**
     * Records are visible to the whole team, but only their creator and administrators change them.
     *
     * @param array<string, mixed> $user
     */
    protected function requireOwner(array $user, int $ownerId, string $locale): bool
    {
        if ((int) $user['id'] === $ownerId || Utils::hasAnyRole((array) $user['roles'], ['admin'])) {
            return true;
        }

        Response::envelopeError(
            'forbidden',
            $this->app->translator()->t('error.forbidden', $locale),
            $locale,
            Utils::traceId(),
            ['reason' => 'not_owner'],
            403
        );

        return false;
    }

    protected function requireCsrf(Request $request, string $locale): bool
    {
        $traceId = Utils::traceId();
        $method = $request->method();
        if (!in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
            return true;
        }

        // Browsers never add a token on their own. The header alone proves nothing.
        if ($this->authType === 'token') {
            return true;
        }

        $token = $request->header('X-CSRF-Token');
        if ($this->app->csrf()->validate($token)) {
            return true;
        }

        Response::envelopeError(
            'csrf_invalid',
            $this->app->translator()->t('error.csrf_invalid', $locale),
            $locale,
            $traceId,
            [],
            419
        );

        return false;
    }

    protected function limitExceeded(LimitExceededException $e, string $locale): void
    {
        Response::envelopeError(
            'limit_exceeded',
            $this->app->translator()->t('error.limit_exceeded', $locale),
            $locale,
            Utils::traceId(),
            ['field' => $e->field, 'limit' => $e->limit],
            422
        );
    }

    /**
     * Records who changed what. The kind of login is kept, because a token can be used by others.
     *
     * @param array<string, mixed> $user
     * @param array<string, mixed> $details
     */
    protected function audit(array $user, string $event, array $details): void
    {
        $this->app->auth()->audit((int) $user['id'], $event, $details + ['via' => $this->authType]);
    }

    /**
     * Log the full exception internally and return a safe, generic message.
     * Only exposes the real message when app_debug is enabled.
     */
    protected function safeErrorMessage(\Throwable $e, string $context): string
    {
        $this->app->logger()->error($context . ': ' . $e->getMessage(), [
            'exception' => get_class($e),
            'file' => $e->getFile(),
            'line' => $e->getLine(),
        ]);

        if ($this->app->config()['app_debug'] ?? false) {
            return $e->getMessage();
        }

        return 'An internal error occurred.';
    }

    protected function checkAnonymousRateLimit(Request $request, string $locale): bool
    {
        if ($this->app->enforceRateLimit($request, null)) {
            return true;
        }

        Response::envelopeError(
            'rate_limited',
            $this->app->translator()->t('error.rate_limited', $locale),
            $locale,
            Utils::traceId(),
            [],
            429
        );
        return false;
    }
}
