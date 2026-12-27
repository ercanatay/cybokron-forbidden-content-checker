<?php

declare(strict_types=1);

namespace ForbiddenChecker\Http\Controllers;

use ForbiddenChecker\Domain\Auth\LoginThrottledException;
use ForbiddenChecker\Domain\Auth\TokenScope;
use ForbiddenChecker\Http\Request;
use ForbiddenChecker\Http\Response;
use ForbiddenChecker\Support\Utils;

final class AuthController extends ApiController
{
    private const MAX_LOGIN_BYTES = 16384;

    public function login(Request $request): void
    {
        $locale = $this->app->translator()->resolveLocale($request);
        if (!$this->checkAnonymousRateLimit($request, $locale)) {
            return;
        }

        // A form on another site can send any other type, and would log the visitor in as somebody else.
        if (preg_match('~^application/json\s*(?:;|$)~i', $request->header('Content-Type') ?? '') !== 1) {
            Response::envelopeError(
                'unsupported_media_type',
                $this->app->translator()->t('error.validation', $locale),
                $locale,
                Utils::traceId(),
                ['contentType' => 'application/json'],
                415
            );
            return;
        }

        if ($request->isBodyLargerThan(self::MAX_LOGIN_BYTES)) {
            Response::envelopeError(
                'payload_too_large',
                $this->app->translator()->t('error.validation', $locale),
                $locale,
                Utils::traceId(),
                ['limit' => self::MAX_LOGIN_BYTES],
                413
            );
            return;
        }

        $payload = $request->json();
        $email = $payload['email'] ?? '';
        $password = $payload['password'] ?? '';
        $otpCode = $payload['otpCode'] ?? null;
        $otpCode = is_int($otpCode) ? (string) $otpCode : $otpCode;
        $email = is_string($email) ? trim($email) : '';

        // 254 is the longest address that mail servers accept.
        $isValid = $email !== '' && mb_strlen($email, 'UTF-8') <= 254
            && is_string($password) && $password !== '' && strlen($password) <= 1024
            && ($otpCode === null || is_string($otpCode));
        if (!$isValid) {
            Response::envelopeError(
                'validation_error',
                $this->app->translator()->t('error.validation', $locale),
                $locale,
                Utils::traceId(),
                ['email' => 'required', 'password' => 'required'],
                422
            );
            return;
        }

        try {
            $user = $this->app->auth()->login($email, $password, $otpCode, $request->ip(), $request->userAgent());
            Response::envelopeSuccess([
                'user' => $user,
                'csrfToken' => $this->app->csrf()->token(),
            ]);
        } catch (LoginThrottledException $e) {
            header('Retry-After: ' . $e->retryAfter);
            Response::envelopeError(
                'rate_limited',
                $this->app->translator()->t('error.rate_limited', $locale),
                $locale,
                Utils::traceId(),
                ['retryAfter' => $e->retryAfter],
                429
            );
        } catch (\RuntimeException $e) {
            // Not even debug mode tells which part was wrong: that would confirm the password.
            Response::envelopeError(
                'auth_failed',
                $this->app->translator()->t('error.auth_failed', $locale),
                $locale,
                Utils::traceId(),
                [],
                401
            );
        }
    }

    public function logout(Request $request): void
    {
        $user = $this->requireAuth($request, [], TokenScope::NONE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        $this->app->auth()->logout((int) $user['id']);
        Response::envelopeSuccess(['message' => $this->app->translator()->t('auth.logged_out', $locale)]);
    }

    public function me(Request $request): void
    {
        $user = $this->requireAuth($request, [], TokenScope::ANY);
        if (!$user) {
            return;
        }

        Response::envelopeSuccess([
            'user' => $user,
            'csrfToken' => $this->app->csrf()->token(),
        ]);
    }

    public function issueToken(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst'], TokenScope::NONE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        $payload = $request->json();
        $name = trim(Utils::text($payload['name'] ?? 'api-token'));
        $scope = trim(Utils::text($payload['scope'] ?? TokenScope::DEFAULT));
        $expiresAt = isset($payload['expiresAt']) ? trim((string) $payload['expiresAt']) : null;

        $problem = match (true) {
            $name === '' || mb_strlen($name, 'UTF-8') > 100 => ['name' => 'max_100_characters'],
            !TokenScope::isValid($scope) => ['scope' => 'unknown'],
            in_array(TokenScope::ADMIN_WRITE, TokenScope::known($scope), true) && !in_array('admin', $user['roles'], true) => ['scope' => 'admin_role_required'],
            default => null,
        };

        $token = null;
        if ($problem === null) {
            try {
                $token = $this->app->auth()->issueApiToken((int) $user['id'], $name, $scope, $expiresAt ?: null);
            } catch (\InvalidArgumentException) {
                $problem = ['expiresAt' => 'future_date_required', 'maxDays' => $this->app->config()['api_token_max_days']];
            }
        }

        if ($token === null) {
            Response::envelopeError(
                'validation_error',
                $this->app->translator()->t('error.validation', $locale),
                $locale,
                Utils::traceId(),
                (array) $problem,
                422
            );
            return;
        }

        Response::envelopeSuccess([
            'id' => $token['id'],
            'token' => $token['token'],
            'name' => $name,
            'scope' => $scope,
            'expiresAt' => $token['expiresAt'],
        ], [], 201);
    }

    public function listTokens(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst'], TokenScope::NONE);
        if (!$user) {
            return;
        }

        Response::envelopeSuccess(['items' => $this->app->auth()->listApiTokens($this->tokenOwner($user))]);
    }

    /**
     * @param array<string, string> $params
     */
    public function revokeToken(Request $request, array $params): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst'], TokenScope::NONE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        if (!$this->app->auth()->revokeApiToken((int) ($params['id'] ?? 0), $this->tokenOwner($user), (int) $user['id'])) {
            Response::envelopeError('not_found', $this->app->translator()->t('error.not_found', $locale), $locale, Utils::traceId(), [], 404);
            return;
        }

        Response::envelopeSuccess(['revoked' => true]);
    }

    /**
     * Administrators manage the tokens of every account.
     *
     * @param array<string, mixed> $user
     */
    private function tokenOwner(array $user): ?int
    {
        return in_array('admin', $user['roles'], true) ? null : (int) $user['id'];
    }
}
