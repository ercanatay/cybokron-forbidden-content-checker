<?php

declare(strict_types=1);

namespace ForbiddenChecker\Http\Controllers;

use ForbiddenChecker\Domain\Auth\TokenScope;
use ForbiddenChecker\Http\Request;
use ForbiddenChecker\Http\Response;
use ForbiddenChecker\Support\Utils;

final class UpdateController extends ApiController
{
    public function status(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst', 'viewer'], TokenScope::SCAN_READ);
        if (!$user) {
            return;
        }

        $update = $this->app->updates()->status();
        if (!in_array('admin', $user['roles'], true) || !TokenScope::permits($user, TokenScope::ADMIN_WRITE)) {
            // Command output, file paths and accounts.
            unset($update['lastError'], $update['rollbackMeta'], $update['approvedBy']);
        }

        Response::envelopeSuccess(['update' => $update]);
    }

    public function check(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin'], TokenScope::ADMIN_WRITE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        $payload = $request->json();
        $force = isset($payload['force']) ? (bool) $payload['force'] : false;

        try {
            $state = $this->app->updates()->checkForUpdates($force, (int) $user['id']);
            Response::envelopeSuccess(['update' => $state]);
        } catch (\Throwable $e) {
            Response::envelopeError(
                'update_check_failed',
                $this->safeErrorMessage($e, 'update.check'),
                $locale,
                Utils::traceId(),
                [],
                500
            );
        }
    }

    public function approve(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin'], TokenScope::NONE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        $payload = $request->json();
        $version = trim(Utils::text($payload['version'] ?? ''));
        if ($version === '') {
            Response::envelopeError(
                'validation_error',
                $this->app->translator()->t('error.validation', $locale),
                $locale,
                Utils::traceId(),
                ['version' => 'required'],
                422
            );
            return;
        }

        try {
            $commit = is_string($payload['commit'] ?? null) ? $payload['commit'] : null;
            $state = $this->app->updates()->approveUpdate($version, (int) $user['id'], $commit);
            Response::envelopeSuccess(['update' => $state]);
        } catch (\Throwable $e) {
            Response::envelopeError(
                'update_approval_failed',
                $this->safeErrorMessage($e, 'update.approve'),
                $locale,
                Utils::traceId(),
                [],
                422
            );
        }
    }

    public function revokeApproval(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin'], TokenScope::NONE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        $payload = $request->json();
        $versionRaw = trim(Utils::text($payload['version'] ?? ''));
        $version = $versionRaw === '' ? null : $versionRaw;

        try {
            $state = $this->app->updates()->revokeApproval($version, (int) $user['id']);
            Response::envelopeSuccess(['update' => $state]);
        } catch (\Throwable $e) {
            Response::envelopeError(
                'update_revoke_failed',
                $this->safeErrorMessage($e, 'update.revokeApproval'),
                $locale,
                Utils::traceId(),
                [],
                422
            );
        }
    }
}
