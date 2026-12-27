<?php

declare(strict_types=1);

namespace ForbiddenChecker\Http\Controllers;

use ForbiddenChecker\Domain\Auth\TokenScope;
use ForbiddenChecker\Domain\Scan\DomainPolicy;
use ForbiddenChecker\Domain\Scan\LimitExceededException;
use ForbiddenChecker\Domain\Scan\SuppressionService;
use ForbiddenChecker\Http\Request;
use ForbiddenChecker\Http\Response;
use ForbiddenChecker\Support\Utils;

final class ConfigController extends ApiController
{
    public function listDomainPolicies(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst', 'viewer'], TokenScope::SCAN_READ);
        if (!$user) {
            return;
        }

        $stmt = $this->app->pdo()->query('SELECT id, list_type, domain, created_by, created_at FROM domain_policies ORDER BY list_type, domain');
        Response::envelopeSuccess(['items' => $stmt->fetchAll() ?: []]);
    }

    public function upsertDomainPolicy(Request $request): void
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
        $listType = strtolower(trim(Utils::text($payload['listType'] ?? '')));
        $domain = DomainPolicy::hostOf(Utils::text($payload['domain'] ?? ''));

        if (!in_array($listType, ['allow', 'deny'], true) || $domain === null) {
            Response::envelopeError('validation_error', $this->app->translator()->t('error.validation', $locale), $locale, Utils::traceId(), [], 422);
            return;
        }

        $stmt = $this->app->pdo()->prepare(
            "INSERT INTO domain_policies (list_type, domain, created_by, created_at)
             VALUES (:list_type, :domain, :created_by, datetime('now'))"
        );
        $stmt->execute([
            ':list_type' => $listType,
            ':domain' => $domain,
            ':created_by' => (int) $user['id'],
        ]);

        $id = (int) $this->app->pdo()->lastInsertId();
        $this->audit($user, 'domain_policy.created', ['id' => $id, 'listType' => $listType, 'domain' => $domain]);

        Response::envelopeSuccess(['id' => $id, 'domain' => $domain], [], 201);
    }

    /**
     * @param array<string, string> $params
     */
    public function deleteDomainPolicy(Request $request, array $params): void
    {
        $user = $this->requireAuth($request, ['admin'], TokenScope::ADMIN_WRITE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        $stmt = $this->app->pdo()->prepare('DELETE FROM domain_policies WHERE id = :id RETURNING id, list_type AS listType, domain');
        $stmt->execute([':id' => (int) ($params['id'] ?? 0)]);
        $deleted = $stmt->fetchAll()[0] ?? null;
        if ($deleted === null) {
            Response::envelopeError('not_found', $this->app->translator()->t('error.not_found', $locale), $locale, Utils::traceId(), [], 404);
            return;
        }

        $this->audit($user, 'domain_policy.deleted', $deleted);

        Response::envelopeSuccess(['deleted' => true]);
    }

    public function listSuppressionRules(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst', 'viewer'], TokenScope::SCAN_READ);
        if (!$user) {
            return;
        }

        $stmt = $this->app->pdo()->query('SELECT id, name, pattern, scope_domain, is_active, created_by, created_at FROM suppression_rules ORDER BY id DESC');
        Response::envelopeSuccess(['items' => $stmt->fetchAll() ?: []]);
    }

    public function createSuppressionRule(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst'], TokenScope::SCAN_WRITE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        $payload = $request->json();
        $name = trim(Utils::text($payload['name'] ?? ''));
        $pattern = trim(Utils::text($payload['pattern'] ?? ''));
        $scopeDomain = trim(Utils::text($payload['scopeDomain'] ?? ''));

        $scope = $scopeDomain === '' ? null : DomainPolicy::hostOf($scopeDomain);
        $problem = match (true) {
            $name === '' => ['name' => 'required'],
            $pattern === '' || !Utils::isValidRegex($pattern) => ['pattern' => 'invalid_regex'],
            SuppressionService::isTooBroad($pattern) => ['pattern' => 'matches_everything'],
            $scopeDomain !== '' && $scope === null => ['scopeDomain' => 'invalid'],
            default => null,
        };
        if ($problem !== null) {
            Response::envelopeError('validation_error', $this->app->translator()->t('error.validation', $locale), $locale, Utils::traceId(), $problem, 422);
            return;
        }

        $stmt = $this->app->pdo()->prepare(
            "INSERT INTO suppression_rules
             (name, pattern, scope_domain, is_active, created_by, created_at)
             VALUES (:name, :pattern, :scope_domain, 1, :created_by, datetime('now'))"
        );
        $stmt->execute([
            ':name' => $name,
            ':pattern' => $pattern,
            ':scope_domain' => $scope,
            ':created_by' => (int) $user['id'],
        ]);
        $id = (int) $this->app->pdo()->lastInsertId();
        $this->audit($user, 'suppression_rule.created', ['id' => $id, 'name' => $name, 'pattern' => $pattern, 'scopeDomain' => $scope]);

        Response::envelopeSuccess(['id' => $id], [], 201);
    }

    /**
     * @param array<string, string> $params
     */
    public function toggleSuppressionRule(Request $request, array $params): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst'], TokenScope::SCAN_WRITE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        $id = (int) ($params['id'] ?? 0);
        $active = (bool) ($request->json()['active'] ?? true);
        $owner = $this->app->pdo()->prepare('SELECT created_by FROM suppression_rules WHERE id = :id');
        $owner->execute([':id' => $id]);
        $ownerId = $owner->fetchAll(\PDO::FETCH_COLUMN)[0] ?? null;
        if ($ownerId === null) {
            Response::envelopeError('not_found', $this->app->translator()->t('error.not_found', $locale), $locale, Utils::traceId(), [], 404);
            return;
        }
        if (!$this->requireOwner($user, (int) $ownerId, $locale)) {
            return;
        }

        $this->app->pdo()->prepare('UPDATE suppression_rules SET is_active = :active WHERE id = :id')
            ->execute([':active' => (int) $active, ':id' => $id]);
        $this->audit($user, 'suppression_rule.toggled', ['id' => $id, 'active' => $active]);

        Response::envelopeSuccess(['id' => $id, 'active' => $active]);
    }

    public function listScanProfiles(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst', 'viewer'], TokenScope::SCAN_READ);
        if (!$user) {
            return;
        }

        $stmt = $this->app->pdo()->query('SELECT id, name, keywords_json, options_json, created_by, created_at FROM scan_profiles ORDER BY id DESC');
        $rows = $stmt->fetchAll() ?: [];
        foreach ($rows as &$row) {
            $row['keywords'] = json_decode((string) ($row['keywords_json'] ?? '[]'), true) ?: [];
            $row['options'] = json_decode((string) ($row['options_json'] ?? '{}'), true) ?: [];
        }
        unset($row);

        Response::envelopeSuccess(['items' => $rows]);
    }

    public function createScanProfile(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst'], TokenScope::SCAN_WRITE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        $payload = $request->json();
        $name = trim(Utils::text($payload['name'] ?? ''));
        $keywords = $payload['keywords'] ?? [];
        $options = $payload['options'] ?? [];

        if ($name === '' || !is_array($keywords) || count($keywords) === 0) {
            Response::envelopeError('validation_error', $this->app->translator()->t('error.validation', $locale), $locale, Utils::traceId(), [], 422);
            return;
        }

        try {
            $this->app->scan()->limits()->check([], array_values($keywords));
        } catch (LimitExceededException $e) {
            $this->limitExceeded($e, $locale);
            return;
        }

        $stmt = $this->app->pdo()->prepare(
            "INSERT INTO scan_profiles (name, keywords_json, options_json, created_by, created_at)
             VALUES (:name, :keywords_json, :options_json, :created_by, datetime('now'))"
        );
        $stmt->execute([
            ':name' => $name,
            ':keywords_json' => json_encode($keywords, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            ':options_json' => json_encode(is_array($options) ? $options : [], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            ':created_by' => (int) $user['id'],
        ]);

        $id = (int) $this->app->pdo()->lastInsertId();
        $this->audit($user, 'scan_profile.created', ['id' => $id, 'name' => $name]);

        Response::envelopeSuccess(['id' => $id], [], 201);
    }

    public function listKeywordSets(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst', 'viewer'], TokenScope::SCAN_READ);
        if (!$user) {
            return;
        }

        $setsStmt = $this->app->pdo()->query('SELECT id, name, description, created_by, created_at FROM keyword_sets ORDER BY id DESC');
        $sets = $setsStmt->fetchAll() ?: [];

        foreach ($sets as &$set) {
            $termsStmt = $this->app->pdo()->prepare('SELECT id, keyword, group_type FROM keyword_terms WHERE keyword_set_id = :id ORDER BY id ASC');
            $termsStmt->execute([':id' => (int) $set['id']]);
            $set['terms'] = $termsStmt->fetchAll() ?: [];
        }
        unset($set);

        Response::envelopeSuccess(['items' => $sets]);
    }

    public function createKeywordSet(Request $request): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst'], TokenScope::SCAN_WRITE);
        if (!$user) {
            return;
        }

        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);
        if (!$this->requireCsrf($request, $locale)) {
            return;
        }

        $payload = $request->json();
        $name = trim(Utils::text($payload['name'] ?? ''));
        $description = trim(Utils::text($payload['description'] ?? ''));
        $terms = $payload['terms'] ?? [];

        if ($name === '' || !is_array($terms) || count($terms) === 0) {
            Response::envelopeError('validation_error', $this->app->translator()->t('error.validation', $locale), $locale, Utils::traceId(), [], 422);
            return;
        }

        try {
            $this->app->scan()->limits()->check([], array_column($terms, 'keyword'));
        } catch (LimitExceededException $e) {
            $this->limitExceeded($e, $locale);
            return;
        }

        $this->app->pdo()->beginTransaction();

        try {
            $setStmt = $this->app->pdo()->prepare(
                "INSERT INTO keyword_sets (name, description, created_by, created_at)
                 VALUES (:name, :description, :created_by, datetime('now'))"
            );
            $setStmt->execute([
                ':name' => $name,
                ':description' => $description,
                ':created_by' => (int) $user['id'],
            ]);

            $setId = (int) $this->app->pdo()->lastInsertId();
            $termStmt = $this->app->pdo()->prepare(
                "INSERT INTO keyword_terms (keyword_set_id, keyword, group_type, created_at)
                 VALUES (:keyword_set_id, :keyword, :group_type, datetime('now'))"
            );

            foreach ($terms as $term) {
                if (!is_array($term)) {
                    continue;
                }
                $keyword = trim(Utils::text($term['keyword'] ?? ''));
                $groupType = strtolower(trim(Utils::text($term['groupType'] ?? 'include')));
                if ($keyword === '' || !in_array($groupType, ['include', 'exclude'], true)) {
                    continue;
                }
                $termStmt->execute([
                    ':keyword_set_id' => $setId,
                    ':keyword' => $keyword,
                    ':group_type' => $groupType,
                ]);
            }

            $this->app->pdo()->commit();
        } catch (\Throwable $e) {
            $this->app->pdo()->rollBack();
            throw $e;
        }

        $this->audit($user, 'keyword_set.created', ['id' => $setId, 'name' => $name]);

        Response::envelopeSuccess(['id' => $setId], [], 201);
    }
}
