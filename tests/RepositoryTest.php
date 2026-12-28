<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

/** Files that no other test runs: the CI workflow, the Dockerfile and the documentation. */
final class RepositoryTest extends TestCase
{
    public function run(): void
    {
        $root = dirname(__DIR__);

        foreach (glob($root . '/.github/workflows/*.yml') ?: [] as $file) {
            $workflow = (string) file_get_contents($file);
            preg_match_all('/^\s*(?:-\s+)?uses:\s*(\S+)(.*)$/m', $workflow, $actions, PREG_SET_ORDER);
            $this->assertTrue($actions !== []);
            foreach ($actions as [, $action, $comment]) {
                $this->assertTrue(preg_match('/^[\w.-]+\/[\w.\/-]+@[0-9a-f]{40}$/D', $action) === 1, basename($file) . ': pin the commit of ' . $action);
                $this->assertTrue(preg_match('/^ # v?\d+\.\d+\.\d+$/D', $comment) === 1, basename($file) . ': name the version of ' . $action);
            }
            $this->assertTrue(preg_match('/^permissions: \{\}$/m', $workflow) === 1 && !str_contains($workflow, ': write'), basename($file) . ': permissions');
        }

        // tests/docker-smoke.sh checks the image itself.
        $dockerfile = (string) file_get_contents($root . '/Dockerfile');
        preg_match_all('/^USER (\S+)$/m', $dockerfile, $users);
        $this->assertTrue($users[1] !== [] && !in_array(explode(':', end($users[1]))[0], ['0', 'root'], true), 'The container must not run as root.');
        $this->assertTrue(preg_match('/^FROM \S+@sha256:[0-9a-f]{64}$/m', $dockerfile) === 1, 'Pin the base image.');

        // What is pinned gets no updates by itself, so Dependabot has to know every such file.
        $dependabot = (string) file_get_contents($root . '/.github/dependabot.yml');
        $this->assertSame(1, preg_match('/^version: 2$/m', $dependabot));
        preg_match_all('/^  - package-ecosystem: (\S+)\n    directory: \/\n    schedule:\n      interval: weekly$/m', $dependabot, $ecosystems);
        $this->assertSame(['docker', 'github-actions', 'composer'], $ecosystems[1]);
        $this->assertSame(count($ecosystems[1]), substr_count($dependabot, 'package-ecosystem:'));
        // The version of PHP in the image must be one that CI tests.
        $this->assertSame(1, preg_match('/^FROM php:(\d+\.\d+)-apache@/m', $dockerfile, $image));
        $this->assertTrue(str_contains((string) file_get_contents($root . '/.github/workflows/ci.yml'), "php-version: '$image[1]'"), 'CI tests another version of PHP than the image has.');

        // A release is named everywhere.
        $version = trim((string) file_get_contents($root . '/VERSION'));
        $this->assertTrue(str_contains((string) file_get_contents($root . '/README.md'), "Current release: **[v$version](https://github.com/ercanatay/cybokron-forbidden-content-checker/releases/tag/v$version)**"), 'README.md: current release');
        preg_match('/^## \[(\d[^\]]*)\] - \d{4}-\d{2}-\d{2}$/m', (string) file_get_contents($root . '/CHANGELOG.md'), $release);
        $this->assertSame($version, $release[1] ?? null, 'CHANGELOG.md: latest release');

        // Links and settings in the documentation exist.
        $example = (string) file_get_contents($root . '/.env.example');
        foreach (['README.md', 'docs/SECURITY.md'] as $name) {
            $text = (string) file_get_contents($root . '/' . $name);
            preg_match_all('/\]\((?!https?:)([^)#]*)(?:#([^)]+))?\)/', $text, $links, PREG_SET_ORDER);
            foreach ($links as $link) {
                $target = $link[1] === '' ? $root . '/' . $name : dirname($root . '/' . $name) . '/' . $link[1];
                $this->assertTrue(is_file($target), $name . ': ' . $link[0]);
                if (isset($link[2])) {
                    $this->assertTrue(in_array($link[2], $this->anchors((string) file_get_contents($target)), true), $name . ': ' . $link[0]);
                }
            }
            preg_match_all('/\bFCC_[A-Z_]+\b/', $text, $settings);
            foreach (array_unique($settings[0]) as $setting) {
                $this->assertTrue(preg_match('/^' . $setting . '=/m', $example) === 1, $name . ' names an unknown setting: ' . $setting);
            }
        }
    }

    /** @return array<int, string> */
    private function anchors(string $markdown): array
    {
        preg_match_all('/^#+ (.+)$/m', $markdown, $headings);

        return array_map(static fn (string $heading): string => str_replace(' ', '-', (string) preg_replace('/[^\w\- ]/u', '', mb_strtolower(trim($heading), 'UTF-8'))), $headings[1]);
    }
}
