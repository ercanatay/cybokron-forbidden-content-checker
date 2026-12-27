<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Security;

/**
 * Encrypts single database values with AES-256-GCM. The key is derived from the application secret,
 * so a copy of the database alone does not reveal them.
 */
final class SecretBox
{
    private const PREFIX = 'enc:v1:';
    private const CIPHER = 'aes-256-gcm';
    private const NONCE_BYTES = 12;
    private const TAG_BYTES = 16;

    private readonly string $key;

    public function __construct(#[\SensitiveParameter] string $appSecret, string $purpose)
    {
        $this->key = hash_hkdf('sha256', $appSecret, 32, 'fcc:' . $purpose);
    }

    public static function isSealed(string $value): bool
    {
        return str_starts_with($value, self::PREFIX);
    }

    /** @param string $context Where the value belongs; it cannot be opened anywhere else */
    public function seal(#[\SensitiveParameter] string $value, string $context): string
    {
        $nonce = random_bytes(self::NONCE_BYTES);
        $tag = '';
        $encrypted = openssl_encrypt($value, self::CIPHER, $this->key, OPENSSL_RAW_DATA, $nonce, $tag, $context, self::TAG_BYTES);
        if ($encrypted === false) {
            throw new \RuntimeException('Unable to encrypt a value.');
        }

        return self::PREFIX . base64_encode($nonce . $tag . $encrypted);
    }

    /** @return string|null null when the value was changed, belongs elsewhere or was sealed with another secret */
    public function open(string $sealed, string $context): ?string
    {
        $data = self::isSealed($sealed) ? base64_decode(substr($sealed, strlen(self::PREFIX)), true) : false;
        if ($data === false || strlen($data) < self::NONCE_BYTES + self::TAG_BYTES) {
            return null;
        }

        $value = openssl_decrypt(
            substr($data, self::NONCE_BYTES + self::TAG_BYTES),
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,
            substr($data, 0, self::NONCE_BYTES),
            substr($data, self::NONCE_BYTES, self::TAG_BYTES),
            $context
        );

        return $value === false ? null : $value;
    }
}
