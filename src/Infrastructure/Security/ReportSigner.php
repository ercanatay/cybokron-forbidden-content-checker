<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Security;

/**
 * Signs reports with a key pair of this installation. The certificate contains the public half and
 * is all that somebody needs to check a report; it is self-signed, so it has to be handed over in a
 * trustworthy way once.
 */
final class ReportSigner
{
    private const FLAGS = OPENSSL_CMS_DETACHED | OPENSSL_CMS_BINARY;

    public function __construct(private readonly string $keyFile)
    {
    }

    /** PEM certificate, or null as long as nothing has been signed. */
    public function certificate(): ?string
    {
        return is_file($this->keyFile) ? $this->read()['certificate'] : null;
    }

    public function certificateOrCreate(): string
    {
        return $this->key()['certificate'];
    }

    /** SHA-256 of a certificate, as shown by openssl and by PDF readers. */
    public static function fingerprint(string $certificate): string
    {
        return (string) openssl_x509_fingerprint($certificate, 'sha256');
    }

    /** Detached CMS signature (DER) of the content. */
    public function sign(string $content): string
    {
        $key = $this->key();

        return self::withFiles(['content' => $content, 'signature' => ''], static function (array $files) use ($key): string {
            if (!openssl_cms_sign($files['content'], $files['signature'], $key['certificate'], $key['private'], null, self::FLAGS, OPENSSL_ENCODING_DER)) {
                throw new \RuntimeException('Unable to sign the report: ' . self::opensslError());
            }

            return (string) file_get_contents($files['signature']);
        });
    }

    /**
     * Whether the signature belongs to the content and was made with the given key. The dates and the
     * issuer of the certificate do not matter, because the key itself is what the caller trusts.
     *
     * @param string $trusted Certificate or public key (PEM)
     */
    public static function verify(string $content, string $signature, string $trusted): bool
    {
        $trustedKey = self::publicKey($trusted);
        if ($trustedKey === null) {
            throw new \RuntimeException('The certificate or public key cannot be read.');
        }

        return self::withFiles(['content' => $content, 'signature' => $signature, 'signer' => ''], static function (array $files) use ($trustedKey): bool {
            $valid = @openssl_cms_verify($files['content'], self::FLAGS | OPENSSL_CMS_NOVERIFY, $files['signer'], [], null, null, null, $files['signature'], OPENSSL_ENCODING_DER);
            self::opensslError();
            $signer = (string) file_get_contents($files['signer']);

            return $valid === true && substr_count($signer, '-----BEGIN CERTIFICATE-----') === 1 && self::publicKey($signer) === $trustedKey;
        });
    }

    private static function publicKey(string $pem): ?string
    {
        $key = @openssl_pkey_get_public($pem);
        self::opensslError();

        return $key === false ? null : (openssl_pkey_get_details($key) ?: [])['key'] ?? null;
    }

    /** @return array{private: string, certificate: string} */
    private function key(): array
    {
        if (is_file($this->keyFile)) {
            return $this->read();
        }

        $directory = dirname($this->keyFile);
        if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Unable to create the directory of the report key.');
        }

        // Two first reports at the same time must not end up with two keys.
        $lock = fopen($directory . '/.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            throw new \RuntimeException('Unable to lock the directory of the report key.');
        }
        try {
            clearstatcache(true, $this->keyFile);
            if (!is_file($this->keyFile)) {
                $temporary = $this->keyFile . '.new';
                // The umask lets the group in if web server and worker are different users.
                if (file_put_contents($temporary, self::generate()) === false || !chmod($temporary, 0660 & ~umask()) || !rename($temporary, $this->keyFile)) {
                    throw new \RuntimeException('Unable to store the report key.');
                }
            }

            return $this->read();
        } finally {
            fclose($lock);
        }
    }

    /**
     * A damaged key is an error. Replacing it silently would make earlier reports look forged.
     *
     * @return array{private: string, certificate: string}
     */
    private function read(): array
    {
        $pem = (string) @file_get_contents($this->keyFile);
        $found = preg_match('/-----BEGIN PRIVATE KEY-----.+?-----END PRIVATE KEY-----\n/s', $pem, $private) === 1
            && preg_match('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----\n/s', $pem, $certificate) === 1;
        if (!$found || !openssl_x509_check_private_key($certificate[0], $private[0])) {
            throw new \RuntimeException('The report key cannot be read: ' . $this->keyFile);
        }

        return ['private' => $private[0], 'certificate' => $certificate[0]];
    }

    private static function generate(): string
    {
        // Own settings, because the file of the system may be missing or different.
        $config = "[req]\ndistinguished_name=dn\n[dn]\n[ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n";

        return self::withFiles(['config' => $config], static function (array $files): string {
            $options = [
                'config' => $files['config'],
                'digest_alg' => 'sha256',
                'x509_extensions' => 'ext',
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
                'private_key_bits' => 3072,
                'encrypt_key' => false,
            ];
            $key = openssl_pkey_new($options);
            $request = $key === false ? false : openssl_csr_new(['commonName' => 'Forbidden Content Checker reports'], $key, $options);
            $certificate = is_bool($request) ? false : openssl_csr_sign($request, null, $key, 3650, $options, random_int(1, PHP_INT_MAX));
            if ($certificate === false || !openssl_x509_export($certificate, $certificatePem) || !openssl_pkey_export($key, $privatePem, null, $options)) {
                throw new \RuntimeException('Unable to create the report key: ' . self::opensslError());
            }
            self::opensslError();

            return $privatePem . $certificatePem;
        });
    }

    /**
     * The CMS functions of PHP work with files only.
     *
     * @template T
     * @param array<string, string> $contents
     * @param callable(array<string, string>): T $callback Gets the paths
     * @return T
     */
    private static function withFiles(array $contents, callable $callback): mixed
    {
        $files = [];
        try {
            foreach ($contents as $name => $content) {
                $file = tempnam(sys_get_temp_dir(), 'fcc'); // readable by its owner only
                if ($file === false) {
                    throw new \RuntimeException('Unable to create a temporary file.');
                }
                $files[$name] = $file;
                if (file_put_contents($file, $content) !== strlen($content)) {
                    throw new \RuntimeException('Unable to write a temporary file.');
                }
            }

            return $callback($files);
        } finally {
            array_map('unlink', $files);
        }
    }

    /** Empties the error queue of OpenSSL and returns the newest entry. */
    private static function opensslError(): string
    {
        $last = '';
        while (($error = openssl_error_string()) !== false) {
            $last = $error;
        }

        return $last;
    }
}
