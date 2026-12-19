<?php
declare(strict_types=1);

namespace Talos;

final class Result
{
    public function __construct(public readonly array $fields) {}
    public function ok(): bool { return $this->fields['error'] === ''; }
    public function flag(string $key): bool { return $this->ok() && ($this->fields[$key] ?? '') === 'true'; }
    public function valid(): bool { return $this->flag('valid'); }
}

/** PHP CLI, ext-ffi. Keep FFI disabled on untrusted web hosts. */
final class Client
{
    private \FFI $lib;
    public function __construct(
        private string $url, private string $token, private string $anchor,
        private string $version, private string $dir = '', ?string $library = null
    ) {
        $file = $library ?? (string)getenv('TALOS_LIBRARY');
        if (!preg_match('~^(?:/|[A-Za-z]:[\\\\/])~', $file) || !is_file($file)) {
            throw new \InvalidArgumentException('Set TALOS_LIBRARY to an absolute path');
        }
        $this->lib = \FFI::cdef('
            void *talos_call_v1(const char *, const char *, const char *, const char *,
                                const char *, const char *, const char *, const char *);
            const char *talos_read_v1(const void *, const char *);
            void talos_free_v1(void *);', $file);
    }

    private function call(string $op, string $arg = '', string $target = ''): Result
    {
        $args = [$op, $this->url, $this->token, $this->anchor, $this->version, $this->dir, $arg, $target];
        foreach ($args as $text) {
            if (str_contains($text, "\0")) throw new \InvalidArgumentException('Embedded NUL');
        }
        $p = $this->lib->talos_call_v1(...$args);
        if ($p === null) throw new \RuntimeException('Missing native result');
        try {
            $fields = [];
            foreach (['error', 'status', 'code', 'decision', 'valid', 'offline', 'activated',
                'features', 'expires', 'grace_until', 'available', 'targets', 'version',
                'sequence', 'mandatory', 'downloaded', 'sha256'] as $k) {
                $fields[$k] = $this->lib->talos_read_v1($p, $k);
            }
            return new Result($fields);
        } finally {
            $this->lib->talos_free_v1($p);
        }
    }

    public function status(): Result { return $this->call('status'); }
    public function activate(#[\SensitiveParameter] string $key): Result { return $this->call('activate', $key); }
    public function validate(): Result { return $this->call('validate'); }
    public function heartbeat(): Result { return $this->call('heartbeat'); }
    public function deactivate(): Result { return $this->call('deactivate'); }
    public function check(bool $public = false): Result { return $this->call($public ? 'public_check' : 'check'); }
    public function download(string $path, string $target, bool $public = false): Result
    {
        return $this->call($public ? 'public_download' : 'download', $path, $target);
    }
}
