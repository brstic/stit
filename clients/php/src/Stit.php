<?php
/**
 * Thin STIT client for PHP applications: an Ed25519 key that grants are bound
 * to, a grant request to the control plane over mutual TLS, and a broker call
 * with a proof of possession. Its proofs are byte-identical to the Go
 * implementation's (testdata/vectors/grant.json).
 *
 * Requirements: PHP >= 8.1 with ext-sodium and ext-curl (ext-curl only for
 * Control and Broker).
 */

declare(strict_types=1);

namespace Stit;

final class StitError extends \RuntimeException
{
    public function __construct(public readonly int $status, public readonly string $reason, string $message = '')
    {
        parent::__construct(trim("$status $reason: $message", ': '));
    }
}

function b64(string $data): string
{
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function compact(array $obj): string
{
    // The same bytes Go's encoding/json produces for these small objects.
    return json_encode($obj, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
}

/** The `ath` claim: base64url(SHA-256(grant)). */
function grant_hash(string $grant): string
{
    return b64(hash('sha256', $grant, true));
}

final class Key
{
    private function __construct(private string $secret, public readonly string $public)
    {
    }

    public static function generate(): self
    {
        $pair = sodium_crypto_sign_keypair();
        return new self(sodium_crypto_sign_secretkey($pair), sodium_crypto_sign_publickey($pair));
    }

    public static function fromSeed(string $seed): self
    {
        if (strlen($seed) !== 32) {
            throw new \InvalidArgumentException('an Ed25519 seed is 32 bytes');
        }
        $pair = sodium_crypto_sign_seed_keypair($seed);
        return new self(sodium_crypto_sign_secretkey($pair), sodium_crypto_sign_publickey($pair));
    }

    public function jwk(): array
    {
        return ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => b64($this->public)];
    }

    /** RFC 7638 thumbprint (the grant's cnf.jkt). */
    public function thumbprint(): string
    {
        return b64(hash('sha256', compact(['crv' => 'Ed25519', 'kty' => 'OKP', 'x' => b64($this->public)]), true));
    }

    /** A proof of possession for one use of $grant at $audience. */
    public function prove(string $grant, string $audience, ?int $now = null, ?string $jti = null): string
    {
        $header = ['alg' => 'EdDSA', 'typ' => 'stit-pop+jwt', 'jwk' => $this->jwk()];
        $claims = ['ath' => grant_hash($grant), 'aud' => $audience, 'iat' => $now ?? time(), 'jti' => $jti ?? bin2hex(random_bytes(16))];
        $input = b64(compact($header)) . '.' . b64(compact($claims));
        return $input . '.' . b64(sodium_crypto_sign_detached($input, $this->secret));
    }
}

final class Grant
{
    public function __construct(public readonly string $grant, public readonly string $audience, public readonly array $raw = [])
    {
    }
}

/** Shared HTTP for Control and Broker (mutual TLS with the workload certificate). */
abstract class Endpoint
{
    public function __construct(
        protected string $url,
        protected ?string $cert = null,
        protected ?string $key = null,
        protected ?string $ca = null,
        protected int $timeout = 30,
    ) {
        $this->url = rtrim($url, '/');
    }

    protected function post(string $path, array $body, array $headers = []): array
    {
        $ch = curl_init($this->url . $path);
        $h = ['Content-Type: application/json'];
        foreach ($headers as $k => $v) {
            $h[] = "$k: $v";
        }
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => compact($body),
            CURLOPT_HTTPHEADER => $h,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
        ]);
        if ($this->cert) {
            curl_setopt($ch, CURLOPT_SSLCERT, $this->cert);
            curl_setopt($ch, CURLOPT_SSLKEY, $this->key);
        }
        if ($this->ca) {
            curl_setopt($ch, CURLOPT_CAINFO, $this->ca);
        }
        $raw = curl_exec($ch);
        if ($raw === false) {
            throw new StitError(0, 'transport', curl_error($ch));
        }
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $out = json_decode((string) $raw, true) ?? [];
        if ($status < 200 || $status >= 300) {
            throw new StitError($status, $out['error']['code'] ?? 'unknown', $out['error']['message'] ?? '');
        }
        return $out;
    }
}

/** The control plane's instance API. */
final class Control extends Endpoint
{
    public function authorize(string $operation, string $resourceType, string $resourceId, Key $key, ?string $subjectToken = null, ?string $intent = null, ?int $amount = null, ?array $params = null): Grant
    {
        $body = ['resource' => ['type' => $resourceType, 'id' => $resourceId], 'jwk' => $key->jwk()];
        if ($subjectToken) {
            $body['subjectToken'] = $subjectToken;
        }
        if ($intent) {
            $body['intent'] = $intent;
        }
        if ($amount) {
            $body['amount'] = $amount;
        }
        if ($params !== null) {
            $body['params'] = $params;
        }
        $out = $this->post("/v1/operations/$operation/authorize", $body);
        return new Grant($out['grant'], $out['audience'], $out);
    }
}

/** An operation broker. */
final class Broker extends Endpoint
{
    /**
     * Performs the operation; throws StitError on a refusal. A status of 202
     * with the reason "deferred" is not a refusal: the operation was accepted
     * and waits for its budget. Ask again with the same intent and a new grant.
     */
    public function call(string $operation, Grant $grant, Key $key, string $resourceType, string $resourceId, ?array $params = null, ?int $amount = null, ?string $approval = null): mixed
    {
        $body = ['resource' => ['type' => $resourceType, 'id' => $resourceId]];
        if ($params !== null) {
            $body['params'] = $params;
        }
        if ($amount) {
            $body['amount'] = $amount;
        }
        if ($approval) {
            $body['approval'] = $approval;
        }
        $out = $this->post("/v1/operations/$operation", $body, ['Stit-Grant' => $grant->grant, 'Stit-Proof' => $key->prove($grant->grant, $grant->audience)]);
        if (!empty($out['deferred'])) {
            throw new StitError(202, 'deferred', 'until ' . ($out['deferred']['until'] ?? ''));
        }
        return $out['result'] ?? null;
    }
}
