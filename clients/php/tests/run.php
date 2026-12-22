<?php
// Tests of the PHP client. Run: php clients/php/tests/run.php
declare(strict_types=1);

require __DIR__ . '/../src/Stit.php';

use Stit\{Key, Control, Broker, Grant, StitError};

$failures = 0;
function check(bool $ok, string $what): void
{
    global $failures;
    echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n";
    if (!$ok) {
        $failures++;
    }
}

// Byte-identical to the Go implementation for the golden vector.
$v = json_decode(file_get_contents(__DIR__ . '/../../../testdata/vectors/grant.json'), true);
$key = Key::fromSeed(hex2bin($v['clientSeedHex']));
check($key->thumbprint() === $v['clientThumbprint'], 'thumbprint matches the vector');
$claims = json_decode(base64_decode(strtr(explode('.', $v['proof'])[1], '-_', '+/')), true);
check($key->prove($v['grant'], $v['audience'], $claims['iat'], $claims['jti']) === $v['proof'], 'proof is byte-identical to Go');

$k = Key::generate();
check(explode('.', $k->prove('a', 'x', 1, 'j'))[1] !== explode('.', $k->prove('b', 'x', 1, 'j'))[1], 'a proof is bound to one grant');
try {
    Key::fromSeed('short');
    check(false, 'a short seed is refused');
} catch (InvalidArgumentException) {
    check(true, 'a short seed is refused');
}

// Wire format against a local recorder (php -S).
$dir = sys_get_temp_dir() . '/stit-php-' . getmypid();
@mkdir($dir);
file_put_contents($dir . '/router.php', <<<'PHP'
<?php
$log = __DIR__ . '/seen.jsonl';
$body = json_decode(file_get_contents('php://input'), true);
file_put_contents($log, json_encode(['path' => $_SERVER['REQUEST_URI'], 'grant' => $_SERVER['HTTP_STIT_GRANT'] ?? null, 'proof' => $_SERVER['HTTP_STIT_PROOF'] ?? null, 'body' => $body]) . "\n", FILE_APPEND);
header('Content-Type: application/json');
if (str_ends_with($_SERVER['REQUEST_URI'], '/authorize')) { http_response_code(201); echo '{"grant":"g.r.ant","audience":"orders-broker"}'; }
elseif (($body['resource']['id'] ?? '') === 'o-denied') { http_response_code(403); echo '{"error":{"code":"business_condition_not_met","status":403}}'; }
elseif (($body['resource']['id'] ?? '') === 'o-waits') { http_response_code(202); echo '{"operation":"order.refund","result":null,"deferred":{"until":1787500000}}'; }
else { echo '{"operation":"order.refund","result":{"status":"refunded"}}'; }
PHP);
$port = random_int(20000, 40000);
$srv = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", $dir . '/router.php'], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
usleep(400000);
$url = "http://127.0.0.1:$port";
try {
    $g = (new Control($url))->authorize('order.refund', 'order', 'o-1001', $k, 'tok', 'refund-o-1001', 800000);
    $result = (new Broker($url))->call('order.refund', $g, $k, 'order', 'o-1001', null, 800000);
    $seen = array_map(fn($l) => json_decode($l, true), file($dir . '/seen.jsonl', FILE_IGNORE_NEW_LINES));
    check($seen[0]['path'] === '/v1/operations/order.refund/authorize', 'authorize path');
    check($seen[0]['body']['jwk'] === $k->jwk() && $seen[0]['body']['intent'] === 'refund-o-1001', 'authorize body');
    check($result === ['status' => 'refunded'], 'broker result');
    $proof = json_decode(base64_decode(strtr(explode('.', $seen[1]['proof'])[1], '-_', '+/')), true);
    check($seen[1]['grant'] === 'g.r.ant' && $proof['aud'] === 'orders-broker' && $proof['ath'] === Stit\grant_hash('g.r.ant'), 'grant and proof headers');
    try {
        (new Broker($url))->call('order.refund', new Grant('g', 'orders-broker'), $k, 'order', 'o-denied');
        check(false, 'a refusal raises');
    } catch (StitError $e) {
        check($e->status === 403 && $e->reason === 'business_condition_not_met', 'a refusal carries status and reason');
    }
    try {
        (new Broker($url))->call('order.refund', new Grant('g', 'orders-broker'), $k, 'order', 'o-waits');
        check(false, 'a waiting operation is not a result');
    } catch (StitError $e) {
        check($e->status === 202 && $e->reason === 'deferred' && str_ends_with($e->getMessage(), 'until 1787500000'), 'a waiting operation is not a result');
    }
} finally {
    proc_terminate($srv);
    array_map('unlink', glob($dir . '/*'));
    @rmdir($dir);
}
exit($failures === 0 ? 0 : 1);
