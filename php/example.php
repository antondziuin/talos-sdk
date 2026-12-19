<?php
require_once __DIR__ . '/Talos.php';
use Talos\Client;

function env(string $name): string { return (string)getenv($name); }

// #region talos:init
$app = new Client(env("TALOS_SERVER_URL"), env("TALOS_PRODUCT_TOKEN"),
    env("TALOS_ANCHOR_PUBLIC_KEY"), "1.0.0", env("TALOS_STATE_DIR"));
// #endregion
if (in_array('--public', $argv, true)) {
    // #region talos:public
    $offer = $app->check(true);
    if (!$offer->ok()) { echo $offer->fields['error'], PHP_EOL; exit(1); }
    echo $offer->flag('available') ? $offer->fields['version'] : 'current', PHP_EOL;
    exit(0);
    // #endregion
}
// #region talos:activate
$status = $app->status();
if (!$status->ok()) { echo $status->fields['error'], PHP_EOL; exit(1); }
$state = $status->flag('activated') ? $app->validate() : $app->activate(env("TALOS_LICENSE_KEY"));
echo $state->fields[$state->ok() ? 'decision' : 'error'], PHP_EOL;
exit($state->valid() ? 0 : 1);
// #endregion
