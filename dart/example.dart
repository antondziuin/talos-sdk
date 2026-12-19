import 'dart:io';
import 'lib/talos.dart';

String env(String key) => Platform.environment[key] ?? '';

void main(List<String> args) {
  // #region talos:init
  final app = TalosClient(env("TALOS_SERVER_URL"), env("TALOS_PRODUCT_TOKEN"),
      env("TALOS_ANCHOR_PUBLIC_KEY"), "1.0.0",
      stateDir: env("TALOS_STATE_DIR"));
  // #endregion
  if (args.contains('--public')) {
    // #region talos:public
    final offer = app.check(public: true);
    if (!offer.ok) {
      print(offer['error']);
      exit(1);
    }
    print(offer.flag('available') ? offer['version'] : 'current');
    return;
    // #endregion
  }
  // #region talos:activate
  final status = app.status();
  if (!status.ok) {
    print(status['error']);
    exit(1);
  }
  final state = status.flag('activated')
      ? app.validate()
      : app.activate(env("TALOS_LICENSE_KEY"));
  print(state[state.ok ? 'decision' : 'error']);
  if (!state.valid) exit(1);
  // #endregion
}
