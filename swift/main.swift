import Foundation

func env(_ name: String) -> String { ProcessInfo.processInfo.environment[name] ?? "" }

// #region talos:init
let app = TalosClient(env("TALOS_SERVER_URL"), env("TALOS_PRODUCT_TOKEN"),
                      env("TALOS_ANCHOR_PUBLIC_KEY"), "1.0.0", env("TALOS_STATE_DIR"))
// #endregion
if CommandLine.arguments.contains("--public") {
    // #region talos:public
    let offer = app.check(isPublic: true)
    guard offer.ok else { print(offer["error"]); exit(1) }
    print(offer.flag("available") ? offer["version"] : "current")
    exit(0)
    // #endregion
}
// #region talos:activate
let status = app.status()
guard status.ok else { print(status["error"]); exit(1) }
let state = status.flag("activated") ? app.validate() : app.activate(env("TALOS_LICENSE_KEY"))
print(state[state.ok ? "decision" : "error"])
exit(state.valid ? 0 : 1)
// #endregion
