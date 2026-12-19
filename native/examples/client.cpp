#include "talos.hpp"
#include <cstdlib>
#include <iostream>
#include "talos_example.h"

std::string env(const char* name) {
    const auto* v = std::getenv(name);
    return v ? v : "";
}
int main(int argc, char** argv) {
    // #region talos:init
    talos::Client app(env("TALOS_SERVER_URL"), env("TALOS_PRODUCT_TOKEN"),
                      env("TALOS_ANCHOR_PUBLIC_KEY"), "1.0.0", talos_example_state_dir());
    // #endregion
    if (argc == 2 && std::string(argv[1]) == "--public") {
        // #region talos:public
        auto update = app.check(true);
        std::cout << (!update.ok() ? update.get("error") :
            update.flag("available") ? update.get("version") : "current") << '\n';
        return update.ok() ? 0 : 1;
        // #endregion
    }
    // #region talos:activate
    auto status = app.status();
    if (!status.ok()) { std::cerr << status.get("error") << '\n'; return 1; }
    auto state = status.flag("activated") ? app.validate() : app.activate(env("TALOS_LICENSE_KEY"));
    std::cout << state.get(state.ok() ? "decision" : "error") << '\n';
    return state.valid() ? 0 : 1;
    // #endregion
}
