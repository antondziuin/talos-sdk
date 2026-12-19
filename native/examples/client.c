#include "talos.h"
#include <stdio.h>
#include <stdlib.h>
#include "talos_example.h"

int main(int argc, char **argv) {
    // #region talos:init
    TalosClient app = {getenv("TALOS_SERVER_URL"), getenv("TALOS_PRODUCT_TOKEN"),
                       getenv("TALOS_ANCHOR_PUBLIC_KEY"), "1.0.0", talos_example_state_dir()};
    // #endregion
    if (argc == 2 && strcmp(argv[1], "--public") == 0) {
        // #region talos:public
        TalosReply *update = talos_check(app, 1);
        int ok = talos_ok(update);
        puts(!ok ? talos_read_v1(update, "error") :
             talos_flag(update, "available") ? talos_read_v1(update, "version") : "current");
        talos_free_v1(update);
        return ok ? 0 : 1;
        // #endregion
    }
    // #region talos:activate
    TalosReply *status = talos_status(app);
    int bound = talos_flag(status, "activated");
    int ready = talos_ok(status);
    if (!ready) puts(talos_read_v1(status, "error"));
    talos_free_v1(status);
    if (!ready) return 1;
    TalosReply *state = bound ? talos_validate(app) :
                               talos_activate(app, getenv("TALOS_LICENSE_KEY"));
    int valid = talos_flag(state, "valid");
    puts(talos_read_v1(state, talos_ok(state) ? "decision" : "error"));
    talos_free_v1(state);
    return valid ? 0 : 1;
    // #endregion
}
