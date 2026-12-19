import os
import sys
from talos_sdk import Client, TalosError


def main():
    # region talos:init
    app = Client(os.environ["TALOS_SERVER_URL"], os.environ["TALOS_PRODUCT_TOKEN"],
                 os.environ["TALOS_ANCHOR_PUBLIC_KEY"], "1.0.0",
                 state_dir=os.getenv("TALOS_STATE_DIR"))
    # endregion
    if "--public" in sys.argv:
        # region talos:public
        update = app.check(public=True)
        print(update.version or "current")
        return 0
        # endregion
    # region talos:activate
    state = (app.validate() if app.is_activated()
             else app.activate(os.getenv("TALOS_LICENSE_KEY", "")))
    print(state.decision)
    return 0 if state.valid else 1
    # endregion


if __name__ == "__main__":
    try:
        sys.exit(main())
    except TalosError as error:
        sys.exit(error.code or error.error)
