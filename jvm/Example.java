import io.github.antondziuin.talos.TalosClient;

public class Example {
    static String env(String key) { return System.getenv().getOrDefault(key, ""); }
    public static void main(String[] args) {
        // #region talos:init
        var app = new TalosClient(env("TALOS_SERVER_URL"), env("TALOS_PRODUCT_TOKEN"),
            env("TALOS_ANCHOR_PUBLIC_KEY"), "1.0.0", env("TALOS_STATE_DIR"));
        // #endregion
        if (args.length == 1 && args[0].equals("--public")) {
            // #region talos:public
            var offer = app.check(true);
            if (!offer.ok()) { System.err.println(offer.get("error")); System.exit(1); }
            System.out.println(offer.flag("available") ? offer.get("version") : "current");
            return;
            // #endregion
        }
        // #region talos:activate
        var status = app.status();
        if (!status.ok()) { System.err.println(status.get("error")); System.exit(1); }
        var state = status.flag("activated") ? app.validate() : app.activate(env("TALOS_LICENSE_KEY"));
        System.out.println(state.get(state.ok() ? "decision" : "error"));
        if (!state.valid()) System.exit(1);
        // #endregion
    }
}
