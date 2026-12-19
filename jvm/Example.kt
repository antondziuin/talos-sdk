import io.github.antondziuin.talos.*
import kotlin.system.exitProcess

private fun env(key: String) = System.getenv(key).orEmpty()
fun main(args: Array<String>) {
    // #region talos:init
    val app = TalosClient(env("TALOS_SERVER_URL"), env("TALOS_PRODUCT_TOKEN"),
        env("TALOS_ANCHOR_PUBLIC_KEY"), "1.0.0", env("TALOS_STATE_DIR"))
    // #endregion
    if ("--public" in args) {
        // #region talos:public
        val offer = app.check(true)
        if (!offer.ok()) { println(offer.get("error")); exitProcess(1) }
        println(if (offer.flag("available")) offer.get("version") else "current")
        return
        // #endregion
    }
    // #region talos:activate
    val state = app.validateOrActivate { env("TALOS_LICENSE_KEY") }
    println(state.get(if (state.ok()) "decision" else "error"))
    if (!state.valid()) exitProcess(1)
    // #endregion
}
