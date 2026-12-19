package io.github.antondziuin.talos

/** Evaluates the key provider only on an unbound machine. */
inline fun TalosClient.validateOrActivate(key: () -> String): TalosClient.Result {
    val status = status()
    if (!status.ok()) return status
    return if (status.flag("activated")) validate() else activate(key())
}
