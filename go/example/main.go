package main

import (
	"fmt"
	"os"

	talos "github.com/antondziuin/talos-sdk/go"
)

func env(key string) string { return os.Getenv(key) }

func main() {
	// #region talos:init
	app := talos.Client{Server: env("TALOS_SERVER_URL"), Token: env("TALOS_PRODUCT_TOKEN"),
		Anchor: env("TALOS_ANCHOR_PUBLIC_KEY"), Version: "1.0.0", StateDir: env("TALOS_STATE_DIR")}
	// #endregion
	if len(os.Args) > 1 && os.Args[1] == "--public" {
		// #region talos:public
		offer := app.Check(true)
		if !offer.OK() {
			fmt.Println(offer["error"])
			os.Exit(1)
		}
		if offer.Flag("available") {
			fmt.Println(offer["version"])
		} else {
			fmt.Println("current")
		}
		return
		// #endregion
	}
	// #region talos:activate
	state := app.Status()
	if !state.OK() {
		fmt.Println(state["error"])
		os.Exit(1)
	}
	if state.Flag("activated") {
		state = app.Validate()
	} else {
		state = app.Activate(env("TALOS_LICENSE_KEY"))
	}
	if !state.OK() {
		fmt.Println(state["error"])
		os.Exit(1)
	}
	fmt.Println(state["decision"])
	if !state.Valid() {
		os.Exit(1)
	}
	// #endregion
}
