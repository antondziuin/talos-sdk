// Package talos provides synchronous desktop licensing and signed updates.
package talos

/*
#cgo CFLAGS: -I${SRCDIR}/../native/include
#cgo LDFLAGS: -L${SRCDIR}/.. -ltalos_native
#include <stdlib.h>
#include "talos.h"
*/
import "C"

import (
	"strings"
	"unsafe"
)

type Client struct {
	Server, Token, Anchor, Version, StateDir string
}

type Result map[string]string

func (r Result) OK() bool             { v, present := r["error"]; return present && v == "" }
func (r Result) Flag(key string) bool { return r.OK() && r[key] == "true" }
func (r Result) Valid() bool          { return r.Flag("valid") }

func (c Client) call(op, arg, target string) Result {
	var a [8]*C.char
	for i, text := range []string{op, c.Server, c.Token, c.Anchor, c.Version, c.StateDir, arg, target} {
		if strings.IndexByte(text, 0) >= 0 {
			return Result{"error": "embedded_nul"}
		}
		a[i] = C.CString(text)
		defer C.free(unsafe.Pointer(a[i]))
	}
	p := C.talos_call_v1(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7])
	if p == nil {
		return Result{"error": "no_result"}
	}
	defer C.talos_free_v1(p)
	data := Result{}
	for _, key := range []string{"error", "status", "code", "decision", "valid", "offline", "activated",
		"features", "expires", "grace_until", "available", "targets", "version", "sequence", "mandatory", "downloaded", "sha256"} {
		name := C.CString(key)
		data[key] = C.GoString(C.talos_read_v1(p, name))
		C.free(unsafe.Pointer(name))
	}
	return data
}

func (c Client) Status() Result             { return c.call("status", "", "") }
func (c Client) Activate(key string) Result { return c.call("activate", key, "") }
func (c Client) Validate() Result           { return c.call("validate", "", "") }
func (c Client) Deactivate() Result         { return c.call("deactivate", "", "") }
func (c Client) Heartbeat() Result          { return c.call("heartbeat", "", "") }
func (c Client) Check(public bool) Result {
	if public {
		return c.call("public_check", "", "")
	}
	return c.call("check", "", "")
}
func (c Client) Download(path, target string, public bool) Result {
	if public {
		return c.call("public_download", path, target)
	}
	return c.call("download", path, target)
}
