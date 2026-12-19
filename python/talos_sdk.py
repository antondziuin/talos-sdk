"""Synchronous Talos bindings. Supply the absolute path to a trusted native library."""
import ctypes as ffi
import json
import os
from pathlib import Path
from dataclasses import dataclass

_FIELDS = ("error", "status", "code", "valid", "decision", "activated", "offline",
           "features", "expires", "grace_until", "version", "sequence", "mandatory",
           "available", "targets", "downloaded", "sha256")


class TalosError(RuntimeError):
    def __init__(self, error, status, code):
        super().__init__(error)
        self.error, self.status, self.code = error, int(status or 0), code


@dataclass(frozen=True)
class Result:
    fields: dict[str, str]

    @property
    def valid(self) -> bool:
        return self.fields["valid"] == "true"

    @property
    def decision(self) -> str:
        return self.fields["decision"]

    @property
    def offline(self) -> bool:
        return self.fields["offline"] == "true"

    @property
    def features(self) -> dict:
        return json.loads(self.fields["features"] or "{}") if self.valid else {}

    @property
    def version(self) -> str | None:
        return self.fields["version"] or None

    @property
    def targets(self) -> list[str]:
        return json.loads(self.fields["targets"] or "[]")


class Client:
    def __init__(self, server: str, token: str, anchor: str, version: str, *,
                 library=None, state_dir=None):
        path = Path(library or os.environ.get("TALOS_LIBRARY", ""))
        if not path.is_absolute():
            raise ValueError("Set TALOS_LIBRARY to an absolute library path")
        self._lib = lib = ffi.CDLL(str(path))
        lib.talos_call_v1.argtypes = [ffi.c_char_p] * 8
        lib.talos_call_v1.restype = ffi.c_void_p
        lib.talos_read_v1.argtypes = [ffi.c_void_p, ffi.c_char_p]
        lib.talos_read_v1.restype = ffi.c_char_p
        lib.talos_free_v1.argtypes = [ffi.c_void_p]
        lib.talos_free_v1.restype = None
        self._config = (server, token, anchor, version, str(state_dir or ""))

    def _call(self, operation: str, argument="", target="") -> Result:
        values = (operation, *self._config, argument, target)
        if any("\0" in s for s in values):
            raise ValueError("embedded NUL")
        handle = self._lib.talos_call_v1(*(s.encode("utf-8") for s in values))
        if not handle:
            raise RuntimeError("missing native result")
        try:
            data = {f: self._lib.talos_read_v1(handle, f.encode()).decode("utf-8")
                    for f in _FIELDS}
        finally:
            self._lib.talos_free_v1(handle)
        if data["error"]:
            raise TalosError(data["error"], data["status"], data["code"])
        return Result(data)

    def is_activated(self) -> bool:
        return self._call("status").fields["activated"] == "true"

    def activate(self, key: str) -> Result:
        return self._call("activate", key)

    def validate(self) -> Result:
        return self._call("validate")

    def heartbeat(self) -> Result:
        return self._call("heartbeat")

    def deactivate(self) -> None:
        self._call("deactivate")

    def check(self, *, public=False) -> Result:
        return self._call("public_check" if public else "check")

    def download(self, path, target: str, *, public=False) -> Result:
        return self._call("public_download" if public else "download", str(path), target)
