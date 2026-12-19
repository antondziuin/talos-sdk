package io.github.antondziuin.talos;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/** Blocking Talos client. No native pointer escapes a call. */
public final class TalosClient {
    interface Abi extends Library {
        Pointer talos_call_v1(String method, String url, String token, String anchor,
            String version, String stateDir, String argument, String target);
        Pointer talos_read_v1(Pointer reply, String field);
        void talos_free_v1(Pointer reply);
    }

    public record Result(Map<String, String> fields) {
        public Result { fields = Map.copyOf(fields); }
        public String get(String key) { return fields.getOrDefault(key, ""); }
        public boolean ok() { return get("error").isEmpty(); }
        public boolean flag(String key) { return ok() && get(key).equals("true"); }
        public boolean valid() { return flag("valid"); }
    }

    private final Abi lib;
    private final String url, token, anchor, version, dir;

    public TalosClient(String url, String token, String anchor, String version, String dir) {
        this(Path.of(Objects.requireNonNull(System.getenv("TALOS_LIBRARY"), "Set TALOS_LIBRARY")),
             url, token, anchor, version, dir);
    }

    public TalosClient(Path library, String url, String token, String anchor, String version, String dir) {
        if (!library.isAbsolute() || !Files.isRegularFile(library)) {
            throw new IllegalArgumentException("Expected absolute library path");
        }
        this.url = checked(url);
        this.token = checked(token);
        this.anchor = checked(anchor);
        this.version = checked(version);
        this.dir = checked(dir);
        lib = Native.load(library.toString(), Abi.class, Map.of(Library.OPTION_STRING_ENCODING, "UTF-8"));
    }

    private static String checked(String value) {
        if (value.indexOf('\0') >= 0) throw new IllegalArgumentException("embedded NUL");
        return value;
    }

    private Result call(String op, String arg, String target) {
        Pointer p = lib.talos_call_v1(op, url, token, anchor, version, dir, checked(arg), checked(target));
        if (p == null) throw new IllegalStateException("No native result");
        try {
            var data = new HashMap<String, String>();
            for (var field : new String[]{"error", "code", "status", "valid", "decision", "activated",
                    "features", "offline", "expires", "grace_until", "available", "targets",
                    "version", "sequence", "mandatory", "downloaded", "sha256"}) {
                data.put(field, lib.talos_read_v1(p, field).getString(0, "UTF-8"));
            }
            return new Result(data);
        } finally {
            lib.talos_free_v1(p);
        }
    }

    public Result status() { return call("status", "", ""); }
    public Result activate(String key) { return call("activate", key, ""); }
    public Result validate() { return call("validate", "", ""); }
    public Result deactivate() { return call("deactivate", "", ""); }
    public Result heartbeat() { return call("heartbeat", "", ""); }
    public Result check(boolean publicApp) { return call(publicApp ? "public_check" : "check", "", ""); }
    public Result download(Path path, String target, boolean publicApp) {
        return call(publicApp ? "public_download" : "download", path.toString(), target);
    }
}
