import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { PublicUpdateClient } from "../src/index.js";

function keypair(): { pubB64: string; privateKey: KeyObject } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const der = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  return { pubB64: der.subarray(der.length - 32).toString("base64"), privateKey };
}

const b64url = (buf: Buffer) =>
  buf.toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");

function mint(privateKey: KeyObject, typ: string, payload: unknown): string {
  const prefix = `talos.1.${typ}.` + b64url(Buffer.from(JSON.stringify(payload)));
  return prefix + "." + b64url(cryptoSign(null, Buffer.from(prefix, "ascii"), privateKey));
}


const token = "tpt_public";
const id = "1".repeat(32);
const path = "/v1/client/public-updates/artifacts/" + id + "?product_token=" + token + "&channel=stable";
const bytes = "verified";
const anchor = keypair(), signer = keypair();
const target = {platform:"windows", arch:"x64", kind:"archive"};
function client(mode = "ok") {
  const iat = Math.floor(Date.now() / 1000);
  const keyset = mint(anchor.privateKey, "keyset", {aud: token, iat,
    keys: [{purpose:"release",pk:signer.pubB64}]});
  const manifest = mint(mode === "signer" ? anchor.privateKey : signer.privateKey, "manifest", {
    aud:token, iat, version:mode === "old" ? "0.9.0" : "1.1.0", release_seq:3,
    channel:mode === "channel" ? "beta" : "stable",
    artifacts:[{...target,filename:"app.zip",size:bytes.length,
      sha256:createHash("sha256").update(bytes).digest("hex")}],
  });
  return new PublicUpdateClient({serverUrl:"https://update.test",productToken:token,
    anchorPublicKey:anchor.pubB64,appVersion:"1.0.0",fetch:async (url, init) => {
      expect(JSON.stringify(init)).not.toMatch(/license|activation|fingerprint/i);
      if (String(url).endsWith("/keyset")) return Response.json({keyset});
      if (String(url).endsWith("/public-updates/check")) return Response.json({
        update_available:true,manifest,artifacts:[{...target,artifact_id:id,download_path:mode === "path" ? "//other.test" : path}],
      });
      expect(url).toBe("https://update.test" + path);
      return new Response(mode === "bytes" ? "tampered" : bytes);
    }});
}

it("stages only signed public bytes without an activation", async () => {
  const dest = join(mkdtempSync(join(tmpdir(), "talos-free-")), "update.zip");
  for (const mode of ["ok","bytes"]) {
    const c = client(mode), info = (await c.checkForUpdate())!;
    expect(info.version).toBe("1.1.0");
    const file = info.artifacts[0];
    await expect(c.downloadUpdate(info, dest, {...file})).rejects.toThrow();
    const result = c.downloadUpdate(info,dest,file);
    if (mode === "ok") await result;
    else await expect(result).rejects.toThrow(/hash mismatch/);
    expect(readFileSync(dest, "utf8")).toBe(bytes);
  }
});
it("rejects a different channel, signer, download route and old build", async () => {
  for (const mode of ["channel","signer","path"]) await expect(client(mode).checkForUpdate()).rejects.toThrow();
  expect(await client("old").checkForUpdate()).toBeNull();
});
