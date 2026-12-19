import { pickArtifact, saveVerified, type UpdateInfo, type UpdateArtifact, type DownloadProgressCallback } from "./client.js";
import { TalosApiError, TalosError, TalosSignatureError } from "./errors.js";
import { publicKeyFromBase64, verifyKeyset, verifyManifest } from "./talos-compact.js";

export interface PublicUpdateOptions {
  productToken: string;
  anchorPublicKey: string;
  serverUrl: string;
  /** Installed numeric version, e.g. 1.4.0. Supply a trusted sequence for other version formats. */
  appVersion: string;
  currentReleaseSeq?: number;
  channel?: string;
  fetch?: typeof fetch;
}

function requireSigned(ok: unknown): asserts ok {
  if (!ok) throw new TalosSignatureError("invalid public update metadata");
}

function versionParts(value: string): number[] | undefined {
  if (!/^v?\d+(\.\d+){0,3}$/.test(value)) return;
  const parts = value.replace(/^v/, "").split(".").map(Number);
  return parts.every(Number.isSafeInteger) ? parts : undefined;
}

function newer(current: string, offered: string, floor: number): boolean {
  const a = versionParts(current), b = versionParts(offered);
  if (!a || !b) return floor > 0 && current !== offered;
  for (let i = 0; i < 4; i++) {
    const diff = (b[i] ?? 0) - (a[i] ?? 0);
    if (diff) return diff > 0;
  }
  return false;
}

function rows(value: unknown): Record<string, unknown>[] {
  requireSigned(Array.isArray(value) && value.every(v => v && typeof v === "object"));
  return value;
}

/** No machine state or license credentials. Host chooses when to check and how to install. */
export class PublicUpdateClient {
  private readonly anchor;
  private readonly origin: string;
  private readonly channel: string;
  private readonly floor: number;
  private readonly options: Readonly<PublicUpdateOptions>;
  private readonly request: typeof fetch;
  private latest?: { info: UpdateInfo; manifest: string };
  private keyTime = 0;
  private keyToken?: string;

  constructor(options: PublicUpdateOptions) {
    this.options = Object.freeze({ ...options });
    const url = new URL(options.serverUrl);
    if ((url.protocol !== "https:" && !(url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)))
        || url.username || url.password || url.pathname !== "/" || url.search || url.hash)
      throw new TalosError("use an HTTPS origin or local development server");
    this.origin = url.origin;
    this.channel = options.channel ?? "stable";
    this.floor = options.currentReleaseSeq ?? 0;
    if (!options.productToken || !options.appVersion || !this.channel || !Number.isSafeInteger(this.floor)
        || this.floor < 0 || (!this.floor && !versionParts(options.appVersion)))
      throw new TalosError("invalid product, channel, installed version or sequence");
    this.anchor = publicKeyFromBase64(options.anchorPublicKey);
    this.request = options.fetch ?? globalThis.fetch;
  }

  private async post(route: string, fields = {}): Promise<Record<string, unknown>> {
    const res = await this.request(this.origin + "/v1/client/" + route, {
      method: "POST", redirect: "error", credentials: "omit", signal: AbortSignal.timeout(15000),
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ product_token: this.options.productToken, ...fields }),
    });
    if (!res.ok) throw new TalosApiError(res.status, undefined);
    const chunks: Uint8Array[] = [];
    const reader = res.body?.getReader();
    requireSigned(reader);
    let size = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        requireSigned(size <= 4 * 1024 * 1024);
        chunks.push(value);
      }
    } finally { await reader.cancel(); }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  }

  private async verify(manifest: string) {
    const token = (await this.post("keyset")).keyset;
    requireSigned(typeof token === "string");
    const aud = this.options.productToken;
    const ks = verifyKeyset(this.anchor, aud, token);
    const now = Math.floor(Date.now() / 1000);
    const iat = ks.iat;
    requireSigned(typeof iat === "number" && Number.isSafeInteger(iat)
      && iat >= now - 86400 && iat <= now + 60 && iat >= this.keyTime);
    requireSigned(iat !== this.keyTime || this.keyToken === token);
    this.keyTime = iat;
    this.keyToken = token;
    const keys = rows(ks.keys).filter(k => k.purpose === "release" && typeof k.pk === "string")
      .map(k => publicKeyFromBase64(String(k.pk)));
    const m = verifyManifest(keys, aud, manifest);
    requireSigned(m.channel === this.channel && typeof m.iat === "number" && m.iat > 0 && m.iat <= now + 60);
    for (const time of [m.published_at, m.not_before])
      requireSigned(time == null || (typeof time === "number" && time >= 0 && time <= now + 60));
    return m;
  }

  async checkForUpdate(): Promise<UpdateInfo | null> {
    const body = await this.post("public-updates/check", {
      channel: this.channel, current_version: this.options.appVersion, current_release_seq: this.floor,
    });
    if (body.update_available === false) { this.latest = undefined; return null; }
    const manifest = body.manifest;
    requireSigned(body.update_available === true && typeof manifest === "string");
    const m = await this.verify(manifest);
    const seq = m.release_seq;
    requireSigned(typeof seq === "number" && Number.isSafeInteger(seq) && seq > 0 && typeof m.version === "string" && m.version);
    if (seq <= this.floor || !newer(this.options.appVersion, m.version, this.floor)) { this.latest = undefined; return null; }
    if (this.latest && (seq < this.latest.info.releaseSeq || (seq === this.latest.info.releaseSeq && manifest !== this.latest.manifest)))
      throw new TalosSignatureError("public release rollback or conflict");
    const routes = rows(body.artifacts);
    const artifacts: UpdateArtifact[] = [];
    for (const file of rows(m.artifacts)) {
      const { platform, arch, kind, size, filename, sha256 } = file;
      const route = routes.find(r => r.platform === platform && r.arch === arch && r.kind === kind);
      if (!route) continue;
      requireSigned(typeof platform === "string" && typeof arch === "string" && typeof kind === "string"
        && typeof filename === "string" && typeof sha256 === "string" && /^[a-f0-9]{64}$/i.test(sha256)
        && typeof size === "number" && Number.isSafeInteger(size) && size > 0 && size <= 2 ** 30);
      const id = route.artifact_id;
      requireSigned(typeof id === "string" && /^[0-9a-f]{32}$/i.test(id));
      const query = new URLSearchParams({ product_token: this.options.productToken, channel: this.channel });
      const downloadPath = "/v1/client/public-updates/artifacts/" + id + "?" + query;
      requireSigned(route.download_path === downloadPath);
      artifacts.push(Object.freeze({ platform, arch, kind, filename, size, sha256, downloadPath }));
    }
    requireSigned(artifacts.length);
    Object.freeze(artifacts);
    const info = Object.freeze({ version: m.version, releaseSeq: seq, mandatory: m.mandatory === true,
      notesUrl: typeof m.notes_url === "string" ? m.notes_url : null, artifacts, deltas: [] });
    this.latest = { info, manifest };
    return info;
  }

  async downloadUpdate(info: UpdateInfo, destPath: string, artifact?: UpdateArtifact,
      onProgress?: DownloadProgressCallback): Promise<UpdateArtifact> {
    const offer = this.latest;
    if (!offer || offer.info !== info) throw new TalosError("check for an update first");
    const chosen = artifact ?? pickArtifact(info.artifacts);
    if (!chosen || !info.artifacts.includes(chosen)) throw new TalosError("artifact not in verified offer");
    const res = await this.request(this.origin + chosen.downloadPath, {
      redirect: "error", credentials: "omit", signal: AbortSignal.timeout(600000),
    });
    await saveVerified(res, chosen.size, chosen.sha256, destPath, onProgress, async () => {
      await this.verify(offer.manifest);
      requireSigned(this.latest === offer);
    });
    return chosen;
  }
}
