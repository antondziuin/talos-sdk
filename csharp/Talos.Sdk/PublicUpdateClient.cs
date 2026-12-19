using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Talos.Sdk
{
    /// <summary>Signed public updates. No activation, device fingerprint or license state.</summary>
    public sealed class PublicUpdateClient : IDisposable
    {
        private readonly HttpClient _http;
        private readonly Uri _origin;
        private readonly byte[] _anchor;
        private readonly string _product, _channel, _version;
        private readonly long _floor;
        private readonly object _lock = new object();
        private long _keyTime;
        private string? _keyToken;
        private UpdateInfo? _latest;
        private string? _manifest;

        /// <summary>Pass the installed version and, for non-numeric versions, a trusted installed sequence.</summary>
        public PublicUpdateClient(string serverUrl, string productToken, string anchorPublicKey,
            string appVersion, string channel = "stable", long currentReleaseSeq = 0,
            HttpMessageHandler? handler = null)
        {
            _origin = new Uri(serverUrl, UriKind.Absolute);
            if ((_origin.Scheme != Uri.UriSchemeHttps && !(_origin.Scheme == Uri.UriSchemeHttp && _origin.IsLoopback))
                || _origin.UserInfo.Length != 0 || _origin.PathAndQuery != "/" || _origin.Fragment.Length != 0)
                throw new ArgumentException("Use an HTTPS origin or local development server.");
            _anchor = Convert.FromBase64String(anchorPublicKey);
            if (_anchor.Length != 32 || string.IsNullOrWhiteSpace(productToken) || string.IsNullOrWhiteSpace(channel)
                || string.IsNullOrWhiteSpace(appVersion) || currentReleaseSeq < 0
                || (currentReleaseSeq == 0 && NumericVersion(appVersion) == null))
                throw new ArgumentException("Invalid public update configuration.");
            _product = productToken;
            _version = appVersion;
            _channel = channel;
            _floor = currentReleaseSeq;
            _http = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
            {
                Timeout = TimeSpan.FromMinutes(10),
                MaxResponseContentBufferSize = 4 * 1024 * 1024,
            };
        }

        public void Dispose() => _http.Dispose();

        private static Version? NumericVersion(string value)
        {
            if (!Regex.IsMatch(value, @"^v?[0-9]+(\.[0-9]+){0,3}\z")) return null;
            var parts = value.TrimStart('v').Split('.');
            return Version.TryParse(string.Join(".", parts.Concat(Enumerable.Repeat("0", 4 - parts.Length))), out var v) ? v : null;
        }

        private static void Require(bool ok)
        {
            if (!ok) throw new TalosSignatureException("invalid public update metadata");
        }

        private async Task<JsonElement> Post(string route, string json, CancellationToken ct)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            using var body = new StringContent(json, Encoding.UTF8, "application/json");
            using var resp = await _http.PostAsync(new Uri(_origin, "/v1/client/" + route), body, timeout.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) throw new TalosApiException((int)resp.StatusCode, null);
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsByteArrayAsync().ConfigureAwait(false));
            return doc.RootElement.Clone();
        }

        private static string Text(JsonElement e, string key)
        {
            if (!e.TryGetProperty(key, out var field) || field.ValueKind != JsonValueKind.String)
                throw new TalosSignatureException("missing update field " + key);
            return field.GetString()!;
        }

        private async Task<JsonElement> Verify(string manifest, CancellationToken ct)
        {
            var json = JsonSerializer.Serialize(new KeysetReq { ProductToken = _product }, WireJson.Default.KeysetReq);
            var token = Text(await Post("keyset", json, ct).ConfigureAwait(false), "keyset");
            var keys = TalosCompact.VerifyKeyset(_anchor, _product, token);
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            long issued = keys.GetProperty("iat").GetInt64();
            lock (_lock)
            {
                Require(issued >= now - 86400 && issued <= now + 60 && issued >= _keyTime);
                Require(issued != _keyTime || _keyToken == token);
                _keyTime = issued;
                _keyToken = token;
            }
            var releaseKeys = keys.GetProperty("keys").EnumerateArray()
                .Where(k => Text(k, "purpose") == "release")
                .Select(k => Convert.FromBase64String(Text(k, "pk"))).ToList();
            var m = TalosCompact.VerifyManifest(releaseKeys, _product, manifest);
            Require(Text(m, "channel") == _channel && m.GetProperty("iat").GetInt64() > 0);
            foreach (string field in new[] { "iat", "published_at", "not_before" })
                if (m.TryGetProperty(field, out var t) && t.ValueKind != JsonValueKind.Null)
                    Require(t.GetInt64() >= 0 && t.GetInt64() <= now + 60);
            return m;
        }

        /// <summary>Check the public channel and verify the signed release.</summary>
        public async Task<UpdateInfo?> CheckForUpdateAsync(CancellationToken ct = default)
        {
            var json = JsonSerializer.Serialize(new PublicCheckReq
            {
                ProductToken = _product, Channel = _channel, CurrentVersion = _version, CurrentReleaseSeq = _floor,
            }, WireJson.Default.PublicCheckReq);
            var body = await Post("public-updates/check", json, ct).ConfigureAwait(false);
            if (!body.GetProperty("update_available").GetBoolean())
            {
                lock (_lock) _latest = null;
                return null;
            }
            string manifest = Text(body, "manifest");
            var m = await Verify(manifest, ct).ConfigureAwait(false);
            var version = Text(m, "version");
            var seq = m.GetProperty("release_seq").GetInt64();
            Require(seq > 0 && version.Length > 0);
            var installed = NumericVersion(_version);
            var offered = NumericVersion(version);
            if (seq <= _floor || version == _version ||
                (installed == null || offered == null ? _floor == 0 : offered <= installed))
            {
                lock (_lock) _latest = null;
                return null;
            }

            var files = new List<UpdateArtifact>();
            foreach (var a in m.GetProperty("artifacts").EnumerateArray())
            {
                string platform = Text(a, "platform"), arch = Text(a, "arch"), kind = Text(a, "kind");
                var route = body.GetProperty("artifacts").EnumerateArray().FirstOrDefault(r =>
                    Text(r, "platform") == platform && Text(r, "arch") == arch && Text(r, "kind") == kind);
                if (route.ValueKind == JsonValueKind.Undefined) continue;
                string id = Text(route, "artifact_id");
                long size = a.GetProperty("size").GetInt64();
                string sha = Text(a, "sha256");
                Require(Regex.IsMatch(id, @"^[a-fA-F0-9]{32}\z") && Regex.IsMatch(sha, @"^[a-fA-F0-9]{64}\z")
                    && size > 0 && size <= 1073741824);
                string path = "/v1/client/public-updates/artifacts/" + id + "?product_token="
                    + FormEncode(_product) + "&channel=" + FormEncode(_channel);
                Require(Text(route, "download_path") == path);
                files.Add(new UpdateArtifact
                {
                    Platform = platform, Arch = arch, Kind = kind, Filename = Text(a, "filename"),
                    Size = size, Sha256 = sha, DownloadPath = path,
                });
            }
            Require(files.Count > 0);
            var info = new UpdateInfo
            {
                Version = version, ReleaseSeq = seq, Artifacts = files.AsReadOnly(),
                Mandatory = m.TryGetProperty("mandatory", out var mandatory) && mandatory.ValueKind == JsonValueKind.True,
                NotesUrl = m.TryGetProperty("notes_url", out var notes) ? notes.GetString() : null,
            };
            lock (_lock)
            {
                Require(_latest == null || seq > _latest.ReleaseSeq || (seq == _latest.ReleaseSeq && manifest == _manifest));
                _latest = info;
                _manifest = manifest;
            }
            return info;
        }

        private static string FormEncode(string s) =>
            Uri.EscapeDataString(s).Replace("%20", "+").Replace("~", "%7E").Replace("%2A", "*");

        /// <summary>Stage the selected file, checking the hash and signer before publishing it.</summary>
        public async Task<UpdateArtifact> DownloadUpdateAsync(UpdateInfo info, string destPath,
            UpdateArtifact? artifact = null, IProgress<DownloadProgress>? progress = null, CancellationToken ct = default)
        {
            string manifest;
            lock (_lock)
            {
                if (_latest == null || !ReferenceEquals(info, _latest)) throw new TalosException("check for an update first");
                manifest = _manifest!;
            }
            var chosen = artifact ?? TalosClient.PickArtifact(info.Artifacts);
            if (chosen == null || !info.Artifacts.Contains(chosen)) throw new TalosException("artifact not in verified offer");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromMinutes(10));
            using var resp = await _http.GetAsync(new Uri(_origin, chosen.DownloadPath!), HttpCompletionOption.ResponseHeadersRead,
                timeout.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) throw new TalosApiException((int)resp.StatusCode, null);
            await TalosClient.SaveVerifiedAsync(resp, chosen.Size, chosen.Sha256, destPath, progress, timeout.Token, async () =>
            {
                await Verify(manifest, timeout.Token).ConfigureAwait(false);
                lock (_lock) Require(ReferenceEquals(info, _latest));
            }).ConfigureAwait(false);
            return chosen;
        }
    }
}
