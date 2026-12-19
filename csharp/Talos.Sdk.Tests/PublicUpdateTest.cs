using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Talos.Sdk;
using Xunit;

namespace Talos.Sdk.Tests
{
    public class PublicUpdateTest
    {
        private static (string PubB64, Ed25519PrivateKeyParameters Sk) Keypair()
        {
            var gen = new Ed25519KeyPairGenerator();
            gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
            AsymmetricCipherKeyPair pair = gen.GenerateKeyPair();
            var pub = (Ed25519PublicKeyParameters)pair.Public;
            return (Convert.ToBase64String(pub.GetEncoded()), (Ed25519PrivateKeyParameters)pair.Private);
        }

        private static string B64Url(byte[] b) =>
            Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        private static string Mint(Ed25519PrivateKeyParameters sk, string typ, object payload)
        {
            string prefix = $"talos.1.{typ}." + B64Url(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload)));
            var signer = new Ed25519Signer();
            signer.Init(true, sk);
            byte[] bytes = Encoding.ASCII.GetBytes(prefix);
            signer.BlockUpdate(bytes, 0, bytes.Length);
            return prefix + "." + B64Url(signer.GenerateSignature());
        }

        private static string Sha(byte[] b)
        {
            using var sha = SHA256.Create();
            var sb = new StringBuilder();
            foreach (byte x in sha.ComputeHash(b)) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }


        private sealed class Fixture : HttpMessageHandler
        {
            public readonly string Anchor;
            private readonly string _keys, _manifest, _mode;
            private readonly object _route;
            public Fixture(string mode)
            {
                _mode = mode;
                var anchor = Keypair();
                Anchor = anchor.PubB64;
                var signer = Keypair();
                long iat = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                _keys = Mint(anchor.Sk, "keyset", new { aud = "test", iat, keys = new[] {new {purpose="release",pk=signer.PubB64}} });
                _manifest = Mint(mode == "signer" ? anchor.Sk : signer.Sk, "manifest", new {
                    aud = "test", iat, version = mode == "old" ? "0.9.0" : "1.1.0", release_seq = 2,
                    channel = mode == "channel" ? "beta" : "stable",
                    artifacts = new[] { new {platform="windows",arch="x64",kind="archive",filename="app.zip",
                        size=8,sha256=Sha(Encoding.UTF8.GetBytes("verified"))} }
                });
                string id = new string('1', 32);
                _route = new {platform="windows",arch="x64",kind="archive",artifact_id=id,
                    download_path = mode == "path" ? "//other.test" : "/v1/client/public-updates/artifacts/"+id+"?product_token=test&channel=stable"};
            }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
            {
                string request = req.Headers.ToString() + (req.Content == null ? "" : await req.Content.ReadAsStringAsync(ct));
                Assert.DoesNotMatch("(?i)activation|license|fingerprint", request);
                string body = req.RequestUri!.AbsolutePath switch
                {
                    "/v1/client/keyset" => JsonSerializer.Serialize(new {keyset=_keys}),
                    "/v1/client/public-updates/check" => JsonSerializer.Serialize(new {update_available=true,manifest=_manifest,artifacts=new[]{_route}}),
                    _ => _mode == "bytes" ? "tampered" : "verified"
                };
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) };
            }
        }

        [Theory]
        [InlineData("ok")]
        [InlineData("old")]
        [InlineData("bytes")]
        [InlineData("channel")]
        [InlineData("signer")]
        [InlineData("path")]
        public async Task ChecksPublicReleaseWithoutActivation(string mode)
        {
            var fixture = new Fixture(mode);
            using var client = new PublicUpdateClient("https://test.invalid", "test", fixture.Anchor, "1.0.0", handler:fixture);
            if (mode == "channel" || mode == "path" || mode == "signer")
            {
                await Assert.ThrowsAsync<TalosSignatureException>(() => client.CheckForUpdateAsync());
                return;
            }
            var info = await client.CheckForUpdateAsync();
            if (mode == "old") { Assert.Null(info); return; }
            Assert.NotNull(info);
            string dest = Path.GetTempFileName();
            try
            {
                var download = client.DownloadUpdateAsync(info, dest, info.Artifacts[0]);
                if (mode == "bytes")
                {
                    await Assert.ThrowsAsync<TalosSignatureException>(() => download);
                    Assert.Empty(File.ReadAllBytes(dest));
                }
                else { await download; Assert.Equal("verified", File.ReadAllText(dest)); }
            }
            finally { File.Delete(dest); }
        }
    }
}
