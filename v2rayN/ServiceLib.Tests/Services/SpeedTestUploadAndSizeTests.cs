using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ServiceLib.Tests.Services;

public class SpeedTestUploadAndSizeTests
{
    [Test]
    [Arguments(5, 5, 5_000_000L)]
    [Arguments(10, 10, 10_000_000L)]
    [Arguments(20, 20, 20_000_000L)]
    [Arguments(50, 50, 50_000_000L)]
    [Arguments(0, 10, 10_000_000L)]
    [Arguments(-5, 10, 10_000_000L)]
    [Arguments(15, 10, 10_000_000L)]
    [Arguments(100, 10, 10_000_000L)]
    public async Task NormalizeAndConvertSizeMb_ShouldRespectAllowedSizes(int inputMb, int expectedMb, long expectedBytes)
    {
        await SpeedTestSizeHelper.NormalizeSizeMb(inputMb).Should().BeEqualTo(expectedMb);
        await SpeedTestSizeHelper.SizeMbToBytes(inputMb).Should().BeEqualTo(expectedBytes);
    }

    [Test]
    public async Task ResolveDownloadUrl_ShouldUpdateCloudflareAndPlaceholdersAndLeaveCustomUrl()
    {
        await SpeedTestSizeHelper.ResolveDownloadUrl("https://speed.cloudflare.com/__down?bytes=10000000", 5)
            .Should().BeEqualTo("https://speed.cloudflare.com/__down?bytes=5000000");
        await SpeedTestSizeHelper.ResolveDownloadUrl("https://speed.cloudflare.com/__down?bytes=10000000", 20)
            .Should().BeEqualTo("https://speed.cloudflare.com/__down?bytes=20000000");
        await SpeedTestSizeHelper.ResolveDownloadUrl("https://speed.cloudflare.com/__down?foo=1&bytes=50000000&bar=2", 50)
            .Should().BeEqualTo("https://speed.cloudflare.com/__down?foo=1&bytes=50000000&bar=2");
        await SpeedTestSizeHelper.ResolveDownloadUrl("https://example.test/down?b={bytes}&m={sizeMb}", 20)
            .Should().BeEqualTo("https://example.test/down?b=20000000&m=20");
        await SpeedTestSizeHelper.ResolveDownloadUrl("https://cachefly.cachefly.net/50mb.test", 5)
            .Should().BeEqualTo("https://cachefly.cachefly.net/50mb.test");
    }

    [Test]
    public async Task UploadDataAsync4Speed_ShouldStreamExactByteCountAndReportSpeed()
    {
        const long uploadBytes = 512 * 1024;
        long receivedContentLength = -1;
        long receivedBodyBytes = 0;

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            var headerBytes = new List<byte>();
            var single = new byte[1];
            while (headerBytes.Count < 8192)
            {
                var n = await stream.ReadAsync(single, cts.Token);
                if (n == 0)
                {
                    break;
                }
                headerBytes.Add(single[0]);
                var count = headerBytes.Count;
                if (count >= 4
                    && headerBytes[count - 4] == '\r' && headerBytes[count - 3] == '\n'
                    && headerBytes[count - 2] == '\r' && headerBytes[count - 1] == '\n')
                {
                    break;
                }
            }

            var headerText = Encoding.ASCII.GetString(headerBytes.ToArray());
            foreach (var line in headerText.Split("\r\n"))
            {
                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                {
                    receivedContentLength = long.Parse(line.Substring("Content-Length:".Length).Trim(), CultureInfo.InvariantCulture);
                }
            }

            var buf = new byte[32 * 1024];
            while (receivedBodyBytes < receivedContentLength)
            {
                var toRead = (int)Math.Min(buf.Length, receivedContentLength - receivedBodyBytes);
                var read = await stream.ReadAsync(buf.AsMemory(0, toRead), cts.Token);
                if (read == 0)
                {
                    break;
                }
                receivedBodyBytes += read;
            }

            const string resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
        }, cts.Token);

        var reported = new List<string>();
        using var handler = HttpClientHelper.CreateSocketsHttpHandler(false, new());
        using var helper = new DownloaderHelper { Handler = handler };

        await helper.UploadDataAsync4Speed($"http://127.0.0.1:{port}/__up", uploadBytes, msg => reported.Add(msg), cts.Token);
        await serverTask;

        await receivedContentLength.Should().BeEqualTo(uploadBytes);
        await receivedBodyBytes.Should().BeEqualTo(uploadBytes);
        await (reported.Count >= 1).Should().BeTrue();
        await decimal.TryParse(reported[^1], NumberStyles.Number, CultureInfo.InvariantCulture, out var speed).Should().BeTrue();
        await (speed >= 0m).Should().BeTrue();
    }

    [Test]
    public async Task DownloadDataAsync4Speed_WithMaxBytes_ShouldStopAtLimitAndReportSpeed()
    {
        const long serverTotalBytes = 2 * 1024 * 1024;
        const long maxBytes = 256 * 1024;

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
            while (await reader.ReadLineAsync(cts.Token) is { Length: > 0 }) { }

            var headers = $"HTTP/1.1 200 OK\r\nContent-Length: {serverTotalBytes}\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(headers), cts.Token);
            var chunk = new byte[32 * 1024];
            long sent = 0;
            try
            {
                while (sent < serverTotalBytes)
                {
                    await stream.WriteAsync(chunk, cts.Token);
                    sent += chunk.Length;
                }
            }
            catch (IOException)
            {
                // Client closed after reading maxBytes.
            }
            catch (SocketException)
            {
                // Client closed after reading maxBytes.
            }
        }, cts.Token);

        var reported = new List<string>();
        using var handler = HttpClientHelper.CreateSocketsHttpHandler(false, new());
        using var helper = new DownloaderHelper { Handler = handler };

        await helper.DownloadDataAsync4Speed($"http://127.0.0.1:{port}/large.bin", msg => reported.Add(msg), cts.Token, maxBytes);
        await serverTask;

        await (reported.Count >= 1).Should().BeTrue();
        await decimal.TryParse(reported[^1], NumberStyles.Number, CultureInfo.InvariantCulture, out var speed).Should().BeTrue();
        await (speed >= 0m).Should().BeTrue();
    }
}
