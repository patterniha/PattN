using System.Buffers;
using System.Globalization;
using Downloader;
using DownloadService = Downloader.DownloadService;

namespace ServiceLib.Helper;

public class DownloaderHelper : IDisposable
{
    private const int SpeedTestChunkSize = 64 * 1024;
    private static readonly byte[] UploadPayloadChunk = CreateUploadPayloadChunk();

    public HttpMessageHandler Handler { get; init; } = HttpClientHelper.Instance.DirectHandler;

    public bool DisposeHandler { get; init; } = false;

    private static byte[] CreateUploadPayloadChunk()
    {
        var buffer = new byte[SpeedTestChunkSize];
        new Random(42).NextBytes(buffer);
        return buffer;
    }

    public async Task<string?> DownloadStringAsync(string url,
        CancellationToken cancellationToken = default)
    {
        if (url.IsNullOrEmpty())
        {
            return null;
        }

        var headers = new WebHeaderCollection();
        var uri = new Uri(url);
        if (uri.UserInfo.IsNotEmpty())
        {
            headers.Add(HttpRequestHeader.Authorization, "Basic " + Utils.Base64Encode(uri.UserInfo));
        }

        var requestConfiguration = new RequestConfiguration
        {
            Headers = headers,
        };
        var downloadOpt = new DownloadConfiguration
        {
            MaxTryAgainOnFailure = 2,
            RequestConfiguration = requestConfiguration,
            CustomHttpMessageHandlerFactory = GetHandler,
        };

        await using var downloader = new DownloadService(downloadOpt);
        downloader.DownloadFileCompleted += (sender, value) =>
        {
            if (value.Error != null)
            {
                throw value.Error;
            }
        };

        await using var stream = await downloader.DownloadFileTaskAsync(url, cancellationToken);
        using StreamReader reader = new(stream);

        return await reader.ReadToEndAsync(cancellationToken);
    }

    public async Task DownloadDataAsync4Speed(string url, Action<string> onProgress,
        CancellationToken cancellationToken = default, long? maxBytes = null)
    {
        if (url.IsNullOrEmpty())
        {
            throw new ArgumentNullException(nameof(url));
        }

        if (maxBytes is > 0)
        {
            await DownloadDataAsync4SpeedWithLimit(url, maxBytes.Value, onProgress, cancellationToken);
            return;
        }

        var downloadOpt = new DownloadConfiguration
        {
            MaxTryAgainOnFailure = 2,
            CustomHttpMessageHandlerFactory = GetHandler,
        };

        var lastUpdateTime = DateTime.Now;
        var hasValue = false;
        double maxSpeed = 0;
        await using var downloader = new DownloadService(downloadOpt);

        downloader.DownloadProgressChanged += (sender, value) =>
        {
            if (!(value.BytesPerSecondSpeed > 0))
            {
                return;
            }
            hasValue = true;
            if (value.BytesPerSecondSpeed > maxSpeed)
            {
                maxSpeed = value.BytesPerSecondSpeed;
            }

            var ts = DateTime.Now - lastUpdateTime;
            if (ts.TotalMilliseconds >= 1000)
            {
                lastUpdateTime = DateTime.Now;
                var speed = (maxSpeed / 1000 / 1000).ToString("#0.0");
                onProgress.Invoke(speed);
            }
        };
        downloader.DownloadFileCompleted += (sender, value) =>
        {
            if (hasValue && maxSpeed > 0)
            {
                var finalSpeed = (maxSpeed / 1000 / 1000).ToString("#0.0");
                onProgress.Invoke(finalSpeed);
            }
            else if (value.Error != null)
            {
                onProgress.Invoke(value.Error?.Message);
            }
            else
            {
                onProgress.Invoke("0");
            }
        };
        // progress.Invoke("......");
        await using var stream = await downloader.DownloadFileTaskAsync(url, cancellationToken);
    }

    private async Task DownloadDataAsync4SpeedWithLimit(string url, long maxBytes, Action<string> onProgress,
        CancellationToken cancellationToken)
    {
        using var client = new HttpClient(GetHandler(), false)
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
        using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var buffer = ArrayPool<byte>.Shared.Rent(SpeedTestChunkSize);
        var totalRead = 0L;
        var sampleBytes = 0L;
        var hasValue = false;
        double maxSpeed = 0;
        var stopwatch = Stopwatch.StartNew();
        var lastSampleTime = TimeSpan.Zero;
        var lastUpdateTime = TimeSpan.Zero;

        try
        {
            while (totalRead < maxBytes)
            {
                var remaining = maxBytes - totalRead;
                var toRead = (int)Math.Min(buffer.Length, remaining);
                var read = await stream.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                sampleBytes += read;
                var elapsed = stopwatch.Elapsed;
                var sampleElapsed = elapsed - lastSampleTime;
                if (sampleElapsed.TotalMilliseconds >= 250)
                {
                    var sampleSpeed = sampleBytes / sampleElapsed.TotalSeconds;
                    if (sampleSpeed > maxSpeed)
                    {
                        maxSpeed = sampleSpeed;
                    }
                    hasValue = true;
                    sampleBytes = 0;
                    lastSampleTime = elapsed;
                }

                if (hasValue && (elapsed - lastUpdateTime).TotalMilliseconds >= 1000)
                {
                    lastUpdateTime = elapsed;
                    onProgress.Invoke(FormatSpeedMbps(maxSpeed));
                }
            }

            stopwatch.Stop();
            if (totalRead > 0 && stopwatch.Elapsed.TotalSeconds > 0)
            {
                var avgSpeed = totalRead / stopwatch.Elapsed.TotalSeconds;
                if (avgSpeed > maxSpeed)
                {
                    maxSpeed = avgSpeed;
                }
                hasValue = true;
            }

            onProgress.Invoke(hasValue && maxSpeed > 0 ? FormatSpeedMbps(maxSpeed) : "0");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public async Task UploadDataAsync4Speed(string url, long totalBytes, Action<string> onProgress,
        CancellationToken cancellationToken = default)
    {
        if (url.IsNullOrEmpty())
        {
            throw new ArgumentNullException(nameof(url));
        }
        if (totalBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(totalBytes));
        }

        using var client = new HttpClient(GetHandler(), false)
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
        using var content = new UploadSpeedContent(UploadPayloadChunk, totalBytes, onProgress);
        using var response = await client.PostAsync(url, content, cancellationToken);
        content.StopTiming();
        response.EnsureSuccessStatusCode();

        var elapsedSeconds = content.ElapsedSeconds;
        var bytesSent = content.BytesSent;
        var finalSpeed = bytesSent > 0 && elapsedSeconds > 0
            ? FormatSpeedMbps(bytesSent / elapsedSeconds)
            : "0";
        onProgress.Invoke(finalSpeed);
    }

    private static string FormatSpeedMbps(double bytesPerSecond)
    {
        return (bytesPerSecond / 1_000_000.0).ToString("#0.0", CultureInfo.InvariantCulture);
    }

    private sealed class UploadSpeedContent : HttpContent
    {
        private readonly byte[] _chunk;
        private readonly long _totalBytes;
        private readonly Action<string> _onProgress;
        private readonly Stopwatch _stopwatch = new();
        private long _bytesSent;

        public UploadSpeedContent(byte[] chunk, long totalBytes, Action<string> onProgress)
        {
            _chunk = chunk;
            _totalBytes = totalBytes;
            _onProgress = onProgress;
            Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        }

        public long BytesSent => Interlocked.Read(ref _bytesSent);
        public double ElapsedSeconds => _stopwatch.Elapsed.TotalSeconds;

        public void StopTiming() => _stopwatch.Stop();

        protected override bool TryComputeLength(out long length)
        {
            length = _totalBytes;
            return true;
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            return SerializeToStreamAsync(stream, context, CancellationToken.None);
        }

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context,
            CancellationToken cancellationToken)
        {
            Interlocked.Exchange(ref _bytesSent, 0);
            _stopwatch.Restart();
            var lastUpdateTime = TimeSpan.Zero;
            var remaining = _totalBytes;

            while (remaining > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var count = (int)Math.Min(_chunk.Length, remaining);
                await stream.WriteAsync(_chunk.AsMemory(0, count), cancellationToken);
                remaining -= count;
                var sent = Interlocked.Add(ref _bytesSent, count);

                var elapsed = _stopwatch.Elapsed;
                if ((elapsed - lastUpdateTime).TotalMilliseconds >= 1000 && elapsed.TotalSeconds > 0)
                {
                    lastUpdateTime = elapsed;
                    _onProgress.Invoke(FormatSpeedMbps(sent / elapsed.TotalSeconds));
                }
            }

            await stream.FlushAsync(cancellationToken);
        }
    }

    public async Task DownloadFileAsync(FileDownloadRequest request, Action<FileDownloadState> onProgress,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.FilePath.IsNullOrEmpty())
        {
            throw new ArgumentNullException(nameof(request.FilePath));
        }
        if (File.Exists(request.FilePath))
        {
            File.Delete(request.FilePath);
        }

        var state = new FileDownloadState
        {
            Request = request,
        };

        var downloadOpt = new DownloadConfiguration
        {
            ChunkCount = 16,
            ParallelDownload = true,
            ParallelCount = 4,
            MinimumChunkSize = 2 * 1024 * 1024, // 2 MB
            MinimumSizeOfChunking = 4 * 1024 * 1024, // 4 MB

            CustomHttpMessageHandlerFactory = GetHandler,
        };

        await using var downloader = new DownloadService(downloadOpt);
        downloader.DownloadStarted += (sender, value) =>
        {
            state = state with
            {
                TotalBytes = value.TotalBytesToReceive,
            };
            onProgress.Invoke(state);
        };
        downloader.DownloadProgressChanged += (sender, value) =>
        {
            state = state with
            {
                DownloadedBytes = value.ReceivedBytesSize,
                TotalBytes = value.TotalBytesToReceive,
                SpeedBytesPerSecond = value.BytesPerSecondSpeed,
            };
            onProgress.Invoke(state);
        };
        downloader.DownloadFileCompleted += (sender, value) =>
        {
            state = state with
            {
                Completed = true,
                Error = value.Error,
            };
            onProgress.Invoke(state);
        };

        await downloader.DownloadFileTaskAsync(request.FileUrl, request.FilePath, cancellationToken);
    }

    public async Task DownloadSmallFilesAsync(List<FileDownloadRequest> requests,
        Action<ReadOnlyMemory<FileDownloadState>> onProgress, CancellationToken cancellationToken = default)
    {
        if (requests is not { Count: > 0 })
        {
            throw new ArgumentNullException(nameof(requests));
        }

        var states = new FileDownloadState[requests.Count];
        for (var i = 0; i < requests.Count; i++)
        {
            states[i] = new FileDownloadState
            {
                Request = requests[i],
            };
        }
        var readOnlyStates = new ReadOnlyMemory<FileDownloadState>(states);

        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = 4,
            CancellationToken = cancellationToken,
        };

        await Parallel.ForEachAsync(Enumerable.Range(0, requests.Count), parallelOptions,
            async (index, parallelCancellationToken) =>
            {
                var request = requests[index];
                var downloadOpt = new DownloadConfiguration
                {
                    CustomHttpMessageHandlerFactory = GetHandler,
                };
                await using var downloader = new DownloadService(downloadOpt);
                downloader.DownloadStarted += (sender, value) =>
                {
                    states[index] = states[index] with
                    {
                        DownloadedBytes = 0,
                        TotalBytes = value.TotalBytesToReceive,
                        SpeedBytesPerSecond = 0,
                        Completed = false,
                    };
                    onProgress.Invoke(readOnlyStates);
                };
                downloader.DownloadProgressChanged += (sender, value) =>
                {
                    states[index] = states[index] with
                    {
                        DownloadedBytes = value.ReceivedBytesSize,
                        TotalBytes = value.TotalBytesToReceive,
                        SpeedBytesPerSecond = value.BytesPerSecondSpeed,
                        Completed = false,
                    };
                    onProgress.Invoke(readOnlyStates);
                };
                downloader.DownloadFileCompleted += (sender, value) =>
                {
                    var newState = states[index] with { Completed = true };
                    if (value.Error != null && !(request.IgnoreNotFound && IsNotFoundError(value.Error)))
                    {
                        newState = newState with { Error = value.Error };
                    }
                    states[index] = newState;
                    onProgress.Invoke(readOnlyStates);
                };
                await downloader.DownloadFileTaskAsync(request.FileUrl, request.FilePath, parallelCancellationToken);
            });
    }

    private static bool IsNotFoundError(Exception? ex)
    {
        while (ex != null)
        {
            if (ex is HttpRequestException { StatusCode: HttpStatusCode.NotFound })
            {
                return true;
            }
            ex = ex.InnerException;
        }
        return false;
    }

    private HttpMessageHandler GetHandler()
    {
        return Handler;
    }

    public void Dispose()
    {
        if (!DisposeHandler)
        {
            return;
        }
        if (Handler is IDisposable disposableHandler)
        {
            disposableHandler.Dispose();
        }
    }
}
