using System.Globalization;
using System.Text.RegularExpressions;

namespace ServiceLib.Helper;

public static partial class SpeedTestSizeHelper
{
    public const long BytesPerMegabyte = 1_000_000L;

    [GeneratedRegex(@"([?&]bytes=)\d+", RegexOptions.IgnoreCase)]
    private static partial Regex BytesQueryRegex();

    public static int NormalizeSizeMb(int sizeMb)
    {
        return Global.SpeedTestSizesMb.Contains(sizeMb) ? sizeMb : Global.DefaultSpeedTestSizeMb;
    }

    public static long SizeMbToBytes(int sizeMb)
    {
        return NormalizeSizeMb(sizeMb) * BytesPerMegabyte;
    }

    public static string ResolveDownloadUrl(string url, int sizeMb)
    {
        if (url.IsNullOrEmpty())
        {
            return url;
        }

        var normalizedMb = NormalizeSizeMb(sizeMb);
        var bytes = normalizedMb * BytesPerMegabyte;

        if (url.Contains("{bytes}", StringComparison.OrdinalIgnoreCase))
        {
            url = url.Replace("{bytes}", bytes.ToString(CultureInfo.InvariantCulture), StringComparison.OrdinalIgnoreCase);
        }
        if (url.Contains("{sizeMb}", StringComparison.OrdinalIgnoreCase))
        {
            url = url.Replace("{sizeMb}", normalizedMb.ToString(CultureInfo.InvariantCulture), StringComparison.OrdinalIgnoreCase);
        }

        if (Uri.TryCreate(url, UriKind.Absolute, out var uri)
            && uri.Host.Equals("speed.cloudflare.com", StringComparison.OrdinalIgnoreCase)
            && uri.AbsolutePath.Equals("/__down", StringComparison.OrdinalIgnoreCase))
        {
            return BytesQueryRegex().Replace(url, $"${{1}}{bytes}");
        }

        return url;
    }
}
