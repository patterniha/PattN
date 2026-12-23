using System.Text.Json;
using v2rayN.WebAPI.Contracts;
using v2rayN.WebAPI.Services;

namespace v2rayN.WebAPI.Tests;

/// <summary>
/// PattN: a client can save back the core settings it read. Upstream's mux settings leave the sing-box protocol and the
/// reuse limits unset by default, which its checks refused.
/// </summary>
[NotInParallel]
public class CoreSettingsRoundTripTests
{
    private static async Task<CoreSettingsInput> ReadBack(Config config)
    {
        SniffingSettingsIntegrationTests.BindAppManagerConfig(config);
        var view = (await new V2rayRuntime(null!, null!, null!, null!, null!).GetSettingsAsync()).Core;
        return JsonSerializer.Deserialize<CoreSettingsInput>(JsonSerializer.Serialize(view))!;
    }

    [Test]
    public async Task TheDefaultMuxSettingsCanBeSavedBack()
    {
        var input = await ReadBack(SniffingSettingsIntegrationTests.CreateConfig());

        await (input.Mux4SboxProtocol is null && input.Mux4RayMaxReuseTimes is null).Should().BeTrue();
        await V2rayRuntime.AreCoreSettingsOptionsValid(input).Should().BeTrue();
        await V2rayRuntime.ValidateCoreSettingsInput(input).Should().BeTrue();
    }

    [Test]
    public async Task MuxSettingsOutOfRangeAreStillRefused()
    {
        var input = await ReadBack(SniffingSettingsIntegrationTests.CreateConfig());

        foreach (var wrong in new[]
                 {
                     input with { Mux4SboxProtocol = "unknown" },
                     input with { Mux4RayMaxInnerConns = 1025 },
                     input with { Mux4RayXudpMaxInnerConns = -1 },
                     input with { Mux4RayMaxReuseTimes = 65536 },
                     input with { Mux4RayXudpMaxReuseTimes = -1 },
                 })
        {
            await V2rayRuntime.ValidateCoreSettingsInput(wrong).Should().BeFalse();
        }
    }
}
