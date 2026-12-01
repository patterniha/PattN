namespace ServiceLib.Tests.CoreConfig;

public class FakeIPTests
{
    [Test]
    [Arguments(null, "2001:2::/48", 65535L)]
    [Arguments(" fc00::/18 ", "fc00::/18", 65535L)]
    [Arguments("fc00::/120", "fc00::/120", 255L)]
    [Arguments("fc00::/127", "fc00::/127", 1L)]
    public async Task IPv6Range_ShouldUseAnXrayCompatiblePoolSize(string? input, string expectedRange, long expectedSize)
    {
        var valid = FakeIPUtils.TryParseIPv6Range(input, out var range, out var size);

        await valid.Should().BeTrue();
        await range.Should().BeEqualTo(expectedRange);
        await size.Should().BeEqualTo(expectedSize);
    }

    [Test]
    [Arguments("198.18.0.0/15")]
    [Arguments("not-a-network")]
    [Arguments("fc00::/128")]
    public async Task IPv6Range_ShouldRejectInvalidOrSingleAddressPools(string input)
    {
        await FakeIPUtils.TryParseIPv6Range(input, out _, out _).Should().BeFalse();
    }

    // PattN: the IPv4 range by the same rule as the IPv6 one
    [Test]
    [Arguments(null, "198.18.0.0/15", 65535L)]
    [Arguments(" 11.0.0.0/8 ", "11.0.0.0/8", 65535L)]
    [Arguments("198.18.0.1/15", "198.18.0.0/15", 65535L)]
    [Arguments("198.18.0.0/24", "198.18.0.0/24", 255L)]
    [Arguments("198.18.0.0/31", "198.18.0.0/31", 1L)]
    public async Task IPv4Range_ShouldUseTheSamePoolSizeRuleAsIPv6(string? input, string expectedRange, long expectedSize)
    {
        var valid = FakeIPUtils.TryParseIPv4Range(input, out var range, out var size);

        await valid.Should().BeTrue();
        await range.Should().BeEqualTo(expectedRange);
        await size.Should().BeEqualTo(expectedSize);
    }

    [Test]
    [Arguments("2001:2::/48")]
    [Arguments("not-a-network")]
    [Arguments("198.18.0.1/32")]
    public async Task IPv4Range_ShouldRejectInvalidOrSingleAddressPools(string input)
    {
        await FakeIPUtils.TryParseIPv4Range(input, out _, out _).Should().BeFalse();
    }

    [Test]
    [Arguments(ECoreType.Xray)]
    [Arguments(ECoreType.sing_box)]
    public async Task AnUnusableIPv6Range_ShouldFailTheConfiguration(ECoreType coreType)
    {
        // PattN: Xray's GenDns only logged the error, which left the configuration without its DNS
        var context = CoreConfigTestFactory.CreateFakeIpContext(coreType, true, false);
        context.AppConfig.SimpleDNSItem.FakeIPv6Range = "not-a-range";

        var result = coreType == ECoreType.Xray
            ? new CoreConfigV2rayService(context).GenerateClientConfigContent()
            : new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeFalse();
    }

    [Test]
    public async Task Singbox_ShouldRefuseAnUnusableIPv4Range()
    {
        var context = CoreConfigTestFactory.CreateFakeIpContext(ECoreType.sing_box, false, false);
        context.AppConfig.SimpleDNSItem.FakeIPRange = "198.18.0.1/32";

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeFalse();
    }

    [Test]
    public async Task OldDnsSettings_ShouldTurnIPv6FakeIPOn()
    {
        // PattN: settings saved before the switch existed, or sent without it, give fake IPv6 addresses from the
        // default range, as PattN gave them from Xray-core's default pools before the setting came back
        var settings = JsonUtils.Deserialize<SimpleDNSItem>("""
            { "FakeIP": true, "FakeIPRange": "198.18.0.0/15" }
            """)!;
        await settings.FakeIPv6.Should().BeNull();
        await settings.FakeIPRange.Should().BeEqualTo("198.18.0.0/15");

        var xray = CoreConfigTestFactory.CreateFakeIpContext(ECoreType.Xray, true, false);
        xray.AppConfig.SimpleDNSItem.FakeIPv6 = null;
        xray.AppConfig.SimpleDNSItem.FakeIPv6Range = null;
        var xrayResult = new CoreConfigV2rayService(xray).GenerateClientConfigContent();
        await xrayResult.Success.Should().BeTrue();
        var root = JsonUtils.ParseJson(xrayResult.Data!.ToString())!;
        await (root["fakedns"] is JsonArray).Should().BeTrue();
        await root["fakedns"]![1]!["ipPool"]!.GetValue<string>().Should().BeEqualTo("2001:2::/48");

        var singbox = CoreConfigTestFactory.CreateFakeIpContext(ECoreType.sing_box, true, false);
        singbox.AppConfig.SimpleDNSItem.FakeIPv6 = null;
        singbox.AppConfig.SimpleDNSItem.FakeIPv6Range = null;
        var singboxResult = new CoreConfigSingboxService(singbox).GenerateClientConfigContent();
        await singboxResult.Success.Should().BeTrue();
        var config = JsonUtils.Deserialize<SingboxConfig>(singboxResult.Data!.ToString())!;
        await config.dns.servers.Single(server => server.type == "fakeip").inet6_range.Should().BeEqualTo("2001:2::/48");
    }

    [Test]
    public async Task DisabledFakeIP_ShouldNotCreateEitherPool()
    {
        foreach (var coreType in new[] { ECoreType.Xray, ECoreType.sing_box })
        {
            var context = CoreConfigTestFactory.CreateFakeIpContext(coreType, true, false);
            context.AppConfig.SimpleDNSItem.FakeIP = false;
            var result = coreType == ECoreType.Xray
                ? new CoreConfigV2rayService(context).GenerateClientConfigContent()
                : new CoreConfigSingboxService(context).GenerateClientConfigContent();

            await result.Success.Should().BeTrue();
            var root = JsonUtils.ParseJson(result.Data!.ToString())!;
            await root["fakedns"].Should().BeNull();
            await root["dns"]!["servers"]!.AsArray()
                .Any(server => server is JsonObject obj && obj["type"]?.GetValue<string>() == "fakeip")
                .Should().BeFalse();
        }
    }
}
