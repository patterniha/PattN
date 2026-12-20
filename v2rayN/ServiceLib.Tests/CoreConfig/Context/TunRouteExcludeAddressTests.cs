using static ServiceLib.Tests.CoreConfig.V2ray.AetherConfigTests;

namespace ServiceLib.Tests.CoreConfig.Context;

/// <summary>
/// PattN: the TUN's Route Exclude Address as the context builder hands it to both cores: each range as a prefix, an
/// address alone standing for itself, without the spaces sing-box refuses. IPNetwork2 guessed the network of an
/// address's class: 188.144.99.0 kept all of 188.144.0.0/16 out of the Xray TUN, and sing-box did not start. The tests
/// write to the shared database, so they do not run beside the others.
/// </summary>
[NotInParallel]
public class TunRouteExcludeAddressTests
{
    private static readonly string[] Written = ["188.144.99.0", " 10.0.0.0/8", "2001:db8::1", "example.com"];
    private static readonly string[] Prefixes = ["188.144.99.0/32", "10.0.0.0/8", "2001:db8::1/128"];

    private static async Task<ProfileItem> StoredProfile()
    {
        var profile = Vless($"vless-{Guid.NewGuid():N}", $"vless-{Guid.NewGuid():N}");
        SQLiteHelper.Instance.CreateTable<ProfileItem>();
        SQLiteHelper.Instance.CreateTable<FullConfigTemplateItem>();
        SQLiteHelper.Instance.CreateTable<DNSItem>();
        SQLiteHelper.Instance.CreateTable<RoutingItem>();
        await SQLiteHelper.Instance.ReplaceAsync(profile);
        return profile;
    }

    private static async Task ShouldBe(IEnumerable<string>? actual, string[] expected)
    {
        var list = actual?.ToList() ?? [];
        await list.SequenceEqual(expected).Should().BeTrue().Because(string.Join(", ", list));
    }

    private static Config TunConfig(bool legacyProtect)
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: true);
        config.TunModeItem.EnableLegacyProtect = legacyProtect;
        config.TunModeItem.RouteExcludeAddress = [.. Written];
        CoreConfigTestFactory.BindAppManagerConfig(config);
        return config;
    }

    [Test]
    public async Task TheXrayTunRoutesAllButTheAddressAlone()
    {
        var config = TunConfig(legacyProtect: false);

        var (context, result) = await CoreConfigContextBuilder.Build(config, await StoredProfile());

        await result.Success.Should().BeTrue().Because(string.Join(" | ", result.Errors));
        await ShouldBe(context.AppConfig.TunModeItem.RouteExcludeAddress, Prefixes);
        await result.Warnings.Should().Contain(string.Format(ResUI.MsgTunRouteExcludeInvalidAddress, "example.com"));
        // The settings keep what was written.
        await ShouldBe(config.TunModeItem.RouteExcludeAddress, Written);

        // Whatever the machine, the TUN takes IPv6 here.
        var generated = new CoreConfigV2rayService(context with { IsIPv6DisabledByOs = false })
            .GenerateClientConfigContent();
        await generated.Success.Should().BeTrue().Because(generated.Msg ?? string.Empty);
        var tun = JsonUtils.Deserialize<V2rayConfig>(generated.Data!.ToString())!.inbounds
            .Single(inbound => inbound.protocol == "tun");
        var routes = tun.settings.autoSystemRoutingTable!.Select(IPNetwork.Parse).ToList();
        foreach (var (address, routed) in new[]
                 {
                     ("188.144.99.0", false), ("188.144.99.1", true), ("188.144.1.1", true), ("10.1.2.3", false),
                     ("2001:db8::1", false), ("2001:db8::2", true),
                 })
        {
            await routes.Any(route => route.Contains(IPAddress.Parse(address))).Should().BeEqualTo(routed)
                .Because(address);
        }
    }

    [Test]
    public async Task TheSingBoxTunInFrontOfXrayGetsPrefixesItTakes()
    {
        var all = await CoreConfigContextBuilder.BuildAll(TunConfig(legacyProtect: true), await StoredProfile());

        await all.MainResult.Success.Should().BeTrue();
        await (all.PreSocksResult is not null).Should().BeTrue();
        var front = all.PreSocksResult!.Context;
        await front.RunCoreType.Should().BeEqualTo(ECoreType.sing_box);
        await ShouldBe(front.AppConfig.TunModeItem.RouteExcludeAddress, Prefixes);

        // The test database holds no routing, which the generator needs; the rest is the builder's context.
        var routing = CoreConfigTestFactory.CreateContext(front.AppConfig, front.Node, ECoreType.sing_box).RoutingItem;
        var generated = new CoreConfigSingboxService(front with { RoutingItem = routing })
            .GenerateClientConfigContent();
        await generated.Success.Should().BeTrue().Because(generated.Msg ?? string.Empty);
        var tun = JsonUtils.Deserialize<SingboxConfig>(generated.Data!.ToString())!.inbounds
            .Single(inbound => inbound.type == "tun");
        await ShouldBe(tun.route_exclude_address, Prefixes);
    }
}
