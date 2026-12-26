namespace ServiceLib.Tests.CoreConfig;

/// <summary>
/// PattN: a core whose version could not be read gets the configuration of an old one, which every version runs.
/// Upstream writes that of the latest core for it, with which an older Xray sends out directly what the routing blocks,
/// and an older sing-box does not start.
/// </summary>
public class UnknownCoreVersionTests
{
    private static SemanticVersion VersionOf(string? version)
    {
        return version == null ? SemanticVersion.Zero : new SemanticVersion(version);
    }

    [Test]
    [Arguments(null, "blackhole")]
    [Arguments("26.10.21", "blackhole")]
    [Arguments("26.12.21", "blackhole")]
    [Arguments("26.12.22", "freedom")]
    [Arguments("26.12.25", "freedom")]
    public async Task XrayBlocksWithFreedomOnlyWhereItsFirewallIsKnown(string? version, string protocol)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            CoreVersion = VersionOf(version),
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
        var block = JsonUtils.ParseJson(result.Data!.ToString())!["outbounds"]!.AsArray()
            .Single(outbound => outbound!["tag"]?.GetValue<string>() == Global.BlockTag)!;
        await block["protocol"]!.GetValue<string>().Should().BeEqualTo(protocol);
        // Without its firewall, freedom would send everything out.
        var action = block["settings"]?["firewall"]?[0]?["action"]?.GetValue<string>();
        await action.Should().BeEqualTo(protocol == "freedom" ? "block" : null);
    }

    [Test]
    [Arguments(null, false)]
    [Arguments("1.14.11", false)]
    [Arguments("1.15.0-beta.6", true)]
    [Arguments("1.15.0", true)]
    public async Task SingBoxGetsNoOptionItMayNotKnow(string? version, bool knowsThem)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.RoutingBasicItem.DomainStrategy = Global.IPOnDemand;
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
        node.StreamSecurity = Global.StreamSecurity;
        node.CertSha = new string('a', 64);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            CoreVersion = VersionOf(version),
        };
        context.RoutingItem!.DomainStrategy = string.Empty;

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
        var generated = JsonUtils.ParseJson(result.Data!.ToString())!;
        var resolve = generated["route"]!["rules"]!.AsArray()
            .Single(rule => rule!["action"]?.GetValue<string>() == "resolve")!;
        await (resolve["route_only"] is not null).Should().BeEqualTo(knowsThem);
        var tls = generated["outbounds"]!.AsArray()
            .Single(outbound => outbound!["tag"]?.GetValue<string>() == Global.ProxyTag)!["tls"]!;
        await (tls["certificate_sha256"] is not null).Should().BeEqualTo(knowsThem);
    }
}
