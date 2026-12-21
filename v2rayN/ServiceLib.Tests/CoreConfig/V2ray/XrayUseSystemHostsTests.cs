namespace ServiceLib.Tests.CoreConfig.V2ray;

/// <summary>
/// PattN: Use System Hosts turns on Xray's own useSystemHosts, in the main and in the custom DNS settings alike,
/// instead of a copy of the hosts files in the configuration's hosts, which the custom DNS settings left out without
/// hosts of their own.
/// </summary>
public class XrayUseSystemHostsTests
{
    private static async Task<JsonNode> GeneratedDns(Config config, DNSItem? customDns = null)
    {
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with { RawDnsItem = customDns };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
        return JsonUtils.ParseJson(result.Data!.ToString())!["dns"]!;
    }

    private static DNSItem CustomDns(bool useSystemHosts, string normalDns) => new()
    {
        Id = "dns-raw-system-hosts",
        Remarks = "raw",
        Enabled = true,
        CoreType = ECoreType.Xray,
        UseSystemHosts = useSystemHosts,
        NormalDNS = normalDns,
    };

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task TheMainDnsSettingsTurnItOn(bool useSystemHosts)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.SimpleDNSItem.UseSystemHosts = useSystemHosts;
        config.SimpleDNSItem.AddCommonHosts = false;
        config.SimpleDNSItem.Hosts = "resolver.example 1.1.1.1";

        var dns = await GeneratedDns(config);

        await (dns["useSystemHosts"]?.GetValue<bool>()).Should().BeEqualTo(useSystemHosts ? true : null);
        // The hosts of the settings alone: no copy of the hosts files.
        var hosts = dns["hosts"]!.AsObject().Select(host => host.Key).ToList();
        await hosts.SequenceEqual(["resolver.example"]).Should().BeTrue().Because(string.Join(", ", hosts));
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task TheCustomDnsSettingsTurnItOnWithoutHostsOfTheirOwn(bool useSystemHosts)
    {
        var dns = await GeneratedDns(CoreConfigTestFactory.CreateConfig(ECoreType.Xray),
            CustomDns(useSystemHosts, "{\"servers\":[\"8.8.8.8\"]}"));

        await (dns["useSystemHosts"]?.GetValue<bool>()).Should().BeEqualTo(useSystemHosts ? true : null);
        await (dns["hosts"] is null).Should().BeTrue();
    }

    [Test]
    public async Task ACustomDnsThatTurnsItOnItselfKeepsIt()
    {
        var dns = await GeneratedDns(CoreConfigTestFactory.CreateConfig(ECoreType.Xray),
            CustomDns(useSystemHosts: false, "{\"servers\":[\"8.8.8.8\"],\"useSystemHosts\":true}"));

        await (dns["useSystemHosts"]?.GetValue<bool>()).Should().BeEqualTo(true);
    }
}
