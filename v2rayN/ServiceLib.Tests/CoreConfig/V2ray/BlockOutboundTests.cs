namespace ServiceLib.Tests.CoreConfig.V2ray;

/// <summary>
/// PattN: what the routing blocks is closed at once and gets no reply. 2dust's v2rayNG replies with an HTTP 403 and
/// sets no delay, so that Xray holds the connection for 30 to 90 seconds. PattN's block is upstream's own: a merge
/// would bring such a change in without a conflict.
/// </summary>
public class BlockOutboundTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ABlockedConnectionIsClosedAtOnceAndGetsNoReply(bool tun)
    {
        await TheBlockIs("26.12.22", tun,
            """
            {
              "tag": "block",
              "protocol": "freedom",
              "settings": { "firewall": [ { "action": "block", "delay": 0, "logLevel": "none" } ] }
            }
            """);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task AnOlderXrayGetsABlackholeWithoutAResponse(bool tun)
    {
        await TheBlockIs("26.10.21", tun, """{ "tag": "block", "protocol": "blackhole" }""");
    }

    private static async Task TheBlockIs(string coreVersion, bool tun, string expected)
    {
        var config = tun
            ? CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, true)
            : CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            CoreVersion = new SemanticVersion(coreVersion),
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
        var block = JsonUtils.ParseJson(result.Data!.ToString())!["outbounds"]!.AsArray()
            .Single(outbound => outbound!["tag"]?.GetValue<string>() == Global.BlockTag)!;
        await JsonNode.DeepEquals(block, JsonNode.Parse(expected)).Should().BeTrue().Because(block.ToJsonString());
    }
}
