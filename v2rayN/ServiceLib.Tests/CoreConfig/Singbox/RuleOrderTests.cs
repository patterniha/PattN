namespace ServiceLib.Tests.CoreConfig.Singbox;

/// <summary>
/// PattN: the routing rules sing-box gets before it sniffs a connection, and, under IPOnDemand, resolves its domain.
/// The first rule that matches decides, as in the list of the settings, so once a rule may still turn out to match,
/// only rules with its outbound may stand there. Upstream put "these IPs directly" there behind "this domain to the
/// proxy", and a connection to such an IP left directly before sniffing told its domain.
/// </summary>
public class RuleOrderTests
{
    private static readonly RulesItem DomainToProxy = Rule(Global.ProxyTag, domain: "domain:youtube.example");
    private static readonly RulesItem DomainDirect = Rule(Global.DirectTag, domain: "domain:site.example");
    private static readonly RulesItem ProtocolBlocked = Rule(Global.BlockTag, protocol: "bittorrent");
    private static readonly RulesItem IpDirect = Rule(Global.DirectTag, ip: "5.160.0.0/16");
    private static readonly RulesItem IpToProxy = Rule(Global.ProxyTag, ip: "9.9.9.0/24");
    private static readonly RulesItem OtherIpsToProxy = Rule(Global.ProxyTag, ip: "!5.160.0.0/16");
    private static readonly RulesItem PortBlocked = Rule(Global.BlockTag, port: "25");

    private static RulesItem Rule(string outbound, string? domain = null, string? ip = null, string? port = null,
        string? protocol = null)
    {
        return new RulesItem
        {
            Enabled = true,
            RuleType = ERuleType.Routing,
            OutboundTag = outbound,
            Domain = domain == null ? null : [domain],
            Ip = ip == null ? null : [ip],
            Port = port,
            Protocol = protocol == null ? null : [protocol],
        };
    }

    /// <summary>What a rule of the configuration is told apart by, and the outbound it sends to.</summary>
    private static string? NameOf(JsonNode rule)
    {
        var condition = rule["domain_suffix"] ?? rule["ip_cidr"] ?? rule["protocol"] ?? rule["port"];
        var outbound = rule["outbound"]?.GetValue<string>() ?? rule["action"]?.GetValue<string>();
        return rule["action"]?.GetValue<string>() is "sniff" or "resolve"
            ? outbound
            : $"{(rule["invert"] is null ? "" : "!")}{condition?[0]} {outbound}";
    }

    /// <summary>The rules made of <paramref name="rules" />, sniff and resolve among them, in their order.</summary>
    private static async Task<List<string?>> Order(string strategy, bool sniffing, bool bridge,
        params RulesItem[] rules)
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.sing_box, enableIPv6Address: false);
        config.TunModeItem.EnableBridge = bridge;
        config.TunModeItem.DnsMode = "disabled";
        config.Inbound.First().SniffingEnabled = sniffing;
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-order",
                Remarks = "order",
                RuleSet = JsonUtils.Serialize(rules.ToList()),
                DomainStrategy = strategy,
                DomainStrategy4Singbox = string.Empty,
            },
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
        var names = JsonUtils.ParseJson(result.Data!.ToString())!["route"]!["rules"]!.AsArray()
            .Select(rule => NameOf(rule!)).ToList();
        // After the rules of the TUN and the two of the Clash mode, the last of which sends everything to the proxy.
        return names[(names.LastIndexOf($" {Global.ProxyTag}") + 1)..];
    }

    private static async Task ShouldBe(List<string?> actual, params string[] expected)
    {
        await actual.SequenceEqual(expected).Should().BeTrue().Because(string.Join(" | ", actual));
    }

    private const string YoutubeProxy = "youtube.example proxy";
    private const string SiteDirect = "site.example direct";
    private const string IranDirect = "5.160.0.0/16 direct";
    private const string QuadProxy = "9.9.9.0/24 proxy";

    [Test]
    [Arguments(Global.AsIs)]
    [Arguments(Global.IPIfNonMatch)]
    public async Task ARuleBehindOneOfADomainWaitsForSniffing(string strategy)
    {
        var order = await Order(strategy, sniffing: true, bridge: false, DomainToProxy, IpDirect);

        await ShouldBe(order[..3], YoutubeProxy, "sniff", YoutubeProxy);
        await order[3].Should().BeEqualTo(IranDirect);
    }

    [Test]
    public async Task RulesWithTheOutboundOfTheOneThatMayStillMatchNeedNotWait()
    {
        var order = await Order(Global.AsIs, sniffing: true, bridge: false,
            PortBlocked, DomainDirect, IpDirect, IpToProxy);

        await ShouldBe(order,
            "25 reject", SiteDirect, IranDirect, "sniff", "25 reject", SiteDirect, IranDirect, QuadProxy);
    }

    [Test]
    public async Task ARuleBehindOneOfAProtocolWaitsForSniffing()
    {
        var order = await Order(Global.AsIs, sniffing: true, bridge: false, ProtocolBlocked, IpDirect);

        await ShouldBe(order, "bittorrent reject", "sniff", "bittorrent reject", IranDirect);
    }

    [Test]
    public async Task UnderIpOnDemandARuleBehindOneOfAnIpWaitsForTheResolver()
    {
        var order = await Order(Global.IPOnDemand, sniffing: true, bridge: false, IpToProxy, DomainDirect);

        await ShouldBe(order, QuadProxy, "sniff", "resolve", QuadProxy, SiteDirect);
        // Under the others a domain is compared with no IP on the first way through the rules.
        var asIs = await Order(Global.AsIs, sniffing: true, bridge: false, IpToProxy, DomainDirect);
        await ShouldBe(asIs, QuadProxy, SiteDirect, "sniff", QuadProxy, SiteDirect);
    }

    [Test]
    public async Task UnderIpOnDemandARuleOfAllOtherIpsWaitsForTheResolver()
    {
        var order = await Order(Global.IPOnDemand, sniffing: true, bridge: false, OtherIpsToProxy);

        await ShouldBe(order, "sniff", "resolve", "!5.160.0.0/16 proxy");
    }

    [Test]
    [Arguments(Global.AsIs, 1)]
    [Arguments(Global.IPOnDemand, 0)]
    public async Task TheBridgeTakesADirectRuleOnlyWhereItMayDecide(string strategy, int bridged)
    {
        // Nothing is sniffed here: a domain is known at once or never, and only a resolver can add an IP.
        var order = await Order(strategy, sniffing: false, bridge: true, IpToProxy, DomainDirect);

        await order.Count(name => name == $"site.example {Global.SingboxBridgeTag}").Should().BeEqualTo(bridged)
            .Because(string.Join(" | ", order));
    }

    [Test]
    [Arguments(Global.AsIs, Global.IPOnDemand, 1)]
    [Arguments(Global.AsIs, Global.IPIfNonMatch, 2)]
    [Arguments(Global.IPOnDemand, "", 1)]
    [Arguments(Global.IPOnDemand, Global.AsIs, 0)]
    public async Task TheStrategyOfTheRoutingComesBeforeTheGeneralOne(string general, string routing, int expected)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.RoutingBasicItem.DomainStrategy = general;
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);
        context.RoutingItem!.DomainStrategy = routing;
        context.RoutingItem.RuleSet = JsonUtils.Serialize(new List<RulesItem> { IpDirect });

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
        // Upstream's test of the strategies, which it commented out; the rules put before sniffing are left out here.
        var rules = JsonUtils.ParseJson(result.Data!.ToString())!["route"]!["rules"]!.AsArray()
            .Select(rule => NameOf(rule!)).ToList();
        rules = rules[(rules.IndexOf("sniff") + 1)..];
        var resolve = rules.IndexOf("resolve");
        // 0: never resolved, 1: resolved before the IP rule, 2: resolved after the first way through the rules
        var actual = resolve < 0 ? 0 : resolve < rules.IndexOf(IranDirect) ? 1 : 2;
        await actual.Should().BeEqualTo(expected).Because(string.Join(" | ", rules));
    }
}
