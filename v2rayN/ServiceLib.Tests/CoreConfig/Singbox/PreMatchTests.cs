namespace ServiceLib.Tests.CoreConfig.Singbox;

/// <summary>
/// PattN: the lines that end sing-box's first pass through the rules for connections of the TUN to a FakeIP. Without
/// them 1.14 refuses such a connection at a rule that leads to a WireGuard server, and the whole TUN waits while it
/// looks a domain up.
/// </summary>
public class PreMatchTests
{
    private static readonly RulesItem ShopToProxy = Rule(Global.ProxyTag, "domain:shop.example");
    private static readonly RulesItem SiteDirect = Rule(Global.DirectTag, "domain:site.example");
    private static readonly RulesItem IpToProxy = new()
    {
        Enabled = true, RuleType = ERuleType.Routing, OutboundTag = Global.ProxyTag, Ip = ["9.9.9.0/24"],
    };

    private static RulesItem Rule(string outbound, params string[] domains)
    {
        return new RulesItem
        {
            Enabled = true, RuleType = ERuleType.Routing, OutboundTag = outbound, Domain = [.. domains],
        };
    }

    private static ProfileItem WireGuard(string id = "wg")
    {
        return CoreConfigTestFactory.CreateWireguardNode(ECoreType.sing_box, id, id);
    }

    private static ProfileItem Socks(string id = "socks")
    {
        return CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, id, id);
    }

    private static ProfileItem Group(string id, params ProfileItem[] members)
    {
        return CoreConfigTestFactory.CreatePolicyGroupNode(ECoreType.sing_box, id, id, members.Select(m => m.IndexId));
    }

    /// <summary>The rules made for <paramref name="node" /> behind those of the TUN and of Clash's Direct.</summary>
    private static async Task<List<JsonNode>> Rules(ProfileItem node, RulesItem[] rules, string strategy = Global.AsIs,
        string version = "1.14.11", bool sniffing = true, bool fakeIp = true, bool tun = true, bool bridge = false,
        params ProfileItem[] others)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = tun;
        config.TunModeItem.EnableBridge = bridge;
        config.TunModeItem.DnsMode = "disabled";
        config.SimpleDNSItem.FakeIP = fakeIp;
        config.Inbound.First().SniffingEnabled = sniffing;
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            CoreVersion = version.IsNullOrEmpty() ? SemanticVersion.Zero : new SemanticVersion(version),
            RoutingItem = new RoutingItem
            {
                Id = "r-pre-match",
                Remarks = "pre-match",
                RuleSet = JsonUtils.Serialize(rules.ToList()),
                DomainStrategy = strategy,
                DomainStrategy4Singbox = "prefer_ipv4",
            },
        };
        foreach (var other in others)
        {
            context.AllProxiesMap[other.IndexId] = other;
            context.AllProxiesMap[$"remark:{other.Remarks}"] = other;
        }

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
        return JsonUtils.ParseJson(result.Data!.ToString())!["route"]!["rules"]!.AsArray().Select(rule => rule!)
            .SkipWhile(rule => rule["clash_mode"]?.ToString() != nameof(ERuleMode.Direct)).Skip(1).ToList();
    }

    /// <summary>"tcp:sniff shop.example" for a line of the first pass, "shop.example proxy" for another rule.</summary>
    private static List<string> InShort(IEnumerable<JsonNode> rules)
    {
        return rules.Select(rule => IsLine(rule)
            ? $"{string.Join('+', rule["rules"]![0]!["network"]!.AsArray())}:{rule["action"]} "
              + string.Concat(rule["rules"]!.AsArray().Skip(2).Select(condition => Conditions(condition!)))
            : $"{Conditions(rule)} {rule["outbound"] ?? rule["action"]}").Select(text => text.Trim()).ToList();
    }

    private static bool IsLine(JsonNode rule)
    {
        return rule["rules"]?[0]?["inbound"]?[0]?.ToString() == "tun";
    }

    private static string Conditions(JsonNode rule)
    {
        return string.Join('&', new[] { "clash_mode", "domain_suffix", "rule_set", "ip_cidr" }
            .Select(key => rule[key] is JsonArray list ? list[0] : rule[key]).Where(value => value != null)
            .Select(value => value!.ToString())
            .Concat((rule["rules"]?.AsArray() ?? []).Select(inner => Conditions(inner!))));
    }

    private static async Task ShouldBe(List<string> actual, params string[] expected)
    {
        await actual.SequenceEqual(expected).Should().BeTrue().Because(string.Join(" | ", actual));
    }

    [Test]
    public async Task EveryRuleThatLeadsToWireGuardGetsLinesAhead()
    {
        var rules = InShort(await Rules(WireGuard(), [ShopToProxy, SiteDirect]));

        await ShouldBe(rules,
            "tcp:sniff Global", "udp:bypass Global", "udp+icmp:resolve Global", "Global proxy",
            "tcp:sniff shop.example", "udp:bypass shop.example", "udp+icmp:resolve shop.example", "shop.example proxy",
            "sniff",
            // No TCP gets behind "sniff" on the first pass
            "udp:bypass shop.example", "udp+icmp:resolve shop.example", "shop.example proxy",
            "site.example direct",
            // The final outbound
            "udp:bypass", "udp+icmp:resolve");
    }

    [Test]
    public async Task WithoutSniffingTcpNeedsALineEverywhere()
    {
        var rules = InShort(await Rules(WireGuard(), [ShopToProxy, SiteDirect], sniffing: false));

        await ShouldBe(rules,
            "tcp:sniff Global", "udp:bypass Global", "udp+icmp:resolve Global", "Global proxy",
            "tcp:sniff shop.example", "udp:bypass shop.example", "udp+icmp:resolve shop.example", "shop.example proxy",
            "site.example direct",
            "tcp:sniff", "udp:bypass", "udp+icmp:resolve");
    }

    [Test]
    [Arguments("1.14.11", "")]
    [Arguments("1.15.0-beta.7", ",\"route_only\":true")]
    public async Task TheLinesTakeConnectionsOfTheTunToADomainWithoutAnIp(string version, string routeOnly)
    {
        var rules = await Rules(WireGuard(), [ShopToProxy], version: version);

        const string ofTcp = """{"inbound":["tun"],"network":["tcp"]}""";
        const string ofUdp = """{"inbound":["tun"],"network":["udp"]}""";
        const string ofUdpAndPing = """{"inbound":["tun"],"network":["udp","icmp"]}""";
        const string noIp = """{"ip_cidr":["0.0.0.0/0","::/0"],"invert":true}""";
        const string shop = """{"domain_suffix":["shop.example"]}""";
        string[] expected =
        [
            $$"""{"type":"logical","mode":"and","rules":[{{ofTcp}},{{noIp}},{{shop}}],"action":"sniff","sniffer":["rdp"],"timeout":"1ms"}""",
            $$"""{"type":"logical","mode":"and","rules":[{{ofUdp}},{{noIp}},{{shop}}],"action":"bypass"}""",
            $$"""{"type":"logical","mode":"and","rules":[{{ofUdpAndPing}},{{noIp}},{{shop}}],"action":"resolve","strategy":"prefer_ipv4"{{routeOnly}}}""",
        ];
        var at = InShort(rules).IndexOf("shop.example proxy");
        foreach (var (json, rule) in expected.Zip(rules[(at - expected.Length)..at]))
        {
            await JsonNode.DeepEquals(JsonNode.Parse(json), rule).Should().BeTrue().Because(rule.ToJsonString());
        }
    }

    [Test]
    [Arguments(Global.IPOnDemand, "shop.example proxy", "9.9.9.0/24 proxy")]
    [Arguments(Global.IPIfNonMatch, "9.9.9.0/24 proxy", null)]
    public async Task BehindTheResolverEveryDomainHasItsIp(string strategy, string first, string? second)
    {
        var rules = InShort(await Rules(WireGuard(), [ShopToProxy, IpToProxy], strategy));

        await ShouldBe(rules[(rules.IndexOf("resolve") + 1)..], second == null ? [first] : [first, second]);
    }

    [Test]
    [Arguments("1.13.14", true, true)]
    [Arguments("1.14.11", false, true)]
    [Arguments("1.14.11", true, false)]
    public async Task NothingIsAddedWhereNothingIsRefused(string version, bool fakeIp, bool tun)
    {
        var rules = await Rules(WireGuard(), [ShopToProxy], Global.IPIfNonMatch, version, fakeIp: fakeIp, tun: tun);

        await rules.Any(IsLine).Should().BeFalse().Because(string.Join(" | ", InShort(rules)));
    }

    [Test]
    public async Task AnUnknownVersionGetsNoActionAnOldOneRefuses()
    {
        var rules = InShort(await Rules(WireGuard(), [], version: ""));

        await ShouldBe(rules,
            "tcp:sniff Global", "udp+icmp:resolve Global", "Global proxy", "sniff", "udp+icmp:resolve");
    }

    [Test]
    public async Task AGroupLeadsToWireGuardIfAMemberDoes()
    {
        var (wireGuard, socks, socks2) = (WireGuard(), Socks(), Socks("socks2"));
        var withWireGuard = Group("inner", socks, wireGuard);
        var around = Group("outer", socks2, withWireGuard);
        ProfileItem[] others = [wireGuard, socks, socks2, withWireGuard];

        await InShort(await Rules(withWireGuard, [], others: others)).Should().Contain("udp:bypass");
        await InShort(await Rules(around, [], others: others)).Should().Contain("udp:bypass");
        var plain = await Rules(Group("plain", socks, socks2), [], others: others);
        await plain.Any(IsLine).Should().BeFalse().Because(string.Join(" | ", InShort(plain)));
    }

    [Test]
    public async Task ARuleToAWireGuardProfileAloneGetsThem()
    {
        var toWireGuard = Rule("wg2", "geosite:google", "domain:shop.example");
        var rules = InShort(await Rules(Socks(), [toWireGuard, SiteDirect], others: WireGuard("wg2")));

        const string condition = "shop.example&geosite-google";
        await ShouldBe(rules, "Global proxy",
            $"tcp:sniff {condition}", $"udp:bypass {condition}", $"udp+icmp:resolve {condition}",
            $"{condition} wg2-proxy-wg2",
            "sniff",
            $"udp:bypass {condition}", $"udp+icmp:resolve {condition}", $"{condition} wg2-proxy-wg2",
            "site.example direct");
    }

    [Test]
    [Arguments(Global.IPOnDemand, true)]
    [Arguments(Global.IPOnDemand, false)]
    [Arguments(Global.IPIfNonMatch, true)]
    [Arguments(Global.IPIfNonMatch, false)]
    public async Task ForAnyServerNoDomainIsResolvedOnTheFirstPass(string strategy, bool sniffing)
    {
        var rules = await Rules(Socks(), [ShopToProxy, IpToProxy], strategy, sniffing: sniffing);

        // Without "sniff" the first pass gets to the resolver for TCP too
        string[] expected = sniffing ? ["udp:bypass"] : ["tcp:sniff", "udp:bypass"];
        var resolver = InShort(rules).IndexOf("resolve");
        await ShouldBe(InShort(rules[(resolver - expected.Length)..resolver]), expected);
        await rules.Count(IsLine).Should().BeEqualTo(expected.Length).Because(string.Join(" | ", InShort(rules)));
    }

    [Test]
    public async Task TheBridgeKeepsItsConditionsApartFromThoseOfTheRule()
    {
        var domainAndIp = new RulesItem
        {
            Enabled = true, RuleType = ERuleType.Routing, OutboundTag = Global.DirectTag,
            Domain = ["domain:site.example"], Ip = ["5.160.0.0/16"],
        };
        var allOtherIps = new RulesItem
        {
            Enabled = true, RuleType = ERuleType.Routing, OutboundTag = Global.DirectTag, Ip = ["!5.160.0.0/16"],
        };

        foreach (var (rule, condition) in new[]
                 {
                     (domainAndIp,
                         """{"type":"logical","mode":"and","rules":[{"domain_suffix":["site.example"]},{"ip_cidr":["5.160.0.0/16"]}]}"""),
                     (allOtherIps, """{"ip_cidr":["5.160.0.0/16"],"invert":true}"""),
                 })
        {
            var rules = await Rules(Socks(), [rule], bridge: true);

            string[] expected =
            [
                $$"""{"type":"logical","mode":"and","rules":[{"inbound":["tun"]},{{condition}}],"action":"resolve"}""",
                $$"""{"type":"logical","mode":"and","rules":[{"inbound":["tun"],"preferred_by":["bridge-out"]},{{condition}}],"outbound":"bridge-out"}""",
            ];
            var at = rules.FindIndex(r => r["outbound"]?.ToString() == Global.DirectTag && r["clash_mode"] == null);
            foreach (var (json, actual) in expected.Zip(rules[(at - expected.Length)..at]))
            {
                await JsonNode.DeepEquals(JsonNode.Parse(json), actual).Should().BeTrue().Because(actual.ToJsonString());
            }
        }
    }
}
