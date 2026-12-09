namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigV2rayService
{
    private void GenDns()
    {
        // PattN: an unusable FakeIP range fails the configuration, as it fails sing-box's, before the try below: there,
        // where errors are only logged, it left the configuration without its DNS
        if (context.RawDnsItem is not { Enabled: true })
        {
            CheckFakeIPRanges();
        }
        try
        {
            var item = context.RawDnsItem;
            if (item is { Enabled: true })
            {
                GenDnsCustom();

                if (_coreConfig.routing.domainStrategy != Global.IPIfNonMatch)
                {
                    return;
                }

                // DNS routing
                var dnsNode = JsonUtils.SerializeToNode(_coreConfig.dns);
                if (dnsNode is not JsonObject dnsObj)
                {
                    return;
                }

                dnsObj["tag"] = Global.DnsTag;
                _coreConfig.dns = dnsObj;
                _coreConfig.routing.rules.Insert(0, new RulesItem4Ray
                {
                    type = "field",
                    inboundTag = [Global.DnsTag],
                    outboundTag = Global.ProxyTag,
                });
                return;
            }
            var simpleDnsItem = context.SimpleDnsItem;
            var dnsItem = new Dns4Ray();

            var strategy4Freedom = simpleDnsItem.Strategy4Freedom ?? Global.AsIs;
            //Outbound Freedom domainStrategy
            if (strategy4Freedom.IsNotEmpty() && strategy4Freedom != Global.AsIs)
            {
                var outbound = _coreConfig.outbounds.FirstOrDefault(t => t is { protocol: "freedom", tag: Global.DirectTag });
                if (outbound != null)
                {
                    FillSockoptDomainStrategy(outbound, strategy4Freedom);
                }
            }

            var strategy4Proxy = simpleDnsItem.Strategy4Proxy ?? Global.AsIs;
            //Outbound Proxy domainStrategy
            if (strategy4Proxy.IsNotEmpty() && strategy4Proxy != Global.AsIs)
            {
                var xraySupportConfigTypeNames = Global.XraySupportConfigType
                        .Select(x => x == EConfigType.Hysteria2 ? "hysteria" : Global.ProtocolTypes[x])
                        .ToHashSet();
                _coreConfig.outbounds
                    .Where(t => xraySupportConfigTypeNames.Contains(t.protocol))
                    // PattN: an Aether outbound keeps the default of where its traffic leaves, and the exit-node none
                    .Where(t => !KeepsAetherTargetStrategy(t))
                    .ToList()
                    .ForEach(outbound =>
                    {
                        // PattN: a targetStrategy chosen on the profile wins over this global default
                        if (outbound.targetStrategy.IsNullOrEmpty())
                        {
                            outbound.targetStrategy = strategy4Proxy;
                        }
                    });
            }

            var strategy4DialProxy = simpleDnsItem.Strategy4ProxyDial ?? Global.AsIs;
            //Outbound DialProxy domainStrategy
            if (strategy4DialProxy.IsNotEmpty() && strategy4DialProxy != Global.AsIs)
            {
                var xraySupportConfigTypeNames = Global.XraySupportConfigType
                        .Select(x => x == EConfigType.Hysteria2 ? "hysteria" : Global.ProtocolTypes[x])
                        .ToHashSet();
                _coreConfig.outbounds
                    .Where(t => xraySupportConfigTypeNames.Contains(t.protocol))
                    // PattN: an Aether outbound dials its core on the loopback address
                    .Where(t => !context.Aether.IsAetherOutbound(t))
                    .ToList()
                    .ForEach(outbound =>
                    {
                        FillSockoptDomainStrategy(outbound, strategy4DialProxy);
                    });
            }

            var plan = BuildDnsRoutingPlan(simpleDnsItem);
            var fakeIPMatchDomain = BuildFakeIPMatchDomain(plan, simpleDnsItem);
            // PattN: the pool serves the names no rule lists too (FakeIPForUnlisted), so a routing whose rules list no
            // domain needs it as well
            if (fakeIPMatchDomain.Count > 0 || FakeIPForUnlisted(plan, simpleDnsItem))
            {
                GenFakeDns(simpleDnsItem);
            }

            FillDnsServers(dnsItem, plan, fakeIPMatchDomain);
            FillDnsHosts(dnsItem);

            dnsItem.disableFallbackIfMatch = true;
            dnsItem.serveStale = simpleDnsItem.ServeStale is true ? true : null;
            dnsItem.enableParallelQuery = simpleDnsItem.ParallelQuery is true ? true : null;

            if (simpleDnsItem.BlockAAAAQuery == true)
            {
                dnsItem.queryStrategy = "UseIPv4";
            }

            // DNS routing, inserted at the top so user rules cannot hijack DNS module queries
            var dnsRouteRules = new List<RulesItem4Ray>();
            // PattN: the direct DNS servers' rule only where there is one (upstream adds it always)
            if (dnsItem.servers.Any(server => (server as JsonObject)?["tag"] is JsonValue value
                    && value.TryGetValue<string>(out var tag) && tag == Global.DirectDnsTag))
            {
                dnsRouteRules.Add(new()
                {
                    type = "field",
                    inboundTag = [Global.DirectDnsTag],
                    outboundTag = Global.DirectTag,
                });
            }

            // PattN: the DNS module's own queries, the remote servers', go to the proxy whatever the final outbound is, as
            // they did before it and as sing-box's remote DNS does (its detour): a final outbound of direct would send them
            // out direct, one of block would drop them
            var finalRule = BuildFinalRule(false);
            dnsItem.tag = Global.DnsTag;
            dnsRouteRules.Add(new()
            {
                type = "field",
                inboundTag = [Global.DnsTag],
                outboundTag = finalRule.outboundTag,
                balancerTag = finalRule.balancerTag,
            });
            _coreConfig.routing.rules.InsertRange(0, dnsRouteRules);

            _coreConfig.dns = (JsonObject)JsonUtils.SerializeToNode(dnsItem);
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private void CheckFakeIPRanges()
    {
        var simpleDnsItem = context.SimpleDnsItem;
        if (simpleDnsItem.FakeIP != true)
        {
            return;
        }
        if (!FakeIPUtils.TryParseIPv4Range(simpleDnsItem.FakeIPRange, out _, out _))
        {
            throw new ArgumentException("Invalid IPv4 FakeIP range.");
        }
        if (simpleDnsItem.FakeIPv6 != false && simpleDnsItem.BlockAAAAQuery != true
            && !FakeIPUtils.TryParseIPv6Range(simpleDnsItem.FakeIPv6Range, out _, out _))
        {
            throw new ArgumentException("Invalid IPv6 FakeIP range.");
        }
    }

    private void GenFakeDns(SimpleDNSItem simpleDnsItem)
    {
        // PattN: the IPv4 pool is checked and sized by the same rule as the IPv6 one, min(addresses - 1, 65535)
        if (!FakeIPUtils.TryParseIPv4Range(simpleDnsItem.FakeIPRange, out var fakeipRange, out var poolSize))
        {
            throw new ArgumentException("Invalid IPv4 FakeIP range.");
        }
        var fakeDns = new FakeDns4Ray
        {
            ipPool = fakeipRange,
            poolSize = poolSize,
        };
        _coreConfig.fakedns = JsonUtils.SerializeToNode(fakeDns);
        // PattN: the IPv6 pool is on unless turned off (ConfigTextHandler sets it on)
        if (simpleDnsItem.FakeIPv6 != false && simpleDnsItem.BlockAAAAQuery != true)
        {
            if (!FakeIPUtils.TryParseIPv6Range(simpleDnsItem.FakeIPv6Range, out var range6, out var poolSize6))
            {
                throw new ArgumentException("Invalid IPv6 FakeIP range.");
            }
            _coreConfig.fakedns = new JsonArray(
                _coreConfig.fakedns,
                JsonUtils.SerializeToNode(new FakeDns4Ray { ipPool = range6, poolSize = poolSize6 }));
        }
    }

    /// <summary>
    /// Side-effect free result of parsing the configured DNS servers and routing rules.
    /// </summary>
    private sealed class DnsRoutingPlan
    {
        public List<string> DirectDns { get; init; } = [];
        public List<string> RemoteDns { get; init; } = [];
        public List<string> BootstrapDns { get; init; } = [];
        public HashSet<string> DnsServerDomains { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> DirectDomainList { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> DirectGeositeList { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ProxyDomainList { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ProxyGeositeList { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ExpectedDomainList { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ExpectedIPs { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ExpectedRegions { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool UseDirectDns { get; set; }
    }

    private DnsRoutingPlan BuildDnsRoutingPlan(SimpleDNSItem simpleDnsItem)
    {
        var plan = new DnsRoutingPlan
        {
            DirectDns = ParseDnsAddresses(simpleDnsItem.DirectDNS, Global.DomainDirectDNSAddress.First()),
            RemoteDns = ParseDnsAddresses(simpleDnsItem.RemoteDNS, Global.DomainRemoteDNSAddress.First()),
            BootstrapDns = ParseDnsAddresses(simpleDnsItem.BootstrapDNS, Global.DomainPureIPDNSAddress.First()),
        };

        // The domain of a DNS server has to be resolved by the bootstrap servers, so gather
        // them from every configured server address in a single pass.
        foreach (var dns in plan.DirectDns.Concat(plan.RemoteDns))
        {
            if (IPAddress.TryParse(dns, out _))
            {
                continue;
            }
            var (domain, _, _, _) = Utils.ParseUrl(dns);
            if (domain != "localhost" && Utils.IsDomain(domain))
            {
                plan.DnsServerDomains.Add($"full:{domain}");
            }
        }

        foreach (var ip in (Utils.String2List(simpleDnsItem.DirectExpectedIPs) ?? [])
                     .Select(s => s.Trim())
                     .Where(s => s.IsNotEmpty()))
        {
            plan.ExpectedIPs.Add(ip);
        }

        foreach (var region in plan.ExpectedIPs
                     .Where(ip => ip.StartsWith(Global.GeoIPPrefix, StringComparison.OrdinalIgnoreCase))
                     .Select(ip => ip[Global.GeoIPPrefix.Length..])
                     .Where(region => region.IsNotEmpty()))
        {
            plan.ExpectedRegions.Add(region);
        }

        var rules = JsonUtils.Deserialize<List<RulesItem>>(context.RoutingItem?.RuleSet) ?? [];
        // The core stops at the first matching rule, so only the first catch-all rule
        // decides whether the default DNS path goes direct.
        var catchAll = rules.FirstOrDefault(it => RoutingRuleUtils.IsCatchAllRule(it));
        plan.UseDirectDns = (catchAll?.OutboundTag
            ?? RoutingRuleUtils.GetFinalOutboundTag(context.RoutingItem)) == Global.DirectTag;
        CollectRoutingDomains(rules, plan);

        return plan;
    }

    private static HashSet<string> BuildFakeIPMatchDomain(DnsRoutingPlan plan, SimpleDNSItem simpleDnsItem)
    {
        var fakeIPMatchDomain = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (simpleDnsItem.FakeIP != true)
        {
            return fakeIPMatchDomain;
        }

        fakeIPMatchDomain.UnionWith(plan.ProxyDomainList);
        fakeIPMatchDomain.UnionWith(plan.ProxyGeositeList);
        if (simpleDnsItem.GlobalFakeIp != false)
        {
            fakeIPMatchDomain.UnionWith(plan.DirectDomainList);
            fakeIPMatchDomain.UnionWith(plan.DirectGeositeList);
            fakeIPMatchDomain.UnionWith(plan.ExpectedDomainList);
        }
        return fakeIPMatchDomain;
    }

    /// <summary>
    /// PattN: whether FakeDNS answers the names no rule lists, through the fallback. With Global FakeIP off, FakeIP is for
    /// the names that go to the proxy: when the routing's default is direct, a name no rule lists goes direct, and the
    /// direct DNS gives it its real address, as sing-box does (its fakeip rule for every name is there only when the
    /// default is not direct). Otherwise it gets a FakeIP, as in sing-box, even when no rule lists a domain.
    /// </summary>
    private static bool FakeIPForUnlisted(DnsRoutingPlan plan, SimpleDNSItem simpleDnsItem)
    {
        return simpleDnsItem.FakeIP == true && !(plan.UseDirectDns && simpleDnsItem.GlobalFakeIp == false);
    }

    private static void CollectRoutingDomains(List<RulesItem> rules, DnsRoutingPlan plan)
    {
        // A domain keeps the classification of the first (highest priority) rule mentioning it.
        var classifiedDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in rules)
        {
            if (!rule.Enabled || rule.Domain is not { Count: > 0 })
            {
                continue;
            }

            if (rule.RuleType == ERuleType.Routing || rule.OutboundTag == Global.BlockTag)
            {
                continue;
            }

            var isDirect = rule.OutboundTag == Global.DirectTag;
            foreach (var domain in rule.Domain)
            {
                if (domain.StartsWith('#'))
                {
                    continue;
                }

                var normalizedDomain = domain.Replace(Global.RoutingRuleComma, ",");
                if (!classifiedDomains.Add(normalizedDomain))
                {
                    continue;
                }

                if (IsGeositeDomain(normalizedDomain))
                {
                    if (!isDirect)
                    {
                        plan.ProxyGeositeList.Add(normalizedDomain);
                    }
                    else if (plan.ExpectedRegions.Any(region => IsExpectedRegionDomain(normalizedDomain, region)))
                    {
                        plan.ExpectedDomainList.Add(normalizedDomain);
                    }
                    else
                    {
                        plan.DirectGeositeList.Add(normalizedDomain);
                    }
                }
                else if (isDirect)
                {
                    plan.DirectDomainList.Add(normalizedDomain);
                }
                else
                {
                    plan.ProxyDomainList.Add(normalizedDomain);
                }
            }
        }
    }

    private static bool IsGeositeDomain(string domain)
    {
        return domain.StartsWith(Global.GeoSitePrefix) || domain.StartsWith("ext:");
    }

    private static bool IsExpectedRegionDomain(string domain, string region)
    {
        return domain.EndsWith($"-{region}", StringComparison.OrdinalIgnoreCase)
               || domain.EndsWith($"@{region}", StringComparison.OrdinalIgnoreCase)
               || string.Equals(domain, Global.GeoSitePrefix + region, StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> ParseDnsAddresses(string? dnsInput, string defaultAddress)
    {
        var addresses = (Utils.String2List(dnsInput) ?? [])
            .Select(addr => addr.Trim())
            .Where(addr => addr.IsNotEmpty())
            .Select(addr => addr.StartsWith("dhcp", StringComparison.OrdinalIgnoreCase) ? "localhost" : addr)
            .Distinct()
            .ToList();
        return addresses.Count > 0 ? addresses : [defaultAddress];
    }

    /// <summary>
    /// Builds the DNS servers of the generated config. FakeDNS is decided by the caller.
    /// </summary>
    private void FillDnsServers(Dns4Ray dnsItem, DnsRoutingPlan plan, HashSet<string> fakeIPMatchDomain)
    {
        var servers = new List<DnsServer4Ray>();

        if (plan.DnsServerDomains.Count > 0)
        {
            AddDnsServers(plan.BootstrapDns, plan.DnsServerDomains);
        }
        if (context.ProtectDomainList.Count > 0)
        {
            // finalQuery: the protected (proxy server) domains must be answered by the direct
            // servers alone, never falling through to resolvers that dial through the proxy itself
            // full: so only the proxy host itself matches, a plain entry is a substring match in Xray DNS
            AddDnsServers(plan.DirectDns, context.ProtectDomainList.Select(d => $"full:{d}").ToHashSet(), true);
        }
        // PattN: FakeDNS also answers the names no rule lists, through the fallback (FakeIPForUnlisted); it is there then
        // even when no rule lists a domain, with no domains of its own
        var fakeIPForUnlisted = FakeIPForUnlisted(plan, context.SimpleDnsItem);
        if (fakeIPMatchDomain.Count > 0 || fakeIPForUnlisted)
        {
            servers.Add(new()
            {
                address = "fakedns",
                domains = fakeIPMatchDomain.Count > 0 ? fakeIPMatchDomain.ToList() : null,
                skipFallback = fakeIPForUnlisted ? null : true,
            });
        }

        AddDnsServers(plan.RemoteDns, plan.ProxyDomainList);
        AddDnsServers(plan.DirectDns, plan.DirectDomainList, true);
        AddDnsServers(plan.RemoteDns, plan.ProxyGeositeList);
        AddDnsServers(plan.DirectDns, plan.DirectGeositeList, true);
        AddDnsServers(plan.DirectDns, plan.ExpectedDomainList, true, false, plan.ExpectedIPs);
        AddDnsServers(plan.RemoteDns, plan.ExpectedDomainList);

        if (plan.UseDirectDns)
        {
            AddDnsServers(plan.DirectDns, null, true, skipFallback: false);
        }

        dnsItem.servers = servers.Select(s => JsonUtils.SerializeToNode(s)!).ToList();
        if (!plan.UseDirectDns)
        {
            // The trailing default servers stay as plain addresses.
            dnsItem.servers.AddRange(JsonUtils.SerializeToArray(plan.RemoteDns)!);
        }
        return;

        void AddDnsServers(List<string> dnsAddresses, HashSet<string>? domains, bool isDirectDns = false,
            bool finalQuery = true, HashSet<string>? expectedIPs = null, bool skipFallback = true)
        {
            if (domains is { Count: 0 })
            {
                return;
            }

            for (var i = 0; i < dnsAddresses.Count; i++)
            {
                var dnsServer = CreateDnsServer(dnsAddresses[i], domains, expectedIPs);
                dnsServer.tag = isDirectDns ? Global.DirectDnsTag : null;
                dnsServer.finalQuery = finalQuery && i == dnsAddresses.Count - 1 ? true : null;
                dnsServer.skipFallback = skipFallback;
                servers.Add(dnsServer);
            }
        }

        static DnsServer4Ray CreateDnsServer(string dnsAddress, HashSet<string>? domains, HashSet<string>? expectedIPs = null)
        {
            string addressFinal;
            int? portFinal = null;
            if (IPAddress.TryParse(dnsAddress, out _))
            {
                // Bare IPs (including bare IPv6) must not go through URL parsing, otherwise the
                // last colon group of an IPv6 address could be taken as a port.
                addressFinal = dnsAddress;
            }
            else
            {
                var (domain, scheme, port, _) = Utils.ParseUrl(dnsAddress);
                addressFinal = dnsAddress;
                if (scheme.IsNullOrEmpty() || scheme.StartsWith("udp", StringComparison.OrdinalIgnoreCase))
                {
                    addressFinal = domain;
                    portFinal = port > 0 ? port : null;
                }
                else if (scheme.StartsWith("tcp", StringComparison.OrdinalIgnoreCase))
                {
                    addressFinal = scheme + "://" + domain;
                    portFinal = port > 0 ? port : null;
                }
            }

            return new DnsServer4Ray
            {
                address = addressFinal,
                port = portFinal,
                skipFallback = true,
                domains = domains is { Count: > 0 } ? domains.ToList() : null,
                expectedIPs = expectedIPs is { Count: > 0 } ? expectedIPs.ToList() : null,
            };
        }
    }

    private void FillDnsHosts(Dns4Ray dnsItem)
    {
        var simpleDNSItem = context.SimpleDnsItem;
        if (simpleDNSItem.AddCommonHosts == false && simpleDNSItem.UseSystemHosts == false && simpleDNSItem.Hosts.IsNullOrEmpty())
        {
            return;
        }
        dnsItem.hosts ??= new Dictionary<string, JsonNode>();
        if (simpleDNSItem.AddCommonHosts == true)
        {
            dnsItem.hosts = Global.PredefinedHosts.ToDictionary(
                kvp => kvp.Key,
                kvp => (JsonNode)JsonUtils.SerializeToArray(kvp.Value)
            );
        }

        if (simpleDNSItem.UseSystemHosts == true)
        {
            var systemHosts = Utils.GetSystemHosts();
            var normalHost = dnsItem.hosts;

            if (normalHost != null && systemHosts?.Count > 0)
            {
                foreach (var host in systemHosts)
                {
                    normalHost.TryAdd(host.Key, JsonUtils.SerializeToArray(new List<string> { host.Value }));
                }
            }
        }

        foreach (var kvp in Utils.ParseHostsToDictionary(simpleDNSItem.Hosts))
        {
            dnsItem.hosts[kvp.Key] = JsonUtils.SerializeToArray(kvp.Value);
        }
    }

    private void GenDnsCustom()
    {
        try
        {
            var item = context.RawDnsItem;
            var customDNS = context.IsTunEnabled ? item?.TunDNS : item?.NormalDNS;
            var domainStrategy4Freedom = item?.DomainStrategy4Freedom;
            if (customDNS.IsNullOrEmpty())
            {
                customDNS = EmbedUtils.GetEmbedText(Global.DNSV2rayNormalFileName);
            }

            //Outbound Freedom domainStrategy
            if (domainStrategy4Freedom.IsNotEmpty())
            {
                var outbound = _coreConfig.outbounds.FirstOrDefault(t => t is { protocol: "freedom", tag: Global.DirectTag });
                if (outbound != null)
                {
                    outbound.streamSettings ??= new();
                    outbound.streamSettings.sockopt ??= new();
                    outbound.streamSettings.sockopt.domainStrategy = domainStrategy4Freedom;
                }
            }

            var node = JsonUtils.ParseJson(customDNS);
            if (node is not JsonObject obj)
            {
                List<string> servers = [];
                var arrDNS = customDNS.Split(',');
                foreach (var str in arrDNS)
                {
                    servers.Add(str);
                }
                obj = new JsonObject { ["servers"] = JsonUtils.SerializeToNode(servers) };
            }

            // Append to dns settings
            if (item.UseSystemHosts)
            {
                var systemHosts = Utils.GetSystemHosts();
                if (systemHosts.Count > 0)
                {
                    var normalHost1 = obj["hosts"];
                    if (normalHost1 != null)
                    {
                        foreach (var host in systemHosts)
                        {
                            if (normalHost1[host.Key] != null)
                            {
                                continue;
                            }

                            normalHost1[host.Key] = host.Value;
                        }
                    }
                }
            }
            var normalHost = obj["hosts"];
            if (normalHost != null)
            {
                foreach (var hostProp in normalHost.AsObject().ToList())
                {
                    if (hostProp.Value is JsonValue value && value.TryGetValue<string>(out var ip))
                    {
                        normalHost[hostProp.Key] = new JsonArray(ip);
                    }
                }
            }

            FillDnsDomainsCustom(obj);

            _coreConfig.dns = obj;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private void FillDnsDomainsCustom(JsonNode dns)
    {
        var servers = dns["servers"];
        if (servers == null)
        {
            return;
        }

        var domainList = context.ProtectDomainList;
        if (domainList.Count <= 0)
        {
            return;
        }

        var dnsItem = context.RawDnsItem;
        var dnsServer = new DnsServer4Ray()
        {
            address = string.IsNullOrEmpty(dnsItem?.DomainDNSAddress) ? Global.DomainPureIPDNSAddress.FirstOrDefault() : dnsItem?.DomainDNSAddress,
            skipFallback = true,
            domains = domainList.Select(d => $"full:{d}").ToList(),
        };
        servers.AsArray().Add(JsonUtils.SerializeToNode(dnsServer));
    }

    private void FillSockoptDomainStrategy(Outbounds4Ray outbound, string? domainStrategy, bool skipHappyEyeballs = false)
    {
        if (domainStrategy.IsNullOrEmpty())
        {
            return;
        }
        outbound.streamSettings ??= new();
        outbound.streamSettings.sockopt ??= new();
        var sockopt = outbound.streamSettings.sockopt;
        sockopt.domainStrategy = domainStrategy;

        if (skipHappyEyeballs || _config.SimpleDNSItem.EnableHappyEyeballs != true)
        {
            return;
        }
        var happyEyeballsItem = _config.HappyEyeballs4RayItem;
        sockopt.happyEyeballs ??= new();
        var happyEyeballs = sockopt.happyEyeballs;
        happyEyeballs.tryDelayMs = happyEyeballsItem.TryDelayMs;
        happyEyeballs.prioritizeIPv6 = happyEyeballsItem.PrioritizeIPv6;
        happyEyeballs.interleave = happyEyeballsItem.Interleave;
        happyEyeballs.maxConcurrentTry = happyEyeballsItem.MaxConcurrentTry;
    }
}
