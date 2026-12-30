namespace ServiceLib.Tests.CoreConfig.V2ray;

public class CoreConfigV2rayTunTests : CoreConfigV2rayServiceTestsBase
{
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task GenerateClientConfigContent_Tun_ShouldKeepRouteOnlyIndependentOfMixed(bool tunRouteOnly)
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: false);
        // PattN: unset by default, the TUN following the inbound's Route Only (TunRouteOnlyTests)
        await config.TunModeItem.XrayRouteOnly.Should().BeNull();
        config.TunModeItem.XrayRouteOnly = tunRouteOnly;
        config.Inbound.First().RouteOnly = !tunRouteOnly;

        var cfg = await GenerateConfig(config);

        await cfg.inbounds.Single(i => i.protocol == "tun").sniffing.routeOnly.Should().BeEqualTo(tunRouteOnly);
        await cfg.inbounds.Single(i => i.protocol == "mixed").sniffing.routeOnly.Should().BeEqualTo(!tunRouteOnly);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task GenerateClientConfigContent_Tun_ShouldRouteIPv6IntoTunnel(bool enableIPv6Address)
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address);
        config.TunModeItem.StrictRoute = true;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with { IsWindows = false };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain("0.0.0.0/0");
        await tunInbound.settings.autoSystemRoutingTable.Should().Contain("::/0");

        // PattN: off Windows, strict route adds no leak block, so nothing stops IPv6 outside the TUN: a host with
        // a global IPv6 address routes ::/0 either way, and EnableIPv6Address governs the interface address alone.
        await tunInbound.settings.gateway.Should().HaveCount(enableIPv6Address ? 2 : 1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task GenerateClientConfigContent_Tun_WindowsStrictRoute_ShouldRouteIPv6OnlyWhenEnabled(bool enableIPv6Address)
    {
        // PattN: on Windows with strict route, misconfigtun blocks an IP version that has no route into the TUN,
        // so with EnableIPv6Address off IPv6 is blocked rather than routed in, even on a host with a global
        // IPv6 address; with it on, IPv6 goes into the TUN.
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address);
        config.TunModeItem.StrictRoute = true;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, hasGlobalIPv6Address: true) with { IsWindows = true };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.First(i => i.protocol == "tun");

        await tunInbound.settings.autoSystemWfpBlockLeak.Should().Contain("misconfigtun");
        await tunInbound.settings.autoSystemRoutingTable.Should().Contain("0.0.0.0/0");
        var ipv6Routes = tunInbound.settings.autoSystemRoutingTable!.Where(x => x.Contains(':')).ToList();
        await ipv6Routes.Should().HaveCount(enableIPv6Address ? 1 : 0);
        await tunInbound.settings.gateway.Should().HaveCount(enableIPv6Address ? 2 : 1);
    }

    [Test]
    public async Task GenerateClientConfigContent_Tun_WindowsWithoutStrictRoute_ShouldRouteIPv6WithGlobalIPv6()
    {
        // Without strict route nothing blocks IPv6 outside the TUN, so a host with a global IPv6 address keeps
        // ::/0 even with EnableIPv6Address off, or its IPv6 would bypass the tunnel.
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: false);
        config.TunModeItem.StrictRoute = false;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, hasGlobalIPv6Address: true) with { IsWindows = true };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.First(i => i.protocol == "tun");

        await tunInbound.settings.autoSystemWfpBlockLeak.Should().BeNull();
        await tunInbound.settings.autoSystemRoutingTable.Should().Contain("::/0");
    }

    [Test]
    [Arguments(true, true, true, false)] // Windows strict route: misconfigtun blocks the IPv6 an interface still has
    [Arguments(true, true, true, true)]
    [Arguments(true, false, false, false)] // no global IPv6 address: nothing to bypass the TUN
    [Arguments(false, true, false, true)]
    [Arguments(true, false, true, false)] // a global IPv6 address that nothing would block keeps ::/0
    [Arguments(false, true, true, true)]
    public async Task GenerateClientConfigContent_Tun_IPv6DisabledByOs_ShouldTakeNoIPv6UnlessItWouldBypass(
        bool isWindows, bool strictRoute, bool hasGlobalIPv6Address, bool excludeAddresses)
    {
        // PattN: where the OS keeps IPv6 off on new interfaces, a TUN asked for IPv6 does not start, so it gets no IPv6
        // address even with EnableIPv6Address on, and no IPv6 route unless a global IPv6 address that an existing
        // interface still has would bypass it: outside Windows strict route, ::/0 then stays, and the TUN fails to
        // start rather than let that IPv6 out.
        var config = excludeAddresses
            ? CoreConfigTestFactory.CreateConfigWithTunRouteExcludeAddress(ECoreType.Xray)
            : CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: true);
        config.TunModeItem.EnableIPv6Address = true;
        config.TunModeItem.StrictRoute = strictRoute;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, hasGlobalIPv6Address)
            with { IsWindows = isWindows, IsIPv6DisabledByOs = true };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.First(i => i.protocol == "tun");

        var ipv6Routes = tunInbound.settings.autoSystemRoutingTable!.Where(x => x.Contains(':')).ToList();
        await ipv6Routes.Any().Should().BeEqualTo(hasGlobalIPv6Address && !(isWindows && strictRoute));
        await tunInbound.settings.gateway.Should().HaveCount(1);
        var misconfigTun = tunInbound.settings.autoSystemWfpBlockLeak?.Contains("misconfigtun") == true;
        await misconfigTun.Should().BeEqualTo(isWindows && strictRoute);
    }

    [Test]
    public async Task GenerateClientConfigContent_Tun_ShouldSkipIPv6RouteWithoutGlobalIPv6()
    {
        // A host without a global IPv6 address has no IPv6 traffic that could bypass the tunnel,
        // while ::/0 would pull IPv6 attempts into a tunnel they cannot leave.
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: false);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, hasGlobalIPv6Address: false);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain("0.0.0.0/0");
        var ipv6Routes = tunInbound.settings.autoSystemRoutingTable!.Where(x => x.Contains(':')).ToList();
        await ipv6Routes.Should().BeEmpty();
    }

    [Test]
    public async Task GenerateClientConfigContent_Tun_ShouldRouteIPv6WhenEnabledWithoutGlobalIPv6()
    {
        // Hosts behind NAT66 hold only ULA addresses, so EnableIPv6Address must still route ::/0.
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: true);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, hasGlobalIPv6Address: false);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain("::/0");
    }

    [Test]
    public async Task GenerateClientConfigContent_Tun_ShouldSetAutoSystemDnsToGatewayOnLinux()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, false);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with { IsLinux = true };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemDnsToGateway.Should().BeEqualTo(true);

        // Xray-core hands the system resolver an address derived from the gateway, and does not
        // start unless a query to that address on port 53 is routed to a "dns" outbound.
        await tunInbound.settings.gateway.Should().Contain(x => !x.Contains(':'));
        await cfg.routing.rules.Should().Contain(r =>
            r.port == "53" && r.inboundTag != null && r.inboundTag.Contains("tun") && r.outboundTag == Global.DnsOutboundTag);
        await cfg.outbounds.Should().Contain(o => o.tag == Global.DnsOutboundTag && o.protocol == "dns");

        // The option is Linux-only in Xray-core, so other systems do not get it.
        var otherResult = new CoreConfigV2rayService(context with { IsLinux = false }).GenerateClientConfigContent();
        var otherCfg = JsonUtils.Deserialize<V2rayConfig>(otherResult.Data!.ToString())!;
        await otherCfg.inbounds.First(i => i.protocol == "tun").settings.autoSystemDnsToGateway.Should().BeNull();
    }

    [Test]
    public async Task GenerateClientConfigContent_TunRouteExcludeAddress_ShouldSkipIPv6RangesWithoutGlobalIPv6()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTunRouteExcludeAddress(ECoreType.Xray);
        config.TunModeItem.EnableIPv6Address = false;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, hasGlobalIPv6Address: false);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemRoutingTable.Should().NotBeEmpty();
        var ipv6Routes = tunInbound.settings.autoSystemRoutingTable!.Where(x => x.Contains(':')).ToList();
        await ipv6Routes.Should().BeEmpty();
    }

    [Test]
    public async Task GenerateClientConfigContent_TunRouteExcludeAddress_ShouldIncludeIPv6Ranges()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTunRouteExcludeAddress(ECoreType.Xray);
        config.TunModeItem.EnableIPv6Address = false;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain(x => x.Contains(':'));
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task GenerateClientConfigContent_TunRouteExcludeAddress_WindowsStrictRoute_ShouldRouteIPv6OnlyWhenEnabled(bool enableIPv6Address)
    {
        // PattN: RouteExcludeAddress only cuts ranges out of the TUN routes, so on Windows with strict route IPv6
        // still gets no route, and misconfigtun blocks it, unless EnableIPv6Address is on.
        var config = CoreConfigTestFactory.CreateConfigWithTunRouteExcludeAddress(ECoreType.Xray);
        config.TunModeItem.EnableIPv6Address = enableIPv6Address;
        config.TunModeItem.StrictRoute = true;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, hasGlobalIPv6Address: true) with { IsWindows = true };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.First(i => i.protocol == "tun");

        await tunInbound.settings.autoSystemWfpBlockLeak.Should().Contain("misconfigtun");
        await tunInbound.settings.autoSystemRoutingTable.Should().Contain("10.0.0.2/31");
        var ipv6Routes = tunInbound.settings.autoSystemRoutingTable!.Where(x => x.Contains(':')).ToList();
        await ipv6Routes.Any().Should().BeEqualTo(enableIPv6Address);
    }

    [Test]
    public async Task GenerateClientConfigContent_TunRouteExcludeAddress()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTunRouteExcludeAddress(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();

        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");

        await tunInbound.Should().NotBeNull();

        await tunInbound!.settings.autoSystemRoutingTable.Should().NotContain("0.0.0.0/0");
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain("10.0.0.0/32");
        await tunInbound!.settings.autoSystemRoutingTable.Should().Contain("10.0.0.2/31");
    }

    [Test]
    [Arguments("0.0.0.0/0", "::/0")]
    [Arguments("::/0", "0.0.0.0/0")]
    [Arguments("0.0.0.0/1", "128.0.0.0/1,::/0")]
    [Arguments("::/1", "0.0.0.0/0,8000::/1")]
    public async Task GenerateClientConfigContent_TunExclusion_ShouldPreserveRemainingRoutes(
        string excludedNetwork, string expectedRoutes)
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, true);
        config.TunModeItem.RouteExcludeAddress = [excludedNetwork];
        var generated = await GenerateConfig(config);

        var routes = generated.inbounds.Single(i => i.protocol == "tun").settings.autoSystemRoutingTable;
        await routes.Should().BeEquivalentTo(expectedRoutes.Split(','), StringComparer.Ordinal);
    }

    [Test]
    public async Task GenerateClientConfigContent_TunExclusions_ShouldHandleOverlappingAndDuplicateNetworks()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, true);
        config.TunModeItem.RouteExcludeAddress =
        [
            "0.0.0.0/1", "128.0.0.1/2", "128.0.0.1/2", "128.0.0.1/32",
            "::/1", "8000::1/2", "8000::1/128"
        ];
        var generated = await GenerateConfig(config);

        var routes = generated.inbounds.Single(i => i.protocol == "tun").settings.autoSystemRoutingTable;
        await routes.Should().BeEquivalentTo(new[] { "192.0.0.0/2", "c000::/2" }, StringComparer.Ordinal);
    }

    [Test]
    public async Task GenerateClientConfigContent_MacTunExclusion_ShouldKeepDarwinProtectedRoutes()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: false);
        config.TunModeItem.RouteExcludeAddress = ["127.0.0.0/8", "192.168.0.0/16"];
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            IsMacOS = true,
            IsWindows = false,
            IsLinux = false,
        };
        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var routes = cfg.inbounds.Single(i => i.protocol == "tun").settings.autoSystemRoutingTable!;
        var networks = routes.Select(IPNetwork.Parse).ToArray();

        await networks.Any(route => route.Contains(IPAddress.Any)).Should().BeFalse();
        await networks.Any(route => route.Contains(IPAddress.Loopback)).Should().BeFalse();
        await networks.Any(route => route.Contains(IPAddress.Parse("192.168.1.1"))).Should().BeFalse();
        await networks.Any(route => route.Contains(IPAddress.Parse("1.1.1.1"))).Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_TunExclusions_ShouldAllowExcludingBothAddressFamilies()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, true);
        config.TunModeItem.RouteExcludeAddress = ["0.0.0.0/0", "::/0"];
        var generated = await GenerateConfig(config);

        var routes = generated.inbounds.Single(i => i.protocol == "tun").settings.autoSystemRoutingTable;
        await routes.Should().BeEmpty();
    }

    [Test]
    public async Task GenerateClientConfigContent_TunHostExclusions_ShouldPreserveNeighbouringAddresses()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, true);
        config.TunModeItem.RouteExcludeAddress =
        [
            "0.0.0.0/32", "255.255.255.255/32",
            "::/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
        ];
        var generated = await GenerateConfig(config);
        var routes = generated.inbounds.Single(i => i.protocol == "tun").settings.autoSystemRoutingTable
            .Select(IPNetwork.Parse).ToArray();

        foreach (var address in new[]
                 {
                     "0.0.0.0", "255.255.255.255", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
                 })
        {
            await routes.Any(route => route.Contains(IPAddress.Parse(address))).Should().BeFalse();
        }
        foreach (var address in new[]
                 {
                     "0.0.0.1", "255.255.255.254", "::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"
                 })
        {
            await routes.Any(route => route.Contains(IPAddress.Parse(address))).Should().BeTrue();
        }
    }

    [Test]
    public async Task GenerateClientConfigContent_TunRouteExcludeAddress_ShouldIgnoreInvalidAndWhitespaceEntries()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: false);
        config.TunModeItem.RouteExcludeAddress =
        [
            "",
            "   ",
            "not-a-cidr",
            "999.999.999.999/24",
            " 192.168.0.0/16 "
        ];

        var generated = await GenerateConfig(config);
        var tunInbound = generated.inbounds.FirstOrDefault(i => i.protocol == "tun");
        await tunInbound.Should().NotBeNull();

        var routes = tunInbound!.settings.autoSystemRoutingTable.Select(IPNetwork.Parse).ToArray();
        await routes.Any(route => route.Contains(IPAddress.Parse("192.168.1.1"))).Should().BeFalse();
        await routes.Any(route => route.Contains(IPAddress.Parse("1.1.1.1"))).Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_LinuxTun_ShouldDefaultAutoSystemDnsToGatewayOn()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: false);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with { IsLinux = true };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");
        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemDnsToGateway.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_LinuxTun_ShouldHonorAutoSystemDnsToGatewayDisabled()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: false);
        config.TunModeItem.AutoSystemDnsToGateway = false;
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with { IsLinux = true };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");
        await tunInbound.Should().NotBeNull();
        await tunInbound!.settings.autoSystemDnsToGateway.Should().BeFalse();
    }

    [Test]
    public async Task TunIPv6AddressPresets_ShouldUseNonULAGlobalScopePrefixes()
    {
        // RFC 6724 assigns fc00::/7 (ULA) label 13 while ::/0 has label 1; using ULA on a
        // TUN interface that owns ::/0 causes Rule 5 to demote IPv6 below IPv4 on dual-stack hosts.
        var ula = IPNetwork.Parse("fc00::/7");
        var rfc9637 = IPNetwork.Parse("3fff::/20");

        await Global.TunIPv6Address.Should().NotBeEmpty();
        foreach (var cidr in Global.TunIPv6Address)
        {
            var parts = cidr.Split('/');
            var addr = IPAddress.Parse(parts[0]);
            var prefixLength = int.Parse(parts[1]);

            await addr.AddressFamily.Should().BeEqualTo(AddressFamily.InterNetworkV6);
            await prefixLength.Should().BeLessThanOrEqualTo(126);
            await ula.Contains(addr).Should().BeFalse();
            await rfc9637.Contains(addr).Should().BeTrue();
        }
    }
}
