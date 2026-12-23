namespace ServiceLib.Tests.CoreConfig.V2ray;

public class CoreConfigV2rayOutboundTests : CoreConfigV2rayServiceTestsBase
{
    [Test]
    public async Task GenerateClientConfigContent_ShouldGenerateBasicProxyConfig()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        await result.Data.Should().NotBeNull();

        var v2rayConfig = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString());
        await v2rayConfig.Should().NotBeNull();
        await v2rayConfig!.outbounds.Should().Contain(o => o.tag == Global.ProxyTag && o.protocol == "vmess");
        await v2rayConfig.inbounds.Should().Contain(i => i.protocol == nameof(EInboundProtocol.mixed));
    }

    [Test]
    public async Task GenerateClientConfigContent_Mux_ShouldEmitXrayPoolSettings()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray);
        node.SetMuxExtra(new MuxExtraItem
        {
            Xray = new()
            {
                Enabled = true,
                MaxInnerConns = 4,
                XudpMaxInnerConns = 8,
                XudpProxyUDP443 = "allow",
                MaxReuseTimes = 32,
                XudpMaxReuseTimes = 64,
            },
        });
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var generatedConfig = JsonNode.Parse(result.Data!.ToString()!)!;
        var proxy = generatedConfig["outbounds"]!.AsArray()
            .First(outbound => outbound!["tag"]!.GetValue<string>() == Global.ProxyTag)!;
        var multiplex = proxy["settings"]!["multiplex"]!;
        await multiplex["maxInnerConns"]!.GetValue<int>().Should().BeEqualTo(4);
        await multiplex["xudpMaxInnerConns"]!.GetValue<int>().Should().BeEqualTo(8);
        await multiplex["xudpProxyUDP443"]!.GetValue<string>().Should().BeEqualTo("allow");
        await multiplex["maxReuseTimes"]!.GetValue<int>().Should().BeEqualTo(32);
        await multiplex["xudpMaxReuseTimes"]!.GetValue<int>().Should().BeEqualTo(64);
        await (multiplex["concurrency"] is null).Should().BeTrue();
        await (multiplex["xudpConcurrency"] is null).Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_MuxDisabled_ShouldNotEmitMultiplex()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray);
        node.SetMuxExtra(new MuxExtraItem { Xray = new() { Enabled = false } });
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var generatedConfig = JsonNode.Parse(result.Data!.ToString()!)!;
        var proxy = generatedConfig["outbounds"]!.AsArray()
            .First(outbound => outbound!["tag"]!.GetValue<string>() == Global.ProxyTag)!;
        await (proxy["settings"]!["multiplex"] is null).Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_PolicyGroup_ShouldExpandChildrenAndBuildBalancer()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var n1 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n1", "node-1");
        var n2 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n2", "node-2");
        var group = CoreConfigTestFactory.CreatePolicyGroupNode(ECoreType.Xray, "g1", "group",
            [n1.IndexId, n2.IndexId]);

        var context = CoreConfigTestFactory.CreateContext(config, group, ECoreType.Xray);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;
        context.AllProxiesMap[group.IndexId] = group;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;

        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("proxy-1-", StringComparison.Ordinal));
        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("proxy-2-", StringComparison.Ordinal));
        await cfg.routing.balancers.Should().NotBeNull();
        await cfg.routing.balancers!.Should().Contain(b => b.tag == Global.ProxyTag + Global.BalancerTagSuffix);
    }

    [Test]
    public async Task GenerateClientConfigContent_ProxyChain_ShouldBuildDialerProxyChain()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var n1 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n1", "node-1");
        var n2 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n2", "node-2");
        var chain = CoreConfigTestFactory.CreateProxyChainNode(ECoreType.Xray, "c1", "chain", [n1.IndexId, n2.IndexId]);

        var context = CoreConfigTestFactory.CreateContext(config, chain, ECoreType.Xray);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;
        context.AllProxiesMap[chain.IndexId] = chain;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;

        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("chain-proxy-1-", StringComparison.Ordinal));
        var hasDialerChain = cfg.outbounds.Any(o =>
            o.tag == Global.ProxyTag
            && o.streamSettings is not null
            && o.streamSettings.sockopt is not null
            && (o.streamSettings.sockopt.dialerProxy ?? string.Empty).StartsWith("chain-proxy-1-",
                StringComparison.Ordinal));
        await hasDialerChain.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_DialMode_ShouldFillProxySockopt()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray);
        node.DialMode = "code-1";
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var proxy = cfg.outbounds.First(o => o.tag == Global.ProxyTag);
        await proxy.streamSettings!.sockopt!.dialMode.Should().BeEqualTo("code-1");
    }

    [Test]
    public async Task GenerateClientConfigContent_DialModeWireGuard_ShouldFillSockopt()
    {
        // WireGuard has no transport, but Xray dials its endpoint through the system dialer
        // with streamSettings.sockopt, so dialMode must reach that outbound too.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateWireguardNode(ECoreType.Xray);
        node.DialMode = "code-1";
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var proxy = cfg.outbounds.First(o => o.tag == Global.ProxyTag);
        await proxy.protocol.Should().BeEqualTo("wireguard");
        await proxy.streamSettings!.sockopt!.dialMode.Should().BeEqualTo("code-1");
    }

    [Test]
    public async Task GenerateClientConfigContent_DialModeWithFullConfigTemplate_ShouldKeepProxySockopt()
    {
        // A full config template replaces everything except the generated outbounds, which are copied
        // into it verbatim, so dialMode set on the profile still reaches the final proxy outbound.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray);
        node.DialMode = "code-1";
        var template = new FullConfigTemplateItem
        {
            Id = "t1",
            Remarks = "template",
            Enabled = true,
            CoreType = ECoreType.Xray,
            AddProxyOnly = true,
            Config = """
                {
                  "log": { "loglevel": "warning" },
                  "inbounds": [ { "tag": "socks-in", "port": 10808, "protocol": "socks" } ],
                  "outbounds": [ { "tag": "direct", "protocol": "freedom" } ],
                  "routing": { "rules": [ { "type": "field", "network": "tcp,udp", "outboundTag": "proxy" } ] }
                }
                """,
        };
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, fullConfigTemplate: template);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var proxy = cfg.outbounds.First(o => o.tag == Global.ProxyTag);
        await proxy.protocol.Should().BeEqualTo("vmess");
        await proxy.streamSettings!.sockopt!.dialMode.Should().BeEqualTo("code-1");
        await cfg.outbounds.Should().Contain(o => o.tag == "direct" && o.protocol == "freedom");
        await cfg.inbounds.Should().Contain(i => i.tag == "socks-in");
    }

    [Test]
    public async Task GenerateClientConfigContent_DialModeWithProxyChain_ShouldKeepDialerProxy()
    {
        // dialMode is merged into sockopt rather than replacing it, so the dialerProxy of the chain survives.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var n1 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n1", "node-1");
        var n2 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n2", "node-2");
        n1.DialMode = "code-1";
        n2.DialMode = "code-1";
        var chain = CoreConfigTestFactory.CreateProxyChainNode(ECoreType.Xray, "c1", "chain", [n1.IndexId, n2.IndexId]);

        var context = CoreConfigTestFactory.CreateContext(config, chain, ECoreType.Xray);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;
        context.AllProxiesMap[chain.IndexId] = chain;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var proxy = cfg.outbounds.First(o => o.tag == Global.ProxyTag);
        await proxy.streamSettings!.sockopt!.dialMode.Should().BeEqualTo("code-1");
        await (proxy.streamSettings.sockopt.dialerProxy ?? string.Empty).StartsWith("chain-proxy-1-", StringComparison.Ordinal).Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_PolicyGroupWithProxyChain_ShouldBuildCombinedOutbounds()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var n1 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n1", "node-1");
        var n2 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n2", "node-2");
        var n3 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n3", "node-3");
        var chain = CoreConfigTestFactory.CreateProxyChainNode(ECoreType.Xray, "c1", "chain", [n1.IndexId, n2.IndexId]);
        var group = CoreConfigTestFactory.CreatePolicyGroupNode(ECoreType.Xray, "g1", "group",
            [chain.IndexId, n3.IndexId]);

        var context = CoreConfigTestFactory.CreateContext(config, group, ECoreType.Xray);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;
        context.AllProxiesMap[n3.IndexId] = n3;
        context.AllProxiesMap[chain.IndexId] = chain;
        context.AllProxiesMap[group.IndexId] = group;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;

        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("proxy-1-", StringComparison.Ordinal));
        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("chain-proxy-1-", StringComparison.Ordinal));
        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("proxy-2-", StringComparison.Ordinal));
        await cfg.routing.balancers.Should().NotBeNull();
        await cfg.routing.balancers!.Should().Contain(b => b.tag == Global.ProxyTag + Global.BalancerTagSuffix);
    }

    [Test]
    public async Task GenerateClientConfigContent_ProxyChainWithPolicyGroup_ShouldBuildClonedChainBranches()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var n1 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n1", "node-1");
        var n2 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n2", "node-2");
        var n3 = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n3", "node-3");
        var group = CoreConfigTestFactory.CreatePolicyGroupNode(ECoreType.Xray, "g1", "group",
            [n1.IndexId, n2.IndexId]);
        var chain = CoreConfigTestFactory.CreateProxyChainNode(ECoreType.Xray, "c1", "chain",
            [group.IndexId, n3.IndexId]);

        var context = CoreConfigTestFactory.CreateContext(config, chain, ECoreType.Xray);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;
        context.AllProxiesMap[n3.IndexId] = n3;
        context.AllProxiesMap[group.IndexId] = group;
        context.AllProxiesMap[chain.IndexId] = chain;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;

        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("chain-proxy-1-group-1-", StringComparison.Ordinal));
        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith("chain-proxy-1-group-2-", StringComparison.Ordinal));

        var proxyCloneCount = cfg.outbounds.Count(o => o.tag.StartsWith("proxy-clone-", StringComparison.Ordinal));
        await proxyCloneCount.Should().BeEqualTo(2);

        var allCloneDialersPointToGroupBranches = cfg.outbounds
            .Where(o => o.tag.StartsWith("proxy-clone-", StringComparison.Ordinal))
            .All(o => (o.streamSettings?.sockopt?.dialerProxy ?? string.Empty).StartsWith("chain-proxy-1-group-",
                StringComparison.Ordinal));
        await allCloneDialersPointToGroupBranches.Should().BeTrue();

        await cfg.routing.balancers.Should().NotBeNull();
        await cfg.routing.balancers!.Should().Contain(b => b.tag == Global.ProxyTag + Global.BalancerTagSuffix);
    }

    [Test]
    public async Task GenerateClientConfigContent_CustomOutbound_ShouldReplaceWithUserCustomOutboundJson()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var customNode = CoreConfigTestFactory.CreateCustomOutboundNode(ECoreType.Xray, "n-custom", "custom-xray");
        var customJsonContent = """
        {
          "protocol": "shadowsocks",
          "settings": {
            "servers": [
              {
                "address": "1.2.3.4",
                "port": 8388,
                "method": "aes-128-gcm",
                "password": "custom_password"
              }
            ]
          }
        }
        """;

        var context = CoreConfigTestFactory.CreateContext(config, customNode, ECoreType.Xray);
        context.CustomOutboundContent[customNode.IndexId] = customJsonContent;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        await result.Data.Should().NotBeNull();

        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString());
        await cfg.Should().NotBeNull();
        var proxyOutbound = cfg!.outbounds.FirstOrDefault(o => o.tag == Global.ProxyTag);
        await proxyOutbound.Should().NotBeNull();
        await proxyOutbound!.protocol.Should().BeEqualTo("shadowsocks");
    }

    [Test]
    public async Task GenerateClientConfigContent_CustomOutbound_ShouldInheritTargetStrategyFromDnsSettings()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.SimpleDNSItem.Strategy4Proxy = "UseIPv4";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var customNode = CoreConfigTestFactory.CreateCustomOutboundNode(ECoreType.Xray, "n-custom", "custom-xray");
        var customJsonContent = """
        {
          "protocol": "shadowsocks",
          "settings": {
            "servers": [
              {
                "address": "1.2.3.4",
                "port": 8388,
                "method": "aes-128-gcm",
                "password": "custom_password"
              }
            ]
          }
        }
        """;

        var context = CoreConfigTestFactory.CreateContext(config, customNode, ECoreType.Xray);
        context.CustomOutboundContent[customNode.IndexId] = customJsonContent;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var generatedConfig = JsonNode.Parse(result.Data!.ToString()!)!;
        var proxy = generatedConfig["outbounds"]!.AsArray()
            .First(outbound => outbound!["tag"]!.GetValue<string>() == Global.ProxyTag)!;

        await proxy["targetStrategy"]?.GetValue<string>().Should().BeEqualTo("UseIPv4");
    }

    [Test]
    public async Task GenerateClientConfigContent_CustomOutbound_ShouldKeepExplicitTargetStrategy()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.SimpleDNSItem.Strategy4Proxy = "UseIPv4";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var customNode = CoreConfigTestFactory.CreateCustomOutboundNode(ECoreType.Xray, "n-custom", "custom-xray");
        var customJsonContent = """
        {
          "protocol": "shadowsocks",
          "targetStrategy": "AsIs",
          "settings": {
            "servers": [
              {
                "address": "1.2.3.4",
                "port": 8388,
                "method": "aes-128-gcm",
                "password": "custom_password"
              }
            ]
          }
        }
        """;

        var context = CoreConfigTestFactory.CreateContext(config, customNode, ECoreType.Xray);
        context.CustomOutboundContent[customNode.IndexId] = customJsonContent;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var generatedConfig = JsonNode.Parse(result.Data!.ToString()!)!;
        var proxy = generatedConfig["outbounds"]!.AsArray()
            .First(outbound => outbound!["tag"]!.GetValue<string>() == Global.ProxyTag)!;

        await proxy["targetStrategy"]?.GetValue<string>().Should().BeEqualTo("AsIs");
    }

    [Test]
    public async Task GenerateClientConfigContent_XdriveGoogleDrive_ShouldGenerateValidOutbound()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = new ProfileItem
        {
            IndexId = "node-xdrive-gdrive",
            ConfigType = EConfigType.VLESS,
            CoreType = ECoreType.Xray,
            Remarks = "xdrive-gdrive",
            Address = "example.com",
            Port = 443,
            Password = Guid.NewGuid().ToString(),
            Network = nameof(ETransport.xdrive),
        };
        node.SetProtocolExtra(new ProtocolExtraItem { VlessEncryption = Global.None });
        node.SetTransportExtra(new TransportExtraItem
        {
            XdriveService = "google-drive",
            XdriveRemoteFolder = "folder-123",
            XdriveSecrets = "id,secret,token",
        });

        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var generatedConfig = JsonNode.Parse(result.Data!.ToString()!)!;
        var proxy = generatedConfig["outbounds"]!.AsArray()
            .First(outbound => outbound!["tag"]!.GetValue<string>() == Global.ProxyTag)!;

        var streamSettings = proxy["streamSettings"]!;
        await streamSettings["network"]!.GetValue<string>().Should().BeEqualTo("xdrive");

        var xdriveSettings = streamSettings["xdriveSettings"]!;
        await xdriveSettings["service"]!.GetValue<string>().Should().BeEqualTo("google-drive");
        await xdriveSettings["remoteFolder"]!.GetValue<string>().Should().BeEqualTo("folder-123");

        var secrets = xdriveSettings["secrets"]!.AsArray();
        await secrets.Count.Should().BeEqualTo(3);
        await secrets[0]!.GetValue<string>().Should().BeEqualTo("id");
        await secrets[1]!.GetValue<string>().Should().BeEqualTo("secret");
        await secrets[2]!.GetValue<string>().Should().BeEqualTo("token");
    }

    [Test]
    public async Task GenerateClientConfigContent_XdriveS3_ShouldGenerateValidOutbound()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = new ProfileItem
        {
            IndexId = "node-xdrive-s3",
            ConfigType = EConfigType.VLESS,
            CoreType = ECoreType.Xray,
            Remarks = "xdrive-s3",
            Address = "example.com",
            Port = 443,
            Password = Guid.NewGuid().ToString(),
            Network = nameof(ETransport.xdrive),
        };
        node.SetProtocolExtra(new ProtocolExtraItem { VlessEncryption = Global.None });
        node.SetTransportExtra(new TransportExtraItem
        {
            XdriveService = "s3",
            XdriveS3Endpoint = "https://s3.amazonaws.com",
            XdriveS3Bucket = "mybucket",
            XdriveS3PathStyle = false,
        });

        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var generatedConfig = JsonNode.Parse(result.Data!.ToString()!)!;
        var proxy = generatedConfig["outbounds"]!.AsArray()
            .First(outbound => outbound!["tag"]!.GetValue<string>() == Global.ProxyTag)!;

        var s3 = proxy["streamSettings"]!["xdriveSettings"]!["s3"]!;
        await s3["endpoint"]!.GetValue<string>().Should().BeEqualTo("https://s3.amazonaws.com");
        await s3["bucket"]!.GetValue<string>().Should().BeEqualTo("mybucket");
        await s3["pathStyle"]!.GetValue<bool>().Should().BeFalse();
    }

    [Test]
    public async Task GenerateClientConfigContent_XdriveExtra_ShouldPopulateParameters()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = new ProfileItem
        {
            IndexId = "node-xdrive-extra",
            ConfigType = EConfigType.VLESS,
            CoreType = ECoreType.Xray,
            Remarks = "xdrive-extra",
            Address = "example.com",
            Port = 443,
            Password = Guid.NewGuid().ToString(),
            Network = nameof(ETransport.xdrive),
        };
        node.SetProtocolExtra(new ProtocolExtraItem { VlessEncryption = Global.None });
        node.SetTransportExtra(new TransportExtraItem
        {
            XdriveService = "onedrive",
            XdriveExtra = """{"segmentBytes":1048576,"flushIntervalMs":500,"pollIntervalMs":200,"maxPollIntervalMs":2000,"eagerWindowMs":1000,"concurrency":4}""",
        });

        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var generatedConfig = JsonNode.Parse(result.Data!.ToString()!)!;
        var proxy = generatedConfig["outbounds"]!.AsArray()
            .First(outbound => outbound!["tag"]!.GetValue<string>() == Global.ProxyTag)!;

        var xdriveSettings = proxy["streamSettings"]!["xdriveSettings"]!;
        await xdriveSettings["segmentBytes"]!.GetValue<int>().Should().BeEqualTo(1048576);
        await xdriveSettings["flushIntervalMs"]!.GetValue<int>().Should().BeEqualTo(500);
        await xdriveSettings["pollIntervalMs"]!.GetValue<int>().Should().BeEqualTo(200);
        await xdriveSettings["maxPollIntervalMs"]!.GetValue<int>().Should().BeEqualTo(2000);
        await xdriveSettings["eagerWindowMs"]!.GetValue<int>().Should().BeEqualTo(1000);
        await xdriveSettings["concurrency"]!.GetValue<int>().Should().BeEqualTo(4);
    }

    [Test]
    public async Task GenerateClientConfigContent_MasqueWithWarp_ShouldGenerateMasqueSettings()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = new ProfileItem
        {
            IndexId = "node-masque-warp",
            ConfigType = EConfigType.MASQUE,
            CoreType = ECoreType.Xray,
            Remarks = "masque-warp",
            Address = "masque.example.com",
            Port = 443,
            Username = "user",
            Password = string.Empty,
        };
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            MasquePath = "/tunnel",
            MasqueHeaders = "X-Test: value",
            WarpPublicKey = "public-key",
            WarpPrivateKey = "private-key",
            WarpAddress = "172.16.0.2/32, 2606:4700::2/128",
        });

        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var generatedConfig = JsonNode.Parse(result.Data!.ToString()!)!;
        var proxy = generatedConfig["outbounds"]!.AsArray()
            .First(outbound => outbound!["tag"]!.GetValue<string>() == Global.ProxyTag)!;

        await proxy["protocol"]!.GetValue<string>().Should().BeEqualTo("masque");
        await proxy["settings"]!["address"]!.GetValue<string>().Should().BeEqualTo("masque.example.com");
        await proxy["settings"]!["port"]!.GetValue<int>().Should().BeEqualTo(443);
        await proxy["streamSettings"]!["network"]!.GetValue<string>().Should().BeEqualTo("masque");

        var masque = proxy["streamSettings"]!["masqueSettings"]!;
        await masque["path"]!.GetValue<string>().Should().BeEqualTo("/tunnel");
        // Custom headers replace the generated Basic Authorization header, matching desktop behavior.
        await masque["headers"]!["X-Test"]!.GetValue<string>().Should().BeEqualTo("value");
        await (masque["headers"]!["Authorization"] is null).Should().BeTrue();

        var warp = masque["warp"]!;
        await warp["publicKey"]!.GetValue<string>().Should().BeEqualTo("public-key");
        await warp["privateKey"]!.GetValue<string>().Should().BeEqualTo("private-key");
        var addresses = warp["address"]!.AsArray().Select(item => item!.GetValue<string>()).ToArray();
        await addresses.SequenceEqual(["172.16.0.2/32", "2606:4700::2/128"]).Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_MasqueWithoutHeaders_ShouldGenerateBasicAuthorization()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = new ProfileItem
        {
            IndexId = "node-masque-basic",
            ConfigType = EConfigType.MASQUE,
            CoreType = ECoreType.Xray,
            Remarks = "masque-basic",
            Address = "masque.example.com",
            Port = 443,
            Username = "user",
            Password = string.Empty,
        };
        node.SetProtocolExtra(new ProtocolExtraItem { MasquePath = "/tunnel" });

        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var generatedConfig = JsonNode.Parse(result.Data!.ToString()!)!;
        var proxy = generatedConfig["outbounds"]!.AsArray()
            .First(outbound => outbound!["tag"]!.GetValue<string>() == Global.ProxyTag)!;
        var masque = proxy["streamSettings"]!["masqueSettings"]!;

        await masque["headers"]!["Authorization"]!.GetValue<string>()
            .Should().BeEqualTo($"Basic {Utils.Base64Encode("user:")}");
        await (masque["warp"] is null).Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_CustomOutboundArray_ShouldReplaceWithOrderedOutbounds()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var customNode = CoreConfigTestFactory.CreateCustomOutboundNode(ECoreType.Xray, "n-custom-array", "custom-array");
        var customJsonContent = """
        [
          {
            "protocol": "socks",
            "settings": { "servers": [{ "address": "1.2.3.4", "port": 1080 }] }
          },
          {
            "protocol": "freedom",
            "tag": "custom-direct-hop"
          }
        ]
        """;

        var context = CoreConfigTestFactory.CreateContext(config, customNode, ECoreType.Xray);
        context.CustomOutboundContent[customNode.IndexId] = customJsonContent;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var generatedConfig = JsonNode.Parse(result.Data!.ToString()!)!;
        var outbounds = generatedConfig["outbounds"]!.AsArray();
        var proxyIndex = outbounds.Select((outbound, index) => new { outbound, index })
            .First(entry => entry.outbound!["tag"]!.GetValue<string>() == Global.ProxyTag).index;
        await outbounds[proxyIndex]!["protocol"]!.GetValue<string>().Should().BeEqualTo("socks");
        await outbounds[proxyIndex + 1]!["protocol"]!.GetValue<string>().Should().BeEqualTo("freedom");
        await outbounds[proxyIndex + 1]!["tag"]!.GetValue<string>().Should().BeEqualTo("custom-direct-hop");
    }

    [Test]
    public async Task GenerateClientConfigContent_EchOutbound_ShouldBeAppendedLastAndUsedByEchSockopt()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        // tcpKeepAliveIdle is not in the typed sockopt model: the outbound has to reach the config as written.
        var node = CreateEchNode("n1", "node-1", """
            {
              "tag": "ech-out",
              "protocol": "freedom",
              "streamSettings": { "sockopt": { "tcpKeepAliveIdle": 100 } }
            }
            """);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var outbounds = ParseOutbounds(result);
        await JsonNode.DeepEquals(outbounds[^1], JsonNode.Parse(node.EchOutbound)).Should().BeTrue();
        await EchDialerProxy(outbounds, Global.ProxyTag).Should().BeEqualTo("ech-out");
    }

    [Test]
    public async Task GenerateClientConfigContent_EchOutboundSharedByPolicyGroup_ShouldBeAppendedOnce()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        const string echOutbound = """{"tag": "ech-out", "protocol": "freedom"}""";
        var context = CreateEchGroupContext(config,
            CreateEchNode("n1", "node-1", echOutbound),
            CreateEchNode("n2", "node-2", echOutbound));

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var outbounds = ParseOutbounds(result);
        await outbounds.Count(o => o?["tag"]?.GetValue<string>() == "ech-out").Should().BeEqualTo(1);
        await outbounds[^1]!["tag"]!.GetValue<string>().Should().BeEqualTo("ech-out");
        await EchDialerProxy(outbounds, "proxy-1-node-1").Should().BeEqualTo("ech-out");
        await EchDialerProxy(outbounds, "proxy-2-node-2").Should().BeEqualTo("ech-out");
    }

    [Test]
    public async Task GenerateClientConfigContent_DifferentEchOutboundsWithOneTag_ShouldEachKeepTheirOwn()
    {
        // The tag only links a proxy outbound to its ECH outbound, so the second one is renumbered.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var context = CreateEchGroupContext(config,
            CreateEchNode("n1", "node-1", """{"tag": "ech-out", "protocol": "freedom"}"""),
            CreateEchNode("n2", "node-2", """{"tag": "ech-out", "protocol": "blackhole"}"""));

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var outbounds = ParseOutbounds(result);
        await EchDialerProxy(outbounds, "proxy-1-node-1").Should().BeEqualTo("ech-out");
        await EchDialerProxy(outbounds, "proxy-2-node-2").Should().BeEqualTo("ech-out-2");
        await outbounds[^2]!["tag"]!.GetValue<string>().Should().BeEqualTo("ech-out");
        await outbounds[^2]!["protocol"]!.GetValue<string>().Should().BeEqualTo("freedom");
        await outbounds[^1]!["tag"]!.GetValue<string>().Should().BeEqualTo("ech-out-2");
        await outbounds[^1]!["protocol"]!.GetValue<string>().Should().BeEqualTo("blackhole");
    }

    [Test]
    public async Task GenerateClientSpeedtestConfig_ProfilesWithEchOutbounds_ShouldEachKeepTheirOwn()
    {
        // A batch speed test puts unrelated profiles in one config, where one tag often names different ECH outbounds.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var n1 = CreateEchNode("n1", "node-1", """{"tag": "ech", "protocol": "freedom"}""");
        var n2 = CreateEchNode("n2", "node-2", """{"tag": "ech", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}""");
        var context = CoreConfigTestFactory.CreateContext(config, n1, ECoreType.Xray);
        context.AllProxiesMap[n2.IndexId] = n2;
        List<ServerTestItem> selecteds =
        [
            new() { IndexId = n1.IndexId, ConfigType = n1.ConfigType, Port = n1.Port },
            new() { IndexId = n2.IndexId, ConfigType = n2.ConfigType, Port = n2.Port },
        ];

        var result = new CoreConfigV2rayService(context).GenerateClientSpeedtestConfig(selecteds);

        await result.Success.Should().BeTrue();
        var outbounds = ParseOutbounds(result);
        var dialerProxies = outbounds
            .Where(o => o?["protocol"]?.GetValue<string>() == "vmess")
            .Select(o => o?["streamSettings"]?["tlsSettings"]?["echSockopt"]?["dialerProxy"]?.GetValue<string>())
            .ToList();
        await dialerProxies.Should().HaveCount(2);
        await dialerProxies[0].Should().BeEqualTo("ech");
        await dialerProxies[1].Should().BeEqualTo("ech-2");
        await outbounds[^2]!["tag"]!.GetValue<string>().Should().BeEqualTo("ech");
        await outbounds[^1]!["tag"]!.GetValue<string>().Should().BeEqualTo("ech-2");
    }

    [Test]
    public async Task GenerateClientConfigContent_EchOutboundTagUsedByAnotherOutbound_ShouldFail()
    {
        // In TUN mode the config has a "dns" outbound of its own.
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, false);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CreateEchNode("n1", "node-1", """{"tag": "dns", "protocol": "freedom"}""");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeFalse();
        await result.Msg.Should().BeEqualTo(string.Format(ResUI.MsgEchOutboundTagConflict, Global.DnsOutboundTag));
    }

    [Test]
    public async Task GenerateClientConfigContent_EchOutboundWithoutTls_ShouldBeLeftOut()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CreateEchNode("n1", "node-1", """{"tag": "ech-out", "protocol": "freedom"}""");
        node.StreamSecurity = string.Empty;
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        await ParseOutbounds(result).Any(o => o?["tag"]?.GetValue<string>() == "ech-out").Should().BeFalse();
    }

    [Test]
    public async Task GenerateClientConfigContent_EchOutboundWithFullConfigTemplate_ShouldComeAfterTheTemplate()
    {
        // The ECH outbound is appended after the template is merged, so it stays last and keeps
        // no proxy detour, which the template would otherwise add to a socks outbound like this one.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CreateEchNode("n1", "node-1", """
            {"tag": "ech-out", "protocol": "socks", "settings": {"servers": [{"address": "203.0.113.1", "port": 1080}]}}
            """);
        var template = new FullConfigTemplateItem
        {
            Id = "t1",
            Remarks = "template",
            Enabled = true,
            CoreType = ECoreType.Xray,
            ProxyDetour = "template-out",
            Config = """
                {
                  "outbounds": [ { "tag": "template-out", "protocol": "freedom" } ]
                }
                """,
        };
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, fullConfigTemplate: template);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var outbounds = ParseOutbounds(result);
        await outbounds.Any(o => o?["tag"]?.GetValue<string>() == "template-out").Should().BeTrue();
        await outbounds[^1]!["tag"]!.GetValue<string>().Should().BeEqualTo("ech-out");
        await outbounds[^1]!["streamSettings"].Should().BeNull();
    }

    [Test]
    public async Task GenerateClientSpeedtestConfig_EchOutbound_ShouldBeAppendedLast()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CreateEchNode("n1", "node-1", """{"tag": "ech-out", "protocol": "freedom"}""");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientSpeedtestConfig(10999);

        await result.Success.Should().BeTrue();
        var outbounds = ParseOutbounds(result);
        await outbounds[^1]!["tag"]!.GetValue<string>().Should().BeEqualTo("ech-out");
        await EchDialerProxy(outbounds, Global.ProxyTag).Should().BeEqualTo("ech-out");
    }

    [Test]
    public async Task GenerateClientConfigContent_NumberedEchTagUsedByTheTemplate_ShouldMoveOn()
    {
        // The user never wrote "ech-out-2", so it moves on to a free number instead of failing the config,
        // and only the generated outbound that points at it follows.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var n1 = CreateEchNode("n1", "node-1", """{"tag": "ech-out", "protocol": "freedom"}""");
        var n2 = CreateEchNode("n2", "node-2", """{"tag": "ech-out", "protocol": "blackhole"}""");
        var group = CoreConfigTestFactory.CreatePolicyGroupNode(ECoreType.Xray, "g1", "group", [n1.IndexId, n2.IndexId]);
        var template = new FullConfigTemplateItem
        {
            Id = "t1",
            Remarks = "template",
            Enabled = true,
            CoreType = ECoreType.Xray,
            Config = """
                {
                  "outbounds": [
                    { "tag": "ech-out-2", "protocol": "freedom" },
                    {
                      "tag": "template-tls",
                      "protocol": "vless",
                      "streamSettings": { "security": "tls", "tlsSettings": { "echSockopt": { "dialerProxy": "ech-out-2" } } }
                    }
                  ]
                }
                """,
        };
        var context = CoreConfigTestFactory.CreateContext(config, group, ECoreType.Xray, fullConfigTemplate: template);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var outbounds = ParseOutbounds(result);
        await EchDialerProxy(outbounds, "proxy-1-node-1").Should().BeEqualTo("ech-out");
        await EchDialerProxy(outbounds, "proxy-2-node-2").Should().BeEqualTo("ech-out-3");
        await EchDialerProxy(outbounds, "template-tls").Should().BeEqualTo("ech-out-2");
        await outbounds[^2]!["tag"]!.GetValue<string>().Should().BeEqualTo("ech-out");
        await outbounds[^1]!["tag"]!.GetValue<string>().Should().BeEqualTo("ech-out-3");
        await outbounds[^1]!["protocol"]!.GetValue<string>().Should().BeEqualTo("blackhole");
    }

    [Test]
    public async Task GenerateClientConfigContent_TemplateOutboundWithRepeatedKey_ShouldStillGetTheEchOutbound()
    {
        // Xray takes the last of repeated keys, and the tag check before the append reads them the same way.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CreateEchNode("n1", "node-1", """{"tag": "ech-out", "protocol": "freedom"}""");
        var template = new FullConfigTemplateItem
        {
            Id = "t1",
            Remarks = "template",
            Enabled = true,
            CoreType = ECoreType.Xray,
            Config = """
                {
                  "outbounds": [ { "tag": "template-out", "protocol": "blackhole", "protocol": "freedom" } ]
                }
                """,
        };
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray, fullConfigTemplate: template);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        await result.Data!.ToString()!.Should().Contain("template-out");
        var outbounds = ParseOutbounds(result);
        await outbounds[^1]!["tag"]!.GetValue<string>().Should().BeEqualTo("ech-out");
        await EchDialerProxy(outbounds, Global.ProxyTag).Should().BeEqualTo("ech-out");
    }

    [Test]
    public async Task GenerateClientConfigContent_EchOutboundWithRepeatedKey_ShouldBeLeftOut()
    {
        // Validation stops such a profile before a real start; the proxy outbound must keep its TLS settings.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CreateEchNode("n1", "node-1", """{"tag": "ech-out", "protocol": "freedom", "settings": {"x": 1, "x": 2}}""");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        var outbounds = ParseOutbounds(result);
        var proxy = outbounds.First(o => o?["tag"]?.GetValue<string>() == Global.ProxyTag)!;
        var serverName = proxy["streamSettings"]?["tlsSettings"]?["serverName"]?.GetValue<string>();
        await serverName.Should().BeEqualTo("example.com");
        await EchDialerProxy(outbounds, Global.ProxyTag).Should().BeNull();
        await outbounds.Any(o => o?["tag"]?.GetValue<string>() == "ech-out").Should().BeFalse();
    }

    [Test]
    public async Task GenerateClientConfigContent_Twice_ShouldAppendTheEchOutboundOnce()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CreateEchNode("n1", "node-1", """{"tag": "ech-out", "protocol": "freedom"}""");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        new CoreConfigV2rayService(context).GenerateClientConfigContent();
        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue();
        await ParseOutbounds(result).Count(o => o?["tag"]?.GetValue<string>() == "ech-out").Should().BeEqualTo(1);
    }

    [Test]
    public async Task GenerateClientConfigContent_CurvePreferencesAndSessionResumption_ShouldFollowCipherSuites()
    {
        // PattN: curvePreferences go out as a list, each name trimmed, and enableSessionResumption only when it is on;
        // both right after cipherSuites, as in the editor and the share links.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n1", "node-1");
        node.StreamSecurity = Global.StreamSecurity;
        node.Sni = "example.com";
        node.Fingerprint = "unsafe";
        node.CipherSuites = "TLS_AES_128_GCM_SHA256";
        node.CurvePreferences = " X25519MLKEM768 ,X25519,";
        node.EnableSessionResumption = true;

        var result = new CoreConfigV2rayService(CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray)).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var tls = TlsSettingsOf(result);
        await tls["curvePreferences"]!.AsArray().Select(n => n!.GetValue<string>()).SequenceEqual(["X25519MLKEM768", "X25519"]).Should().BeTrue();
        await tls["enableSessionResumption"]!.GetValue<bool>().Should().BeTrue();
        var keys = tls.Select(p => p.Key).ToList();
        await keys.IndexOf("curvePreferences").Should().BeEqualTo(keys.IndexOf("cipherSuites") + 1);
        await keys.IndexOf("enableSessionResumption").Should().BeEqualTo(keys.IndexOf("cipherSuites") + 2);

        // Unset, neither is written.
        node.CurvePreferences = string.Empty;
        node.EnableSessionResumption = false;
        var plain = new CoreConfigV2rayService(CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray)).GenerateClientConfigContent();

        await plain.Success.Should().BeTrue().Because($"ret msg: {plain.Msg}");
        var plainTls = TlsSettingsOf(plain);
        await plainTls.ContainsKey("curvePreferences").Should().BeFalse();
        await plainTls.ContainsKey("enableSessionResumption").Should().BeFalse();
        await plainTls.ContainsKey("cipherSuites").Should().BeTrue();

        static JsonObject TlsSettingsOf(RetResult result) =>
            ParseOutbounds(result).First(o => o?["tag"]?.GetValue<string>() == Global.ProxyTag)!["streamSettings"]!["tlsSettings"]!.AsObject();
    }

    private static ProfileItem CreateEchNode(string indexId, string remarks, string echOutbound)
    {
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, indexId, remarks);
        node.StreamSecurity = Global.StreamSecurity;
        node.Sni = "example.com";
        node.EchConfigList = "cloudflare-ech.com+https://1.1.1.1/dns-query";
        node.EchOutbound = echOutbound;
        return node;
    }

    private static CoreConfigContext CreateEchGroupContext(Config config, ProfileItem n1, ProfileItem n2)
    {
        var group = CoreConfigTestFactory.CreatePolicyGroupNode(ECoreType.Xray, "g1", "group", [n1.IndexId, n2.IndexId]);
        var context = CoreConfigTestFactory.CreateContext(config, group, ECoreType.Xray);
        context.AllProxiesMap[n1.IndexId] = n1;
        context.AllProxiesMap[n2.IndexId] = n2;
        context.AllProxiesMap[group.IndexId] = group;
        return context;
    }

    private static JsonArray ParseOutbounds(RetResult result)
    {
        return JsonNode.Parse(result.Data!.ToString()!)!["outbounds"]!.AsArray();
    }

    private static string? EchDialerProxy(JsonArray outbounds, string tag)
    {
        var outbound = outbounds.First(o => o?["tag"]?.GetValue<string>() == tag);
        return outbound?["streamSettings"]?["tlsSettings"]?["echSockopt"]?["dialerProxy"]?.GetValue<string>();
    }
}
