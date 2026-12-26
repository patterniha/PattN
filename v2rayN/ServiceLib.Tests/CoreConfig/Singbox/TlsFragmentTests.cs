namespace ServiceLib.Tests.CoreConfig.Singbox;

/// <summary>
/// PattN: the TLS fragment as sing-box takes it, never as the object upstream writes, which no version takes: the two
/// switches up to 1.14, and record_fragment alone since 1.15, which refuses both together, and for a version that could
/// not be read. A route rule has the switch for TLS records in every version.
/// </summary>
public class TlsFragmentTests
{
    [Test]
    [Arguments(null, false)]
    [Arguments("1.12.12", true)]
    [Arguments("1.14.11", true)]
    [Arguments("1.15.0-beta.6", false)]
    [Arguments("1.15.0", false)]
    public async Task TheFragmentIsWrittenAsTheVersionTakesIt(string? version, bool takesBoth)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.CoreBasicItem.EnableFragment = true;
        config.CoreBasicItem.EnableFinalFragment = true;
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
        node.StreamSecurity = Global.StreamSecurity;
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            CoreVersion = version == null ? SemanticVersion.Zero : new SemanticVersion(version),
        };

        var results = new[]
        {
            new CoreConfigSingboxService(context).GenerateClientConfigContent(),
            new CoreConfigSingboxService(context).GenerateClientSpeedtestConfig(10999),
        };

        foreach (var result in results)
        {
            await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
            var generated = JsonUtils.ParseJson(result.Data!.ToString())!;
            var tls = generated["outbounds"]!.AsArray()
                .First(outbound => outbound!["tag"]!.GetValue<string>().StartsWith(Global.ProxyTag))!["tls"]!;
            await (tls["record_fragment"]?.GetValue<bool>()).Should().BeEqualTo(true);
            await (tls["fragment"]?.GetValue<bool>()).Should().BeEqualTo(takesBoth ? true : null);
        }

        var rules = JsonUtils.ParseJson(results[0].Data!.ToString())!["route"]!["rules"]!.AsArray();
        var options = rules.Single(rule => rule!["action"]?.GetValue<string>() == "route-options")!.AsObject();
        await (options["tls_record_fragment"]?.GetValue<bool>()).Should().BeEqualTo(true);
        await options.ContainsKey("tls_fragment").Should().BeFalse();
    }

    [Test]
    public async Task WithoutTheSettingNothingIsWritten()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
        node.StreamSecurity = Global.StreamSecurity;
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
        await result.Data!.ToString()!.Contains("fragment").Should().BeFalse();
    }
}
