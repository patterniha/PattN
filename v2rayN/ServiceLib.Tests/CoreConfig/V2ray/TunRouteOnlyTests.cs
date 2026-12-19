using ServiceLib.Tests.ViewModels;
using ServiceLib.ViewModels;

namespace ServiceLib.Tests.CoreConfig.V2ray;

/// <summary>
/// PattN: until the TUN's own Route Only (Xray) switch is set, the TUN inbound follows the Route Only setting, as the
/// local inbound does and as the TUN did before it had a switch of its own; upstream turns the switch on by default.
/// The settings window shows the switch at the value the TUN follows, so its first save keeps it. A set switch is the
/// TUN's alone (CoreConfigV2rayTunTests).
/// </summary>
public class TunRouteOnlyTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task TheTunInboundFollowsTheRouteOnlySetting(bool routeOnly)
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, true);
        await config.TunModeItem.XrayRouteOnly.Should().BeNull();
        config.Inbound.First().RouteOnly = routeOnly;
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
        var generated = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var tun = generated.inbounds.Single(inbound => inbound.protocol == "tun");
        var local = generated.inbounds.First(inbound => inbound.tag == nameof(EInboundProtocol.socks));
        await tun.sniffing.routeOnly.Should().BeEqualTo(routeOnly);
        await local.sniffing.routeOnly.Should().BeEqualTo(routeOnly);
    }

    [Test]
    [NotInParallel("AppManager config")]
    public async Task TheSettingsWindowShowsTheRouteOnlyTheTunFollows()
    {
        // (the TUN's switch, the Route Only setting, what the window shows)
        foreach (var (tunSwitch, routeOnly, shown) in new (bool?, bool, bool)[]
                 {
                     (null, false, false),
                     (null, true, true),
                     (false, true, false),
                     (true, false, true),
                 })
        {
            var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, true);
            config.TunModeItem.XrayRouteOnly = tunSwitch;
            config.Inbound.First().RouteOnly = routeOnly;

            var vm = ViewModelConfig.With(config, () => new OptionSettingViewModel());

            await vm.XrayRouteOnly.Should().BeEqualTo(shown)
                .Because($"switch {tunSwitch?.ToString() ?? "unset"}, Route Only {routeOnly}");
        }
    }
}
