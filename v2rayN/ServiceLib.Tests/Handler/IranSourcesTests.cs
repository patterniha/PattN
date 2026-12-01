using System.Reflection;
using ServiceLib.Tests.CoreConfig;

namespace ServiceLib.Tests.Handler;

/// <summary>
/// PattN: the Iran sources are FDeghy's fork of Chocolate4U/Iran-v2ray-rules for the geo files and the routing template,
/// and Chocolate4U's Iran-sing-box-rules for the sing-box rule-sets, which FDeghy has no repository for. The Chocolate4U
/// sources an earlier PattN saved move to the fork.
/// </summary>
[NotInParallel]
public class IranSourcesTests
{
    private const string ChocolateGeoSourceUrl = "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/{0}.dat";
    private const string ChocolateRoutingRulesSourceUrl = "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/main/v2rayN/template.json";
    private const string ChocolateSrsSourceUrl = "https://raw.githubusercontent.com/chocolate4u/Iran-sing-box-rules/rule-set/{1}.srs";

    [Test]
    public async Task TheIranSourcesAreFDeghysGeoFilesAndRoutingTemplate()
    {
        await Global.GeoUrl.Should().BeEqualTo("https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/{0}.dat");
        await Global.GeoFilesSources[2].Should().BeEqualTo(Global.GeoUrl);
        await Global.RoutingRulesSources[2].Should().BeEqualTo("https://raw.githubusercontent.com/FDeghy/Iran-v2ray-rules/main/v2rayN/template.json");
        await Global.SingboxRulesetSources[2].Should().BeEqualTo(ChocolateSrsSourceUrl);
    }

    [Test]
    public async Task SavedChocolateSourcesMoveToTheFork()
    {
        var routingBasicItem = new RoutingBasicItem
        {
            GeoSourceUrl = ChocolateGeoSourceUrl,
            SrsSourceUrl = ChocolateSrsSourceUrl,
            RouteRulesTemplateSourceUrl = ChocolateRoutingRulesSourceUrl,
        };

        await ConfigTextHandler.MigrateIranSources(routingBasicItem).Should().BeTrue();

        await routingBasicItem.GeoSourceUrl.Should().BeEqualTo(Global.GeoFilesSources[2]);
        await routingBasicItem.RouteRulesTemplateSourceUrl.Should().BeEqualTo(Global.RoutingRulesSources[2]);
        await routingBasicItem.SrsSourceUrl.Should().BeEqualTo(ChocolateSrsSourceUrl);
        await ConfigTextHandler.MigrateIranSources(routingBasicItem).Should().BeFalse();
    }

    [Test]
    [Arguments("")]
    [Arguments(null)]
    [Arguments("https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/{0}.dat")]
    [Arguments("https://cdn.jsdelivr.net/gh/Chocolate4U/Iran-v2ray-rules@release/{0}.dat")]
    public async Task AnyOtherSavedSourceStays(string? url)
    {
        var routingBasicItem = new RoutingBasicItem { GeoSourceUrl = url, RouteRulesTemplateSourceUrl = url };

        await ConfigTextHandler.MigrateIranSources(routingBasicItem).Should().BeFalse();

        await routingBasicItem.GeoSourceUrl.Should().BeEqualTo(url);
        await routingBasicItem.RouteRulesTemplateSourceUrl.Should().BeEqualTo(url);
    }

    // The Iran routing needs geosite "category-ir" and geoip "ir", which only the Iran-v2ray-rules geo files have, and
    // the V4 routing needs geosite "gfw", which they lack: a routing that names a list the geo files lack stops the core.
    [Test]
    [Arguments("https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/{0}.dat", "IR-")]
    [Arguments("https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/{0}.dat", "IR-")]
    [Arguments("https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/{0}.dat", "V4-")]
    public async Task TheGeoFilesChooseTheRoutingTheyHaveTheListsFor(string geoSourceUrl, string prefix)
    {
        SQLiteHelper.Instance.CreateTable<RoutingItem>();
        var configField = typeof(ConfigState).GetField("_current", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new MissingFieldException(typeof(ConfigState).FullName, "_current");
        var previousConfig = configField.GetValue(ConfigState.Instance);
        var previousActive = (await ConfigDbQuery.RoutingItems())?.FirstOrDefault(t => t.IsActive);
        var suffix = Guid.NewGuid().ToString("N");
        // Sorted before every other routing, so that each is the first of its prefix.
        var iran = new RoutingItem { Id = $"ir-{suffix}", Remarks = $"IR-{suffix}", Sort = int.MinValue, RuleSet = "[]" };
        var v4 = new RoutingItem { Id = $"v4-{suffix}", Remarks = $"V4-{suffix}", Sort = int.MinValue, RuleSet = "[]" };
        try
        {
            var config = CoreConfigTestFactory.CreateConfig();
            config.RoutingBasicItem.GeoSourceUrl = geoSourceUrl;
            CoreConfigTestFactory.BindAppManagerConfig(config);
            await SQLiteHelper.Instance.InsertAllAsync(new[] { iran, v4 });

            await ConfigDbHandler.ActivateRegionalPresetRouting();

            var active = (await ConfigDbQuery.RoutingItems())!.Where(t => t.IsActive).Select(t => t.Remarks).ToList();
            await active.SequenceEqual([prefix == "IR-" ? iran.Remarks : v4.Remarks]).Should().BeTrue().Because(string.Join(", ", active));
        }
        finally
        {
            await SQLiteHelper.Instance.DeleteAsync(iran);
            await SQLiteHelper.Instance.DeleteAsync(v4);
            if (previousActive != null)
            {
                await ConfigDbHandler.SetDefaultRouting(previousActive);
            }
            configField.SetValue(ConfigState.Instance, previousConfig);
        }
    }
}
