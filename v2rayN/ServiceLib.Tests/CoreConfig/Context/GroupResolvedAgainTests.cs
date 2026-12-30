namespace ServiceLib.Tests.CoreConfig.Context;

/// <summary>
/// PattN: a profile is resolved more than once, as an export builds it for its checks and again for the file, and a
/// latency test for each of its tries. Resolving a group writes down which children it has in that one context, and a
/// group inside a chain has an id there that no other context knows, so that the next time its hops were left out
/// without a word.
/// </summary>
[NotInParallel]
public class GroupResolvedAgainTests
{
    private const string Front = "198.51.100.111";
    private const string First = "198.51.100.112";
    private const string Second = "198.51.100.113";

    /// <summary>A stored chain: a server, and behind it a group of two.</summary>
    private static async Task<ProfileItem> Chain(ECoreType coreType)
    {
        var id = Guid.NewGuid().ToString("N");
        var servers = new[] { Front, First, Second }.Select(address =>
        {
            var server = CoreConfigTestFactory.CreateSocksNode(coreType, $"{address}-{id}", address);
            server.Address = address;
            return server;
        }).ToList();
        var group = CoreConfigTestFactory.CreatePolicyGroupNode(coreType, $"group-{id}", "group", [servers[1].IndexId, servers[2].IndexId]);
        var chain = CoreConfigTestFactory.CreateProxyChainNode(coreType, $"chain-{id}", "chain", [servers[0].IndexId, group.IndexId]);
        TestDatabase.Initialize();
        foreach (var profile in servers.Append(group).Append(chain))
        {
            await SQLiteHelper.Instance.ReplaceAsync(profile);
        }
        return chain;
    }

    private static Config NewConfig(ECoreType coreType)
    {
        var config = CoreConfigTestFactory.CreateConfig(coreType);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        return config;
    }

    [Test]
    [Arguments(ECoreType.Xray)]
    [Arguments(ECoreType.sing_box)]
    public async Task AGroupInsideAChainIsThereEachTimeTheChainIsBuilt(ECoreType coreType)
    {
        var chain = await Chain(coreType);
        var children = chain.GetProtocolExtra().ChildItems;

        foreach (var time in new[] { "the first time", "the second time" })
        {
            var (context, result) = await RuleTargetChainTests.WithRules([],
                () => CoreConfigContextBuilder.Build(NewConfig(coreType), chain));

            await result.Success.Should().BeTrue().Because(string.Join(" | ", result.Errors));
            await context.AllProxiesMap.Values.Where(profile => !profile.ConfigType.IsGroupType()).Select(profile => profile.Address)
                .Should().BeEquivalentTo([Front, First, Second]).Because(time);
        }
        await chain.GetProtocolExtra().ChildItems.Should().BeEqualTo(children);
    }

    [Test]
    [Arguments(ECoreType.Xray)]
    [Arguments(ECoreType.sing_box)]
    public async Task EachTryOfALatencyTestMeasuresTheWholeChain(ECoreType coreType)
    {
        var chain = await Chain(coreType);
        var item = new ServerTestItem { IndexId = chain.IndexId, ConfigType = chain.ConfigType, Profile = chain, CoreType = coreType };
        var file = Path.GetTempFileName();
        try
        {
            foreach (var time in new[] { "the first try", "the second try" })
            {
                var result = await RuleTargetChainTests.WithRules([],
                    () => CoreConfigHandler.GenerateClientSpeedtestConfig(NewConfig(coreType), file, [item], coreType));

                await result.Success.Should().BeTrue().Because(result.Msg ?? string.Empty);
                var generated = await File.ReadAllTextAsync(file);
                await new[] { Front, First, Second }.Where(address => generated.Contains($"\"{address}\"")).Should()
                    .BeEquivalentTo([Front, First, Second]).Because(time);
            }
        }
        finally
        {
            File.Delete(file);
        }
    }
}
