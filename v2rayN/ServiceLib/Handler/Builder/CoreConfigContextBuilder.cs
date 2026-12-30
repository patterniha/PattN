namespace ServiceLib.Handler.Builder;

public record CoreConfigContextBuilderResult(CoreConfigContext Context, NodeValidatorResult ValidatorResult)
{
    public bool Success => ValidatorResult.Success;
}

/// <summary>
///     Holds the results of a full context build, including the main context and an optional
///     pre-socks context (e.g. for TUN protection or pre-socks chaining).
/// </summary>
public record CoreConfigContextBuilderAllResult(
    CoreConfigContextBuilderResult MainResult,
    CoreConfigContextBuilderResult? PreSocksResult)
{
    /// <summary>True only when both the main result and (if present) the pre-socks result succeeded.</summary>
    public bool Success => MainResult.Success && (PreSocksResult?.Success ?? true);

    /// <summary>
    ///     Merges all errors and warnings from the main result and the optional pre-socks result
    ///     into a single <see cref="NodeValidatorResult" /> for unified notification.
    /// </summary>
    public NodeValidatorResult CombinedValidatorResult => new(
        [.. MainResult.ValidatorResult.Errors, .. PreSocksResult?.ValidatorResult.Errors ?? []],
        [.. MainResult.ValidatorResult.Warnings, .. PreSocksResult?.ValidatorResult.Warnings ?? []]);
}

// PattN: partial; the Aether part is in CoreConfigContextBuilder.Aether.cs
public partial class CoreConfigContextBuilder
{
    /// <summary>
    ///     Builds a <see cref="CoreConfigContext" /> for the given node, resolves its proxy map,
    ///     and processes outbound nodes referenced by routing rules.
    ///     PattN: <paramref name="rulesCarriedBehind" /> when the context is the pre-socks one, in front of a core whose
    ///     routing has the same rules and builds their chains itself (RuleChainShortfall).
    ///     PattN: a routing rule whose target names no profile, a name several have, or a profile that cannot be built
    ///     refuses the context, as the session's, unless <paramref name="refuseRuleTargets" /> is false, as for a latency
    ///     test, which measures the profile alone without the rules: such a rule then goes to the proxy (E2,
    ///     RefusesRuleTarget).
    /// </summary>
    public static async Task<CoreConfigContextBuilderResult> Build(Config config, ProfileItem node, bool rulesCarriedBehind = false,
        bool refuseRuleTargets = true)
    {
        var context = await CreateContextAsync(config, node);
        var validatorResult = NodeValidatorResult.Empty();
        // PattN: before the profiles are checked, where upstream asks for the version after them: a check needs it too
        context = await ProcessCoreVersion(context, validatorResult);
        // PattN: a group in a copy of its own (CopyOfGroup)
        var (actNode, nodeValidatorResult) = await ResolveNodeAsync(context, CopyOfGroup(node));
        if (!nodeValidatorResult.Success)
        {
            return new CoreConfigContextBuilderResult(context, nodeValidatorResult);
        }

        context = context with { Node = actNode };
        validatorResult.Warnings.AddRange(nodeValidatorResult.Warnings);
        // PattN: with the profile as it was asked for and the two switches of Build (RefusesRuleTarget)
        context = await ProcessRoutingAsync(context, node, rulesCarriedBehind, refuseRuleTargets, validatorResult);
        context = ProcessTunRouteExcludeAddresses(context, config, validatorResult);
        context = ProcessSendThrough(context, validatorResult);
        context = ProcessBindInterface(context, validatorResult);

        return new CoreConfigContextBuilderResult(context, validatorResult);
    }

    /// <summary>
    ///     PattN: the profile to resolve for a caller that may resolve it again, as an export does for its file and a
    ///     latency test for its next try. Resolving a group writes the children it has in that one context into it, and
    ///     a group nested in it has an id there that no other context knows, so that the next time its hops were left
    ///     out without a word. A copy takes them, and the caller's group stays as it is stored.
    /// </summary>
    public static ProfileItem CopyOfGroup(ProfileItem node)
    {
        return node.ConfigType.IsGroupType() ? JsonUtils.DeepCopy(node) ?? node : node;
    }

    private static async Task<CoreConfigContext> CreateContextAsync(Config config, ProfileItem node)
    {
        var runCoreType = AppManager.Instance.GetCoreType(node, node.ConfigType);
        var coreType = runCoreType == ECoreType.sing_box ? ECoreType.sing_box : ECoreType.Xray;
        return new CoreConfigContext
        {
            Node = node,
            RunCoreType = runCoreType,
            AllProxiesMap = [],
            AppConfig = config,
            FullConfigTemplate = await ConfigDbQuery.GetFullConfigTemplateItem(coreType),
            IsTunEnabled = config.TunModeItem.EnableTun,
            SimpleDnsItem = config.SimpleDNSItem,
            ProtectDomainList = [],
            RawDnsItem = await ConfigDbQuery.GetDNSItem(coreType),
            RoutingItem = await ConfigDbHandler.GetDefaultRouting(),
            IsWindows = Utils.IsWindows(),
            IsMacOS = Utils.IsMacOS(),
            IsLinux = Utils.IsLinux(),
            HasGlobalIPv6Address = Utils.HasGlobalIPv6Address(),
            IsIPv6DisabledByOs = Utils.IsIPv6DisabledByOs(),
            // PattN: what the Aether core and its helpers dial out themselves goes direct under the TUN as well
            ProtectCoreTypeList = config.TunModeItem.EnableTun ? [ECoreType.Xray, ECoreType.sing_box, ECoreType.aether] : [],
        };
    }

    private static async Task<CoreConfigContext> ProcessRoutingAsync(
        CoreConfigContext context,
        ProfileItem node,
        bool rulesCarriedBehind,
        bool refuseRuleTargets,
        NodeValidatorResult validatorResult)
    {
        if ((context.RoutingItem?.RuleSet.IsNullOrEmpty() ?? true)
            && context.RoutingItem?.FinalOutboundTag.IsNotEmpty() != true)
        {
            return context;
        }

        // PattN: the targets the context is refused for, each told once (E2)
        var refusedTargets = new HashSet<string>(StringComparer.Ordinal);
        var routing = context.RoutingItem;
        var rules = JsonUtils.Deserialize<List<RulesItem>>(routing?.RuleSet) ?? [];
        foreach (var ruleItem in rules.Where(ruleItem =>
                     ruleItem.Enabled && !Global.OutboundTags.Contains(ruleItem.OutboundTag)))
        {
            // PattN: whether this rule's target refuses the context rather than give way to the proxy (E2)
            ruleItem.OutboundTag = await ResolveRoutingOutboundAsync(
                context, ruleItem.OutboundTag, ruleItem.Remarks, false, rulesCarriedBehind,
                RefusesRuleTarget(node, ruleItem, rulesCarriedBehind, refuseRuleTargets), refusedTargets, validatorResult);
        }

        if (routing is not null
            && routing.FinalOutboundTag.IsNotEmpty()
            && !Global.OutboundTags.Contains(routing.FinalOutboundTag))
        {
            // PattN: the final outbound is the catch-all rule upstream made it from, and its profile is found, built
            // and refused as a rule's (E2, D1), where upstream takes the first profile of the name, alone
            routing.FinalOutboundTag = await ResolveRoutingOutboundAsync(
                context, routing.FinalOutboundTag, null, true, rulesCarriedBehind,
                RefusesFinalTarget(node, rulesCarriedBehind, refuseRuleTargets), refusedTargets, validatorResult);
        }

        return context;
    }

    // PattN: refuses, whether a target that names no profile, a name several have, or a profile that cannot be built
    // refuses the context (E2); the target keeps its name then, as nothing is built from a refused context
    private static async Task<string> ResolveRoutingOutboundAsync(
        CoreConfigContext routingContext,
        string? outboundTag,
        string? remarks,
        bool isFinal,
        bool rulesCarriedBehind,
        bool refuses,
        HashSet<string> refusedTargets,
        NodeValidatorResult validatorResult)
    {
        if (outboundTag.IsNullOrEmpty())
        {
            validatorResult.Warnings.Add(string.Format(ResUI.MsgRoutingRuleEmptyOutboundTag, remarks));
            return Global.ProxyTag;
        }

        // PattN: found by its name among the profiles a rule can send to, never the first of several (E2); this
        // replaces upstream's GetProfileItemViaRemarks lookup, which takes the first profile of the name
        var ruleTarget = await FindRuleTargetAsync(outboundTag);
        var ruleOutboundNode = (ruleTarget as ByName<ProfileItem>.One)?.Value;
        if (ruleOutboundNode == null)
        {
            // PattN: a name no profile has, or several have, refuses the context (E2); where it does not, a name
            // several have finds none of them, and says so
            if (refuses)
            {
                RefuseRuleTarget(validatorResult, refusedTargets, RuleTargetNotFound(ruleTarget, outboundTag));
                return outboundTag;
            }
            if (ruleTarget is ByName<ProfileItem>.Several)
            {
                var several = RuleTargetNotFound(ruleTarget, outboundTag).Message;
                validatorResult.Warnings.Add(isFinal
                    ? string.Format(ResUI.MsgFinalOutboundNodeError, outboundTag, several)
                    : string.Format(ResUI.MsgRoutingRuleOutboundNodeError, remarks, outboundTag, several));
                return Global.ProxyTag;
            }
            validatorResult.Warnings.Add(isFinal
                ? string.Format(ResUI.MsgFinalOutboundNodeNotFound, outboundTag)
                : string.Format(ResUI.MsgRoutingRuleOutboundNodeNotFound, remarks, outboundTag));
            return Global.ProxyTag;
        }

        // PattN: the profile a rule sends to runs inside its subscription's previous/next chain, as the main profile
        // does (PattNG CoreConfigContextBuilder.kt resolveOutbound), where upstream resolves it alone (includeSubChain
        // false). A chain whose subscription names a hop no profile has, or several have (N1), or holding an Aether
        // profile that lacks a hop, is refused for the rule as for the main profile, as any target that cannot be
        // built: the context is refused for it (E2), or, where rule targets do not refuse it, the rule goes to the
        // proxy with the error as a warning.
        // PattN: what resolving it adds to the context is taken back when the rule cannot use it (D1-R4)
        var stateBeforeRule = RuleTargetState.Of(routingContext);
        var (actRuleNode, ruleNodeValidatorResult) = await ResolveNodeAsync(routingContext, ruleOutboundNode, true);
        // PattN: a chain that lost the profile itself, or in front of the core that carries the rule a hop, cannot
        // carry the rule (D1-R1, D1-R2)
        if (ruleNodeValidatorResult.Success
            && RuleChainShortfall(routingContext, ruleOutboundNode, actRuleNode, ruleNodeValidatorResult,
                rulesCarriedBehind) is { } shortfall)
        {
            ruleNodeValidatorResult = shortfall;
        }
        validatorResult.Warnings.AddRange(ruleNodeValidatorResult.Warnings.Select(w => isFinal
            ? string.Format(ResUI.MsgFinalOutboundNodeWarning, outboundTag, w)
            : string.Format(ResUI.MsgRoutingRuleOutboundNodeWarning, remarks, outboundTag, w)));
        if (!ruleNodeValidatorResult.Success)
        {
            // PattN: a target that cannot be built refuses the context, with why after it (E2); nothing of it stays
            if (refuses)
            {
                RefuseRuleTarget(validatorResult, refusedTargets,
                    RuleTargetUnbuilt(outboundTag, ruleNodeValidatorResult.Errors, isFinal));
                stateBeforeRule.Restore(routingContext);
                return outboundTag;
            }
            validatorResult.Warnings.AddRange(ruleNodeValidatorResult.Errors.Select(e => isFinal
                ? string.Format(ResUI.MsgFinalOutboundNodeError, outboundTag, e)
                : string.Format(ResUI.MsgRoutingRuleOutboundNodeError, remarks, outboundTag, e)));
            // PattN: (D1-R4)
            stateBeforeRule.Restore(routingContext);
            return Global.ProxyTag;
        }
        // PattN: a policy group keeps its strategy inside its subscription's chain (D1-R3)
        KeepRuleGroupStrategy(ruleOutboundNode, actRuleNode);

        routingContext.AllProxiesMap[$"remark:{outboundTag}"] = actRuleNode;
        return outboundTag;
    }

    private static CoreConfigContext ProcessTunRouteExcludeAddresses(
        CoreConfigContext context,
        Config config,
        NodeValidatorResult validatorResult)
    {
        if (!context.IsTunEnabled || context.AppConfig.TunModeItem.RouteExcludeAddress is not { Count: > 0 })
        {
            return context;
        }

        var appConfig = JsonUtils.DeepCopy(config);
        var routeExcludeAddressList = new List<string>();
        foreach (var addr in context.AppConfig.TunModeItem.RouteExcludeAddress)
        {
            try
            {
                // PattN: both cores get a prefix, without spaces: an address alone stands for itself, not for the
                // network of its class IPNetwork2 guesses (all of 188.144.0.0/16 for 188.144.99.0), and sing-box
                // refuses an address without a prefix length, or with a space
                routeExcludeAddressList.Add(IPNetwork2.Parse(addr.Trim(), CidrGuess.ClassLess).ToString());
            }
            catch
            {
                validatorResult.Warnings.Add(string.Format(ResUI.MsgTunRouteExcludeInvalidAddress, addr));
            }
        }

        appConfig.TunModeItem.RouteExcludeAddress = routeExcludeAddressList;
        return context with { AppConfig = appConfig };
    }

    private static CoreConfigContext ProcessSendThrough(
        CoreConfigContext context,
        NodeValidatorResult validatorResult)
    {
        if (context.AppConfig.CoreBasicItem.SendThrough.IsNullOrEmpty()
            || Utils.IsLocalIP(context.AppConfig.CoreBasicItem.SendThrough))
        {
            return context;
        }

        validatorResult.Warnings.Add(string.Format(ResUI.MsgInvalidProperty, ResUI.TbSettingsSendThrough));
        var appConfig = JsonUtils.DeepCopy(context.AppConfig);
        appConfig.CoreBasicItem.SendThrough = string.Empty;
        return context with { AppConfig = appConfig };
    }

    private static CoreConfigContext ProcessBindInterface(
        CoreConfigContext context,
        NodeValidatorResult validatorResult)
    {
        var bindInterface = context.AppConfig.CoreBasicItem.BindInterface?.TrimEx();
        if (bindInterface.IsNullOrEmpty())
        {
            return context;
        }

        if (NetworkUtils.IsAutoBindInterface(bindInterface))
        {
            bindInterface = NetworkUtils.GetDefaultPhysicalInterfaceName()?.TrimEx();
        }

        if (bindInterface.IsNullOrEmpty()
            || !Utils.ContainsInterfaceName(bindInterface)
            || !(context.IsTunEnabled || context.IsWindows))
        {
            validatorResult.Warnings.Add(string.Format(ResUI.MsgInvalidProperty, ResUI.TbSettingsBindInterface));
            bindInterface = string.Empty;
        }

        var appConfig = JsonUtils.DeepCopy(context.AppConfig);
        appConfig.CoreBasicItem.BindInterface = bindInterface;
        return context with { AppConfig = appConfig };
    }

    private static async Task<CoreConfigContext> ProcessCoreVersion(
        CoreConfigContext context,
        NodeValidatorResult validatorResult)
    {
        // PattN: a custom configuration runs as it is written, whatever the version of its core
        if (context.Node.ConfigType == EConfigType.Custom)
        {
            return context;
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            var version = await CoreInfoManager.Instance.GetCoreVersion(context.RunCoreType, cts.Token);
            return context with { CoreVersion = version };
        }
        catch (FileNotFoundException)
        {
            // PattN: a core that is not installed has no version to tell; a start says that the core is missing
        }
        catch (OperationCanceledException) when (cts.Token.IsCancellationRequested)
        {
            validatorResult.Warnings.Add($"Get core version timeout ({context.RunCoreType})");
        }
        catch (Exception ex)
        {
            validatorResult.Warnings.Add($"Get core version failed ({context.RunCoreType}): {ex.Message}");
        }
        return context;
    }

    /// <summary>
    ///     Builds the main <see cref="CoreConfigContext" /> for <paramref name="node" /> and, when
    ///     the main build succeeds, also builds the optional pre-socks context required for TUN
    ///     protection or pre-socks proxy chaining.
    /// </summary>
    public static async Task<CoreConfigContextBuilderAllResult> BuildAll(Config config, ProfileItem node)
    {
        var mainResult = await Build(config, node);
        if (!mainResult.Success)
        {
            return new CoreConfigContextBuilderAllResult(mainResult, null);
        }

        var preResult = await BuildPreSocksIfNeeded(mainResult.Context);
        if (preResult is null)
        {
            return new CoreConfigContextBuilderAllResult(mainResult, null);
        }

        var resolvedMainResult = mainResult with
        {
            Context = mainResult.Context with
            {
                IsTunEnabled = false,
                // main core doesn't handle tun directly when pre-socks is used
                ProtectDomainList = [.. mainResult.Context.ProtectDomainList, .. preResult.Context.ProtectDomainList],
            },
        };
        if (mainResult.Context.IsTunEnabled
            && mainResult.Context.AppConfig.TunModeItem.StrictRoute)
        {
            var appConfig = JsonUtils.DeepCopy(mainResult.Context.AppConfig);
            appConfig.CoreBasicItem.BindInterface = string.Empty;
            appConfig.CoreBasicItem.SendThrough = string.Empty;
            resolvedMainResult = resolvedMainResult with
            {
                Context = resolvedMainResult.Context with
                {
                    AppConfig = appConfig,
                },
            };
        }
        return new CoreConfigContextBuilderAllResult(resolvedMainResult, preResult);
    }

    /// <summary>
    ///     Determines whether a pre-socks context is required for <paramref name="nodeContext" />
    ///     and, if so, builds and returns it. Returns <c>null</c> when no pre-socks core is needed.
    /// </summary>
    private static async Task<CoreConfigContextBuilderResult?> BuildPreSocksIfNeeded(CoreConfigContext nodeContext)
    {
        var config = nodeContext.AppConfig;
        var node = nodeContext.Node;
        var coreType = AppManager.Instance.GetCoreType(node, node.ConfigType);

        var preSocksItem = GetPreSocksItem(config, node, coreType);
        if (preSocksItem != null)
        {
            // PattN: in front of a core of PattN's own configuration, which routes the same rules with their whole chains;
            // a custom configuration knows none of them
            var preSocksResult = await Build(nodeContext.AppConfig, preSocksItem, rulesCarriedBehind: node.ConfigType != EConfigType.Custom);

            var protectCoreTypeList =
                new HashSet<ECoreType>(nodeContext.ProtectCoreTypeList) { nodeContext.RunCoreType };

            return preSocksResult with
            {
                Context = preSocksResult.Context with
                {
                    ProtectDomainList =
                    [.. nodeContext.ProtectDomainList, .. preSocksResult.Context.ProtectDomainList],
                    ProtectCoreTypeList = protectCoreTypeList,
                },
            };
        }

        return null;
    }

    /// <summary>
    ///     Resolves a node into the context, optionally wrapping it in a subscription-level proxy chain.
    ///     Returns the effective (possibly replaced) node and the validation result.
    /// </summary>
    public static async Task<(ProfileItem, NodeValidatorResult)> ResolveNodeAsync(CoreConfigContext context,
        ProfileItem node,
        bool includeSubChain = true)
    {
        if (node.IndexId.IsNullOrEmpty())
        {
            return (node, NodeValidatorResult.Empty());
        }

        if (includeSubChain)
        {
            var (virtualChainNode, chainValidatorResult) = await BuildSubscriptionChainNodeAsync(node);
            // PattN: a subscription chain that names a hop no profile has, or several have, is refused rather than
            // shortened (N1)
            if (!chainValidatorResult.Success)
            {
                return (node, chainValidatorResult);
            }
            if (virtualChainNode != null)
            {
                context.AllProxiesMap[virtualChainNode.IndexId] = virtualChainNode;
                var (resolvedNode, resolvedResult) = await ResolveNodeAsync(context, virtualChainNode, false);
                resolvedResult.Warnings.InsertRange(0, chainValidatorResult.Warnings);
                return (resolvedNode, resolvedResult);
            }
            // Chain not built but warnings may still exist (e.g. missing profiles)
            if (chainValidatorResult.Warnings.Count > 0)
            {
                var fillResult = await RegisterNodeAsync(context, node);
                fillResult.Warnings.InsertRange(0, chainValidatorResult.Warnings);
                return (node, fillResult);
            }
        }

        var registerResult = await RegisterNodeAsync(context, node);
        return (node, registerResult);
    }

    /// <summary>
    ///     If the node's subscription defines prev/next profiles, creates a virtual
    ///     <see cref="EConfigType.ProxyChain" /> node that wraps them together.
    ///     Returns <c>null</c> as the chain item when no chain is needed.
    ///     Any warnings (e.g. missing prev/next profile) are returned in the validator result.
    ///     PattN: a previous or next profile name that no profile has, or several have, is an error that refuses the chain
    ///     (N1), with no chain item.
    /// </summary>
    private static async Task<(ProfileItem? ChainNode, NodeValidatorResult ValidatorResult)>
        BuildSubscriptionChainNodeAsync(ProfileItem node)
    {
        var result = NodeValidatorResult.Empty();

        if (node.Subid.IsNullOrEmpty() || node.ConfigType == EConfigType.Custom)
        {
            return (null, result);
        }

        var subItem = await ConfigDbQuery.GetSubItem(node.Subid);
        if (subItem == null)
        {
            return (null, result);
        }

        ProfileItem? prevNode = null;
        ProfileItem? nextNode = null;

        // PattN: found by their names, the spaces around them aside, where upstream takes the first profile of the name and
        // leaves out with a warning one it does not find; a name no profile has, or several have, refuses the chain,
        // whatever the type of the profile it wraps, rather than build it without that hop or through a profile it may
        // not mean (N1, PattNG resolveProxyChainProfilesFromGroup); a custom configuration is no hop, and a blank name
        // names none (CoreConfigContextBuilder.Names.cs)
        prevNode = await FindSubscriptionNeighbourAsync(subItem.PrevProfile, result);
        nextNode = await FindSubscriptionNeighbourAsync(subItem.NextProfile, result);
        if (!result.Success)
        {
            Logging.SaveLog($"Subscription '{subItem.Remarks}': the chain around '{node.Remarks}' is refused: {string.Join("; ", result.Errors)}");
            return (null, result);
        }

        if (prevNode is null && nextNode is null)
        {
            return (null, result);
        }

        // Build new proxy chain node
        var chainNode = new ProfileItem
        {
            IndexId = $"inner-{Utils.GetGuid(false)}",
            ConfigType = EConfigType.ProxyChain,
            CoreType = AppManager.Instance.GetCoreType(node, node.ConfigType),
            Remarks = node.Remarks,
        };
        List<string?> childItems = [prevNode?.IndexId, node.IndexId, nextNode?.IndexId];
        var chainExtraItem = chainNode.GetProtocolExtra() with
        {
            GroupType = chainNode.ConfigType.ToString(),
            ChildItems = string.Join(",", childItems.Where(x => !x.IsNullOrEmpty())),
        };
        chainNode.SetProtocolExtra(chainExtraItem);
        return (chainNode, result);
    }

    /// <summary>
    ///     Dispatches registration to either <see cref="RegisterGroupNodeAsync" /> or
    ///     <see cref="RegisterSingleNodeAsync" /> based on the node's config type.
    /// </summary>
    private static async Task<NodeValidatorResult> RegisterNodeAsync(CoreConfigContext context, ProfileItem node)
    {
        if (!node.ConfigType.IsGroupType())
        {
            return await RegisterSingleNodeAsync(context, node);
        }
        return await RegisterGroupNodeAsync(context, node);
    }

    /// <summary>
    ///     Validates a single (non-group) node and, on success, adds it to the proxy map
    ///     and records any domain addresses that should bypass the proxy.
    /// </summary>
    private static async Task<NodeValidatorResult> RegisterSingleNodeAsync(CoreConfigContext context, ProfileItem node)
    {
        if (node.ConfigType.IsGroupType())
        {
            return NodeValidatorResult.Empty();
        }

        var nodeValidatorResult = NodeValidator.Validate(node, context.RunCoreType, context.CoreVersion);

        if (node.ConfigType == EConfigType.Outbound)
        {
            var addressFileName = node.Address;
            if (!File.Exists(addressFileName))
            {
                addressFileName = Utils.GetConfigPath(addressFileName);
            }
            if (!File.Exists(addressFileName))
            {
                nodeValidatorResult.Errors.Add(string.Format(ResUI.MsgCustomOutboundFileNotFound, node.Remarks,
                    addressFileName));
            }
            try
            {
                var fileContent = await File.ReadAllTextAsync(addressFileName);
                context.CustomOutboundContent[node.IndexId] = fileContent;
            }
            catch
            {
                nodeValidatorResult.Errors.Add(string.Format(ResUI.MsgCustomOutboundFileNotFound, node.Remarks,
                    addressFileName));
            }
        }

        var msgs = new List<string>([.. nodeValidatorResult.Errors, .. nodeValidatorResult.Warnings]);
        if (msgs.Count > 0)
        {
            Logging.SaveLog($"{node.Remarks}: {string.Join("; ", msgs)}");
        }
        if (!nodeValidatorResult.Success)
        {
            return nodeValidatorResult;
        }

        context.AllProxiesMap[node.IndexId] = node;

        // PattN: an Aether profile's Address is the WARP endpoint its core dials, no server Xray resolves; the names its
        // core asks Xray for are protected instead, and its exit-node is looked up
        if (node.ConfigType == EConfigType.Aether)
        {
            await RegisterAetherNodeAsync(context, node);
            return nodeValidatorResult;
        }

        var address = node.Address;
        if (Utils.IsDomain(address))
        {
            context.ProtectDomainList.Add(address);
        }

        // ech query server name protect
        if (!node.EchConfigList.IsNullOrEmpty())
        {
            var echQuerySni = node.Sni;
            if (node.StreamSecurity == Global.StreamSecurity
                && node.EchConfigList.Contains("://"))
            {
                var idx = node.EchConfigList.IndexOf('+');
                echQuerySni = idx > 0 ? node.EchConfigList[..idx] : node.Sni;
            }

            if (Utils.IsDomain(echQuerySni))
            {
                context.ProtectDomainList.Add(echQuerySni);
            }
        }

        // PattN: Xray sends the ECH config query to the DNS server after the "+" (the whole value when there
        // is none) and resolves that server's domain itself; in TUN mode it would otherwise resolve through
        // the proxy, whose handshake waits for this query. sing-box never uses that server: it queries the
        // name protected above through its own DNS.
        if (context.RunCoreType != ECoreType.sing_box
            && node.StreamSecurity == Global.StreamSecurity
            && !node.EchConfigList.IsNullOrEmpty()
            && node.EchConfigList.Contains("://"))
        {
            var idx = node.EchConfigList.IndexOf('+');
            var echDnsServer = idx > 0 ? node.EchConfigList[(idx + 1)..] : node.EchConfigList;
            if (Uri.TryCreate(echDnsServer, UriKind.Absolute, out var echDnsUri) && Utils.IsDomain(echDnsUri.IdnHost))
            {
                context.ProtectDomainList.Add(echDnsUri.IdnHost);
            }
        }

        // xhttp downloadSettings address protect
        var xhttpExtra = node.GetTransportExtra().XhttpExtra;
        if (!string.IsNullOrEmpty(xhttpExtra)
            && JsonUtils.ParseJson(xhttpExtra) is JsonObject extra
            && extra.TryGetPropertyValue("downloadSettings", out var dsNode)
            && dsNode is JsonObject downloadSettings
            && downloadSettings.TryGetPropertyValue("address", out var dAddrNode)
            && dAddrNode is JsonValue dAddrValue
            && dAddrValue.TryGetValue(out string? dAddr)
            && !string.IsNullOrEmpty(dAddr)
            && Utils.IsDomain(dAddr))
        {
            context.ProtectDomainList.Add(dAddr);
        }

        // PattN: the servers of the ECH outbound, which the ECH config query is sent through
        if (NodeValidator.ValidateEchOutbound(node, out var echOutbound) == null && echOutbound != null)
        {
            foreach (var echServer in GetOutboundServerAddresses(echOutbound).Where(Utils.IsDomain))
            {
                context.ProtectDomainList.Add(echServer);
            }
        }

        return nodeValidatorResult;
    }

    /// <summary>
    ///     PattN: the servers an outbound written as JSON connects to: the address of each vnext and
    ///     servers entry, the address of the flat settings that newer configs use, and the host of each
    ///     WireGuard peer endpoint.
    /// </summary>
    private static IEnumerable<string> GetOutboundServerAddresses(JsonObject outbound)
    {
        if (outbound["settings"] is not JsonObject settings)
        {
            yield break;
        }
        var servers = new List<JsonObject> { settings };
        foreach (var key in new[] { "vnext", "servers" })
        {
            if (settings[key] is JsonArray entries)
            {
                servers.AddRange(entries.OfType<JsonObject>());
            }
        }
        foreach (var server in servers)
        {
            if (server["address"] is JsonValue address && address.TryGetValue<string>(out var value))
            {
                yield return value;
            }
        }
        if (settings["peers"] is JsonArray peers)
        {
            foreach (var peer in peers.OfType<JsonObject>())
            {
                // host:port, where an IPv6 host is in brackets and so never taken for a domain
                if (peer["endpoint"] is JsonValue endpoint && endpoint.TryGetValue<string>(out var value))
                {
                    var portColon = value.LastIndexOf(':');
                    yield return portColon > 0 ? value[..portColon] : value;
                }
            }
        }
    }

    /// <summary>
    ///     Registers a group node after normalising nested, single-node and duplicate children.
    /// </summary>
    private static async Task<NodeValidatorResult> RegisterGroupNodeAsync(CoreConfigContext context,
        ProfileItem node)
    {
        if (!node.ConfigType.IsGroupType())
        {
            return NodeValidatorResult.Empty();
        }

        var (entries, validatorResult) = await ResolveGroupAsync(context, node,
            [], [node.IndexId], []);
        if (!validatorResult.Success)
        {
            return validatorResult;
        }

        var childIndexIdList = entries.Select(entry => MaterializeEntry(context, entry).IndexId).ToList();
        node.SetProtocolExtra(node.GetProtocolExtra() with { ChildItems = Utils.List2String(childIndexIdList) });
        context.AllProxiesMap[node.IndexId] = node;
        return validatorResult;
    }

    private static async Task<(List<GroupEntry> Entries, NodeValidatorResult ValidatorResult)> ResolveGroupAsync(
        CoreConfigContext context, ProfileItem group, HashSet<string> globalVisited,
        HashSet<string> ancestors, Dictionary<string, List<GroupEntry>> resolvedGroupCache)
    {
        if (resolvedGroupCache.TryGetValue(group.IndexId, out var cached))
        {
            return (cached, NodeValidatorResult.Empty());
        }

        var (groupChildList, _) = await GroupProfileManager.GetChildProfileItems(group);
        var entries = new List<GroupEntry>();
        var validatorResult = NodeValidatorResult.Empty();
        foreach (var childNode in groupChildList)
        {
            if (ancestors.Contains(childNode.IndexId))
            {
                validatorResult.Errors.Add(
                    string.Format(ResUI.MsgGroupCycleDependency, group.Remarks, childNode.Remarks));
                continue;
            }

            if (!childNode.ConfigType.IsGroupType())
            {
                if (!globalVisited.Contains(childNode.IndexId))
                {
                    var childNodeResult = await RegisterSingleNodeAsync(context, childNode);
                    AddChildMessages(validatorResult, childNodeResult, false, group, childNode);
                    if (!childNodeResult.Success)
                    {
                        continue;
                    }
                    globalVisited.Add(childNode.IndexId);
                }
                entries.Add(new GroupEntry(childNode.IndexId,
                    context.AllProxiesMap.GetValueOrDefault(childNode.IndexId) ?? childNode));
                continue;
            }

            var childGroupResult = await ResolveGroupAsync(context, childNode, globalVisited,
                [.. ancestors, childNode.IndexId], resolvedGroupCache);
            AddChildMessages(validatorResult, childGroupResult.ValidatorResult, true, group, childNode);
            if (!childGroupResult.ValidatorResult.Success)
            {
                continue;
            }

            if (childNode.ConfigType == group.ConfigType)
            {
                entries.AddRange(childGroupResult.Entries);
            }
            else if (childGroupResult.Entries.Count == 1)
            {
                entries.Add(childGroupResult.Entries[0]);
            }
            else
            {
                entries.Add(new GroupEntry(childNode.IndexId, Policy: childNode, Children: childGroupResult.Entries));
            }
        }

        // PattN: one Aether core serves one profile, and a chain holding one is built whole
        var built = groupChildList.Where(child =>
            globalVisited.Contains(child.IndexId) || resolvedGroupCache.ContainsKey(child.IndexId)).ToList();
        if (await SettleAetherChildrenAsync(context, group, groupChildList, built, entries, validatorResult) is { } aetherRefusal)
        {
            validatorResult.Errors.Add(aetherRefusal);
            return ([], validatorResult);
        }

        entries = NormalizeGroupEntries(group, entries, validatorResult);
        if (entries.Count == 0)
        {
            validatorResult.Errors.Add(string.Format(ResUI.MsgGroupNoValidChildNode, group.Remarks));
            return (entries, validatorResult);
        }

        validatorResult.Warnings.AddRange(validatorResult.Errors);
        validatorResult.Errors.Clear();
        resolvedGroupCache[group.IndexId] = entries;
        return (entries, validatorResult);
    }

    private static void AddChildMessages(NodeValidatorResult destination, NodeValidatorResult source, bool isGroup,
        ProfileItem group, ProfileItem child)
    {
        destination.Warnings.AddRange(source.Warnings.Select(w =>
            string.Format(isGroup ? ResUI.MsgGroupChildGroupNodeWarning : ResUI.MsgGroupChildNodeWarning,
                group.Remarks, child.Remarks, w)));
        destination.Errors.AddRange(source.Errors.Select(e =>
            string.Format(isGroup ? ResUI.MsgGroupChildGroupNodeError : ResUI.MsgGroupChildNodeError,
                group.Remarks, child.Remarks, e)));
    }

    /// <summary>
    ///     Normalises children by group type, pruning PolicyGroup children conflicting with neighbors.
    /// </summary>
    private static List<GroupEntry> NormalizeGroupEntries(ProfileItem group, List<GroupEntry> entries,
        NodeValidatorResult validatorResult)
    {
        if (group.ConfigType != EConfigType.ProxyChain)
        {
            return DeduplicateEntries(entries, group.ConfigType);
        }

        while (true)
        {
            var deduplicated = DeduplicateEntries(entries, EConfigType.ProxyChain);
            var changed = deduplicated.Count != entries.Count;
            entries = deduplicated;

            var nextEntries = new List<GroupEntry>(entries.Count);
            for (var i = 0; i < entries.Count; i++)
            {
                var entry = entries[i];
                if (entry.Policy?.ConfigType != EConfigType.PolicyGroup)
                {
                    nextEntries.Add(entry);
                    continue;
                }

                var forbiddenKeys = nextEntries.Count > 0
                    ? GetChainNeighborKeys(nextEntries[^1])
                    : new HashSet<string>(StringComparer.Ordinal);
                if (i + 1 < entries.Count && entries[i + 1].Item is not null)
                {
                    forbiddenKeys.Add(entries[i + 1].Key);
                }

                var children = entry.Children!;
                var filteredEntries = children.Where(child => !forbiddenKeys.Contains(child.Key)).ToList();
                if (filteredEntries.Count == children.Count)
                {
                    nextEntries.Add(entry);
                    continue;
                }

                changed = true;
                if (filteredEntries.Count > 0)
                {
                    nextEntries.Add(filteredEntries.Count == 1
                        ? filteredEntries[0]
                        : entry with { Children = filteredEntries });
                }
            }

            entries = nextEntries;
            if (!changed)
            {
                break;
            }
        }

        foreach (var grouping in entries.Select((entry, index) => (entry, index))
                     .GroupBy(x => x.entry.Key, StringComparer.Ordinal))
        {
            var indexes = grouping.Select(x => x.index).ToList();
            if (indexes.Where((index, i) => i > 0 && index - indexes[i - 1] > 1).Any())
            {
                validatorResult.Warnings.Add(string.Format(ResUI.MsgGroupChainDuplicateNodeWarning,
                    group.Remarks, grouping.First().entry.DisplayName));
            }
        }
        return entries;
    }

    private static HashSet<string> GetChainNeighborKeys(GroupEntry entry)
    {
        return entry.Policy?.ConfigType == EConfigType.PolicyGroup
            ? entry.Children!.Select(child => child.Key).ToHashSet(StringComparer.Ordinal)
            : [entry.Key];
    }

    private static List<GroupEntry> DeduplicateEntries(List<GroupEntry> entries, EConfigType groupType)
    {
        return groupType switch
        {
            EConfigType.PolicyGroup => entries.DistinctBy(child => child.Key, StringComparer.Ordinal).ToList(),
            EConfigType.ProxyChain => entries.Where((child, index) => index == 0 || entries[index - 1].Key != child.Key)
                .ToList(),
            _ => entries,
        };
    }

    private static ProfileItem MaterializeEntry(CoreConfigContext context, GroupEntry entry)
    {
        if (entry.Item is not null)
        {
            return entry.Item;
        }

        var sourceGroup = entry.Policy!;
        var childIndexIdList = entry.Children!.Select(child => MaterializeEntry(context, child).IndexId).ToList();
        var virtualGroup = JsonUtils.DeepCopy(sourceGroup) ?? new ProfileItem
        {
            ConfigType = sourceGroup.ConfigType,
            CoreType = sourceGroup.CoreType,
            Remarks = sourceGroup.Remarks,
        };
        virtualGroup.IndexId = $"inner-{Utils.GetGuid(false)}";
        virtualGroup.CoreType ??= context.RunCoreType;
        virtualGroup.SetProtocolExtra(sourceGroup.GetProtocolExtra() with
        {
            GroupType = sourceGroup.ConfigType.ToString(),
            ChildItems = Utils.List2String(childIndexIdList),
            SubChildItems = null,
            Filter = null,
        });
        context.AllProxiesMap[virtualGroup.IndexId] = virtualGroup;
        return virtualGroup;
    }

    /// <summary>
    ///     Get a SOCKS server profile for pre-SOCKS functionality
    ///     Used when TUN mode is enabled or when a custom config has a pre-SOCKS port
    /// </summary>
    /// <param name="config">Current configuration</param>
    /// <param name="node">Server node that might need pre-SOCKS</param>
    /// <param name="coreType">Core type being used</param>
    /// <returns>A SOCKS profile item or null if not needed</returns>
    private static ProfileItem? GetPreSocksItem(Config config, ProfileItem node, ECoreType coreType)
    {
        ProfileItem? itemSocks = null;
        var enableLegacyProtect = config.TunModeItem.EnableLegacyProtect;
        if (node.ConfigType != EConfigType.Custom
            && coreType != ECoreType.sing_box
            && config.TunModeItem.EnableTun
            && enableLegacyProtect)
        {
            itemSocks = new ProfileItem
            {
                CoreType = ECoreType.sing_box,
                ConfigType = EConfigType.SOCKS,
                Address = Global.Loopback,
                Port = ConfigTextHandler.GetLocalPort(),
            };
        }
        else if (node.ConfigType == EConfigType.Custom
                 && node.PreSocksPort is > 0 and <= 65535)
        {
            var customPreCoreType = AppManager.Instance.GetCoreType(null, EConfigType.Custom);
            var preCoreType = (enableLegacyProtect && config.TunModeItem.EnableTun)
                ? ECoreType.sing_box
                : customPreCoreType;
            itemSocks = new ProfileItem
            {
                CoreType = preCoreType,
                ConfigType = EConfigType.SOCKS,
                Address = Global.Loopback,
                Port = node.PreSocksPort.Value,
            };
        }
        return itemSocks;
    }

    private sealed record GroupEntry(
        string Key,
        ProfileItem? Item = null,
        ProfileItem? Policy = null,
        List<GroupEntry>? Children = null)
    {
        public string DisplayName => (Item?.Remarks ?? Policy?.Remarks).NullIfEmpty() ?? Key;
    }
}
