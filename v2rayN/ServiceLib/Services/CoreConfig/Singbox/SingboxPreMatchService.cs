namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigSingboxService
{
    /// <summary>
    ///     PattN: ends sing-box's first pass through the rules where it harms connections of the TUN to a FakeIP. Since
    ///     1.14 sing-box goes through the rules once before it accepts a connection ("pre-match"), inside the loop that
    ///     takes all packets of the TUN: for TCP up to "sniff", for UDP beyond it. As long as the domain of the FakeIP
    ///     has no IP,
    ///     - a rule that leads to a WireGuard server, or any other endpoint, refuses the connection there, as it would
    ///     be handed over packet by packet;
    ///     - "resolve" looks the domain up there, and the whole TUN stands still until the answer comes.
    ///     So both get lines ahead of them that end the first pass for just these connections. sing-box then accepts
    ///     them, and looks the domain up for each alone.
    /// </summary>
    private void EndPreMatchForFakeIps()
    {
        var versionKnown = !context.CoreVersion.Equals(SemanticVersion.Zero);
        if (!context.IsTunEnabled
            || _coreConfig.dns?.servers?.Any(server => server.type == "fakeip") != true
            || (versionKnown && context.CoreVersion <= new SemanticVersion(1, 13, int.MaxValue)))
        {
            return;
        }

        // The endpoints, and the groups with one among their members, or with such a group
        var endpoints = _coreConfig.endpoints?.Select(endpoint => endpoint.tag).ToHashSet() ?? [];
        while (_coreConfig.outbounds.Any(group =>
                   group.outbounds?.Any(endpoints.Contains) == true && endpoints.Add(group.tag)))
        {
        }

        var domainStrategy = context.RoutingItem?.DomainStrategy4Singbox.NullIfEmpty()
                             ?? _config.RoutingBasicItem.DomainStrategy4Singbox.NullIfEmpty();
        var rules = new List<Rule4Sbox>();
        var sniffed = false;
        var resolved = false;
        foreach (var rule in _coreConfig.route.rules)
        {
            // The one for all domains, not the one for those of the hosts
            var resolves = rule is { action: "resolve", route_only: true };
            if (resolves)
            {
                EndPreMatch(null, true);
            }
            else if (rule.outbound != null && endpoints.Contains(rule.outbound))
            {
                EndPreMatch(rule);
            }
            rules.Add(rule);
            sniffed |= rule.action == "sniff";
            resolved |= resolves;
        }
        if (_coreConfig.route.final != null && endpoints.Contains(_coreConfig.route.final))
        {
            EndPreMatch(null);
        }
        _coreConfig.route.rules = rules;

        void EndPreMatch(Rule4Sbox? rule, bool resolverFollows = false)
        {
            if (resolved)
            {
                return;
            }
            if (!sniffed)
            {
                // "rdp" finds no domain, with which the rule might no longer match, and waits for no data
                AddLine(rule, ["tcp"], new() { action = "sniff", sniffer = ["rdp"], timeout = "1ms" });
            }
            if (versionKnown)
            {
                // Ends the first pass in 1.14 and 1.15, though the documentation knows it for Linux with auto_redirect
                // alone, and as skipped elsewhere. A sing-box before 1.13 refuses it
                AddLine(rule, ["udp"], new() { action = "bypass" });
            }
            if (!resolverFollows)
            {
                // The documented way, in case "bypass" does nothing one day
                AddLine(rule, ["udp", "icmp"],
                    new() { action = "resolve", strategy = domainStrategy, route_only = true });
            }
        }

        void AddLine(Rule4Sbox? rule, List<string> network, Rule4Sbox line)
        {
            line.type = "logical";
            line.mode = "and";
            line.rules =
            [
                new() { inbound = ["tun"], network = network },
                // Any IP, turned round: a domain without one
                new() { ip_cidr = ["0.0.0.0/0", "::/0"], invert = true },
            ];
            if (rule != null)
            {
                var conditions = JsonUtils.DeepCopy(rule);
                conditions.outbound = null;
                line.rules.Add(conditions);
            }
            rules.Add(line);
        }
    }
}
