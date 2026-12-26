namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigSingboxService
{
    private JsonObject ApplyCompatPatch()
    {
        // PattN: a version that could not be read (zero) counts as an old one, where upstream writes the config of the
        // latest core for it, which an older sing-box refuses
        // NOTE: Prefer <= (x, x, int.MaxValue) for unreleased/pre-release patches (e.g., 1.15.0-beta.1)
        // because 1.14.x < 1.15.0-beta.1 < 1.15.0.
        if (context.CoreVersion <= new SemanticVersion(1, 14, int.MaxValue))
        {
            // remove `route_only` of `resolve` rule action
            foreach (var rule in _coreConfig.route.rules)
            {
                if (rule.action == "resolve")
                {
                    rule.route_only = null;
                }
            }
            // remove `certificate_sha256` of `tls` object
            foreach (var outbound in _coreConfig.outbounds)
            {
                outbound.tls?.certificate_sha256 = null;
            }
        }
        var coreConfigObject = (JsonUtils.SerializeToNode(_coreConfig) as JsonObject)!;
        // Apply migrations to fields that have been removed or renamed in the C# model
        WriteTlsFragment(coreConfigObject);
        return coreConfigObject;
    }

    /// <summary>
    ///     PattN: writes the TLS fragment as sing-box takes it, where upstream writes an object no version takes. Up to
    ///     1.14 an outbound has two switches, fragment for TCP segments and record_fragment for TLS records, and gets
    ///     both. Since 1.15 it has one method, for which record_fragment alone still stands, and refuses the two
    ///     together; so an outbound for a version that could not be read gets record_fragment alone. A route rule never
    ///     took both.
    /// </summary>
    private void WriteTlsFragment(JsonObject coreConfigObject)
    {
        var takesBoth = !context.CoreVersion.Equals(SemanticVersion.Zero)
                        && context.CoreVersion <= new SemanticVersion(1, 14, int.MaxValue);
        foreach (var outbound in ObjectsOf(coreConfigObject["outbounds"]).Concat(ObjectsOf(coreConfigObject["endpoints"])))
        {
            if (outbound["tls"] is not JsonObject tls || !tls.Remove("fragment"))
            {
                continue;
            }
            if (takesBoth)
            {
                tls["fragment"] = true;
            }
            tls["record_fragment"] = true;
        }
        foreach (var rule in ObjectsOf(coreConfigObject["route"]?["rules"]))
        {
            if (rule.Remove("tls_fragment"))
            {
                rule["tls_record_fragment"] = true;
            }
        }

        static IEnumerable<JsonObject> ObjectsOf(JsonNode? array)
        {
            return (array as JsonArray ?? []).OfType<JsonObject>();
        }
    }
}
