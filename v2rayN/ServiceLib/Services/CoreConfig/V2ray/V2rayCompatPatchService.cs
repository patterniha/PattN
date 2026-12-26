namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigV2rayService
{
    private JsonObject ApplyCompatPatch()
    {
        // PattN: a version that could not be read (zero) counts as an old one, where upstream writes the config of the
        // latest core for it: every Xray blocks with blackhole, but one without freedom's firewall lets everything
        // that should be blocked out directly
        if (context.CoreVersion < new SemanticVersion(26, 12, 22))
        {
            // blackhole <-> freedom with firewall
            var index = _coreConfig.outbounds.FindIndex(x => x.protocol == "freedom" && x.tag == "block");
            if (index != -1)
            {
                _coreConfig.outbounds[index] = new()
                {
                    tag = "block",
                    protocol = "blackhole",
                };
            }
        }
        var coreConfigObject = (JsonUtils.SerializeToNode(_coreConfig) as JsonObject)!;
        // Apply migrations to fields that have been removed or renamed in the C# model
        // do nothing for now
        return coreConfigObject;
    }
}
