namespace ServiceLib.Tests.Handler;

public class NodeValidatorTests
{
    [Test]
    [Arguments(nameof(ETransport.kcp))]
    [Arguments(nameof(ETransport.xhttp))]
    [Arguments(nameof(ETransport.xdrive))]
    public async Task Validate_SingboxWithXrayOnlyTransport_ShouldFail(string network)
    {
        var result = NodeValidator.Validate(CreateVlessNode(network), ECoreType.sing_box);

        await result.Success.Should().BeFalse();
    }

    [Test]
    [Arguments(nameof(ETransport.ws))]
    [Arguments(nameof(ETransport.xdrive))]
    public async Task Validate_SupportedTransport_ShouldPass(string network)
    {
        var coreType = network == nameof(ETransport.xdrive) ? ECoreType.Xray : ECoreType.sing_box;

        var result = NodeValidator.Validate(CreateVlessNode(network), coreType);

        await result.Success.Should().BeTrue();
    }

    /// <summary>
    /// PattN: sing-box checks a pinned certificate since 1.15; an older one, or one whose version could not be read,
    /// checks nothing with Allow Insecure, which the user is told.
    /// </summary>
    [Test]
    [Arguments(ECoreType.sing_box, null, true)]
    [Arguments(ECoreType.sing_box, "1.14.11", true)]
    [Arguments(ECoreType.sing_box, "1.15.0-beta.6", false)]
    [Arguments(ECoreType.sing_box, "1.15.0", false)]
    [Arguments(ECoreType.Xray, null, false)]
    [Arguments(ECoreType.Xray, "26.12.25", false)]
    public async Task Validate_AllowInsecureWithPinnedCert_ShouldWarnWhereThePinIsNotChecked(ECoreType coreType,
        string? version, bool warned)
    {
        var node = CreateVlessNode(nameof(ETransport.raw));
        node.StreamSecurity = Global.StreamSecurity;
        node.AllowInsecure = Global.StringTrue;
        node.CertSha = new string('a', 64);

        var result = NodeValidator.Validate(node, coreType, version == null ? null : new SemanticVersion(version));

        await result.Success.Should().BeTrue();
        await result.Warnings.Contains(ResUI.MsgInsecureConfiguration).Should().BeEqualTo(warned);
    }

    private static ProfileItem CreateVlessNode(string network)
    {
        var node = new ProfileItem
        {
            IndexId = $"vless-{network}",
            ConfigType = EConfigType.VLESS,
            Remarks = network,
            Address = "127.0.0.1",
            Port = 443,
            Password = "01234567-89ab-cdef-0123-456789abcdef",
            Network = network,
        };
        node.SetProtocolExtra(new ProtocolExtraItem { VlessEncryption = Global.None });
        return node;
    }
}
