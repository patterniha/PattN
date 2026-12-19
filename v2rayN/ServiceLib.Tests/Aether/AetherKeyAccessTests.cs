using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TUnit.Assertions.Enums;

namespace ServiceLib.Tests.Aether;

/// <summary>
/// PattN (Windows): the keys an Aether core run as administrator saved before 2.5.3, given back to the user. A key here
/// gets the DACL Aether 2.5.2 saved a key with but its OW entry: the key belongs to the test's user, not to
/// Administrators, and OW would let its owner in. Elsewhere there is nothing to check.
/// </summary>
public class AetherKeyAccessTests : IDisposable
{
    private const string Key = "device_id = \"device-1\"\nipv4 = \"172.16.0.2\"\nipv6 = \"2606:4700::2\"\n";

    private readonly string _folder = Directory.CreateTempSubdirectory("pattn-aether-access-").FullName;

    public void Dispose()
    {
        // The folder's permissions let its files go, read or not.
        Directory.Delete(_folder, recursive: true);
    }

    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier User()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User!;
    }

    /// <summary>
    /// A key named <paramref name="name" /> in <paramref name="dir" /> whose protected DACL allows SYSTEM and Administrators
    /// alone, and <paramref name="user" /> too when given, as Aether 2.5.3 saves a key.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static string ShutKey(string dir, string name, SecurityIdentifier? user = null)
    {
        var path = Path.Combine(dir, name);
        File.WriteAllText(path, Key);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), user })
        {
            if (sid != null)
            {
                security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
            }
        }
        new FileInfo(path).SetAccessControl(security);
        return path;
    }

    [SupportedOSPlatform("windows")]
    private static string Dacl(string path)
    {
        return new FileInfo(path).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
    }

    /// <summary>Who <paramref name="path" /> allows what, its own entries and those it follows from its folder.</summary>
    [SupportedOSPlatform("windows")]
    private static List<string> Allowed(string path)
    {
        var security = new FileInfo(path).GetAccessControl(AccessControlSections.Access);
        return security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .OfType<FileSystemAccessRule>()
            .Select(rule => $"{rule.AccessControlType} {rule.IdentityReference.Value} {rule.FileSystemRights}{(rule.IsInherited ? " inherited" : "")}")
            .Order()
            .ToList();
    }

    private static string? DeviceOf(string dir, string name)
    {
        return AetherIdentityManager.Keys(dir, [name])[0].Identity?.DeviceId;
    }

    [Test]
    public async Task AKeyThatAllowsTheUserNothingIsGivenBack()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        var user = User();
        var key = ShutKey(_folder, AetherPaths.MasqueFile);
        if (!Utils.IsAdministrator())
        {
            // As PattN not run as administrator found such a key: none it could read, nor its core.
            await DeviceOf(_folder, AetherPaths.MasqueFile).Should().BeNull();
        }

        AetherKeyAccess.GiveBack(user, [key]);

        await DeviceOf(_folder, AetherPaths.MasqueFile).Should().BeEqualTo("device-1");
        // Shut to everyone else still: the user is added to SYSTEM and Administrators, and the folder's entries stay out.
        await new FileInfo(key).GetAccessControl(AccessControlSections.Access).AreAccessRulesProtected.Should().BeTrue();
        string[] expected =
        [
            $"Allow {user.Value} FullControl",
            "Allow S-1-5-18 FullControl",
            "Allow S-1-5-32-544 FullControl",
        ];
        await Allowed(key).Should().BeEquivalentTo(expected.Order().ToList(), CollectionOrdering.Matching);
    }

    [Test]
    public async Task AKeyThatFollowsItsFolderOrAllowsTheUserStaysAsItIs()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        var user = User();
        var followsItsFolder = Path.Combine(_folder, AetherPaths.WireGuardFile);
        File.WriteAllText(followsItsFolder, Key);
        var allowsTheUser = ShutKey(_folder, AetherPaths.MasqueFile, user);
        var notThere = Path.Combine(_folder, AetherPaths.MasqueGoolFile);
        List<string> before = [Dacl(followsItsFolder), Dacl(allowsTheUser)];

        AetherKeyAccess.GiveBack(user, [followsItsFolder, allowsTheUser, notThere]);

        await new List<string> { Dacl(followsItsFolder), Dacl(allowsTheUser) }.Should().BeEquivalentTo(before, CollectionOrdering.Matching);
        await File.Exists(notThere).Should().BeFalse();
    }

    [Test]
    public async Task AFileItCannotHandleIsLeftAndTheNextIsStillGivenBack()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        var user = User();
        // A name .NET refuses (ArgumentException) stands in for what a drive without NTFS permissions answers with.
        var refused = Path.Combine(_folder, "aether\0.toml");
        var key = ShutKey(_folder, AetherPaths.MasqueFile);

        AetherKeyAccess.GiveBack(user, [refused, key]);

        await DeviceOf(_folder, AetherPaths.MasqueFile).Should().BeEqualTo("device-1");
    }

    [Test]
    public async Task RunAsAdministratorTheKeysOfBothFoldersAreGivenBackAndNothingElse()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        var workDir = Directory.CreateDirectory(Path.Combine(_folder, AetherPaths.WorkDirName)).FullName;
        var renewalDir = Directory.CreateDirectory(Path.Combine(_folder, AetherPaths.RenewalDirName)).FullName;
        List<string> keys = [];
        foreach (var name in AetherPaths.KeyFiles)
        {
            keys.Add(ShutKey(workDir, name));
            keys.Add(ShutKey(renewalDir, name));
        }
        var notAKey = ShutKey(workDir, AetherPaths.MasqueLastConnectionFile);
        var allowed = $"Allow {User().Value} FullControl";

        AetherKeyAccess.GiveBack(workDir, renewalDir);

        var givenBack = Utils.IsAdministrator();
        foreach (var key in keys)
        {
            await Allowed(key).Contains(allowed).Should().BeEqualTo(givenBack);
        }
        await Allowed(notAKey).Contains(allowed).Should().BeFalse();
    }
}
