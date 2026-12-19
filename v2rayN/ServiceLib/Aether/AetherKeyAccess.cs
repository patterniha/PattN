using System.Security.AccessControl;
using System.Security.Principal;

namespace ServiceLib.Aether;

/// <summary>
/// The WARP keys an Aether core run as administrator saved before 2.5.3 (Windows). Aether 2.5.0 to 2.5.2 saved each key
/// with a protected DACL for the file's owner, SYSTEM and Administrators alone, and what a process run as administrator
/// saves belongs to Administrators, which the same user holds only for deny when PattN is not run as administrator:
/// PattN could then neither read such a key nor start a core on it ("Access is denied. (os error 5)") until it got new
/// keys. Aether 2.5.3 names the user in that DACL as well.
/// </summary>
public static class AetherKeyAccess
{
    /// <summary>
    /// Run as administrator on Windows, gives the user back each key file in <paramref name="dirs" /> whose protected
    /// DACL allows them nothing (<see cref="GiveBack(SecurityIdentifier, IEnumerable{string})" />); does nothing else.
    /// </summary>
    public static void GiveBack(params string[] dirs)
    {
        if (!OperatingSystem.IsWindows() || !Utils.IsAdministrator())
        {
            return;
        }
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User is { } user)
        {
            GiveBack(user, dirs.SelectMany(dir => AetherPaths.KeyFiles.Select(name => Path.Combine(dir, name))));
        }
    }

    /// <summary>
    /// Allows <paramref name="user" /> full control of each of <paramref name="files" /> whose DACL is protected and
    /// allows them nothing; a file that is not there, follows its folder or allows them already stays as it is, and so
    /// does one whose permissions cannot be read or changed, which is logged.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static void GiveBack(SecurityIdentifier user, IEnumerable<string> files)
    {
        foreach (var path in files)
        {
            try
            {
                var file = new FileInfo(path);
                if (!file.Exists)
                {
                    continue;
                }
                var security = file.GetAccessControl(AccessControlSections.Access);
                if (!security.AreAccessRulesProtected || Allows(security, user))
                {
                    continue;
                }
                security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
                file.SetAccessControl(security);
            }
            // A drive without NTFS permissions (FAT32, exFAT, some network shares) is answered with other exceptions than
            // IOException and UnauthorizedAccessException; none may stop the key read or the core start that called this.
            catch (Exception ex)
            {
                Logging.SaveLog($"AetherKeyAccess: could not give the user back {path}", ex);
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool Allows(FileSecurity security, SecurityIdentifier user)
    {
        return security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
            .OfType<FileSystemAccessRule>()
            .Any(rule => rule.AccessControlType == AccessControlType.Allow && user.Equals(rule.IdentityReference));
    }
}
