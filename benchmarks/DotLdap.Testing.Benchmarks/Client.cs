using Novell.Directory.Ldap;

namespace DotLdap.Testing.Benchmarks;

/// <summary>
/// The managed Novell client: the same code on every OS, with no native LDAP library whose cost would be measured
/// along with the server's.
/// </summary>
internal static class Client
{
    public static async Task<LdapConnection> ConnectAsync(string host, int port, string dn, string password)
    {
        var connection = new LdapConnection();
        await connection.ConnectAsync(host, port);
        await connection.BindAsync(dn, password);
        return connection;
    }

    public static async Task<int> CountAsync(LdapConnection connection, string baseDn, string filter, int scope = LdapConnection.ScopeSub)
    {
        var results = await connection.SearchAsync(baseDn, scope, filter, ["cn"], false);
        var count = 0;
        while (await results.HasMoreAsync())
        {
            await results.NextAsync();
            count++;
        }
        return count;
    }
}
