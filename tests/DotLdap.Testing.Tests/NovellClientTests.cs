using Novell.Directory.Ldap;
using LdapConnection = Novell.Directory.Ldap.LdapConnection;
using LdapEntry = Novell.Directory.Ldap.LdapEntry;

namespace DotLdap.Testing.Tests;

/// <summary>The server driven by a fully managed client (Novell.Directory.Ldap.NETStandard), including TLS.</summary>
public class NovellClientTests : IDisposable
{
    private readonly LdapTestServer _server = LdapTestServer.Create()
        .WithUser("alice", "alice-secret", u => u.Email("alice@example.com").MemberOf("admins"))
        .WithUser("bob", "bob-secret")
        .WithTls()
        .Start();

    public void Dispose() => _server.Dispose();

    private const string AliceDn = "uid=alice,ou=users,dc=example,dc=com";

    private LdapConnectionOptions TrustingOnlyTheServerCertificate() => new LdapConnectionOptions()
        .ConfigureRemoteCertificateValidationCallback((_, certificate, _, _) =>
            certificate is not null && certificate.GetCertHashString() == _server.Certificate!.GetCertHashString());

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    private static async Task<List<LdapEntry>> SearchAllAsync(LdapConnection connection, string filter, params string[] attributes)
    {
        var results = await connection.SearchAsync("dc=example,dc=com", LdapConnection.ScopeSub, filter, attributes, false, Cancel);
        var entries = new List<LdapEntry>();
        await foreach (var entry in results.WithCancellation(Cancel)) entries.Add(entry);
        return entries;
    }

    [Fact]
    public async Task Plain_bind_and_search()
    {
        using var connection = new LdapConnection();
        await connection.ConnectAsync(_server.Host, _server.Port, Cancel);
        await connection.BindAsync(AliceDn, "alice-secret", Cancel);
        Assert.True(connection.Bound);

        var entries = await SearchAllAsync(connection, "(|(uid=alice)(uid=bob))", "uid", "mail", "memberOf");
        Assert.Equal(2, entries.Count);
        var alice = entries.Single(e => e.Dn == AliceDn);
        Assert.Equal("alice@example.com", alice.Get("mail").StringValue);
        Assert.Equal("cn=admins,ou=groups,dc=example,dc=com", alice.Get("memberOf").StringValue);
    }

    [Fact]
    public async Task Wrong_password_is_rejected()
    {
        using var connection = new LdapConnection();
        await connection.ConnectAsync(_server.Host, _server.Port, Cancel);
        var e = await Assert.ThrowsAsync<LdapException>(() => connection.BindAsync(AliceDn, "nope", Cancel));
        Assert.Equal(LdapException.InvalidCredentials, e.ResultCode);
    }

    [Theory]
    [InlineData("alice@corp.example.com", "wrong", "data 52e")]
    [InlineData("ghost@corp.example.com", "wrong", "data 525")]
    [InlineData("bob@corp.example.com", "bob-secret", "data 533")]
    [InlineData("bob@corp.example.com", "wrong", "data 52e")] // account state is revealed only to the right password
    [InlineData("locked@corp.example.com", "locked-secret", "data 775")]
    [InlineData("locked@corp.example.com", "wrong", "data 775")] // ...except a lockout
    [InlineData("expired@corp.example.com", "expired-secret", "data 701")]
    [InlineData("stale@corp.example.com", "stale-secret", "data 532")]
    [InlineData("newbie@corp.example.com", "newbie-secret", "data 773")]
    [InlineData("both@corp.example.com", "both-secret", "data 533")] // disabled wins, in whichever order the flags were set
    [InlineData("both2@corp.example.com", "both-secret", "data 533")]
    public async Task Active_directory_bind_failures_carry_the_sub_code(string name, string password, string expected)
    {
        using var server = LdapTestServer.Create()
            .AsActiveDirectory()
            .WithBaseDn("DC=corp,DC=example,DC=com")
            .WithUser("alice", "alice-secret")
            .WithUser("bob", "bob-secret", u => u.Disabled())
            .WithUser("locked", "locked-secret", u => u.LockedOut())
            .WithUser("expired", "expired-secret", u => u.AccountExpired())
            .WithUser("stale", "stale-secret", u => u.PasswordExpired())
            .WithUser("newbie", "newbie-secret", u => u.MustChangePassword())
            .WithUser("both", "both-secret", u => u.Disabled().PasswordExpired())
            .WithUser("both2", "both-secret", u => u.PasswordExpired().Disabled())
            .Start();
        using var connection = new LdapConnection();
        await connection.ConnectAsync(server.Host, server.Port, Cancel);
        var e = await Assert.ThrowsAsync<LdapException>(() => connection.BindAsync(name, password, Cancel));
        Assert.Equal(LdapException.InvalidCredentials, e.ResultCode);
        Assert.Contains(expected, e.LdapErrorMessage);
    }

    [Fact]
    public async Task Add_modify_rename_delete()
    {
        using var connection = new LdapConnection();
        await connection.ConnectAsync(_server.Host, _server.Port, Cancel);
        await connection.BindAsync(AliceDn, "alice-secret", Cancel);

        const string carol = "uid=carol,ou=users,dc=example,dc=com";
        await connection.AddAsync(new LdapEntry(carol, new LdapAttributeSet
        {
            new LdapAttribute("objectClass", new[] { "top", "person", "inetOrgPerson" }),
            new LdapAttribute("cn", "Carol"),
            new LdapAttribute("sn", "Example"),
        }), Cancel);
        await connection.ModifyAsync(carol, new LdapModification(LdapModification.Add, new LdapAttribute("mail", "carol@example.com")), Cancel);
        await connection.ModifyAsync(carol, new LdapModification(LdapModification.Replace, new LdapAttribute("sn", "Renamed")), Cancel);
        Assert.Equal("carol@example.com", Assert.Single(await SearchAllAsync(connection, "(sn=Renamed)", "mail")).Get("mail").StringValue);

        await connection.RenameAsync(carol, "uid=caroline", true, Cancel);
        Assert.Single(await SearchAllAsync(connection, "(uid=caroline)"));
        Assert.Empty(await SearchAllAsync(connection, "(uid=carol)"));

        await connection.DeleteAsync("uid=caroline,ou=users,dc=example,dc=com", Cancel);
        Assert.Empty(await SearchAllAsync(connection, "(uid=caroline)"));

        var e = await Assert.ThrowsAsync<LdapException>(() => connection.DeleteAsync("ou=users,dc=example,dc=com", Cancel));
        Assert.Equal(LdapException.NotAllowedOnNonleaf, e.ResultCode);
    }

    [Fact]
    public async Task Ldaps()
    {
        using var connection = new LdapConnection(TrustingOnlyTheServerCertificate().UseSsl());
        await connection.ConnectAsync(_server.Host, _server.LdapsPort!.Value, Cancel);
        await connection.BindAsync(AliceDn, "alice-secret", Cancel);
        Assert.Single(await SearchAllAsync(connection, "(uid=bob)"));
        Assert.Contains(_server.Requests, r => r.IsTls && r.Request is Protocol.SearchRequest);
    }

    [Fact]
    public async Task StartTls()
    {
        using var connection = new LdapConnection(TrustingOnlyTheServerCertificate());
        await connection.ConnectAsync(_server.Host, _server.Port, Cancel);
        await connection.StartTlsAsync(Cancel);
        await connection.BindAsync(AliceDn, "alice-secret", Cancel);
        Assert.Single(await SearchAllAsync(connection, "(uid=bob)"));
        var bind = _server.Requests.Single(r => r.Request is Protocol.BindRequest);
        Assert.True(bind.IsTls);
    }
}
