using DotLdap.Testing;
using DotLdap.Testing.Protocol;
using LdapException = Novell.Directory.Ldap.LdapException;

namespace DotLdap.Sample.ActiveDirectory.Tests;

/// <summary>
/// The account code against the Active Directory flavour: login names, the data codes a domain controller puts in
/// its refusals, nested groups and password resets, without a domain controller.
/// </summary>
public sealed class AccountServiceTests : IDisposable
{
    private const string Domain = "DC=corp,DC=example,DC=com";

    private readonly LdapTestServer _dc = LdapTestServer.Create().AsActiveDirectory().WithBaseDn(Domain)
        .WithUser("svc-accounts", "svc-secret")
        .WithUser("alice", "alice-secret", u => u.DisplayName("Alice Liddell"))
        .WithUser("bob", "bob-secret", u => u.Disabled())
        .WithUser("carol", "carol-secret", u => u.LockedOut())
        .WithUser("dave", "dave-secret", u => u.MustChangePassword())
        .WithUser("erin", "erin-secret", u => u.PasswordExpired())
        .WithUser("frank", "frank-secret", u => u.AccountExpired())
        .WithGroup("Developers", "alice")
        .WithGroup("Engineering", "Developers")
        .WithGroup("Everyone in Oslo", "Engineering")
        .WithTls() // a self-signed certificate for 127.0.0.1, made for this server
        .Start();

    private readonly AccountService _accounts;

    public AccountServiceTests()
    {
        _accounts = new AccountService(Settings(_dc));
    }

    public void Dispose() => _dc.Dispose();

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    /// <summary>ldaps:// as in production, trusting exactly the certificate of this test server.</summary>
    private static DomainSettings Settings(LdapTestServer dc) =>
        new(dc.Host, dc.LdapsPort!.Value, Domain, "svc-accounts@corp.example.com", "svc-secret")
        {
            ValidateCertificate = (_, certificate, _, _) => certificate?.GetCertHashString() == dc.Certificate!.GetCertHashString(),
        };

    [Theory]
    [InlineData("alice@corp.example.com")]
    [InlineData(@"CORP\alice")]
    [InlineData("CN=alice,CN=Users," + Domain)]
    public async Task A_user_logs_in_by_any_of_the_names_a_domain_controller_takes(string name)
    {
        Assert.Equal(LoginResult.Success, await _accounts.LogInAsync(name, "alice-secret", Cancel));
    }

    [Theory]
    [InlineData("alice@corp.example.com", "wrong", LoginResult.WrongPassword)]
    [InlineData("nobody@corp.example.com", "whatever", LoginResult.NoSuchUser)]
    [InlineData("bob@corp.example.com", "bob-secret", LoginResult.AccountDisabled)]
    [InlineData("carol@corp.example.com", "carol-secret", LoginResult.AccountLockedOut)]
    [InlineData("dave@corp.example.com", "dave-secret", LoginResult.MustChangePassword)]
    [InlineData("erin@corp.example.com", "erin-secret", LoginResult.PasswordExpired)]
    [InlineData("frank@corp.example.com", "frank-secret", LoginResult.AccountExpired)]
    [InlineData("alice@corp.example.com", "", LoginResult.Refused)] // an empty password would be an unauthenticated bind, which succeeds
    [InlineData("bob@corp.example.com", "wrong", LoginResult.WrongPassword)] // the state of an account is told only to its password
    public async Task A_refusal_says_why_as_a_domain_controller_does(string name, string password, LoginResult expected)
    {
        Assert.Equal(expected, await _accounts.LogInAsync(name, password, Cancel));
    }

    [Fact]
    public async Task A_data_code_in_capitals_is_read_the_same()
    {
        using var _ = _dc.Intercept(c => c.Request is BindRequest { Name: "alice@corp.example.com" }
            ? new LdapResult(ResultCode.InvalidCredentials, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52E, v4563")
            : null);

        Assert.Equal(LoginResult.WrongPassword, await _accounts.LogInAsync("alice@corp.example.com", "alice-secret", Cancel));
    }

    [Fact]
    public async Task A_name_with_a_wildcard_finds_nobody_rather_than_the_one_user_it_matches()
    {
        // Unescaped, "al*" would match exactly alice and return her groups.
        await Assert.ThrowsAsync<InvalidOperationException>(() => _accounts.GroupsOfAsync("al*", Cancel));
        var search = (SearchRequest)_dc.Last<SearchRequest>()!.Request;
        Assert.Contains(@"(sAMAccountName=al\2a)", search.Filter.ToString());
    }

    [Fact]
    public async Task Names_with_the_special_characters_of_a_filter_are_found()
    {
        const string zoe = @"CN=Zoe (Ops),CN=Users," + Domain;
        _dc.Directory.Add(zoe, e => e
            .Set("objectClass", "top", "person", "organizationalPerson", "user").Set("cn", "Zoe (Ops)").Set("sAMAccountName", @"zoe(ops)\1"));
        _dc.Directory.AddGroup("Operators", zoe);

        Assert.Equal(["Operators"], await _accounts.GroupsOfAsync(@"zoe(ops)\1", Cancel));
    }

    [Fact]
    public async Task Only_people_have_groups_and_only_groups_are_listed()
    {
        _dc.Directory.Add("CN=Printer pool,CN=Users," + Domain, e => e
            .Set("objectClass", "top", "container").Set("cn", "Printer pool").Set("member", "CN=alice,CN=Users," + Domain));

        Assert.DoesNotContain("Printer pool", await _accounts.GroupsOfAsync("alice", Cancel));
        await Assert.ThrowsAsync<InvalidOperationException>(() => _accounts.GroupsOfAsync("Developers", Cancel));
    }

    [Fact]
    public async Task An_unknown_data_code_is_a_refusal_and_a_busy_server_is_an_error()
    {
        using (_dc.Intercept(c => c.Request is BindRequest ? new LdapResult(ResultCode.InvalidCredentials, "AcceptSecurityContext error, data 999, v4563") : null))
            Assert.Equal(LoginResult.Refused, await _accounts.LogInAsync("alice@corp.example.com", "alice-secret", Cancel));

        using (_dc.FailWith<BindRequest>(ResultCode.Busy))
        {
            var e = await Assert.ThrowsAsync<LdapException>(() => _accounts.LogInAsync("alice@corp.example.com", "alice-secret", Cancel));
            Assert.Equal(LdapException.Busy, e.ResultCode);
        }
    }

    [Fact]
    public async Task A_server_with_another_certificate_never_sees_the_password()
    {
        var accounts = new AccountService(Settings(_dc) with { ValidateCertificate = (_, _, _, _) => false });

        await Assert.ThrowsAnyAsync<Exception>(() => accounts.LogInAsync("alice@corp.example.com", "alice-secret", Cancel));
        Assert.DoesNotContain(_dc.Requests, r => r.Request is BindRequest);
    }

    [Fact]
    public async Task A_cancelled_call_does_not_connect()
    {
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _accounts.LogInAsync("alice@corp.example.com", "alice-secret", cancelled.Token));
        Assert.Empty(_dc.Requests);
    }

    [Fact]
    public async Task A_login_cancelled_while_the_server_answers_does_not_succeed()
    {
        using var cancel = new CancellationTokenSource();
        using var _ = CancelOn<BindRequest>(cancel);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _accounts.LogInAsync("alice@corp.example.com", "alice-secret", cancel.Token));
    }

    [Fact]
    public async Task A_reset_cancelled_during_the_search_changes_no_password()
    {
        using var cancel = new CancellationTokenSource();
        using var _ = CancelOn<SearchRequest>(cancel);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _accounts.ResetPasswordAsync("alice", "N3w-Passw0rd!", mustChange: false, cancel.Token));
        Assert.DoesNotContain(_dc.Requests, r => r.Request is ModifyRequest);
    }

    /// <summary>Cancels when a request of this type arrives; the server then answers it as usual.</summary>
    private IDisposable CancelOn<T>(CancellationTokenSource cancel) => _dc.Intercept(c =>
    {
        if (c.Request is T) cancel.Cancel();
        return null;
    });

    [Fact]
    public async Task A_server_that_does_not_answer_runs_into_the_timeout()
    {
        using var release = new ManualResetEventSlim();
        using var _ = _dc.Intercept(c =>
        {
            if (c.Request is BindRequest) release.Wait(TimeSpan.FromSeconds(20));
            return null;
        });
        var accounts = new AccountService(Settings(_dc) with { Timeout = TimeSpan.FromSeconds(2) });
        try
        {
            var e = await Assert.ThrowsAnyAsync<LdapException>(() => accounts.LogInAsync("alice@corp.example.com", "alice-secret", Cancel));
            Assert.Equal(LdapException.LdapTimeout, e.ResultCode);
        }
        finally
        {
            release.Set();
        }
    }

    [Fact]
    public async Task Two_accounts_with_one_name_count_as_no_account()
    {
        _dc.Directory.Add("CN=alice2,CN=Users," + Domain, e => e
            .Set("objectClass", "top", "person", "organizationalPerson", "user").Set("cn", "alice2").Set("sAMAccountName", "alice"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => _accounts.GroupsOfAsync("alice", Cancel));
    }

    [Fact]
    public async Task Continuation_references_in_a_search_are_skipped_as_on_a_real_domain_controller()
    {
        // A real domain controller answers a subtree search from the domain root with references to its
        // application partitions as well as the entries.
        using var dc = LdapTestServer.Create().AsActiveDirectory().WithBaseDn(Domain)
            .WithUser("svc-accounts", "svc-secret").WithUser("alice", "alice-secret")
            .WithGroup("Developers", "alice")
            .WithReferral("DC=DomainDnsZones," + Domain, "ldap://DomainDnsZones.corp.example.com/DC=DomainDnsZones," + Domain)
            .WithTls()
            .Start();

        Assert.Equal(["Developers"], await new AccountService(Settings(dc)).GroupsOfAsync("alice", Cancel));
    }

    [Fact]
    public async Task Groups_include_the_ones_a_user_is_in_through_other_groups()
    {
        Assert.Equal(["Developers", "Engineering", "Everyone in Oslo"], await _accounts.GroupsOfAsync("alice", Cancel));
    }

    [Fact]
    public async Task A_reset_password_works_at_once_and_can_be_made_to_expire()
    {
        await _accounts.ResetPasswordAsync("alice", "N3w-Passw0rd!", mustChange: false, Cancel);
        Assert.Equal(LoginResult.WrongPassword, await _accounts.LogInAsync("alice@corp.example.com", "alice-secret", Cancel));
        Assert.Equal(LoginResult.Success, await _accounts.LogInAsync("alice@corp.example.com", "N3w-Passw0rd!", Cancel));

        await _accounts.ResetPasswordAsync("alice", "Temp-Passw0rd!", mustChange: true, Cancel);
        Assert.Equal(LoginResult.MustChangePassword, await _accounts.LogInAsync("alice@corp.example.com", "Temp-Passw0rd!", Cancel));
    }

    [Fact]
    public async Task A_server_that_wants_tls_for_passwords_takes_this_reset_because_it_comes_over_ldaps()
    {
        // As a real domain controller does; code that sent the reset over plain ldap:// would fail here.
        using var strict = LdapTestServer.Create().AsActiveDirectory().WithBaseDn(Domain)
            .WithUser("svc-accounts", "svc-secret").WithUser("alice", "alice-secret")
            .WithOptions(o => o.RequireTlsForUnicodePwd = true)
            .WithTls()
            .Start();

        await new AccountService(Settings(strict)).ResetPasswordAsync("alice", "N3w-Passw0rd!", mustChange: false, Cancel);

        var reset = strict.Last<ModifyRequest>()!;
        Assert.True(reset.IsTls);
        Assert.Equal(ResultCode.Success, reset.Result!.Code);
    }
}
