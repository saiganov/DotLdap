using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;

namespace DotLdap.Testing.Tests;

/// <summary>Attributes hidden by bind DN: the same entries, without what the client may not see.</summary>
public class AttributeVisibilityTests
{
    private const string Users = "ou=users,dc=example,dc=com";
    private const string AdminDn = "uid=admin," + Users;
    private const string AliceDn = "uid=alice," + Users;
    private const string ServiceDn = "cn=svc,dc=example,dc=com";

    private static LdapTestServerBuilder Configured() => LdapTestServer.Create()
        .WithEntryUuids()
        .WithHiddenAttributes(ServiceDn, "entryUUID")
        .WithUser("admin", "admin-secret")
        .WithUser("alice", "alice-secret", u => u.Email("alice@example.com").MemberOf("staff"))
        .WithEntry(ServiceDn, e => e.Set("objectClass", "applicationProcess", "simpleSecurityObject").Set("cn", "svc").Set("userPassword", "svc-secret"));

    private static LdapConnection Connect(LdapTestServer server, string? user = null, string? password = null)
    {
        var connection = new LdapConnection(new LdapDirectoryIdentifier(server.Host, server.Port))
        {
            AuthType = user is null ? AuthType.Anonymous : AuthType.Basic,
            Credential = user is null ? null : new NetworkCredential(user, password),
        };
        connection.SessionOptions.ProtocolVersion = 3;
        connection.Bind();
        return connection;
    }

    private static LdapConnection Admin(LdapTestServer server) => Connect(server, AdminDn, "admin-secret");
    private static LdapConnection Service(LdapTestServer server) => Connect(server, ServiceDn, "svc-secret");

    private static SearchResultEntry Alice(LdapConnection connection, params string[] attributes) =>
        ((SearchResponse)connection.SendRequest(new SearchRequest(Users, "(uid=alice)", SearchScope.Subtree, attributes))).Entries[0];

    private static bool Sees(LdapConnection connection, string attribute = "entryUUID") => Alice(connection, attribute).Attributes.Contains(attribute);

    private static string[] Find(LdapConnection connection, string filter) =>
        ((SearchResponse)connection.SendRequest(new SearchRequest(Users, filter, SearchScope.OneLevel, "1.1")))
        .Entries.Cast<SearchResultEntry>().Select(e => e.DistinguishedName).ToArray();

    [Theory]
    [InlineData("entryUUID", "mail")]
    [InlineData("ENTRYuuid", "mail")]
    [InlineData("entryUUID;x-any", "mail")]
    [InlineData("+", "mail")]
    [InlineData("+", "*")]
    [InlineData("entryUUID", "+", "*")]
    public void A_restricted_account_gets_the_same_entry_without_the_attribute(params string[] attributes)
    {
        using var server = Configured().Start();
        using var admin = Admin(server);
        using var service = Service(server);

        var full = Alice(admin, attributes);
        var restricted = Alice(service, attributes);

        static IEnumerable<string> Names(SearchResultEntry e) => e.Attributes.AttributeNames.Cast<string>().Select(n => n.Split(';')[0].ToLowerInvariant()).Order();
        Assert.Equal(AliceDn, full.DistinguishedName);
        Assert.Equal(full.DistinguishedName, restricted.DistinguishedName);
        Assert.Contains("entryuuid", Names(full));
        Assert.Equal(Names(full).Where(n => n != "entryuuid"), Names(restricted));
        Assert.Equal("alice@example.com", restricted.Attributes["mail"][0]);
    }

    [Fact]
    public void The_order_of_the_other_attributes_does_not_tell_whether_the_hidden_one_is_there()
    {
        using var server = LdapTestServer.Create()
            .WithUser("svc", "svc-secret")
            .WithUser("with", "x", u => u.Email("with@example.com").Attribute("title", "t"))
            .WithUser("without", "x", u => u.Attribute("title", "t"))
            .WithHiddenAttributes("svc", "mail").Start();
        var hidden = server.Directory.HiddenFrom(server.Directory.UserDn("svc"));

        // Read here and not through a client library, which keeps attributes in an order of its own.
        string[] Names(string user) => server.Directory.Search(server.Directory.UserDn(user), Protocol.SearchScope.BaseObject,
            new Protocol.LdapFilter.Present("objectClass"), ["*", "+"], hidden)[0].Attributes.Select(a => a.Name).ToArray();
        Assert.DoesNotContain("mail", Names("with"));
        Assert.Equal(Names("without"), Names("with"));
    }

    [Fact]
    public void A_plain_search_shows_the_attribute_to_nobody()
    {
        using var server = Configured().Start();
        using var admin = Admin(server);
        using var service = Service(server);
        foreach (var connection in new[] { admin, service })
        {
            Assert.False(Alice(connection).Attributes.Contains("entryUUID"));
            Assert.False(Alice(connection, "*").Attributes.Contains("entryUUID"));
        }
    }

    [Fact]
    public async Task Novell_sees_the_same()
    {
        using var server = Configured().Start();
        async Task<Novell.Directory.Ldap.LdapEntry> ReadAsync(string dn, string password)
        {
            using var connection = new Novell.Directory.Ldap.LdapConnection();
            await connection.ConnectAsync(server.Host, server.Port, TestContext.Current.CancellationToken);
            await connection.BindAsync(dn, password, TestContext.Current.CancellationToken);
            return await connection.ReadAsync(AliceDn, ["entryUUID", "mail"], TestContext.Current.CancellationToken);
        }

        var asAdmin = await ReadAsync(AdminDn, "admin-secret");
        var asService = await ReadAsync(ServiceDn, "svc-secret");
        Assert.True(Guid.TryParseExact(asAdmin.Get("entryUUID").StringValue, "D", out _));
        Assert.Equal(asAdmin.Dn, asService.Dn);
        Assert.Equal(["mail"], asService.GetAttributeSet().Keys);
    }

    [Fact]
    public void The_rule_does_not_care_how_names_are_written()
    {
        using var server = LdapTestServer.Create()
            .WithHiddenAttributes("CN=Svc, DC=Example, DC=com", "MAIL;x-any", "memberof")
            .WithUser("alice", "x", u => u.Attribute("Mail", "alice@example.com").MemberOf("staff"))
            .WithEntry(ServiceDn, e => e.Set("objectClass", "person").Set("userPassword", "svc-secret"))
            .Start();
        using var service = Service(server);
        var alice = Alice(service, "*", "mail", "memberOf");
        Assert.False(alice.Attributes.Contains("mail"));
        Assert.False(alice.Attributes.Contains("memberOf")); // computed attributes too
        Assert.True(alice.Attributes.Contains("uid"));
    }

    [Fact]
    public void A_filter_on_a_hidden_attribute_tells_nothing()
    {
        using var server = Configured().WithUser("bob", "x", u => u.Attribute("entryUUID", "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b")).Start();
        using var admin = Admin(server);
        using var service = Service(server);
        const string bob = "uid=bob," + Users, value = "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b";

        foreach (var filter in new[]
                 {
                     $"(entryUUID={value})", $"(entryUUID;x-any={value})", "(entryuuid=*)", "(entryUUID=1b4e*)", $"(entryUUID>={value})", $"(entryUUID<={value})", $"(entryUUID~={value})",
                     $"(entryUUID:caseExactMatch:={value})".Replace("caseExactMatch", "2.5.13.5"),
                     $"(&(uid=bob)(entryUUID={value}))", $"(!(!(entryUUID={value})))",
                     $"(:2.5.13.2:={value})",
                 })
        {
            Assert.Contains(bob, Find(admin, filter));
            Assert.Empty(Find(service, filter));
        }

        // "not" does not turn it around, and what the rest of the filter decides stays decided
        Assert.Contains(AliceDn, Find(admin, $"(!(entryUUID={value}))"));
        Assert.Empty(Find(service, $"(!(entryUUID={value}))"));
        Assert.Empty(Find(service, $"(!(&(uid=*)(entryUUID={value})))"));
        Assert.Empty(Find(service, "(!(|(uid=nobody)(entryUUID=*)))"));
        Assert.Equal([bob], Find(service, "(|(uid=bob)(entryUUID=*))"));
        Assert.Equal([bob], Find(service, "(|(entryUUID=*)(uid=bob))"));
        Assert.Equal([bob], Find(service, "(&(uid=bob)(!(&(entryUUID=*)(uid=alice))))"));
    }

    [Fact]
    public void Compare_is_refused()
    {
        using var server = Configured().Start();
        using var admin = Admin(server);
        using var service = Service(server);
        var uuid = server.Directory.Find(AliceDn)!.GetString("entryUUID")!;

        Assert.Equal(ResultCode.CompareTrue, admin.SendRequest(new CompareRequest(AliceDn, "entryUUID", uuid)).ResultCode);
        foreach (var asserted in new[] { uuid, "something else" })
        {
            Assert.Equal(ResultCode.InsufficientAccessRights, Assert.Throws<DirectoryOperationException>(
                () => service.SendRequest(new CompareRequest(AliceDn, "entryUUID;x-any", asserted))).Response.ResultCode);
            var error = Assert.Throws<DirectoryOperationException>(() => service.SendRequest(new CompareRequest(AliceDn, "ENTRYUUID", asserted)));
            Assert.Equal(ResultCode.InsufficientAccessRights, error.Response.ResultCode);
        }
        Assert.Equal(ResultCode.CompareTrue, service.SendRequest(new CompareRequest(AliceDn, "mail", "alice@example.com")).ResultCode);
    }

    [Fact]
    public void The_order_of_a_sorted_search_tells_nothing()
    {
        using var server = LdapTestServer.Create()
            .WithHiddenAttributes("svc", "employeeNumber")
            .WithUser("svc", "svc-secret", u => u.Attribute("employeeNumber", "9"))
            .WithUser("admin", "admin-secret", u => u.Attribute("employeeNumber", "8"))
            .WithUser("alice", "x", u => u.Attribute("employeeNumber", "1"))
            .Start();
        string[] Sorted(LdapConnection connection)
        {
            var request = new SearchRequest(Users, "(uid=*)", SearchScope.OneLevel, "uid");
            request.Controls.Add(new SortRequestControl("employeeNumber", false));
            return ((SearchResponse)connection.SendRequest(request)).Entries.Cast<SearchResultEntry>().Select(e => (string)e.Attributes["uid"][0]).ToArray();
        }
        using var admin = Admin(server);
        using var service = Connect(server, "uid=svc," + Users, "svc-secret");
        Assert.Equal(["alice", "admin", "svc"], Sorted(admin));
        Assert.Equal(["svc", "admin", "alice"], Sorted(service)); // as they were added
    }

    [Fact]
    public async Task Connections_with_different_rights_do_not_affect_each_other()
    {
        using var server = Configured().Start();
        var token = TestContext.Current.CancellationToken;
        await Task.WhenAll(Enumerable.Range(0, 8).Select(i => Task.Run(() =>
        {
            var isAdmin = i % 2 == 0;
            using var connection = isAdmin ? Admin(server) : Service(server);
            for (var n = 0; n < 100; n++) Assert.Equal(isAdmin, Sees(connection));
        }, token)));
        Assert.Empty(server.InternalErrors);
    }

    [Fact]
    public void A_new_bind_changes_what_the_connection_sees()
    {
        using var server = Configured().Start();
        using var connection = Admin(server);
        Assert.True(Sees(connection));
        connection.Bind(new NetworkCredential(ServiceDn, "svc-secret"));
        Assert.False(Sees(connection));
        connection.Bind(new NetworkCredential(AdminDn, "admin-secret"));
        Assert.True(Sees(connection));
    }

    [Fact]
    public void A_failed_bind_leaves_an_anonymous_connection()
    {
        using var server = Configured().AllowAnonymousSearch().WithAttributesHiddenFromAnonymous("mail").Start();
        using var connection = Service(server);
        Assert.False(Sees(connection));
        Assert.True(Sees(connection, "mail"));
        Assert.Throws<LdapException>(() => connection.Bind(new NetworkCredential(ServiceDn, "wrong")));
        connection.AutoBind = false;
        Assert.True(Sees(connection));
        Assert.False(Sees(connection, "mail"));
    }

    [Fact]
    public void Anonymous_clients_have_a_rule_of_their_own()
    {
        using var open = Configured().AllowAnonymousSearch().Start();
        using (var anonymous = Connect(open)) Assert.True(Sees(anonymous)); // no rule, nothing hidden

        using var server = Configured().AllowAnonymousSearch().WithAttributesHiddenFromAnonymous("entryUUID", "mail").Start();
        using (var anonymous = Connect(server))
        {
            var alice = Alice(anonymous, "*", "+");
            Assert.Equal(AliceDn, alice.DistinguishedName);
            Assert.False(alice.Attributes.Contains("entryUUID"));
            Assert.False(alice.Attributes.Contains("mail"));
            Assert.True(alice.Attributes.Contains("uid"));
        }
        using (var service = Service(server)) Assert.True(Sees(service, "mail")); // the rules do not add up
        using (var admin = Admin(server)) Assert.True(Sees(admin));

        // the rule does not open the directory
        using var closed = Configured().WithAttributesHiddenFromAnonymous("entryUUID").Start();
        using var refused = Connect(closed);
        var error = Assert.Throws<DirectoryOperationException>(() => Alice(refused));
        Assert.Equal(ResultCode.InsufficientAccessRights, error.Response.ResultCode);
    }

    [Fact]
    public void Two_servers_keep_their_own_settings()
    {
        var builder = Configured();
        using var first = builder.Start();
        using var second = builder.Start();
        using var plain = LdapTestServer.Create().WithUser("admin", "admin-secret").WithUser("alice", "x")
            .WithEntry(ServiceDn, e => e.Set("objectClass", "person").Set("userPassword", "svc-secret")).Start();
        second.Directory.SetHiddenAttributes(ServiceDn, "mail");

        using var onFirst = Service(first);
        using var onSecond = Service(second);
        using var onPlain = Admin(plain);
        Assert.False(Sees(onFirst));
        Assert.True(Sees(onFirst, "mail"));
        Assert.True(Sees(onSecond));
        Assert.False(Sees(onSecond, "mail"));
        Assert.False(Sees(onPlain)); // generates none
        plain.Directory.Update(AliceDn, e => e.Set("entryUUID", "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b"));
        using var serviceOnPlain = Service(plain);
        Assert.True(Sees(serviceOnPlain)); // hides none
        Assert.NotEqual(first.Directory.Find(AliceDn)!.GetString("entryUUID"), second.Directory.Find(AliceDn)!.GetString("entryUUID"));
    }

    [Fact]
    public void The_rule_can_change_while_a_connection_is_open()
    {
        using var server = Configured().Start();
        using var service = Service(server);
        Assert.False(Sees(service));

        server.Directory.SetHiddenAttributes(ServiceDn, "mail"); // replaces, does not add
        Assert.True(Sees(service));
        Assert.False(Sees(service, "mail"));

        server.Directory.SetHiddenAttributes(ServiceDn);
        Assert.True(Sees(service));
        Assert.True(Sees(service, "mail"));
    }

    [Fact]
    public void The_rule_stays_with_the_dn()
    {
        using var server = Configured().WithHiddenAttributes("alice", "mail").Start();
        using var admin = Admin(server);
        admin.SendRequest(new ModifyDNRequest(AliceDn, Users, "uid=alicia") { DeleteOldRdn = true });
        bool SeesMail(string dn, string password)
        {
            using var connection = Connect(server, dn, password);
            return ((SearchResponse)connection.SendRequest(new SearchRequest("uid=alicia," + Users, "(uid=*)", SearchScope.Base, "mail")))
                .Entries[0].Attributes.Contains("mail");
        }
        Assert.True(SeesMail("uid=alicia," + Users, "alice-secret"));
        server.Directory.AddUser("alice", "other");
        Assert.False(SeesMail(AliceDn, "other"));
    }

    [Fact]
    public async Task Sasl_plain_and_active_directory_names_lead_to_the_dn_of_the_rule()
    {
        using var server = Configured().WithHiddenAttributes("alice", "entryUUID").Start();
        using var novell = new Novell.Directory.Ldap.LdapConnection();
        await novell.ConnectAsync(server.Host, server.Port, TestContext.Current.CancellationToken);
        await novell.BindAsync(new Novell.Directory.Ldap.Sasl.SaslPlainRequest("alice", "alice-secret"), TestContext.Current.CancellationToken);
        Assert.Equal(["mail"], (await novell.ReadAsync(AliceDn, ["entryUUID", "mail"], TestContext.Current.CancellationToken)).GetAttributeSet().Keys);

        using var ad = LdapTestServer.Create().AsActiveDirectory().WithBaseDn("DC=corp,DC=example,DC=com")
            .WithHiddenAttributes("svc", "objectGUID", "tokenGroups")
            .WithUser("svc", "svc-secret").WithUser("admin", "admin-secret").Start();
        SearchResultEntry Svc(string login, string password)
        {
            using var connection = Connect(ad, login, password);
            return ((SearchResponse)connection.SendRequest(new SearchRequest("CN=svc,CN=Users,DC=corp,DC=example,DC=com", "(objectClass=*)",
                SearchScope.Base, "*", "tokenGroups"))).Entries[0];
        }
        foreach (var seen in new[] { "svc@corp.example.com", "CORP\\svc" }.Select(login => Svc(login, "svc-secret").Attributes))
        {
            Assert.False(seen.Contains("objectGUID"));
            Assert.False(seen.Contains("tokenGroups"));
            Assert.True(seen.Contains("objectSid"));
        }
        Assert.True(Svc("CORP\\admin", "admin-secret").Attributes.Contains("objectGUID"));
        Assert.True(Svc("CORP\\admin", "admin-secret").Attributes.Contains("tokenGroups"));
    }

    [Fact]
    public void Writing_and_the_directory_itself_are_not_affected()
    {
        using var server = Configured().WithHiddenAttributes(ServiceDn, "mail").Start();
        using var service = Service(server);
        service.SendRequest(new ModifyRequest(AliceDn, DirectoryAttributeOperation.Replace, "mail", "new@example.com"));
        Assert.Equal("new@example.com", server.Directory.Find(AliceDn)!.GetString("mail"));
        Assert.Single(server.Directory.Search(Users, Protocol.SearchScope.WholeSubtree, "(mail=new@example.com)"));
    }

    [Fact]
    public void A_stored_attribute_with_an_option_is_hidden_too()
    {
        using var server = Configured().WithHiddenAttributes(ServiceDn, "description").Start();
        server.Directory.Update(AliceDn, e => e.Set("description;lang-en", "secret"));
        using var admin = Admin(server);
        using var service = Service(server);
        Assert.Contains("description;lang-en", Alice(admin, "*").Attributes.AttributeNames.Cast<string>());
        Assert.DoesNotContain("description;lang-en", Alice(service, "*").Attributes.AttributeNames.Cast<string>());
    }

    [Fact]
    public void Paging_ranges_and_types_only_do_not_get_around_the_rule()
    {
        using var server = Configured().WithMaxValuesPerAttribute(1).WithHiddenAttributes(ServiceDn, "member", "entryUUID")
            .WithGroup("team", "admin", "alice").Start();
        using var admin = Admin(server);
        using var service = Service(server);
        string[] Names(LdapConnection connection)
        {
            var request = new SearchRequest("ou=groups,dc=example,dc=com", "(cn=team)", SearchScope.OneLevel, "cn", "member;range=0-0", "entryUUID") { TypesOnly = true };
            request.Controls.Add(new PageResultRequestControl(5));
            return ((SearchResponse)connection.SendRequest(request)).Entries[0].Attributes.AttributeNames.Cast<string>().Order(StringComparer.Ordinal).ToArray();
        }
        Assert.Equal(["cn", "entryuuid", "member;range=0-0"], Names(admin));
        Assert.Equal(["cn"], Names(service));
    }

    [Fact]
    public void Active_directory_finds_nothing_by_a_hidden_id()
    {
        using var ad = LdapTestServer.Create().AsActiveDirectory().WithHiddenAttributes("svc", "objectGUID", "objectSid")
            .WithUser("svc", "svc-secret").WithUser("admin", "admin-secret").Start();
        var svc = ad.Directory.Find(ad.Directory.UserDn("svc"))!;
        var guid = $"<GUID={new Guid(svc.GetValues("objectGUID")[0])}>";
        int Found(string user)
        {
            using var connection = Connect(ad, ad.Directory.UserDn(user).ToString(), user + "-secret");
            return ((SearchResponse)connection.SendRequest(new SearchRequest(guid, "(objectClass=*)", SearchScope.Base, "cn"))).Entries.Count;
        }
        Assert.Equal(1, Found("admin"));
        Assert.Equal(ResultCode.NoSuchObject, Assert.Throws<DirectoryOperationException>(() => Found("svc")).Response.ResultCode);
    }

    [Theory]
    [InlineData("svc@example.com")]
    [InlineData("EXAMPLE\\svc")]
    public void A_logon_name_that_would_hide_nothing_is_an_error(string name)
    {
        var error = Assert.Throws<ArgumentException>(() => LdapTestServer.Create().AsActiveDirectory().WithHiddenAttributes(name, "mail").Start());
        Assert.Contains(name, error.Message);
        LdapTestServer.Create().WithHiddenAttributes("svc@example.com", "mail").Start().Dispose(); // a uid may look like this
    }

    [Fact]
    public void An_empty_dn_is_not_taken_for_anonymous() =>
        Assert.Throws<ArgumentException>(() => new InMemoryDirectory().SetHiddenAttributes("", "mail"));

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("*")]
    [InlineData("+")]
    [InlineData("entryUUID, mail")]
    [InlineData(null)]
    public void What_is_no_attribute_name_is_an_error(string? name)
    {
        var directory = new InMemoryDirectory();
        Assert.Throws<ArgumentException>(() => directory.SetHiddenAttributes(ServiceDn, "mail", name!));
    }
}
