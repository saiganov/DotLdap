using System.DirectoryServices.Protocols;
using System.Net;

namespace DotLdap.Testing.Tests;

/// <summary>WithEntryUuids: every entry gets an entryUUID that outlives changes and renames, but not the entry.</summary>
public class EntryUuidTests
{
    private const string Users = "ou=users,dc=example,dc=com";
    private const string Groups = "ou=groups,dc=example,dc=com";
    private const string AdminDn = "uid=admin," + Users;
    private const string AliceDn = "uid=alice," + Users;
    private const string Given = "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b";

    private static LdapTestServerBuilder Generating() => LdapTestServer.Create()
        .WithEntryUuids()
        .WithUser("admin", "admin-secret")
        .WithUser("alice", "alice-secret", u => u.MemberOf("staff"));

    private static LdapConnection Admin(LdapTestServer server, string dn = AdminDn)
    {
        var connection = new LdapConnection(new LdapDirectoryIdentifier(server.Host, server.Port))
        {
            AuthType = AuthType.Basic,
            Credential = new NetworkCredential(dn, "admin-secret"),
        };
        connection.SessionOptions.ProtocolVersion = 3;
        connection.Bind();
        return connection;
    }

    private static string? Uuid(LdapConnection connection, string dn)
    {
        var response = (SearchResponse)connection.SendRequest(new SearchRequest(dn, "(objectClass=*)", SearchScope.Base, "entryUUID"));
        var attribute = response.Entries[0].Attributes["entryUUID"];
        return attribute is null ? null : (string)Assert.Single(attribute.GetValues(typeof(string)));
    }

    private static AddRequest Person(string dn, params DirectoryAttribute[] more)
    {
        var request = new AddRequest(dn, new DirectoryAttribute("objectClass", "top", "person", "inetOrgPerson"),
            new DirectoryAttribute("cn", "someone"), new DirectoryAttribute("sn", "someone"));
        foreach (var attribute in more) request.Attributes.Add(attribute);
        return request;
    }

    private static ResultCode Fails(LdapConnection connection, DirectoryRequest request) =>
        Assert.Throws<DirectoryOperationException>(() => connection.SendRequest(request)).Response.ResultCode;

    [Fact]
    public void Turned_on_later_it_takes_the_uuid_an_entry_is_named_by()
    {
        using var server = LdapTestServer.Create().WithUser("admin", "admin-secret")
            .WithEntry($"entryUUID={Given},{Users}", e => e.Set("objectClass", "person")).Start();
        server.Directory.GenerateEntryUuids = true;
        using var admin = Admin(server);
        Assert.Equal(Given, Uuid(admin, $"entryUUID={Given},{Users}"));

        admin.SendRequest(new ModifyDNRequest($"entryUUID={Given},{Users}", "dc=example,dc=com", $"entryUUID={Given}"));
        Assert.Equal(Given, Uuid(admin, $"entryUUID={Given},dc=example,dc=com"));
    }

    [Fact]
    public void Test_data_whose_name_and_attribute_disagree_is_refused()
    {
        const string other = "3d813cbb-47fb-42ba-91df-831e1593ac29";
        using var server = Generating().Start();
        var before = server.Directory.Count;

        Assert.Throws<ArgumentException>(() => server.Directory.Add($"entryUUID={Given},{Users}", e => e.Set("entryUUID", other)));
        Assert.Throws<ArgumentException>(() => server.Directory.Add($"entryUUID={Given}+entryUUID={other},{Users}", _ => { }));
        Assert.Throws<ArgumentException>(() => server.Directory.Add($"cn=x,entryUUID={Given}+entryUUID={other},{Users}", _ => { }));
        Assert.Equal(before, server.Directory.Count);

        server.Directory.Add($"entryUUID={Given},{Users}", e => e.Set("entryUUID", Given.ToUpperInvariant())); // the same one in other letters
        Assert.Equal(before + 1, server.Directory.Count);
    }

    [Fact]
    public void Every_entry_gets_its_own_uuid_wherever_it_comes_from()
    {
        using var server = LdapTestServer.Create()
            .WithUser("admin", "admin-secret")
            .WithGroup("staff", "admin")
            .WithEntry("cn=printer,ou=devices,dc=example,dc=com", e => e.Set("objectClass", "device").Set("cn", "printer"))
            .WithLdif("dn: uid=ldif,ou=users,dc=example,dc=com\nobjectClass: inetOrgPerson\nuid: ldif\ncn: ldif\nsn: ldif\n")
            .WithJson("""{ "users": [ { "name": "json", "password": "x", "groups": ["json-group"] } ] }""")
            .WithEntryUuids() // the place in the chain does not matter
            .Start();
        using var admin = Admin(server);
        admin.SendRequest(Person("uid=wire," + Users));
        admin.SendRequest(new AddRequest("cn=wire-group," + Groups,
            new DirectoryAttribute("objectClass", "top", "groupOfNames"), new DirectoryAttribute("cn", "wire-group"), new DirectoryAttribute("member", AdminDn)));
        server.Directory.AddUser("later", "x");

        var all = ((SearchResponse)admin.SendRequest(new SearchRequest("dc=example,dc=com", "(objectClass=*)", SearchScope.Subtree, "entryUUID")))
            .Entries.Cast<SearchResultEntry>().ToDictionary(e => e.DistinguishedName, e => (string)e.Attributes["entryUUID"][0]);

        Assert.Equal(server.Directory.Count, all.Count);
        Assert.Contains("ou=devices,dc=example,dc=com", all.Keys); // the parents the directory creates by itself as well
        Assert.All(all.Values, v => Assert.Equal(v, Guid.ParseExact(v, "D").ToString("D")));
        Assert.Equal(all.Count, all.Values.Distinct().Count());
        Assert.All(all, e => Assert.Equal(e.Value, Uuid(admin, e.Key))); // the same when read again
    }

    [Fact]
    public void A_uuid_the_entry_brings_is_kept()
    {
        const string fromLdif = "2C5EA4C0-4067-11E9-8BAD-9B1DEB4D3B7D"; // upper case stays upper case
        const string fromClient = "3d813cbb-47fb-42ba-91df-831e1593ac29";
        using var server = Generating()
            .WithUser("bob", "x", u => u.Attribute("entryUUID", Given))
            .WithLdif($"dn: uid=carol,{Users}\nobjectClass: inetOrgPerson\nuid: carol\ncn: carol\nsn: carol\nentryUUID: {fromLdif}\n")
            .Start();
        using var admin = Admin(server);
        admin.SendRequest(Person("uid=dave," + Users, new DirectoryAttribute("ENTRYUUID", fromClient)));

        Assert.Equal(Given, Uuid(admin, "uid=bob," + Users));
        Assert.Equal(fromLdif, Uuid(admin, "uid=carol," + Users));
        Assert.Equal(fromClient, Uuid(admin, "uid=dave," + Users));

        var found = (SearchResponse)admin.SendRequest(new SearchRequest(Users, $"(entryUUID={fromLdif.ToLowerInvariant()})", SearchScope.Subtree));
        Assert.Equal("uid=carol," + Users, Assert.Single(found.Entries.Cast<SearchResultEntry>()).DistinguishedName);
    }

    [Theory]
    [InlineData("not-a-uuid")]
    [InlineData("{1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b}")]
    [InlineData("1b4e28ba2fa14d3ba3f5ef19b5a7633b")]
    [InlineData(" 1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b")]
    [InlineData("1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b\n")]
    [InlineData("+b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b")]
    [InlineData("1b4e28ba-0xa1-4d3b-a3f5-ef19b5a7633b")]
    public void A_value_that_is_no_uuid_is_refused_and_adds_nothing(string value)
    {
        using var server = Generating().Start();
        using var admin = Admin(server);
        var before = server.Directory.Count;

        Assert.Equal(ResultCode.InvalidAttributeSyntax, Fails(admin, Person("uid=bob," + Users, new DirectoryAttribute("entryUUID", value))));
        var error = Assert.Throws<ArgumentException>(() => server.Directory.Add("cn=x,ou=new,dc=example,dc=com", e => e.Set("entryUUID", value)));
        Assert.Contains(value, error.Message);
        Assert.Contains("cn=x,ou=new,dc=example,dc=com", error.Message);
        Assert.Equal(before, server.Directory.Count); // not even the parent
    }

    [Fact]
    public void Two_uuids_are_refused()
    {
        using var server = Generating().Start();
        using var admin = Admin(server);
        Assert.Equal(ResultCode.ConstraintViolation, Fails(admin,
            Person("uid=bob," + Users, new DirectoryAttribute("entryUUID", Given, "3d813cbb-47fb-42ba-91df-831e1593ac29"))));
        Assert.Throws<ArgumentException>(() => server.Directory.AddUser("bob", "x", u => u.Attribute("entryUUID", Given, Given)));
    }

    [Fact]
    public void The_uuid_survives_changes_renames_and_moves()
    {
        using var server = Generating()
            .WithEntry("ou=archive,dc=example,dc=com", e => e.Set("objectClass", "top", "organizationalUnit"))
            .Start();
        using var admin = Admin(server);
        var alice = Uuid(admin, AliceDn);
        var staff = Uuid(admin, "cn=staff," + Groups);
        var users = Uuid(admin, Users);
        Assert.NotNull(alice);

        admin.SendRequest(new ModifyRequest(AliceDn, DirectoryAttributeOperation.Replace, "mail", "alice@example.com"));
        Assert.Equal(alice, Uuid(admin, AliceDn));

        admin.SendRequest(new ModifyDNRequest(AliceDn, Users, "uid=alicia") { DeleteOldRdn = true });
        Assert.Equal(alice, Uuid(admin, "uid=alicia," + Users));

        admin.SendRequest(new ModifyDNRequest("uid=alicia," + Users, "ou=archive,dc=example,dc=com", "uid=alicia"));
        Assert.Equal(alice, Uuid(admin, "uid=alicia,ou=archive,dc=example,dc=com"));

        admin.SendRequest(new ModifyDNRequest("cn=staff," + Groups, "ou=archive,dc=example,dc=com", "cn=team"));
        Assert.Equal(staff, Uuid(admin, "cn=team,ou=archive,dc=example,dc=com"));

        // an entry that moves with the container above it, and the seeding API
        server.Directory.Move("ou=archive,dc=example,dc=com", "ou=attic," + Users);
        Assert.Equal(alice, Uuid(admin, "uid=alicia,ou=attic," + Users));
        Assert.Equal(users, Uuid(admin, Users));
    }

    [Fact]
    public void An_entry_added_again_under_the_same_name_is_a_new_one()
    {
        using var server = Generating().Start();
        using var admin = Admin(server);
        var first = Uuid(admin, AliceDn);

        admin.SendRequest(new DeleteRequest(AliceDn));
        admin.SendRequest(Person(AliceDn));
        var second = Uuid(admin, AliceDn);
        Assert.NotNull(second);
        Assert.NotEqual(first, second);

        server.Directory.Remove(AliceDn);
        server.Directory.AddUser("alice", "x");
        Assert.DoesNotContain(Uuid(admin, AliceDn), new[] { null, first, second });
    }

    [Theory]
    [InlineData(DirectoryAttributeOperation.Replace, "entryUUID", Given)]
    [InlineData(DirectoryAttributeOperation.Add, "ENTRYUUID", Given)]
    [InlineData(DirectoryAttributeOperation.Delete, "entryUUID;x-any", null)]
    public void A_client_cannot_change_it(DirectoryAttributeOperation operation, string name, string? value)
    {
        using var server = Generating().Start();
        using var admin = Admin(server);
        var before = Uuid(admin, AliceDn);
        var change = new DirectoryAttributeModification { Operation = operation, Name = name };
        if (value is not null) change.Add(value);

        Assert.Equal(ResultCode.ConstraintViolation, Fails(admin, new ModifyRequest(AliceDn, change)));
        Assert.Equal(before, Uuid(admin, AliceDn));
    }

    [Fact]
    public void A_rename_neither_sets_nor_drops_it()
    {
        const string named = "entryUUID=" + Given + "," + Users;
        using var server = Generating().Start();
        using var admin = Admin(server);
        var alice = Uuid(admin, AliceDn);
        Assert.Equal(ResultCode.ConstraintViolation, Fails(admin, new ModifyDNRequest(AliceDn, Users, "entryUUID=" + Given)));
        Assert.Equal(alice, Uuid(admin, AliceDn));

        admin.SendRequest(Person(named)); // the name is where the value comes from
        Assert.Equal(Given, Uuid(admin, named));
        admin.SendRequest(new ModifyDNRequest(named, Users, "cn=someone") { DeleteOldRdn = true });
        Assert.Equal(Given, Uuid(admin, "cn=someone," + Users));
    }

    [Theory]
    [InlineData("entryUUID=" + Given)]
    [InlineData("uid=m+entryUUID=" + Given)]
    public void An_entry_named_by_its_uuid_moves_like_any_other(string rdn)
    {
        using var server = Generating().WithEntry("ou=archive,dc=example,dc=com", e => e.Set("objectClass", "organizationalUnit")).Start();
        using var admin = Admin(server);
        admin.SendRequest(Person(rdn + "," + Users));
        admin.SendRequest(new ModifyDNRequest(rdn + "," + Users, "ou=archive,dc=example,dc=com", rdn) { DeleteOldRdn = true });
        Assert.Equal(Given, Uuid(admin, rdn + ",ou=archive,dc=example,dc=com"));
        server.Directory.Move(rdn + ",ou=archive,dc=example,dc=com", rdn + "," + Groups);
        Assert.Equal(Given, Uuid(admin, rdn + "," + Groups));
    }

    [Fact]
    public void Test_code_can_leave_the_uuid_to_the_name()
    {
        const string other = "3d813cbb-47fb-42ba-91df-831e1593ac29";
        using var server = Generating().WithEntry($"cn=x,entryUUID={other},{Users}", e => e.Set("objectClass", "person"))
            .WithEntry($"entryUUID={Given},{Users}", e => e.Set("objectClass", "person")).Start();
        using var admin = Admin(server);
        Assert.Equal(Given, Uuid(admin, $"entryUUID={Given},{Users}"));
        Assert.Equal(other, Uuid(admin, $"entryUUID={other},{Users}")); // a parent made for the entry below it

        const string third = "886313e1-3b8a-4372-9b90-0c9aee199e5d", parent = "uid=p+entryUUID=" + third + "," + Users;
        server.Directory.Add("cn=x," + parent);
        Assert.Equal(third, Uuid(admin, parent)); // also when it is the second part of the name

        var before = server.Directory.Count;
        Assert.Throws<ArgumentException>(() => server.Directory.Add("cn=x,ou=new,entryUUID=junk," + Users));
        Assert.Throws<ArgumentException>(() => server.Directory.Add("entryUUID=junk," + Users));
        Assert.Throws<ArgumentException>(() => server.Directory.Add("cn=y," + Users, e => e.Set("entryUUID;x-a", Given)));
        Assert.Equal(before, server.Directory.Count);
    }

    [Fact]
    public void Generated_and_computed_exclude_each_other()
    {
        var computed = new VirtualAttribute("EntryUUID", isOperational: true, (_, _) => [Given]);
        var generating = new InMemoryDirectory { GenerateEntryUuids = true };
        Assert.Throws<InvalidOperationException>(() => generating.AddVirtualAttribute(computed));
        var computing = new InMemoryDirectory().AddVirtualAttribute(computed);
        Assert.Throws<InvalidOperationException>(() => computing.GenerateEntryUuids = true);
        Assert.False(computing.GenerateEntryUuids);
    }

    [Fact]
    public void Turned_off_it_takes_nothing_from_a_generated_parent()
    {
        using var server = Generating().Start();
        using var admin = Admin(server);
        var before = Uuid(admin, Users);
        server.Directory.GenerateEntryUuids = false;
        server.Directory.Add(Users, e => e.Set("objectClass", "organizationalUnit"));
        Assert.Equal(before, Uuid(admin, Users));
    }

    [Fact]
    public void It_works_with_schema_checks()
    {
        using var server = Generating().WithSchemaChecks().Start();
        using var admin = Admin(server);
        admin.SendRequest(Person("uid=bob," + Users));
        Assert.NotNull(Uuid(admin, "uid=bob," + Users));
        Assert.Equal(ResultCode.InvalidAttributeSyntax, Fails(admin, Person("uid=eve," + Users, new DirectoryAttribute("entryUUID", "junk"))));
    }

    [Fact]
    public void Test_code_can_change_and_remove_it()
    {
        using var server = Generating().Start();
        using var admin = Admin(server);
        server.Directory.Update(AliceDn, e => e.Set("entryUUID", Given));
        Assert.Equal(Given, Uuid(admin, AliceDn));

        server.Directory.Update(AliceDn, e => e.Remove("entryUUID"));
        admin.SendRequest(new ModifyRequest(AliceDn, DirectoryAttributeOperation.Replace, "mail", "alice@example.com"));
        Assert.Null(Uuid(admin, AliceDn));
    }

    [Fact]
    public void An_entry_that_takes_the_place_of_a_generated_parent_keeps_the_uuid()
    {
        using var server = Generating().Start();
        using var admin = Admin(server);
        var before = Uuid(admin, Users);
        server.Directory.Add(Users, e => e.Set("objectClass", "top", "organizationalUnit").Set("description", "people"));
        Assert.Equal(before, Uuid(admin, Users));

        server.Directory.Add(Groups, e => e.Set("objectClass", "top", "organizationalUnit").Set("entryUUID", Given));
        Assert.Equal(Given, Uuid(admin, Groups));
    }

    [Fact]
    public void Turned_on_in_the_middle_it_fills_in_what_is_missing()
    {
        using var server = LdapTestServer.Create().WithUser("admin", "admin-secret")
            .WithUser("alice", "x", u => u.Attribute("entryUUID", Given)).Start();
        using var admin = Admin(server);
        Assert.Null(Uuid(admin, AdminDn));

        server.Directory.GenerateEntryUuids = true;
        var generated = Uuid(admin, AdminDn);
        Assert.NotNull(generated);
        Assert.Equal(Given, Uuid(admin, AliceDn));

        server.Directory.GenerateEntryUuids = false;
        server.Directory.AddUser("bob", "x");
        Assert.Equal(generated, Uuid(admin, AdminDn));
        Assert.Null(Uuid(admin, "uid=bob," + Users));
    }

    [Fact]
    public void It_is_returned_only_when_asked_for()
    {
        using var server = Generating().Start();
        using var admin = Admin(server);
        bool Has(params string[] attributes) => ((SearchResponse)admin.SendRequest(
            new SearchRequest(AliceDn, "(objectClass=*)", SearchScope.Base, attributes))).Entries[0].Attributes.Contains("entryUUID");
        Assert.False(Has());
        Assert.False(Has("*"));
        Assert.True(Has("+"));
        Assert.True(Has("entryuuid"));
    }

    [Fact]
    public void Without_the_option_nothing_changes()
    {
        using var server = LdapTestServer.Create().WithUser("admin", "admin-secret").Start();
        using var admin = Admin(server);
        Assert.False(server.Directory.GenerateEntryUuids);
        Assert.Null(Uuid(admin, AdminDn));

        // an ordinary attribute, as before: any text, and a client may write it
        admin.SendRequest(Person("uid=bob," + Users, new DirectoryAttribute("entryUUID", "bob-1")));
        Assert.Equal("bob-1", Uuid(admin, "uid=bob," + Users));
        admin.SendRequest(new ModifyRequest("uid=bob," + Users, DirectoryAttributeOperation.Replace, "entryUUID", "bob-2"));
        Assert.Equal("bob-2", Uuid(admin, "uid=bob," + Users));
    }

    [Fact]
    public void Active_directory_has_no_such_option()
    {
        var error = Assert.Throws<InvalidOperationException>(() => LdapTestServer.Create().WithEntryUuids().AsActiveDirectory().Start());
        Assert.Contains("objectGUID", error.Message);

        using var server = LdapTestServer.Create().AsActiveDirectory().WithUser("alice", "x").Start();
        Assert.False(server.Directory.Find(server.Directory.UserDn("alice"))!.Has("entryUUID"));
        Assert.Throws<InvalidOperationException>(() => server.Directory.GenerateEntryUuids = true);
        server.Directory.GenerateEntryUuids = false; // what it is anyway
    }
}
