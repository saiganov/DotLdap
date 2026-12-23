namespace DotLdap.Testing.Tests;

/// <summary>Filling a group one member at a time: a member counts once, and a large group is no slower to fill than a small one.</summary>
public class GroupMembershipTests
{
    private const string Staff = "cn=staff,ou=groups,dc=example,dc=com";
    private const string Alice = "uid=alice,ou=users,dc=example,dc=com";
    private const string AliceAgain = "UID=Alice, OU=users, DC=example, DC=com";

    private static InMemoryDirectory WithStaff(params string[] members)
    {
        var directory = new InMemoryDirectory();
        directory.Add(Staff, e => e.Set("objectClass", "groupOfNames").Set("member", members));
        // Twice: the second time the group looks for the member among those it has, and remembers them from then on.
        directory.AddToGroup("staff", "uid=first,ou=users,dc=example,dc=com");
        directory.AddToGroup("staff", "uid=first,ou=users,dc=example,dc=com");
        return directory;
    }

    private static int Members(InMemoryDirectory directory) => directory.Find(Staff)!.GetValues("member").Count;

    [Fact]
    public void A_member_from_the_data_is_known_however_it_is_spelled()
    {
        var directory = WithStaff(AliceAgain, "not a name");
        directory.AddToGroup("staff", Alice);
        Assert.Equal(3, Members(directory));
    }

    [Fact]
    public void A_member_added_by_hand_later_is_not_added_again()
    {
        var directory = WithStaff();
        directory.Update(Staff, e => e.Add("MEMBER", AliceAgain));
        directory.AddToGroup("staff", Alice);
        Assert.Equal(2, Members(directory));
    }

    [Fact]
    public void A_member_that_was_removed_can_be_added_again()
    {
        var directory = WithStaff(Alice);
        directory.Update(Staff, e => e.RemoveValue("member", Alice));
        directory.AddToGroup("staff", Alice);
        Assert.Equal(2, Members(directory));

        directory.Update(Staff, e => e.Set("member", "uid=bob,ou=users,dc=example,dc=com"));
        directory.AddToGroup("staff", Alice);
        Assert.Equal(2, Members(directory));

        directory.Update(Staff, e => e.Remove("member"));
        directory.AddToGroup("staff", Alice);
        Assert.Equal(1, Members(directory));
    }

    [Fact]
    public void A_member_stays_known_when_only_one_of_its_spellings_is_removed()
    {
        var directory = WithStaff(Alice, AliceAgain);
        directory.Update(Staff, e => e.RemoveValue("member", Alice));
        directory.AddToGroup("staff", Alice);
        Assert.Equal([AliceAgain, "uid=first,ou=users,dc=example,dc=com"], directory.Find(Staff)!.GetStrings("member"));
    }

    [Fact]
    public void In_active_directory_a_renamed_member_is_known_by_its_new_name_only()
    {
        const string users = ",CN=Users,dc=example,dc=com"; // there the members of a group follow a rename
        var directory = new InMemoryDirectory(new DirectoryLayout { Flavor = DirectoryFlavor.ActiveDirectory });
        directory.AddUser("alice", "a", u => u.MemberOf("staff"));
        directory.Move("CN=alice" + users, "CN=alicia" + users);

        directory.AddToGroup("staff", "CN=alicia" + users);
        Assert.Equal(["CN=alicia" + users], directory.Find("CN=staff" + users)!.GetStrings("member"));
        directory.AddToGroup("staff", "CN=alice" + users);
        Assert.Equal(2, directory.Find("CN=staff" + users)!.GetValues("member").Count);
    }

    [Theory]
    [InlineData(DirectoryFlavor.Generic)]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    public void Filling_a_group_costs_the_same_for_each_member(DirectoryFlavor flavor)
    {
        // Memory instead of time, which would depend on the machine: comparing with every member there is so far
        // allocates for each of them. Four times the users should allocate about four times as much, not sixteen times.
        Fill(flavor, 100);
        var few = Fill(flavor, 500);
        var many = Fill(flavor, 2_000);
        Assert.InRange((double)many / few, 0, 8);
    }

    private static long Fill(DirectoryFlavor flavor, int users)
    {
        var directory = new InMemoryDirectory(new DirectoryLayout { Flavor = flavor });
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < users; i++) directory.AddUser($"user{i}", "secret", u => u.MemberOf("everyone"));
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(users, directory.Find(directory.GroupDn("everyone"))!.GetValues("member").Count);
        return allocated;
    }
}
