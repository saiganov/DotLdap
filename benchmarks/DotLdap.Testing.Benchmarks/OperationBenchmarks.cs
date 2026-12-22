using BenchmarkDotNet.Attributes;
using Novell.Directory.Ldap;

namespace DotLdap.Testing.Benchmarks;

/// <summary>Single operations on a running server with 10,000 users, through a real client over TCP.</summary>
[MemoryDiagnoser]
public class OperationBenchmarks
{
    private const string BaseDn = "dc=example,dc=com";
    private LdapTestServer _server = null!;
    private LdapConnection _connection = null!;
    private int _next;

    [GlobalSetup]
    public async Task Setup()
    {
        _server = LdapTestServer.Create().WithUser("admin", "admin-secret")
            .Configure(d =>
            {
                for (var i = 0; i < 10_000; i++) d.AddUser($"user{i}", "secret");
                // Each group at once: MemberOf on every user compares the new member with all the group has so far.
                var tenths = Enumerable.Range(0, 10_000).ToLookup(i => i % 10 == 0, i => $"user{i}");
                d.AddGroup("tenth", [.. tenths[true]]);
                d.AddGroup("rest", [.. tenths[false]]);
            })
            .Start();
        _connection = await Client.ConnectAsync(_server.Host, _server.Port, "uid=admin,ou=users," + BaseDn, "admin-secret");
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _connection.Dispose();
        _server.Dispose();
    }

    [IterationSetup(Target = nameof(AddAndDelete))]
    public void Next() => _next++;

    [Benchmark(Description = "Bind")]
    public Task Bind() => _connection.BindAsync("uid=user5000,ou=users," + BaseDn, "secret");

    [Benchmark(Description = "Search one user by uid among 10,000")]
    public Task<int> SearchOne() => Client.CountAsync(_connection, BaseDn, "(uid=user5000)");

    [Benchmark(Description = "Search 1,000 users by memberOf")]
    public Task<int> SearchByGroup() => Client.CountAsync(_connection, BaseDn, "(memberOf=cn=tenth,ou=groups," + BaseDn + ")");

    [Benchmark(Description = "Compare")]
    public Task<bool> Compare() => _connection.CompareAsync("uid=user5000,ou=users," + BaseDn, new LdapAttribute("uid", "user5000"));

    [Benchmark(Description = "Add and delete an entry")]
    public async Task AddAndDelete()
    {
        var dn = $"cn=new{_next},ou=users,{BaseDn}";
        await _connection.AddAsync(new LdapEntry(dn, new LdapAttributeSet
        {
            new LdapAttribute("objectClass", ["top", "person"]),
            new LdapAttribute("cn", $"new{_next}"),
            new LdapAttribute("sn", "New"),
        }));
        await _connection.DeleteAsync(dn);
    }
}
