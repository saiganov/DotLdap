namespace DotLdap.Testing;

// Which attributes a client does not get to see, by the DN it is bound as.
public sealed partial class InMemoryDirectory
{
    private readonly Dictionary<string, IReadOnlySet<string>> _hidden = new(StringComparer.Ordinal); // by normalized DN; "" is anonymous

    /// <summary>
    /// Hides attributes from clients bound as <paramref name="client"/>, as an access rule of a real server does:
    /// they find the same entries and get everything else, but not these attributes, whether they ask by name (in
    /// any case), with <c>*</c> or with <c>+</c>. A filter on a hidden attribute matches nothing, negated or not, and a
    /// Compare ends with insufficientAccessRights. Everyone else sees what they saw before. Works in both flavours,
    /// for stored and for computed attributes such as <c>memberOf</c>.
    /// </summary>
    /// <param name="client">
    /// The DN the rule is about, or null for clients that have not bound (what they may search at all is up to
    /// <see cref="LdapTestServerOptions.AllowAnonymousSearch"/>). It is the DN of the entry a client logged in as, also when it
    /// logged in by another name (<c>DOMAIN\user</c>, SASL). The entry need not exist yet, and the rule stays with
    /// the DN when an entry is renamed.
    /// </param>
    /// <param name="attributes">The attributes to hide, by the names the data uses: an OID or an alternate name is not resolved and hides nothing. They replace those of an earlier call for the same client; none lifts the rule.</param>
    /// <returns>This directory, for chaining.</returns>
    /// <remarks>
    /// A rule takes effect with the next request, also on connections that are already open. It is about reading
    /// entries: what a client may write does not change (see <see cref="SetReadOnly"/>), the root DSE and the schema
    /// stay readable, a referral entry still sends clients to its servers, and code that reads the directory directly sees everything.
    /// </remarks>
    /// <exception cref="ArgumentException">The DN is empty, or an attribute name is: a list in one string, or a selector such as <c>*</c> or <c>+</c>, is no name either.</exception>
    public InMemoryDirectory SetHiddenAttributes(DistinguishedName? client, params string[] attributes)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        // The empty DN is how LDAP writes "anonymous", but here it is more likely a setting that was not filled in.
        if (client is { IsRoot: true }) throw new ArgumentException("The DN is empty; use null for clients that have not bound.", nameof(client));
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var attribute in attributes)
        {
            var name = FilterEvaluator.StripOptions(attribute ?? "").Trim();
            if (name.Length == 0 || name.Any(c => char.IsWhiteSpace(c) || ",*+=()".Contains(c))) throw new ArgumentException($"'{attribute}' is not the name of an attribute.", nameof(attributes));
            names.Add(name);
        }
        lock (_gate)
        {
            // Never changed once it is in here: a search holds on to the set it started with.
            if (names.Count > 0) _hidden[client?.Normalized ?? ""] = names;
            else _hidden.Remove(client?.Normalized ?? "");
        }
        return this;
    }

    /// <summary>The attributes hidden from a client (null: one that has not bound), or null when there are none.</summary>
    internal IReadOnlySet<string>? HiddenFrom(DistinguishedName? client)
    {
        lock (_gate) return _hidden.GetValueOrDefault(client?.Normalized ?? "");
    }

    /// <summary>
    /// A copy that never had the hidden attributes. Removing them from a full copy would leave a gap that the next
    /// attribute fills, and the order of the others would tell whether the hidden one is there.
    /// </summary>
    private static Entry CloneWithout(Entry entry, IReadOnlySet<string> hidden)
    {
        var copy = new Entry(entry.Dn);
        foreach (var attribute in entry.Attributes.Where(a => !hidden.Contains(FilterEvaluator.StripOptions(a.Name))))
            copy.AddBinary(attribute.Name, attribute.Values.ToArray());
        return copy;
    }
}
