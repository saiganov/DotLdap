using DotLdap.Testing.Protocol;

namespace DotLdap.Testing;

// entryUUID (RFC 4530): the identity an OpenLDAP server gives every entry, which outlives a rename.
public sealed partial class InMemoryDirectory
{
    private const string EntryUuid = "entryUUID";
    private bool _generateEntryUuids;

    /// <summary>
    /// Gives every entry an <c>entryUUID</c>, as OpenLDAP does: a random UUID in its text form
    /// (<c>1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b</c>), whether the entry comes from code, LDIF, JSON or an Add
    /// request. Off by default; generic flavour only (Active Directory has <c>objectGUID</c>). Turned on while the
    /// directory holds entries, it gives those without an <c>entryUUID</c> one each and leaves the values that are there
    /// unchecked; turned off, it takes none away.
    /// <list type="bullet">
    /// <item>An <c>entryUUID</c> the new entry brings is kept as it is. It has to be one UUID: anything else is an
    /// <see cref="ArgumentException"/> from <see cref="Add(Entry)"/> and invalidAttributeSyntax or
    /// constraintViolation for a client.</item>
    /// <item>The value stays through changes, renames and moves. An entry added under the name of a removed one is
    /// a new entry with a new value.</item>
    /// <item>An entry named by its entryUUID (<c>entryUUID=1b4e...,ou=users,...</c>) has the one in its name. Bringing
    /// another one is an error like a value that is no UUID.</item>
    /// <item>A client cannot change it with Modify (constraintViolation). <see cref="Update"/> can, to set up a
    /// test, and what it does is left alone, also when it removes the value.</item>
    /// </list>
    /// </summary>
    /// <exception cref="InvalidOperationException">The directory has the Active Directory flavour, or a computed attribute of that name (<see cref="AddVirtualAttribute"/>).</exception>
    public bool GenerateEntryUuids
    {
        get { lock (_gate) return _generateEntryUuids; }
        set
        {
            if (value && Layout.IsActiveDirectory)
                throw new InvalidOperationException("Generated entryUUIDs need the generic flavour; Active Directory identifies its objects by objectGUID.");
            lock (_gate)
            {
                if (value && _virtual.Any(p => IsEntryUuid(p.AttributeName))) throw ComputedAndGenerated();
                _generateEntryUuids = value;
                foreach (var entry in _entries)
                {
                    TakeEntryUuidFromName(entry);
                    EnsureEntryUuid(entry);
                }
                Invalidate();
            }
        }
    }

    private void EnsureEntryUuid(Entry entry)
    {
        if (_generateEntryUuids && !entry.Has(EntryUuid)) entry.Set(EntryUuid, Guid.NewGuid().ToString("D"));
    }

    /// <summary>For entries from test code: what is wrong with the entryUUID the entry brings or has in its name, or null.</summary>
    private string? EntryUuidProblem(Entry entry)
    {
        TakeEntryUuidFromName(entry);
        if (CheckEntryUuid(entry) is { } bad) return bad.Message;
        return ChangesEntryUuid(entry, entry.Dn.Leaf!) ? $"{EntryUuid}: the name of the entry says another one than its attribute." : null;
    }

    /// <summary>What is wrong with the entryUUID a new entry brings, or null. Nothing is looked at unless the directory generates them.</summary>
    private LdapResult? CheckEntryUuid(Entry entry)
    {
        if (!_generateEntryUuids) return null;
        // Only test code gets here with one: options are dropped from what a client sends.
        if (entry.Attributes.FirstOrDefault(a => a.Name.Contains(';') && IsEntryUuid(a.Name)) is { } withOptions)
            return new LdapResult(ResultCode.InvalidAttributeSyntax, $"{withOptions.Name}: {EntryUuid} takes no options.");
        var values = entry.GetValues(EntryUuid);
        if (values.Count > 1) return new LdapResult(ResultCode.ConstraintViolation, $"{EntryUuid}: only one value is allowed.");
        return values.Count == 0 || (Utf8.TryString(values[0], out var text) && IsUuid(text))
            ? null
            : new LdapResult(ResultCode.InvalidAttributeSyntax, $"{EntryUuid}: '{Utf8.String(values[0])}' is not a UUID.");
    }

    // TryParseExact alone also takes spaces around the text, signs and "0x" within it.
    private static bool IsUuid(string text) =>
        Guid.TryParseExact(text, "D", out var uuid) && uuid.ToString("D").Equals(text, StringComparison.OrdinalIgnoreCase);

    /// <summary>Test code need not repeat in the entry what its name says; an entryUUID in the name is the entry's own.</summary>
    private void TakeEntryUuidFromName(Entry entry)
    {
        if (!_generateEntryUuids || entry.Has(EntryUuid)) return;
        foreach (var (type, value) in entry.Dn.Leaf!.Components)
            if (IsEntryUuid(type)) entry.Set(EntryUuid, value);
    }

    /// <summary>True when a rename to this name would give the entry another entryUUID than it has.</summary>
    private bool ChangesEntryUuid(Entry entry, Rdn newRdn) => newRdn.Components.Any(c => IsGeneratedEntryUuid(c.Type)
        && !entry.GetValues(EntryUuid).Any(v => FilterEvaluator.ValueEquals(EntryUuid, v, Utf8.Bytes(c.Value))));

    private static InvalidOperationException ComputedAndGenerated() =>
        new($"{EntryUuid} is either generated (GenerateEntryUuids) or computed by a virtual attribute, not both.");

    private static bool IsEntryUuid(string attribute) =>
        FilterEvaluator.StripOptions(attribute).Equals(EntryUuid, StringComparison.OrdinalIgnoreCase);

    private bool IsGeneratedEntryUuid(string attribute) => _generateEntryUuids && IsEntryUuid(attribute);

    private static LdapResult EntryUuidIsFixed() =>
        new(ResultCode.ConstraintViolation, $"{EntryUuid}: no user modification allowed.");
}
