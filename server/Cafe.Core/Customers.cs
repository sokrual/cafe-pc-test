using System.Globalization;

namespace Cafe;

/// <summary>What sign-up records about a customer beyond name, phone and PIN; each item only if the register asks for it.</summary>
public sealed record CustomerDetails(string? Address = null, string? BirthDate = null, string? Gender = null, string? IdType = null, string? IdNumber = null);

public sealed partial class CafeCore
{
    public const string Aadhaar = "Aadhaar (masked)";
    // India's 2011 cafe rules, rule 4(1); Aadhaar only masked (Kushagra, 30 Nov 2026: UIDAI says keeping Aadhaar copies
    // goes against the Aadhaar Act), and its number is never recorded.
    public static readonly string[] IdTypes = [Aadhaar, "PAN card", "Passport", "Voter ID", "Driving licence",
        "School or college ID", "Bank or post office photo card", "Employer or government photo ID"];
    public static readonly string[] Genders = ["Female", "Male", "Other"];

    /// <summary>Staff sign up a customer with what the register asks for; Off items are refused, so nothing extra is kept.</summary>
    public long AddCustomer(long by, string name, string phone, string pin, CustomerDetails d)
    {
        static string? Clean(string? v) => string.IsNullOrWhiteSpace(v) ? null : v.Trim();
        d = new CustomerDetails(Clean(d.Address), Clean(d.BirthDate), Clean(d.Gender), Clean(d.IdType), Clean(d.IdNumber));
        var r = Register;
        Ask(r.Address, d.Address, "the address");
        Ask(r.BirthDate, d.BirthDate, "the date of birth");
        Ask(r.Gender, d.Gender, "the gender");
        Ask(r.IdShown, d.IdType, "the type of photo ID shown");
        if (d.IdType is null && d.IdNumber is not null) throw new CafeException("Give the type of photo ID with its number.");
        if (d.Address is { Length: > 200 }) throw new CafeException("The address can be at most 200 letters long.");
        if (d.BirthDate is not null && (!DateOnly.TryParseExact(d.BirthDate, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var born)
            || born > DateOnly.FromDateTime(_now()) || born < DateOnly.FromDateTime(_now()).AddYears(-120)))
            throw new CafeException("Give the date of birth as a real date, year-month-day.");
        if (d.Gender is not null && !Genders.Contains(d.Gender)) throw new CafeException("The gender is Female, Male or Other.");
        if (d.IdType is not null && !IdTypes.Contains(d.IdType)) throw new CafeException("This is not one of the photo IDs the register takes.");
        if (d.IdType == Aadhaar && d.IdNumber is not null) throw new CafeException("Do not type the Aadhaar number: the register only records that a masked Aadhaar was seen.");
        if (d.IdType is not null and not Aadhaar && (d.IdNumber is null || d.IdNumber.Length is < 4 or > 30 || !d.IdNumber.All(char.IsAsciiLetterOrDigit)))
            throw new CafeException("Type the ID number, 4 to 30 letters and digits.");
        return Tx(() =>
        {
            RequireStaff(by);
            var id = AddUser(by, Role.Customer, name, phone, pin);
            Exec("INSERT INTO customers(user_id, address, birth_date, gender, id_type, id_number, made, made_by) VALUES(@p0, @p1, @p2, @p3, @p4, @p5, @p6, @p7)",
                id, d.Address, d.BirthDate, d.Gender, d.IdType, d.IdNumber?.ToUpperInvariant(), Iso(_now()), by);
            return id;
        });

        static void Ask(string level, string? value, string what)
        {
            if (level == "R" && string.IsNullOrWhiteSpace(value)) throw new CafeException($"The register needs {what}.");
            if (level == "-" && value is not null) throw new CafeException($"The register does not ask for {what}.");
        }
    }

    public CustomerDetails? DetailsOf(long by, long customer) => Tx(() =>
    {
        RequireStaff(by);
        using var q = Query("SELECT address, birth_date, gender, id_type, id_number FROM customers WHERE user_id = @p0", customer);
        return q.Read() ? new CustomerDetails(Text(0), Text(1), Text(2), Text(3), Text(4)) : null;
        string? Text(int i) => q.IsDBNull(i) ? null : q.GetString(i);
    });
}
