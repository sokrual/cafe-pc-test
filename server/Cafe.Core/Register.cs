using System.Text.Json;

namespace Cafe;

/// <summary>
/// The customer register: what sign-up asks for and how long it is kept. The owner picks a region, the region fills in
/// the defaults, and the owner can change every one (B4 spec, decided 12 Nov 2026). "R" required, "O" optional, "-" off.
/// </summary>
public sealed record RegisterRules(
    string? Region,
    string Phone, string Address, string BirthDate, string Gender, string IdShown, string IdCopy, string Photo, string Signature,
    string WalkInIdentity,
    bool IdEveryVisit, bool Companion, bool MinorNeedsAdult, bool ParentConsent, bool MinorCabinsWithGuardian, bool LogIdViews,
    bool MonthlyReport,
    int MinimumAge,
    string? MinorHoursFrom, string? MinorHoursTo,
    string? SchoolHoursFrom, string? SchoolHoursTo, string? SchoolDays,
    int RegisterMonths, int ConnectionMonths, int WebsiteMonths);

public sealed record RegisterRegion(string Code, string Name, bool Available, RegisterRules Defaults, IReadOnlyList<(Func<RegisterRules, bool> Below, string Rule)> Minimum);

public sealed partial class CafeCore
{
    public const string RegisterNotice = "These defaults are a starting point based on public sources. Laws change and differ by city. Check your local rules. The cafe is responsible for following them.";

    const string IndiaRules = "India's IT (Guidelines for Cyber Cafe) Rules 2011";

    static readonly RegisterRules GeneralRegister = new(null,
        Phone: "O", Address: "-", BirthDate: "-", Gender: "-", IdShown: "-", IdCopy: "-", Photo: "-", Signature: "-",
        WalkInIdentity: "O",
        IdEveryVisit: false, Companion: false, MinorNeedsAdult: false, ParentConsent: false, MinorCabinsWithGuardian: false,
        LogIdViews: true, MonthlyReport: false, MinimumAge: 0, MinorHoursFrom: null, MinorHoursTo: null,
        SchoolHoursFrom: null, SchoolHoursTo: null, SchoolDays: null, RegisterMonths: 6, ConnectionMonths: 6, WebsiteMonths: 0);

    static readonly RegisterRules IndiaRegister = GeneralRegister with
    {
        Phone = "R", Address = "R", BirthDate = "R", Gender = "R", IdShown = "R", IdCopy = "R", Photo = "O", Signature = "R",
        WalkInIdentity = "R", Companion = true, MinorNeedsAdult = true, MinorCabinsWithGuardian = true, MonthlyReport = true,
        RegisterMonths = 12, ConnectionMonths = 12, WebsiteMonths = 12,
    };

    // What India's rules require (rule text read 12 Nov and 30 Nov 2026); setting less is a legal risk the owner accepts.
    static readonly (Func<RegisterRules, bool>, string)[] IndiaMinimum =
    [
        (r => r.Phone != "R", $"{IndiaRules}, rule 5(2): the register records the phone number"),
        (r => r.Address != "R", $"{IndiaRules}, rule 5(2): the register records the address"),
        (r => r.Gender != "R", $"{IndiaRules}, rule 5(2): the register records the sex"),
        (r => r.IdShown != "R", $"{IndiaRules}, rule 4(1): no one may use a computer before their identity is established"),
        (r => r.IdCopy != "R", $"{IndiaRules}, rule 4(2): a copy of the ID is kept for at least one year"),
        (r => r.Signature != "R", $"{IndiaRules}, rule 4(2): the ID record is authenticated by the customer and the cafe"),
        (r => r.WalkInIdentity != "R", $"{IndiaRules}, rule 4(1): every user's identity is established"),
        (r => !r.Companion, $"{IndiaRules}, rule 5(1): the register includes anyone who comes with the customer"),
        (r => !r.MinorNeedsAdult, $"{IndiaRules}, rule 4(4): a minor without a photo ID comes with an adult who has one"),
        (r => !r.MinorCabinsWithGuardian, $"{IndiaRules}, rule 6(3): minors in cabins only with a parent or guardian"),
        (r => !r.MonthlyReport, $"{IndiaRules}, rule 5(3): a monthly report of the register by the 5th of the next month"),
        (r => r.RegisterMonths < 12, $"{IndiaRules}, rule 5(1): the register is kept for at least one year"),
        (r => r.ConnectionMonths < 12, $"{IndiaRules}, rule 5(2) and 5(5): login and logout times kept for at least one year"),
        (r => r.WebsiteMonths < 12, $"{IndiaRules}, rule 5(4): website history kept for at least one year"),
    ];

    // shortcut: India and General only. The spec's other regions still have unchecked defaults (spec section 6), so
    // setup lists them as not available; add each one here once its rules are checked.
    public static readonly IReadOnlyList<RegisterRegion> RegisterRegions =
    [
        new("IN", "India (central rules)", true, IndiaRegister with { Region = "IN" }, IndiaMinimum),
        new("IN-RJ", "India – Rajasthan", true, IndiaRegister with { Region = "IN-RJ", Photo = "R" }, IndiaMinimum),
        new("IN-KA-GJ-MH", "India – Karnataka, Gujarat, Maharashtra", true, IndiaRegister with { Region = "IN-KA-GJ-MH" }, IndiaMinimum),
        new("GENERAL", "Everywhere else (General)", true, GeneralRegister with { Region = "GENERAL" }, []),
        .. new[] { "Pakistan", "European Union", "France", "Italy", "Germany", "United States", "Brazil", "Brazil – São Paulo",
                   "Japan (Tokyo)", "South Korea", "Philippines", "Thailand", "Vietnam", "China", "United Arab Emirates", "Nigeria" }
            .Select(name => new RegisterRegion(name, name, false, GeneralRegister, [])),
    ];

    public RegisterRules Register => Tx(() =>
        Scalar<string?>("SELECT value FROM settings WHERE name = 'register'") is { } json
            ? JsonSerializer.Deserialize<RegisterRules>(json)! : GeneralRegister);

    /// <summary>Owner picks the region; its defaults replace every register setting.</summary>
    public RegisterRules SetRegisterRegion(long by, string code) => Tx(() =>
    {
        RequireOwner(by);
        var region = RegisterRegions.FirstOrDefault(r => r.Code == code) ?? throw new CafeException("There is no such region.");
        if (!region.Available) throw new CafeException($"{region.Name} is not available yet: its rules have not been checked.");
        SaveRegister(region.Defaults);
        Audit(by, "register_region", region.Name);
        return region.Defaults;
    });

    /// <summary>
    /// Owner changes register settings. Anything below the region's legal minimum is refused unless the owner accepts the
    /// risk; the accepted risk is written to the audit log with the rule it goes against.
    /// </summary>
    public RegisterRules SetRegister(long by, RegisterRules wanted, bool acceptRisk) => Tx(() =>
    {
        RequireOwner(by);
        var current = Register;
        if (wanted.Region != current.Region) throw new CafeException("Choose the region first; it fills in its defaults.");
        Check(wanted);
        var below = BelowMinimum(wanted);
        if (below.Count > 0 && !acceptRisk)
            throw new CafeException("This goes below the legal minimum for your region, a legal risk the cafe accepts: " + string.Join("; ", below) + ".");
        SaveRegister(wanted);
        Audit(by, "register_settings", JsonSerializer.Serialize(wanted));
        foreach (var rule in below) Audit(by, "register_legal_risk_accepted", rule);
        return wanted;
    });

    public static List<string> BelowMinimum(RegisterRules r) =>
        (RegisterRegions.FirstOrDefault(x => x.Code == r.Region)?.Minimum ?? []).Where(m => m.Below(r)).Select(m => m.Rule).ToList();

    static void Check(RegisterRules r)
    {
        foreach (var level in new[] { r.Phone, r.Address, r.BirthDate, r.Gender, r.IdShown, r.IdCopy, r.Photo, r.Signature })
            if (level is not ("R" or "O" or "-")) throw new CafeException("Each register item is Required, Optional or Off.");
        if (r.WalkInIdentity is not ("R" or "O")) throw new CafeException("The walk-in identity pop-up is Required or Optional.");
        if (r.MinimumAge is < 0 or > 21) throw new CafeException("The minimum age must be from 0 (none) to 21.");
        if (r.RegisterMonths is < 1 or > 120 || r.ConnectionMonths is < 1 or > 120 || r.WebsiteMonths is < 0 or > 120)
            throw new CafeException("Keep the register and connection log 1 to 120 months, and website history 0 (off) to 120 months.");
        if ((r.MinorHoursFrom is null) != (r.MinorHoursTo is null) || !Clock(r.MinorHoursFrom) || !Clock(r.MinorHoursTo)
            || (r.SchoolHoursFrom is null) != (r.SchoolHoursTo is null) || !Clock(r.SchoolHoursFrom) || !Clock(r.SchoolHoursTo))
            throw new CafeException("Give both times as HH:mm, or neither.");
        if ((r.SchoolHoursFrom is null) != string.IsNullOrEmpty(r.SchoolDays)
            || (r.SchoolDays ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries).Any(d => d is not ("Mon" or "Tue" or "Wed" or "Thu" or "Fri" or "Sat" or "Sun")))
            throw new CafeException("School hours need their school days, written as Mon,Tue,Wed,Thu,Fri,Sat,Sun.");
        static bool Clock(string? t) => t is null || TimeOnly.TryParseExact(t, "HH:mm", out _);
    }

    void SaveRegister(RegisterRules r) =>
        Exec("INSERT OR REPLACE INTO settings(name, value) VALUES('register', @p0)", JsonSerializer.Serialize(r));
}
