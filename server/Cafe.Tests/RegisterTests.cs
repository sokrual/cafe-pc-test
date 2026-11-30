using Cafe;
using Microsoft.Data.Sqlite;
using Xunit;

// B4.1: the customer register's settings. The region fills in the defaults; the owner can change each one; going below
// the region's legal minimum needs the owner to accept the risk, and that is written to the audit log.
public sealed class RegisterTests : IDisposable
{
    readonly string _file = Path.Combine(Path.GetTempPath(), $"cafe-register-{Guid.NewGuid():N}.db");
    readonly CafeCore _cafe;
    readonly long _owner, _staff;

    public RegisterTests()
    {
        _cafe = new CafeCore(_file, "test-key-123", () => new DateTime(2026, 11, 30, 10, 0, 0, DateTimeKind.Utc));
        _owner = _cafe.AddUser(null, Role.Owner, "Owner", "9000000001", "432100");
        _staff = _cafe.AddUser(_owner, Role.Staff, "Staff", "9000000002", "111111");
    }
    public void Dispose() { _cafe.Dispose(); SqliteConnection.ClearAllPools(); try { File.Delete(_file); } catch (IOException) { } }

    List<string> Audit(string action)
    {
        using var db = new SqliteConnection($"Data Source={_file};Password=test-key-123;Pooling=False");
        db.Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT detail FROM audit WHERE action = @a ORDER BY id";
        cmd.Parameters.AddWithValue("@a", action);
        using var rows = cmd.ExecuteReader();
        var all = new List<string>();
        while (rows.Read()) all.Add(rows.GetString(0));
        return all;
    }

    [Fact]
    public void A_new_cafe_has_no_region_and_India_fills_in_its_legal_defaults()
    {
        Assert.Null(_cafe.Register.Region);
        Assert.Equal("O", _cafe.Register.Phone);

        var india = _cafe.SetRegisterRegion(_owner, "IN");

        Assert.Equal(_cafe.Register, india);
        Assert.Equal(("R", "R", "R", "R", "R"), (india.Phone, india.Address, india.Gender, india.IdShown, india.IdCopy));
        Assert.True(india.Companion && india.MinorNeedsAdult && india.MinorCabinsWithGuardian && india.MonthlyReport && india.LogIdViews);
        Assert.Equal((12, 12, 12), (india.RegisterMonths, india.ConnectionMonths, india.WebsiteMonths));
        Assert.Empty(CafeCore.BelowMinimum(india));
        Assert.Equal(["India (central rules)"], Audit("register_region"));
        Assert.Equal("R", _cafe.SetRegisterRegion(_owner, "IN-RJ").Photo);
    }

    [Fact]
    public void Going_below_the_legal_minimum_needs_the_owner_to_accept_the_risk_and_is_audited()
    {
        var india = _cafe.SetRegisterRegion(_owner, "IN");
        var noCopy = india with { IdCopy = "O", RegisterMonths = 6 };

        var refused = Assert.Throws<CafeException>(() => _cafe.SetRegister(_owner, noCopy, acceptRisk: false));
        Assert.Contains("rule 4(2)", refused.Message);
        Assert.Contains("rule 5(1)", refused.Message);
        Assert.Equal("R", _cafe.Register.IdCopy);

        _cafe.SetRegister(_owner, noCopy, acceptRisk: true);
        Assert.Equal(("O", 6), (_cafe.Register.IdCopy, _cafe.Register.RegisterMonths));
        var risks = Audit("register_legal_risk_accepted");
        Assert.Equal(2, risks.Count);
        Assert.Contains(risks, r => r.Contains("rule 4(2)", StringComparison.Ordinal));

        // a choice above the minimum needs nothing more
        _cafe.SetRegister(_owner, india with { Photo = "R", RegisterMonths = 60 }, acceptRisk: false);
        Assert.Equal(60, _cafe.Register.RegisterMonths);
        Assert.Equal(2, Audit("register_legal_risk_accepted").Count);
    }

    [Fact]
    public void Only_the_owner_sets_the_register_and_bad_or_unchecked_choices_are_refused()
    {
        Assert.Throws<CafeException>(() => _cafe.SetRegisterRegion(_staff, "IN"));
        var notYet = Assert.Throws<CafeException>(() => _cafe.SetRegisterRegion(_owner, "China"));
        Assert.Contains("not available yet", notYet.Message);
        var india = _cafe.SetRegisterRegion(_owner, "IN");
        Assert.Throws<CafeException>(() => _cafe.SetRegister(_staff, india, acceptRisk: true));
        Assert.Throws<CafeException>(() => _cafe.SetRegister(_owner, india with { Region = "GENERAL" }, acceptRisk: true));
        Assert.Throws<CafeException>(() => _cafe.SetRegister(_owner, india with { Phone = "X" }, acceptRisk: true));
        Assert.Throws<CafeException>(() => _cafe.SetRegister(_owner, india with { WalkInIdentity = "-" }, acceptRisk: true));
        Assert.Throws<CafeException>(() => _cafe.SetRegister(_owner, india with { MinorHoursFrom = "25:00", MinorHoursTo = "06:00" }, acceptRisk: true));
        Assert.Throws<CafeException>(() => _cafe.SetRegister(_owner, india with { SchoolHoursFrom = "09:00", SchoolHoursTo = "15:00" }, acceptRisk: true));
        Assert.Throws<CafeException>(() => _cafe.SetRegister(_owner, india with { RegisterMonths = 0 }, acceptRisk: true));
        Assert.Equal(india, _cafe.Register);

        var hours = india with { MinorHoursFrom = "22:00", MinorHoursTo = "06:00", SchoolHoursFrom = "09:00", SchoolHoursTo = "15:00", SchoolDays = "Mon,Tue,Wed,Thu,Fri" };
        Assert.Equal(hours, _cafe.SetRegister(_owner, hours, acceptRisk: false));
    }
}

// B4.2: sign-up records what the register asks for and nothing else; Aadhaar is recorded as seen, never its number.
public sealed class SignUpTests : IDisposable
{
    readonly string _file = Path.Combine(Path.GetTempPath(), $"cafe-signup-{Guid.NewGuid():N}.db");
    readonly CafeCore _cafe;
    readonly long _owner, _staff;
    static readonly CustomerDetails Full = new("12 MG Road, Pune", "2001-04-09", "Female", "Driving licence", "mh1220110012345");

    public SignUpTests()
    {
        _cafe = new CafeCore(_file, "test-key-123", () => new DateTime(2026, 11, 30, 10, 0, 0, DateTimeKind.Utc));
        _owner = _cafe.AddUser(null, Role.Owner, "Owner", "9000000001", "432100");
        _staff = _cafe.AddUser(_owner, Role.Staff, "Staff", "9000000002", "111111");
    }
    public void Dispose() { _cafe.Dispose(); SqliteConnection.ClearAllPools(); try { File.Delete(_file); } catch (IOException) { } }

    [Fact]
    public void In_India_sign_up_needs_each_required_item_and_keeps_them()
    {
        _cafe.SetRegisterRegion(_owner, "IN");
        foreach (var missing in new[] { Full with { Address = null }, Full with { BirthDate = " " }, Full with { Gender = null }, Full with { IdType = null, IdNumber = null } })
            Assert.Contains("The register needs", Assert.Throws<CafeException>(() => _cafe.AddCustomer(_staff, "Ravi", "9000000003", "2222", missing)).Message);
        Assert.Throws<CafeException>(() => _cafe.FindCustomer(_staff, "9000000003")); // nothing half-made

        var ravi = _cafe.AddCustomer(_staff, "Ravi", "9000000003", "2222", Full);
        Assert.Equal(Full with { IdNumber = "MH1220110012345" }, _cafe.DetailsOf(_staff, ravi));
        Assert.Throws<CafeException>(() => _cafe.DetailsOf(ravi, ravi)); // a customer cannot read the register
    }

    [Fact]
    public void Aadhaar_is_recorded_as_seen_and_its_number_is_refused()
    {
        _cafe.SetRegisterRegion(_owner, "IN");
        var refused = Assert.Throws<CafeException>(() => _cafe.AddCustomer(_staff, "Asha", "9000000004", "3333", Full with { IdType = CafeCore.Aadhaar, IdNumber = "123412341234" }));
        Assert.Contains("Aadhaar number", refused.Message);
        var asha = _cafe.AddCustomer(_staff, "Asha", "9000000004", "3333", Full with { IdType = CafeCore.Aadhaar, IdNumber = null });
        Assert.Equal((CafeCore.Aadhaar, (string?)null), (_cafe.DetailsOf(_staff, asha)!.IdType, _cafe.DetailsOf(_staff, asha)!.IdNumber));
        Assert.Throws<CafeException>(() => _cafe.AddCustomer(_staff, "Kiran", "9000000005", "4444", Full with { IdNumber = null }));
        Assert.Throws<CafeException>(() => _cafe.AddCustomer(_staff, "Kiran", "9000000005", "4444", Full with { IdNumber = "AB 12-34" }));
        Assert.Throws<CafeException>(() => _cafe.AddCustomer(_staff, "Kiran", "9000000005", "4444", Full with { IdType = "Library card" }));
    }

    [Fact]
    public void Items_the_register_does_not_ask_for_are_not_kept_and_bad_values_are_refused()
    {
        _cafe.SetRegisterRegion(_owner, "GENERAL");
        Assert.Contains("does not ask for the address", Assert.Throws<CafeException>(() => _cafe.AddCustomer(_staff, "Ravi", "9000000003", "2222", new(Address: "12 MG Road"))).Message);
        var ravi = _cafe.AddCustomer(_staff, "Ravi", "9000000003", "2222", new());
        Assert.Equal(new CustomerDetails(), _cafe.DetailsOf(_staff, ravi));

        _cafe.SetRegisterRegion(_owner, "IN");
        Assert.Throws<CafeException>(() => _cafe.AddCustomer(_staff, "Asha", "9000000004", "3333", Full with { BirthDate = "2027-01-01" }));
        Assert.Throws<CafeException>(() => _cafe.AddCustomer(_staff, "Asha", "9000000004", "3333", Full with { BirthDate = "09-04-2001" }));
        Assert.Throws<CafeException>(() => _cafe.AddCustomer(_staff, "Asha", "9000000004", "3333", Full with { Gender = "F" }));
        Assert.Throws<CafeException>(() => _cafe.AddCustomer(ravi, "Asha", "9000000004", "3333", Full));
    }
}
