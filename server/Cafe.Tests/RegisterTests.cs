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
