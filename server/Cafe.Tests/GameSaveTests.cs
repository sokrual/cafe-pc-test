using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Cafe;
using Microsoft.Data.Sqlite;
using Xunit;

// Customers' game saves kept on the counter, so they follow the customer to any PC (decided 30 Nov 2026).
public sealed class GameSaveTests : IDisposable
{
    DateTime _clock = new(2026, 11, 30, 10, 0, 0, DateTimeKind.Utc);
    readonly string _file = Path.Combine(Path.GetTempPath(), $"cafe-saves-{Guid.NewGuid():N}.db");
    readonly string _folder = Path.Combine(Path.GetTempPath(), $"cafe-saves-{Guid.NewGuid():N}");
    readonly CafeCore _cafe;
    readonly GameSaves _saves;
    readonly long _owner, _staff, _ravi, _asha;

    public GameSaveTests()
    {
        _cafe = new CafeCore(_file, "test-key-123", () => _clock);
        _saves = new GameSaves(_folder, "test-key-123", _cafe);
        _owner = _cafe.AddUser(null, Role.Owner, "Owner", "9000000001", "432100");
        _staff = _cafe.AddUser(_owner, Role.Staff, "Staff", "9000000002", "111111");
        _ravi = _cafe.AddUser(_staff, Role.Customer, "Ravi", "9000000003", "2222");
        _asha = _cafe.AddUser(_staff, Role.Customer, "Asha", "9000000004", "3333");
        _cafe.AddPc(_owner, "PC1");
        _cafe.AddPc(_owner, "PC2");
    }
    public void Dispose()
    {
        _cafe.Dispose(); SqliteConnection.ClearAllPools();
        try { File.Delete(_file); Directory.Delete(_folder, true); } catch (IOException) { }
    }

    long Visit(string pc, long user)
    {
        var s = _cafe.StartPostpaid(_staff, pc, user);
        _clock = _clock.AddMinutes(40);
        _cafe.Stop(_staff, s);
        return s;
    }

    static byte[] Zip(string folders, params (string Name, string Text)[] files)
    {
        var bytes = new MemoryStream();
        using (var zip = new ZipArchive(bytes, ZipArchiveMode.Create, true))
        {
            zip.Comment = folders;
            foreach (var (name, text) in files) { using var w = new StreamWriter(zip.CreateEntry(name).Open()); w.Write(text); }
        }
        return bytes.ToArray();
    }

    static Dictionary<string, string> Files(byte[]? zip)
    {
        if (zip is null) return [];
        using var a = new ZipArchive(new MemoryStream(zip));
        return a.Entries.ToDictionary(e => e.FullName, e => new StreamReader(e.Open()).ReadToEnd());
    }

    const string Slot = "Documents/My Games/Odyssey/slot1.sav";

    [Fact]
    public void Saves_follow_the_customer_to_another_PC_and_no_one_else_gets_them()
    {
        var visit = Visit("PC1", _ravi);
        Assert.Equal(GameSaves.Result.Kept, _saves.Put("PC1", visit, Zip("Documents/My Games/Odyssey", (Slot, "chapter 7"))));

        var next = _cafe.StartPostpaid(_staff, "PC2", _ravi);
        Assert.Equal("chapter 7", Files(_saves.Get("PC2"))[Slot]);
        Assert.Null(_saves.Get("PC1")); // nobody is playing there
        _cafe.Stop(_staff, next);

        _cafe.StartPostpaid(_staff, "PC2", _asha);
        Assert.Null(_saves.Get("PC2"));
    }

    [Fact]
    public void A_PC_stores_saves_only_for_a_visit_that_ended_on_it()
    {
        var visit = Visit("PC1", _ravi);
        Assert.Equal(GameSaves.Result.NotACustomer, _saves.Put("PC2", visit, Zip("Documents/My Games/Odyssey", (Slot, "x"))));
        var playing = _cafe.StartPostpaid(_staff, "PC1", _asha);
        Assert.Equal(GameSaves.Result.NotACustomer, _saves.Put("PC1", playing, Zip("Documents/My Games/Odyssey", (Slot, "x"))));
        Assert.False(Directory.Exists(_folder) && Directory.EnumerateFiles(_folder).Any());
    }

    [Fact]
    public void An_upload_replaces_only_the_games_it_names_and_an_older_visit_does_not_replace_a_newer_one()
    {
        var first = Visit("PC1", _ravi);
        var second = Visit("PC2", _ravi);
        _saves.Put("PC2", second, Zip("Documents/My Games/Odyssey\nAppData/LocalLow/Studio",
            (Slot, "chapter 7"), ("AppData/LocalLow/Studio/prefs.dat", "hard mode")));
        // the PC1 visit's upload came late (the counter was offline then): it is older, so it does not replace anything
        Assert.Equal(GameSaves.Result.OlderThanKept, _saves.Put("PC1", first, Zip("Documents/My Games/Odyssey", (Slot, "chapter 2"))));

        var third = Visit("PC1", _ravi);
        _saves.Put("PC1", third, Zip("Documents/My Games/Odyssey", (Slot, "chapter 8")));
        _cafe.StartPostpaid(_staff, "PC1", _ravi);
        var files = Files(_saves.Get("PC1"));
        Assert.Equal("chapter 8", files[Slot]);
        Assert.Equal("hard mode", files["AppData/LocalLow/Studio/prefs.dat"]);
    }

    [Fact]
    public void Saves_over_the_owners_limit_are_refused_and_only_the_owner_sets_the_rules()
    {
        Assert.Throws<CafeException>(() => _cafe.SetSaveRules(_staff, 10, 180));
        _cafe.SetSaveRules(_owner, 10, 180);
        var visit = Visit("PC1", _ravi);
        var noise = Convert.ToBase64String(RandomNumberGenerator.GetBytes(9 * 1024 * 1024)); // does not compress
        Assert.Equal(GameSaves.Result.OverLimit, _saves.Put("PC1", visit, Zip("Documents/My Games/Odyssey", (Slot, noise))));
        _cafe.StartPostpaid(_staff, "PC1", _ravi);
        Assert.Null(_saves.Get("PC1"));
    }

    [Fact]
    public void Names_that_would_land_outside_the_customers_folder_are_not_kept()
    {
        var visit = Visit("PC1", _ravi);
        _saves.Put("PC1", visit, Zip("Documents/My Games/Odyssey\n../../Windows",
            (Slot, "ok"), ("../../Windows/evil.txt", "x"), ("C:/evil.txt", "x"), ("Documents\\evil.txt", "x"), ("Documents/./evil.txt", "x")));
        _cafe.StartPostpaid(_staff, "PC1", _ravi);
        Assert.Equal([Slot], Files(_saves.Get("PC1")).Keys);
    }

    [Fact]
    public void Kept_saves_are_encrypted_and_a_file_moved_to_another_customer_does_not_open()
    {
        var visit = Visit("PC1", _ravi);
        _saves.Put("PC1", visit, Zip("Documents/My Games/Odyssey", (Slot, "chapter 7")));
        var stored = File.ReadAllBytes(Path.Combine(_folder, $"{_ravi}.bin"));
        Assert.DoesNotContain("chapter 7", Encoding.UTF8.GetString(stored));
        Assert.DoesNotContain("slot1", Encoding.UTF8.GetString(stored));

        File.Copy(Path.Combine(_folder, $"{_ravi}.bin"), Path.Combine(_folder, $"{_asha}.bin"));
        _cafe.StartPostpaid(_staff, "PC2", _asha);
        Assert.ThrowsAny<CryptographicException>(() => _saves.Get("PC2"));
    }

    [Fact]
    public void Saves_are_deleted_after_the_keep_period_without_a_visit()
    {
        var visit = Visit("PC1", _ravi);
        _saves.Put("PC1", visit, Zip("Documents/My Games/Odyssey", (Slot, "chapter 7")));
        _clock = _clock.AddDays(179);
        Assert.Equal(0, _saves.Cleanup(_clock));
        _clock = _clock.AddDays(2);
        Assert.Equal(1, _saves.Cleanup(_clock));
        Assert.False(File.Exists(Path.Combine(_folder, $"{_ravi}.bin")));
        _cafe.StartPostpaid(_staff, "PC1", _ravi);
        Assert.Null(_saves.Get("PC1"));
    }
}
