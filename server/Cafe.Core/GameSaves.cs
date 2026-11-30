using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace Cafe;

public sealed partial class CafeCore
{
    public int SaveLimitMb => Tx(() => (int)Scalar<long>("SELECT value FROM settings WHERE name = 'save_limit_mb'"));
    public int SaveKeepDays => Tx(() => (int)Scalar<long>("SELECT value FROM settings WHERE name = 'save_keep_days'"));

    public void SetSaveRules(long by, int limitMb, int keepDays) => Tx(() =>
    {
        RequireOwner(by);
        if (limitMb is < 10 or > 2000) throw new CafeException("The size limit must be from 10 to 2000 MB.");
        if (keepDays is < 7 or > 3650) throw new CafeException("Saves must be kept from 7 to 3650 days.");
        Exec("UPDATE settings SET value = @p0 WHERE name = 'save_limit_mb'", limitMb.ToString(CultureInfo.InvariantCulture));
        Exec("UPDATE settings SET value = @p0 WHERE name = 'save_keep_days'", keepDays.ToString(CultureInfo.InvariantCulture));
        Audit(by, "setting_game_saves", $"{limitMb} MB, kept {keepDays} days");
    });

    const string NamedCustomer = "u.role = 2 AND u.phone <> 'WALKIN'"; // Role.Customer; walk-ins have no saves

    // A PC stores saves only for a visit that ended on that PC; the counter, not the PC, says whose they are.
    internal (long User, string Ended)? SaveVisit(string pc, long session) => Tx(() =>
    {
        using var r = Query($"SELECT s.user_id, s.ended FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = @p0 AND s.pc = @p1 AND s.ended IS NOT NULL AND {NamedCustomer}", session, pc);
        return r.Read() ? (r.GetInt64(0), r.GetString(1)) : ((long, string)?)null;
    });

    internal long? CustomerOn(string pc) => Tx(() => Scalar<long?>($"SELECT s.user_id FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.pc = @p0 AND s.ended IS NULL AND {NamedCustomer}", pc));

    internal bool NewerSavesKept(long user, string ended) => Tx(() => Scalar<string?>("SELECT ended FROM saves WHERE user_id = @p0", user) is { } kept && Time(kept) > Time(ended));
    internal void SavesKept(long user, string ended) => Tx(() => { Exec("INSERT OR REPLACE INTO saves(user_id, ended) VALUES(@p0, @p1)", user, ended); });
    internal void SavesGone(long user) => Tx(() => { Exec("DELETE FROM saves WHERE user_id = @p0", user); });

    // customers with saves whose last visit (start or end) is older than the cutoff and who are not playing now
    internal List<long> SavesUnusedSince(DateTime cutoff) => Tx(() => Column<long>("""
        SELECT v.user_id FROM saves v WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = v.user_id
            AND (s.ended IS NULL OR s.ended >= @p0 OR s.started >= @p0))
        """, Iso(cutoff)));
}

/// Customers' game saves, kept on the counter so they follow the customer to any PC. One file per customer, encrypted
/// with a key made from the database key and tied to that customer (a file moved to another customer does not open).
/// An upload replaces only the save folders it names (in the zip's comment) and keeps the customer's other games.
public sealed class GameSaves(string folder, string dbKey, CafeCore cafe)
{
    readonly byte[] _key = HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(dbKey), 32, info: Encoding.UTF8.GetBytes("game saves"));
    readonly object _gate = new();

    string FileOf(long user) => Path.Combine(folder, $"{user}.bin");

    public enum Result { Kept, NotACustomer, OlderThanKept, OverLimit }

    // shortcut: the whole archive is in memory (at most the limit, 200 MB by default, a few times over); stream it if counter PCs run short
    public Result Put(string pc, long session, byte[] zip)
    {
        if (cafe.SaveVisit(pc, session) is not (var user, var ended)) return Result.NotACustomer;
        lock (_gate)
        {
            if (cafe.NewerSavesKept(user, ended)) return Result.OlderThanKept;
            using var incoming = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read);
            var folders = Folders(incoming);
            var old = Read(user);
            using var kept = old is null ? null : new ZipArchive(new MemoryStream(old), ZipArchiveMode.Read);
            var replaced = (string name) => folders.Any(f => name.StartsWith(f, StringComparison.OrdinalIgnoreCase));
            var output = new MemoryStream();
            var all = folders.Concat(kept is null ? [] : Folders(kept).Where(f => !replaced(f))).ToList();
            using (var merged = new ZipArchive(output, ZipArchiveMode.Create, true))
            {
                merged.Comment = string.Join('\n', all);
                foreach (var e in (kept?.Entries.Where(e => !replaced(e.FullName)) ?? []).Concat(incoming.Entries))
                {
                    if (!SafeName(e.FullName) || !all.Any(f => e.FullName.StartsWith(f, StringComparison.OrdinalIgnoreCase))) continue;
                    var copy = merged.CreateEntry(e.FullName, CompressionLevel.Fastest);
                    copy.LastWriteTime = e.LastWriteTime;
                    using var from = e.Open(); using var to = copy.Open(); from.CopyTo(to);
                }
            }
            if (output.Length > cafe.SaveLimitMb * 1024L * 1024) return Result.OverLimit;
            Directory.CreateDirectory(folder);
            var temp = FileOf(user) + ".new";
            File.WriteAllBytes(temp, Seal(user, output.ToArray()));
            File.Move(temp, FileOf(user), true);
            cafe.SavesKept(user, ended);
            return Result.Kept;
        }
    }

    /// The saves of the customer playing on this PC now, or null.
    public byte[]? Get(string pc) => cafe.CustomerOn(pc) is long user ? Read(user) : null;

    public int Cleanup(DateTime now)
    {
        var gone = cafe.SavesUnusedSince(now.AddDays(-cafe.SaveKeepDays));
        foreach (var user in gone) lock (_gate) { File.Delete(FileOf(user)); cafe.SavesGone(user); }
        return gone.Count;
    }

    static List<string> Folders(ZipArchive zip) =>
        zip.Comment.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Where(SafeName).Select(f => f.TrimEnd('/') + "/").ToList();

    // a relative path that stays inside the customer's folder when put back
    public static bool SafeName(string name) =>
        name.Length is > 0 and < 400 && !Path.IsPathRooted(name) && !name.Contains(':') && !name.Contains('\\')
        && name.Split('/').All(p => p is not (".." or "."));

    byte[]? Read(long user)
    {
        byte[] sealedBytes;
        try { sealedBytes = File.ReadAllBytes(FileOf(user)); } catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return null; }
        var clear = new byte[sealedBytes.Length - 28];
        using var aes = new AesGcm(_key, 16);
        aes.Decrypt(sealedBytes.AsSpan(0, 12), sealedBytes.AsSpan(28), sealedBytes.AsSpan(12, 16), clear, BitConverter.GetBytes(user));
        return clear;
    }

    byte[] Seal(long user, byte[] clear)
    {
        var sealedBytes = new byte[28 + clear.Length];
        RandomNumberGenerator.Fill(sealedBytes.AsSpan(0, 12));
        using var aes = new AesGcm(_key, 16);
        aes.Encrypt(sealedBytes.AsSpan(0, 12), clear, sealedBytes.AsSpan(28), sealedBytes.AsSpan(12, 16), BitConverter.GetBytes(user));
        return sealedBytes;
    }
}
