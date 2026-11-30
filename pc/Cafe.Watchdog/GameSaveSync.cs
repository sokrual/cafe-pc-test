using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

/// Customers' game saves follow them to any PC (decided 30 Nov 2026). While a customer plays, Windows' own tracing (ETW)
/// notes the folders in the Customer's user folder that a game writes; a game is a program run from an installed game
/// library (Steam, Epic, GOG, Ubisoft, Riot). When the visit ends, those folders go to the counter, which keeps them per
/// customer; when the customer's next visit starts on any PC, they come back. Reading and writing the user folder is
/// done with the Customer's own rights, so a link planted there cannot make this SYSTEM service touch other files.
static class GameSaveSync
{
    static readonly string[] Roots = ["Documents/My Games", "Saved Games", "Documents", "AppData/LocalLow", "AppData/Local", "AppData/Roaming"];
    // program files never travel; caches and logs are not saves
    static readonly HashSet<string> ProgramTypes = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".msi", ".msp", ".cpl", ".jar", ".url" };
    static readonly HashSet<string> NotSaves = new(StringComparer.OrdinalIgnoreCase)
        { "Cache", "Caches", "ShaderCache", "GPUCache", "Code Cache", "DXCache", "Logs", "Log", "CrashDumps", "Crashes", "Temp" };

    static readonly ConcurrentDictionary<string, bool> Written = new(StringComparer.OrdinalIgnoreCase);
    static readonly ConcurrentDictionary<int, bool> IsGame = new();
    static readonly object Gate = new();
    static Func<HttpClient?> _current = () => null;
    static Func<Uri, HttpClient> _make = _ => throw new InvalidOperationException();
    static HttpClient? _http;
    static Action<string> _log = _ => { };
    static string? _profilePath, _sid;
    static string _marker = "", _outbox = "";
    static List<string> _gameFolders = [];
    static bool _testMode;

    /// testProfile/testGames: UI tests run as an admin without a Customer account or installed games
    public static void Start(Func<HttpClient?> current, Func<Uri, HttpClient> make, string keys, string? sid, string? testProfile, string? testGames, Action<string> log)
    {
        (_current, _make, _log, _testMode, _sid, _profilePath) = (current, make, log, testProfile is not null, sid, testProfile);
        _marker = Path.Combine(keys, "saves-visit.txt");
        _outbox = Path.Combine(keys, "saves-outbox");
        new Thread(() => Watch(testGames)) { IsBackground = true, Name = "game saves" }.Start();
    }

    static string? Profile() => _profilePath ??= _sid is null ? null : ProfileOf(_sid);

    // the PC's own client says 10 s at most; 200 MB of saves can take minutes on a slow shop network
    static HttpClient Http()
    {
        var now = _current() ?? throw new HttpRequestException("the counter is not set up yet");
        if (_http?.BaseAddress != now.BaseAddress) { var made = _make(now.BaseAddress!); made.Timeout = TimeSpan.FromMinutes(3); _http = made; }
        return _http!;
    }

    static string? ProfileOf(string sid)
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
        return key?.GetValue("ProfileImagePath") is string p ? Path.GetFullPath(Environment.ExpandEnvironmentVariables(p)) : null;
    }

    static void Watch(string? testGames)
    {
        while (true)
        {
            try
            {
                _gameFolders = testGames is not null ? [testGames] : GameFolders();
                _log($"game saves: watching for writes by programs in {_gameFolders.Count} game libraries");
                using var session = new TraceEventSession("CafeGameSaves");
                session.EnableKernelProvider(KernelTraceEventParser.Keywords.ImageLoad | KernelTraceEventParser.Keywords.FileIOInit | KernelTraceEventParser.Keywords.FileIO);
                // a program's own .exe is loaded first: note then whether it is a game (a program may end before its writes
                // are read here, so asking Windows about it then finds nothing; that was a game missed in the first CI run)
                session.Source.Kernel.ImageLoad += i => { if (i.FileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) IsGame[i.ProcessID] = InGames(i.FileName); };
                session.Source.Kernel.FileIOWrite += w =>
                {
                    if (Profile() is not { } profile || !w.FileName.StartsWith(profile + "\\", StringComparison.OrdinalIgnoreCase)) return;
                    if (!IsGame.GetOrAdd(w.ProcessID, Game)) return;
                    if (SaveFolder(w.FileName[(profile.Length + 1)..].Replace('\\', '/')) is { } folder) Written[folder] = true;
                };
                // new games get installed: look at the libraries again every minute
                using var refresh = new Timer(_ =>
                {
                    List<string> now = testGames is not null ? [testGames] : GameFolders();
                    if (now.Count != _gameFolders.Count) _log($"game saves: now {now.Count} game libraries");
                    _gameFolders = now;
                    IsGame.Clear();
                }, null, 60_000, 60_000);
                session.Source.Process();
            }
            catch (Exception e) { _log("game saves: tracing stopped: " + e.Message); }
            Thread.Sleep(30_000);
        }
    }

    static bool Game(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return Native.PathOf(p) is { } exe && InGames(exe);
        }
        catch (ArgumentException) { return false; } // already ended
    }

    static bool InGames(string exe) => _gameFolders.Any(f => exe.StartsWith(f.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));

    static List<string> GameFolders()
    {
        var found = new List<string>();
        var steam = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath", null) as string;
        try
        {
            if (steam is not null)
                foreach (Match m in Regex.Matches(File.ReadAllText(Path.Combine(steam, "steamapps", "libraryfolders.vdf")), "\"path\"\\s+\"([^\"]+)\""))
                    found.Add(Path.Combine(m.Groups[1].Value.Replace(@"\\", @"\"), "steamapps", "common"));
        }
        catch (IOException) { }
        foreach (var item in Directory.Exists(EpicManifests) ? Directory.GetFiles(EpicManifests, "*.item") : [])
            try { if (JsonDocument.Parse(File.ReadAllText(item)).RootElement.TryGetProperty("InstallLocation", out var l)) found.Add(l.GetString() ?? ""); }
            catch (Exception e) when (e is IOException or JsonException) { }
        foreach (var (key, value) in new[] { (@"SOFTWARE\WOW6432Node\GOG.com\Games", "path"), (@"SOFTWARE\WOW6432Node\Ubisoft\Launcher\Installs", "InstallDir") })
        {
            using var games = Registry.LocalMachine.OpenSubKey(key);
            foreach (var id in games?.GetSubKeyNames() ?? [])
                if (games!.OpenSubKey(id)?.GetValue(value) is string dir) found.Add(dir.Replace('/', '\\'));
        }
        found.Add(Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "Riot Games"));
        return found.Where(d => d.Length > 3 && Directory.Exists(d)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
    static readonly string EpicManifests = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Epic", "EpicGamesLauncher", "Data", "Manifests");

    // "Documents/My Games/Odyssey/slot1.sav" -> "Documents/My Games/Odyssey"
    static string? SaveFolder(string relative)
    {
        foreach (var root in Roots)
        {
            if (!relative.StartsWith(root + "/", StringComparison.OrdinalIgnoreCase)) continue;
            var rest = relative[(root.Length + 1)..];
            var slash = rest.IndexOf('/');
            return slash <= 0 ? null : root + "/" + rest[..slash];
        }
        return null;
    }

    /// Called with each answer the counter gives the lock screen: a visit started (put its saves back) or ended (keep them).
    public static void CounterSays(string state)
    {
        long? session;
        try { session = JsonDocument.Parse(state).RootElement.TryGetProperty("session", out var s) && s.ValueKind == JsonValueKind.Number ? s.GetInt64() : null; }
        catch (JsonException) { return; }
        var visit = Visit();
        if (session is long now && now != visit)
        {
            lock (Gate) File.WriteAllText(_marker, now.ToString());
            Written.Clear();
            _ = Task.Run(() => PutBack(now));
        }
        else if (session is null && visit is long ended) _ = Task.Run(() => KeepSaves(ended));
    }

    static long? Visit() => File.Exists(_marker) && long.TryParse(File.ReadAllText(_marker), out var v) ? v : null;

    /// The clean-up calls this first: the visit's saves are taken (and parked here if the counter is away) before the reset.
    public static void FinishVisit() { if (_marker != "" && Visit() is long visit) KeepSaves(visit); }

    static async Task PutBack(long visit)
    {
        try
        {
            using var response = await Http().GetAsync("/pc/saves");
            if (response.StatusCode != HttpStatusCode.OK) return;
            var zip = await response.Content.ReadAsByteArrayAsync();
            if (Profile() is not { } profile) { _log("game saves: no Customer folder to put saves back in"); return; }
            var folders = AsCustomer(() => Restore(profile, zip));
            foreach (var f in folders) Written[f] = true; // they go back to the counter at the end, played or not
            _log($"game saves: visit {visit}: {folders.Count} save folders put back");
        }
        catch (Exception e) { _log($"game saves: visit {visit}: could not put saves back: {e.Message}"); }
    }

    /// Runs once per visit: from the counter's answer when the visit ends, or from the clean-up if that comes first.
    public static void KeepSaves(long visit)
    {
        lock (Gate)
        {
            if (Visit() != visit) return; // already done
            try
            {
                var folders = Written.Keys.ToList();
                if (folders.Count > 0 && Profile() is { } profile)
                {
                    var zip = AsCustomer(() => Collect(profile, folders, 200L * 1024 * 1024)); // the counter checks the owner's own limit
                    Directory.CreateDirectory(_outbox);
                    File.WriteAllBytes(Path.Combine(_outbox, $"{visit}.zip"), zip);
                    _log($"game saves: visit {visit}: {folders.Count} save folders, {zip.Length / 1024} KB");
                }
                else _log($"game saves: visit {visit}: no game wrote a save");
                Written.Clear();
            }
            catch (Exception e) { _log($"game saves: visit {visit}: could not collect saves: {e.Message}"); }
            File.Delete(_marker);
        }
        SendParked();
    }

    /// Saves waiting for the counter (it was offline when the visit ended); also called every 30 seconds.
    public static void SendParked()
    {
        foreach (var file in Directory.Exists(_outbox) ? Directory.GetFiles(_outbox, "*.zip") : [])
            try
            {
                using var content = new ByteArrayContent(File.ReadAllBytes(file));
                using var response = Http().PutAsync($"/pc/saves/{Path.GetFileNameWithoutExtension(file)}", content).GetAwaiter().GetResult();
                _log($"game saves: {Path.GetFileName(file)}: counter answered {(int)response.StatusCode}");
                if ((int)response.StatusCode is < 500 and not 401 and not 429) File.Delete(file); // kept, or never will be
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException) { } // counter offline: next time
    }

    static byte[] Collect(string profile, List<string> folders, long limit)
    {
        var bytes = new MemoryStream();
        var kept = new List<string>();
        long total = 0;
        using (var zip = new ZipArchive(bytes, ZipArchiveMode.Create, true))
        {
            foreach (var folder in folders)
            {
                var dir = Path.Combine(profile, folder.Replace('/', '\\'));
                if (ThroughLink(profile, dir) || !Directory.Exists(dir)) continue;
                var files = new DirectoryInfo(dir).EnumerateFiles("*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint })
                    .Where(f => !Path.GetRelativePath(dir, f.FullName).Split('\\').SkipLast(1).Any(NotSaves.Contains) && !ProgramFile(f)).ToList();
                var size = files.Sum(f => f.Length);
                if (total + size > limit) { _log($"game saves: {folder} left out, {size / 1048576} MB is over the limit"); continue; }
                total += size;
                kept.Add(folder);
                foreach (var f in files)
                {
                    var entry = zip.CreateEntry(Path.GetRelativePath(profile, f.FullName).Replace('\\', '/'), CompressionLevel.Optimal);
                    entry.LastWriteTime = f.LastWriteTime;
                    using var from = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    using var to = entry.Open();
                    from.CopyTo(to);
                }
            }
            zip.Comment = string.Join('\n', kept);
        }
        return bytes.ToArray();
    }

    static List<string> Restore(string profile, byte[] zip)
    {
        using var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read);
        var root = Path.GetFullPath(profile) + "\\";
        foreach (var e in archive.Entries)
        {
            if (!SafeName(e.FullName) || e.FullName.EndsWith('/') || ProgramTypes.Contains(Path.GetExtension(e.FullName))) continue;
            var target = Path.GetFullPath(Path.Combine(root, e.FullName.Replace('/', '\\')));
            if (!target.StartsWith(root, StringComparison.OrdinalIgnoreCase) || ThroughLink(profile, Path.GetDirectoryName(target)!)) continue;
            using (var head = e.Open()) { var b = new byte[2]; if (head.Read(b) == 2 && b[0] == 'M' && b[1] == 'Z') continue; }
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            e.ExtractToFile(target, true);
        }
        return archive.Comment.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Where(SafeName).ToList();
    }

    static bool SafeName(string name) =>
        name.Length is > 0 and < 400 && !Path.IsPathRooted(name) && !name.Contains(':') && !name.Contains('\\')
        && name.Split('/').All(p => p is not (".." or "."));

    static bool ProgramFile(FileInfo f)
    {
        if (ProgramTypes.Contains(f.Extension)) return true;
        try { using var s = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); var b = new byte[2]; return s.Read(b) == 2 && b[0] == 'M' && b[1] == 'Z'; }
        catch (IOException) { return true; } // unreadable: leave it out
    }

    // any existing folder from the user folder down to dir that is a link (junction or symbolic link)
    static bool ThroughLink(string profile, string dir)
    {
        for (var d = new DirectoryInfo(dir); d is not null && d.FullName.Length > profile.TrimEnd('\\').Length; d = d.Parent)
            if (d.Exists && d.Attributes.HasFlag(FileAttributes.ReparsePoint)) return true;
        return false;
    }

    static T AsCustomer<T>(Func<T> work)
    {
        if (_testMode) return work();
        if (Watchdog.ActiveSession() is not uint session || !WTSQueryUserToken(session, out var raw)) throw new InvalidOperationException("the Customer is not signed in");
        using var token = new SafeAccessTokenHandle(raw);
        using (var who = new WindowsIdentity(token.DangerousGetHandle()))
            if (who.User?.Value != Wipe.CustomerSid()) throw new InvalidOperationException("the signed-in account is not Customer");
        return WindowsIdentity.RunImpersonated(token, work);
    }

    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(uint session, out IntPtr token);
}
